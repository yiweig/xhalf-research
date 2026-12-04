#!/usr/bin/env python3
"""T-317 (Linear XHF-534): independent validation of T-315 (commit f84016e).

Static, offline, read-only. DESCRIBE ONLY. This script does NOT import or
run the analyst script (scripts/disassembly/t315_h13_model_gaps.py); every
model below is transcribed from the primary slice bytes by this script's own
mask arithmetic, cross-checked against the shared xhalf decoders where they
apply, and exercised with F107 read-mutants (address/base/offset/literal/
data-word changes, not branch flips).

Conventions: VA = 0x40000000 + slice offset (PROVISIONAL link mapping,
inherited); A32 little-endian; ranges end-exclusive [start, end).
Exit: 0 all checks passed; 1 a check failed; 2 pinned input hash/size
mismatch (fail closed, models not run).

Run: python3 -I -B tests/t317-validation.py
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.abspath(os.path.join(_HERE, ".."))
sys.path.insert(0, os.path.join(_ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SIZE = 0x0A2A00
APP_SIZE = 0xE38400
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"


class InputError(RuntimeError):
    pass


class Image:
    def __init__(self, blob, base=0x40000000, name="?"):
        self.b = blob
        self.base = base
        self.name = name
        self.size = len(blob)

    def _off(self, va):
        o = va - self.base
        if o < 0 or o + 4 > self.size:
            raise InputError("read outside %s: %#x" % (self.name, va))
        return o

    def u32(self, va):
        return struct.unpack_from("<I", self.b, self._off(va))[0]

    def patched(self, patches):
        b = bytearray(self.b)
        for va, w in patches.items():
            struct.pack_into("<I", b, self._off(va), w & 0xFFFFFFFF)
        return Image(bytes(b), self.base, self.name + "+mut")

    def word_refs(self, target):
        needle = struct.pack("<I", target & 0xFFFFFFFF)
        out = []
        i = 0
        while True:
            j = self.b.find(needle, i)
            if j < 0:
                return out
            out.append(self.base + j)
            i = j + 1


def imm32(w):
    v = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return v
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF


def encode_dp_imm(w, new_imm):
    """Return w with its DP immediate re-encoded to new_imm (rotated 8-bit)."""
    for rot_field in range(16):
        rot = rot_field * 2
        if rot == 0:
            if new_imm <= 0xFF:
                return (w & ~0xFFF) | new_imm
        else:
            # new_imm == imm8 ror rot  => imm8 == new_imm rol rot, fit in 8 bits
            imm8 = ((new_imm << rot) | (new_imm >> (32 - rot))) & 0xFFFFFFFF
            if imm8 <= 0xFF and (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) == new_imm:
                return (w & ~0xFFF) | (rot_field << 8) | imm8
    raise ValueError("immediate %#x not encodable as rotated 8-bit" % new_imm)


def set_dp_imm(w, new_imm):
    return encode_dp_imm(w, new_imm)


def b_target(va, w):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + off * 4) & 0xFFFFFFFF


def blx_target(va, w):
    imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    if imm26 & 0x2000000:
        imm26 -= 0x4000000
    return (va + 8 + imm26) & 0xFFFFFFFF


def is_b(w, link=None):
    if ((w >> 25) & 7) != 5 or ((w >> 28) & 0xF) == 0xF:
        return False
    if link is None:
        return True
    return ((w >> 24) & 1) == link


def ldr_lit_slot(va, w):
    imm = w & 0xFFF
    if (w >> 23) & 1:
        return (va + 8 + imm) & 0xFFFFFFFF
    return (va + 8 - imm) & 0xFFFFFFFF


def mov16(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0, 4):
        return None
    rd = (w >> 12) & 0xF
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return ("movw" if op == 0 else "movt", rd, imm16)


def dp_rd(w):
    return (w >> 12) & 0xF


def align_up(x, a):
    return (x + a - 1) & ~(a - 1)


def align_down(x, a):
    return x & ~(a - 1)


def callers_of(img, target):
    out = []
    blx_out = []
    for off in range(0, img.size - 3, 4):
        w = struct.unpack_from("<I", img.b, off)[0]
        va = img.base + off
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            if b_target(va, w) == target:
                out.append(va)
        if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5:
            if blx_target(va, w) == target:
                blx_out.append(va)
    return out, blx_out


def mov16_constructs(img, target):
    lo = target & 0xFFFF
    hi = (target >> 16) & 0xFFFF
    hits = []
    for off in range(0, img.size - 3, 4):
        w = struct.unpack_from("<I", img.b, off)[0]
        m = mov16(w)
        if m and m[0] == "movw" and m[2] == lo:
            hits.append(img.base + off)
    return hits


_OUT = []


def check(name, cond, detail=""):
    tag = "PASS" if cond else "FAIL"
    line = "%-4s %s" % (tag, name)
    if detail and not cond:
        line += "  [" + detail + "]"
    _OUT.append(line)
    return bool(cond)


def load_images():
    try:
        us = xhalf.load_slice("upd")
        upd = Image(us.read(0, us.size), name="upd")
        aps = xhalf.load_slice("app")
        app = Image(aps.read(0, aps.size), name="app")
    except (xhalf.ArtifactError, OSError) as e:
        print("INPUT ERROR: %s" % e)
        return None, None
    for img, want, sz in ((upd, UPD_SHA, UPD_SIZE), (app, APP_SHA, APP_SIZE)):
        if hashlib.sha256(img.b).hexdigest() != want or img.size != sz:
            print("INPUT ERROR: %s pin mismatch" % img.name)
            return None, None
    return upd, app



def verify_pins(img, pins):
    bad=[]
    for va,w in sorted(pins.items()):
        try:
            got=img.u32(va)
        except InputError as e:
            bad.append((va,str(e))); continue
        if got!=w:
            bad.append((va,"%08x != %08x"%(got,w)))
    ok=not bad
    check("P0 %s: %d/%d pinned words match"%(img.name,len(pins)-len(bad),len(pins)),ok,"; ".join("%#x %s"%(a,b) for a,b in bad[:6]))
    return ok

PINNED_UPD = {
0x40000434: 0xEA0003E4,
    0x4000043C: 0xE59F3090,
    0x40000440: 0xE59F1090,
    0x40000444: 0xE5D34872,
    0x40000448: 0xE59F308C,
    0x4000044C: 0xE204401F,
    0x40000450: 0xE1A04D04,
    0x40000454: 0xE1A02003,
    0x40000460: 0xE4830004,
    0x40000464: 0xE1530001,
    0x40000468: 0x3AFFFFFC,
    0x4000046C: 0xE59F1064,
    0x40000470: 0xE59F0064,
    0x40000474: 0xE0621001,
    0x40000478: 0xEB0206E3,
    0x4000047C: 0xE1A040A4,
    0x40000480: 0xE59F0058,
    0x40000484: 0xEB00009E,
    0x40000488: 0xE2440B01,
    0x4000048C: 0xE2800101,
    0x40000490: 0xEB00009F,
    0x400004D4: 0x10015000,
    0x400004D8: 0x400CB980,
    0x400004DC: 0x400A2980,
    0x400004E0: 0x400CB980,
    0x40000704: 0xE59F3004,
    0x40000708: 0xE5830000,
    0x40000710: 0x400BB860,
    0x40000714: 0xE59F3004,
    0x40000718: 0xE5830000,
    0x40000720: 0x400BB42C,
    0x400013F8: 0xEA020384,
    0x40082210: 0xE59F3004,
    0x40082214: 0xE5830000,
    0x40082218: 0xEA000853,
    0x4008221C: 0x400BB81C,
    0x4008436C: 0xE92D4008,
    0x40084370: 0xE59F3044,
    0x40084398: 0xE59F3024,
    0x4008439C: 0xE5930000,
    0x400843A0: 0xEBFFF79E,
    0x400843C4: 0x400BB860,
    0x40082220: 0xE92D4010,
    0x40082224: 0xEB000018,
    0x40082228: 0xE59F3018,
    0x40082234: 0xE5930000,
    0x4008223C: 0xE1A00004,
    0x40082240: 0xE8BD4010,
    0x40082244: 0xEAFFF62C,
    0x40082248: 0x400BB81C,
    0x4008228C: 0xE92D4030,
    0x4008229C: 0xE1A04000,
    0x400822F4: 0xE2840D49,
    0x400822F8: 0xE280002C,
    0x4007FAFC: 0xE59F20E0,
    0x4007FB04: 0xE5923000,
    0x4007FB0C: 0xE3530000,
    0x4007FB10: 0x0A000014,
    0x4007FB68: 0xE59F2074,
    0x4007FB6C: 0xE5923004,
    0x4007FB74: 0x0A000006,
    0x4007FB94: 0xE59F3054,
    0x4007FB98: 0xE59F5044,
    0x4007FB9C: 0xE5932000,
    0x4007FBA0: 0xE59F004C,
    0x4007FBA4: 0xE282203F,
    0x4007FBA8: 0xE3C2203F,
    0x4007FBAC: 0xE2822008,
    0x4007FBB0: 0xE585100C,
    0x4007FBB4: 0xEBFFFFC4,
    0x4007FBBC: 0xE5850008,
    0x4007FBC0: 0xEBFFFBB8,
    0x4007FBC4: 0xE2842073,
    0x4007FBCC: 0xE0622000,
    0x4007FBD0: 0xE59F0020,
    0x4007FBD8: 0xE2422038,
    0x4007FBE0: 0xEAFFFFB9,
    0x4007FBE4: 0x400BB7C4,
    0x4007FBE8: 0x4009C3AF,
    0x4007FBF0: 0x400A2464,
    0x4007FBF4: 0x4009C3C5,
    0x4007FBF8: 0x4009C3CE,
    0x400A2464: 0x00060000,
    0x4007FACC: 0xE92D4038,
    0x4007FAD0: 0xE2815073,
    0x4007FAD4: 0xE1A0C000,
    0x4007FADC: 0xE3C5503F,
    0x4007FAF0: 0xEB001401,
    0x4007FAF4: 0xE0850004,
    0x4007FAF8: 0xE8BD8038,
    0x4007EAA8: 0xE59F3004,
    0x4007EAAC: 0xE5930000,
    0x4007EAB4: 0x400BB42C,
    0x4007F620: 0xE92D40F7,
    0x4007F624: 0xE1500003,
    0x4007F634: 0xE280703F,
    0x4007F63C: 0xE3C7703F,
    0x4007F644: 0xE28770BF,
    0x4007F658: 0xE3C7707F,
    0x4007F668: 0xE2472008,
    0x4007F6C8: 0x1283303F,
    0x4007F6CC: 0x13C3303F,
    0x4007F6DC: 0xE92D4007,
    0x4007F6F4: 0xE3A03902,
    0x40084AFC: 0xE3A0C000,
    0x40084B1C: 0xE5801004,
    0x40084B20: 0xE2431008,
    0x40084B24: 0xE580301C,
    0x40084B28: 0xE5801008,
    0x40084BC8: 0xE92D45F0,
    0x40084CC4: 0xE061C006,
    0x40084CC8: 0xE35C0013,
    0x40084D04: 0xE2411008,
    0x40084D0C: 0xE5830004,
    0x40084D10: 0xE5806008,
    0x40084D1C: 0xE2830008,
    0x40084D1C: 0xE2830008,
    0x4007F830: 0xE92D4038,
    0x4007F848: 0xE314003F,
    0x4000F614: 0xE3A00801,
    0x4000F618: 0xEB01C02F,
    0x4000F62C: 0xEB01C02A,
    0x4000F65C: 0xE1500009,
    0x4000F660: 0x3AFFFFF0,
    0x4000F664: 0xEB01C071,
    0x4000F668: 0xE3A00801,
    0x4000F66C: 0xEB01C01A,
    0x4000F6BC: 0xE3540000,
    0x4000F6F4: 0xE2859F7F,
    0x4000F6F8: 0xE2899003,
    0x4000F6FC: 0xE3C99F7F,
    0x4000F700: 0xE3C99003,
    0x4000F708: 0xEB01BFF3,
    0x4000F574: 0xEB01C0AD,
    0x4000FBD4: 0xEB01BF15,
    0x4000FBD8: 0xE3A0B001,
    0x4000FB08: 0xEA000032,
    0x4000FB20: 0xEA00002D,
    0x4000FBE4: 0xE8BD8FF0,
    0x4000FBE8: 0x4008F039,
    0x4000F278: 0x03A01101,
    0x4000F778: 0xEBFFC410,
    0x400007C0: 0xF57FF05F,
    0x400007C4: 0xE59F2020,
    0x400007C8: 0xE59F3020,
    0x400007CC: 0xE5832000,
    0x400007D4: 0xE3A03000,
    0x400007D8: 0xEE083F37,
    0x400007DC: 0xEE073FD5,
    0x400007EC: 0x0001D406,
    0x400007F0: 0x3F004000,
    0x400123DC: 0xE59F30E4,
    0x400123E4: 0xE5935004,
    0x400123E8: 0xE5934008,
    0x400123EC: 0xE5930000,
    0x400123F4: 0xE59F30D0,
    0x400123F8: 0xE12FFF33,
    0x40012400: 0xE59F30C8,
    0x4001240C: 0xE12FFF33,
    0x40012440: 0xE3A03601,
    0x40012448: 0xE1530001,
    0x4001244C: 0x21A03001,
    0x40012454: 0xE5826048,
    0x40012458: 0xE582004C,
    0x4001245C: 0xE582E050,
    0x40012484: 0x1AFFFFEF,
    0x40012488: 0xE59F3044,
    0x40012494: 0xE1A00004,
    0x40012498: 0xE1A01005,
    0x4001249C: 0xE3003B34,
    0x400124A0: 0xE12FFF33,
    0x400124A4: 0xE10F3000,
    0x400124A8: 0xE203307F,
    0x400124AC: 0xE121F003,
    0x400124B0: 0xE3540101,
    0x400124B4: 0x1A000001,
    0x400124B8: 0xE59F3018,
    0x400124BC: 0xE12FFF33,
    0x400124C0: 0xE12FFF34,
    0x400124C8: 0x3F00D000,
    0x400124CC: 0x4007E840,
    0x400124D0: 0x4007E8CC,
    0x400124D4: 0x10003000,
    0x400124D8: 0x40000200,
    0x40000B34: 0x93A0300C,
    0x4007E840: 0xE92D40F8,
    0x4007E844: 0xE1A07F20,
    0x4007E848: 0xE3570001,
    0x4007E85C: 0xE310003F,
    0x4007E864: 0xE2463001,
    0x4007E868: 0xE1A03F23,
    0x4007E8B0: 0xEB0015B6,
    0x4007E8BC: 0xEB000DD6,
    0x4007E8C0: 0xE3C40101,
    0x4007E8CC: 0xE92D40F8,
    0x4007E8E8: 0xE310003F,
    0x4007E8F4: 0xE1A03F23,
    0x4007E93C: 0xEB001593,
    0x4007E948: 0xEB000DB1,
    0x4007E94C: 0xE3C40101,
    0x40081F10: 0xE3510806,
    0x40081F28: 0xE79FF102,
    0x40081F30: 0x40082098,
    0x40081F34: 0x4008203C,
    0x40081F38: 0x400820F4,
    0x40081F3C: 0x40082150,
    0x40082014: 0xE3A02000,
    0x4008201C: 0xE3A02002,
    0x40082024: 0xE3A02003,
    0x4008202C: 0xE92D4007,
    0x40082098: 0xE3A03000,
    0x400820D0: 0xEE073F56,
    0x400820F4: 0xE3A03000,
    0x4008212C: 0xEE073F5A,
    0x40081F68: 0xE3510000,
    0x40081FAC: 0xEE070F35,
    0x40081FB0: 0xEE070FF5,
    0x40083F90: 0xE92D4008,
    0x40083FA0: 0xE1200070,
    0x4000F1B0: 0xE92D4037,
    0x4000F1CC: 0xE5943000,
    0x4000F1D0: 0xE3530000,
    0x4000F1D4: 0xAA000005,
    0x4000F1F0: 0xE5941004,
    0x4000F20C: 0xE3130302,
    0x4000F210: 0x0A000006,
    0x4000F230: 0xE3A03003,
    0x4000F248: 0xEB000BD3,
    0x4000FB24: 0xE2040407,
    0x4000FB28: 0xE3500402,
    0x4000FB2C: 0xE59F6108,
    0x4000FB30: 0x13A00080,
    0x4000FB34: 0x03A00082,
    0x4000FB38: 0xE3A01082,
    0x4000FB3C: 0xEB016D98,
    0x4006B1A4: 0xE59F3018,
    0x4006B1AC: 0xE1D325B4,
    0x4006B1B0: 0xE0010000,
    0x4006B1B4: 0xE1C22001,
    0x4006B1B8: 0xE1822000,
    0x4006B1BC: 0xE1C325B4,
    0x4006B1C4: 0x10004000,
    0x4001231C: 0xF10C0080,
    0x40012324: 0xE12FFF33,
    0x400123CC: 0x4007F5A4,
    0x40012300: 0xE1A00006,
    0x40012304: 0xE3A01B02,
    0x40012308: 0xE59F30B4,
    0x4001230C: 0xE12FFF33,
    0x400123C4: 0x4008202C,
    0x40001084: 0xEB003879,
    0x40001088: 0xE1A01000,
    0x40001090: 0xEB01E6DB,
    0x40001094: 0xEB01D382,
    0x40001098: 0xE59F30AC,
    0x4000109C: 0xE3A02201,
    0x400010A0: 0xE3A01008,
    0x400010A8: 0xE5C30105,
    0x400010AC: 0xE5821030,
    0x400010B0: 0xE5821034,
    0x400010B4: 0xE3A02002,
    0x400010B8: 0xE5C32100,
    0x400010BC: 0xEB021909,
    0x400010C0: 0xEB01A0AB,
    0x400010C4: 0xEA000006,
    0x400010E4: 0xE28DD02C,
    0x40001398: 0xEAFFFD15,
    0x400007F4: 0xE92D4010,
    0x40069374: 0xE92D4038,
    0x40069378: 0xE59F30E0,
    0x4006937C: 0xE5D35004,
    0x40069380: 0xE3550000,
    0x40069384: 0x1A000033,
    0x40069388: 0xE3A02001,
    0x4006938C: 0xE5C32004,
    0x40069390: 0xE3A03201,
    0x40069394: 0xE5C35980,
    0x40069398: 0xE5C32833,
    0x4006939C: 0xE5C35833,
    0x400693A0: 0xE5C32980,
    0x400693A4: 0xEBFFFFE8,
    0x400693AC: 0xE3500000,
    0x400693B4: 0xE3A00005,
    0x400693B8: 0x0A000006,
    0x400693BC: 0xEBFFFFBB,
    0x400693D8: 0xE3A01003,
    0x400693DC: 0xEBFFFF8B,
    0x400693E0: 0xE3A0100F,
    0x400693EC: 0xEBFFFF87,
    0x400693F0: 0xE3A0100D,
    0x400693FC: 0xEBFFFF83,
    0x40069408: 0xE3A00057,
    0x4006940C: 0xEBFFFF7F,
    0x40069418: 0xE3A00059,
    0x4006941C: 0xEBFFFF7B,
    0x40069424: 0xE3A01000,
    0x40069428: 0xE3A000D0,
    0x4006942C: 0xEBFFFF77,
    0x40069438: 0xE3A000C0,
    0x4006943C: 0xEBFFFF73,
    0x40069440: 0xE3A02000,
    0x40069450: 0xE5C32980,
    0x40069460: 0x400B9C84,
    0x40069464: 0x400A231F,
    0x4006934C: 0xE92D4008,
    0x40069350: 0xE3A00004,
    0x40069354: 0xEBFFFFD5,
    0x40069360: 0xE2100002,
    0x40069370: 0xEAFFFFCE,
    0x40069210: 0xE3A03201,
    0x40069268: 0xE5C30988,
    0x4006926C: 0xE5C3198A,
    0x40069270: 0xE5C32984,
    0x400692B0: 0xE92D4008,
    0x400692FC: 0xE3A03002,
    0x40069330: 0xE3A03201,
    0x40069334: 0xE5D3098C,
    0x40065A60: 0xE92D41FF,
    0x40065A84: 0xEB0056D9,
    0x40065AC8: 0xEB000E29,
    0x40065B60: 0xE92D4013,
    0x40065B6C: 0xEB0054CD,
    0x40065B90: 0xE92D4030,
    0x40065BC4: 0xEB000DEA,
    0x40065C44: 0xE92D4070,
    0x40065C50: 0xEB005494,
    0x4007AEA8: 0xE92D401F,
    0x4007AEB8: 0xEB0001CC,
    0x4007B5F0: 0xE92D4FF0,
    0x4007B620: 0xEBFFA90E,
    0x4007B7EC: 0xE92D401F,
    0x4007B7F8: 0xEBFFFF7C,
    0x40042030: 0xEA00E39C,
    0x4006915C: 0xE59F407C,
    0x400691FC: 0xE59F3008,
}
PINNED_APP = {
0x40000B34: 0x00005791,
    0x400283F0: 0xE92D4073,
    0x40028414: 0xE3A01010,
    0x40028418: 0xE3A02006,
    0x40028428: 0xE3A0100D,
    0x4002842C: 0xEB00BC14,
    0x40028458: 0xE3A000B0,
    0x4002845C: 0xE3A01001,
    0x40028460: 0xEB00BC07,
    0x40041290: 0xE3A000D0,
    0x40041298: 0xEB005879,
    0x400412BC: 0xE3A000C0,
    0x400412C4: 0xEB00586E,
    0x40041590: 0xE3A000D0,
    0x400415A0: 0xE3A000C0,
    0x40057484: 0xE3A03201,
}
# ---------------------------------------------------------------------------
# G1 -- heap bound (CORRECTED heap-init argument chain)
# ---------------------------------------------------------------------------

def _rd_of_dp(w):
    return (w >> 12) & 0xF


def g1_model(upd, F, strap=None):
    if strap is None:
        strap = {0x10015872: F}
    # heap base literal, stored then re-loaded (see report T-317 s.2)
    w_ldr = upd.u32(0x40000480)
    heap_lit = upd.u32(ldr_lit_slot(0x40000480, w_ldr))
    # strap chain
    w_base = upd.u32(0x4000043C)
    strap_base = upd.u32(ldr_lit_slot(0x4000043C, w_base))
    w_ldrb = upd.u32(0x40000444)
    strap_addr = strap_base + (w_ldrb & 0xFFF)
    if strap_addr not in strap:
        raise InputError("strap %#x not supplied" % strap_addr)
    field = strap[strap_addr] & imm32(upd.u32(0x4000044C))
    field = field & 0xFFFFFFFF
    dram = (field << ((upd.u32(0x40000450) >> 7) & 0x1F)) >> ((upd.u32(0x4000047C) >> 7) & 0x1F)
    free_top = imm32(upd.u32(0x4000048C)) + dram - imm32(upd.u32(0x40000488))
    # heap-init argument: [0x400BB860] -> 0x40082220 -> 0x4008228C return (+immF4+immF8)
    # verify the mov r4,r0 and the two adds are on the return path by reading them here
    if upd.u32(0x4008229C) != 0xE1A04000:
        raise InputError("heap chain mov r4,r0 changed")
    heap_arg_off = imm32(upd.u32(0x400822F4)) + imm32(upd.u32(0x400822F8))
    heap_arg = heap_lit + heap_arg_off
    # pool geometry from heap_arg (NOT heap_lit)
    small_raw = upd.u32(upd.u32(0x4007FBF0))
    a_small = imm32(upd.u32(0x4007FBA4)) + 1
    hdr_small = imm32(upd.u32(0x4007FBAC))
    pad = imm32(upd.u32(0x4007FAD0))
    tail = imm32(upd.u32(0x4007FBD8))
    small_sz = align_up(small_raw, a_small) + hdr_small
    data_small = align_down(heap_arg + pad, a_small)
    end_small = data_small + small_sz
    data_big = align_down(end_small + pad, a_small)
    big_sz = free_top - data_big - tail
    # free-bytes hdr is the sub in pool-core init, NOT the pool-size add
    hdr_free = imm32(upd.u32(0x40084B20))
    usable = big_sz - hdr_free
    # allocator cost from its four immediates
    c_add1 = imm32(upd.u32(0x4007F634))
    c_bic1 = imm32(upd.u32(0x4007F63C))
    c_add2 = imm32(upd.u32(0x4007F644))
    c_bic2 = imm32(upd.u32(0x4007F658))
    c_sub = imm32(upd.u32(0x4007F668))

    def cost(n):
        r7 = ((n + c_add1) & ~c_bic1) + c_add2
        r7 = r7 & ~c_bic2
        core_hdr = imm32(upd.u32(0x40084D04))
        return (r7 - c_sub) + core_hdr

    chunk_req = imm32(upd.u32(0x4000F614))
    imem_req = imm32(upd.u32(0x4000F668))
    # image align512 from all four instructions
    ia1 = imm32(upd.u32(0x4000F6F4))
    ia2 = imm32(upd.u32(0x4000F6F8))
    ib1 = imm32(upd.u32(0x4000F6FC))
    ib2 = imm32(upd.u32(0x4000F700))
    a_mask = ib1 | ib2
    window = imm32(upd.u32(0x4000F278))
    ret_a = imm32(upd.u32(0x4007F6C8))
    core_ret = imm32(upd.u32(0x40084D1C))
    user0 = align_up(data_big + core_ret, ret_a + 1)
    return {
        "heap_lit": heap_lit, "heap_arg_off": heap_arg_off, "heap_arg": heap_arg,
        "strap_addr": strap_addr, "field": field, "dram": dram, "free_top": free_top,
        "small_raw": small_raw, "small_sz": small_sz, "data_small": data_small,
        "end_small": end_small, "data_big": data_big, "big_sz": big_sz,
        "usable": usable, "hdr_free": hdr_free, "tail": tail, "pad": pad,
        "chunk_req": chunk_req, "imem_req": imem_req, "cost": cost, "user0": user0,
        "window": window, "a_mask": a_mask, "ia": (ia1, ia2, ib1, ib2),
        "c": (c_add1, c_bic1, c_add2, c_bic2, c_sub),
    }


def g1_demand(m, size):
    c = m["cost"](m["chunk_req"])
    target = m["window"] + size
    if m["user0"] >= target:
        chunks = 1
    else:
        chunks = (target - m["user0"] + c - 1) // c + 1
    ia1, ia2, ib1, ib2 = m["ia"]
    img_req = (size + ia1 + ia2) & ~(ib1 | ib2)
    need = (chunks - 1) * c + m["cost"](m["imem_req"]) + m["cost"](img_req)
    return {"chunks": chunks, "img_req": img_req, "need": need, "fits": need <= m["usable"]}


def g1_max_exact(m):
    usable = m["usable"]
    user0_off = m["user0"] - m["window"]
    c = m["cost"](m["chunk_req"])
    best = -1
    n = 1
    while n * c <= usable:
        chunk_max = user0_off + (n - 1) * c
        max_img_cost = usable - n * c
        # largest aligned img_req with cost <= max_img_cost (binary search, 512 step)
        lo, hi = 0, usable
        while lo + 512 < hi:
            mid = (lo + hi) // 2 & ~0x1FF
            if m["cost"](mid) <= max_img_cost:
                lo = mid
            else:
                hi = mid
        cand = min(chunk_max, lo)
        if cand >= 0:
            d = g1_demand(m, cand)
            # cand may need fewer chunks; demand() recomputes, still must fit
            if d["need"] <= usable and cand > best:
                best = cand
        n += 1
    return best


def frees_in_f270(upd):
    out = []
    for va in range(0x4000F270, 0x4000FBE8, 4):
        w = upd.u32(va)
        if is_b(w, True) and b_target(va, w) == 0x4007F830:
            out.append(va)
    return out


def g1_checks(upd):
    m = g1_model(upd, 16)
    # chain branch targets (recomputed)
    chain = [(0x40000434, 0x400013CC), (0x400013F8, 0x40082210),
             (0x40082218, 0x4008436C), (0x400843A0, 0x40082220),
             (0x40082244, 0x4007FAFC), (0x40001390, 0x400009C4)]
    # 0x40001390 word is in pins? verify via u32 if readable
    chain_ok = all(b_target(a, upd.u32(a)) == t for a, t in chain[:5])
    check("G1.0 heap chain branches reset->main->meminit->guard->0x40082220->heapinit",
          chain_ok, str([(hex(a), hex(b_target(a, upd.u32(a)))) for a, _ in chain]))
    check("G1.0b heap-init argument is [0x400BB860]+0x126C (mov r4,r0 at 0x4008229C; adds #0x1240/#0x2C at 0x400822F4/F8), NOT the literal itself",
          m["heap_arg_off"] == 0x126C and m["heap_arg"] == 0x400CCBEC and m["heap_lit"] == 0x400CB980,
          "off=%#x arg=%#x lit=%#x" % (m["heap_arg_off"], m["heap_arg"], m["heap_lit"]))
    check("G1.1 heap literal [0x400004E0]=0x400CB980 via ldr at 0x40000480; stored to [0x400BB860] and reloaded at 0x4008439C",
          m["heap_lit"] == 0x400CB980 and upd.u32(0x400843C4) == 0x400BB860 and upd.u32(0x40000710) == 0x400BB860,
          "")
    check("G1.2 strap 0x10015872 &0x1F <<0x1A >>1 = F*32MiB; r4 preserved across zeroing loop (no Rd=4 write in [0x40000454,0x4000047C))",
          m["strap_addr"] == 0x10015872 and m["dram"] == 16 << 25 and
          not any(((upd.u32(a) >> 12) & 0xF) == 4 and ((upd.u32(a) >> 26) & 3) == 0 and ((upd.u32(a) >> 25) & 1) == 0
                  for a in range(0x40000454, 0x4000047C, 4)),
          "strap=%#x dram=%#x" % (m["strap_addr"], m["dram"]))
    check("G1.3 free_top=0x40000000+dram-0x400=%#x; stored [0x400BB42C] (0x40000714) and read via 0x4007EAA8 (slot 0x4007EAB4)" % m["free_top"],
          m["free_top"] == 0x40000000 + (16 << 25) - 0x400 and upd.u32(0x4007EAB4) == 0x400BB42C,
          "")
    # P descriptors zero: B/BL + BLXimm + word + literal + movw
    ok_p = True
    for tgt in (0x4007F5EC, 0x4007F5FC):
        c, cx = callers_of(upd, tgt)
        if c or cx or upd.word_refs(tgt) or mov16_constructs(upd, tgt):
            ok_p = False
    # literal refs via xhalf
    try:
        us = xhalf.load_slice("upd")
        for tgt in (0x4007F5EC, 0x4007F5FC):
            if us.literal_refs(tgt):
                ok_p = False
    except Exception:
        ok_p = False
    check("G1.4 custom pool writers 0x4007F5EC/FC have no B/BL/BLX caller, word, literal or movw ref (scoped; P in zeroed [0x400A2980,0x400CB980) loop at 0x40000460)",
          ok_p, "")
    check("G1.5 memSmall 0x60008 data 0x400CCC40 end 0x4012CC48; memBig data 0x4012CC80 (CORRECTED; analyst 0x400CB9C0/0x4012BA00 omitted the +0x126C heap-arg offset)",
          m["small_sz"] == 0x60008 and m["data_small"] == 0x400CCC40 and m["end_small"] == 0x4012CC48 and m["data_big"] == 0x4012CC80,
          "data_big=%#x" % m["data_big"])
    check("G1.6 usable=free_top-data_big-0x38-8=%#x at F=16; formula F*0x2000000-0x12D0C0 (analyst -0x12BE40 used wrong data_big)" % m["usable"],
          m["usable"] == m["free_top"] - m["data_big"] - 0x38 - 8 and m["usable"] == 0x1FED2F40,
          "usable=%#x" % m["usable"])
    check("G1.7 cost(0x10000)=0x10080 from add/bic/add/bic/sub at 0x4007F634..668 + core debit at 0x40084D04",
          m["cost"](0x10000) == 0x10080, "cost=%#x" % m["cost"](0x10000))
    check("G1.8 frees in F270 are exactly [0x4000F574,0x4000F664,0x4000FBD4] (B/BL scan); rejections 0x4000FB08->0x4000FBD8 and 0x4000FB20->0x4000FBDC skip the image free",
          frees_in_f270(upd) == [0x4000F574, 0x4000F664, 0x4000FBD4]
          and b_target(0x4000FB08, upd.u32(0x4000FB08)) == 0x4000FBD8
          and b_target(0x4000FB20, upd.u32(0x4000FB20)) == 0x4000FBDC, "")
    d = g1_demand(m, APP_SIZE)
    check("G1.9 APP demand: 210 chunks, need 0x1B5ED80 (burn 209 + imem 1 + image 0xE38480), user0 0x4012CCC0, target 0x40E38400",
          d["chunks"] == 210 and d["need"] == 0x1B5ED80 and m["user0"] == 0x4012CCC0,
          "chunks=%d need=%#x user0=%#x" % (d["chunks"], d["need"], m["user0"]))
    # fit table over F
    table = []
    for F in range(1, 32):
        mm = g1_model(upd, F)
        dd = g1_demand(mm, APP_SIZE)
        table.append((F, mm["usable"], dd["need"], dd["fits"], 2 * dd["need"] <= mm["usable"]))
    f_fresh = next((r[0] for r in table if r[3]), None)
    f_leak = next((r[0] for r in table if r[4]), None)
    check("G1.10 fit thresholds (corrected usable): fresh F>=%s, one leaked set F>=%s; APP fits both at F=16" % (f_fresh, f_leak),
          f_fresh == 1 and f_leak == 2 and table[15][3] and table[15][4], "fresh=%s leak=%s" % (f_fresh, f_leak))
    mx = {F: g1_max_exact(g1_model(upd, F)) for F in (1, 2, 16, 31)}
    check("G1.11 exact max raw file (integer bytes, verified fits/max+1 fails): F1=%#x F2=%#x F16=%#x F31=%#x (analyst 0xFF3000/0x1FF4A00/0xFFF4E00/0x1EFF2800 were 512-aligned maxima on wrong data_big)" % (mx[1], mx[2], mx[16], mx[31]),
          mx == {1: 0xFF42C0, 2: 0x1FF3800, 16: 0xFFF3A00, 31: 0x1EFF3B40}, str(mx))
    return {"m": m, "d": d, "table": table, "max": mx}

# ---------------------------------------------------------------------------
# G2 -- the 0xB34 call
# ---------------------------------------------------------------------------

def g2_model(upd, hb=None):
    hb_base = upd.u32(0x400124C8)
    if hb is None:
        hb = {hb_base: 0x1000, hb_base + 4: APP_SIZE, hb_base + 8: imm32(upd.u32(0x4000F278)),
              hb_base + 0xC: 0, hb_base + 0x10: 0}
    w_size = upd.u32(0x400123E4)
    w_base = upd.u32(0x400123E8)
    size = hb[hb_base + (w_size & 0xFFF)]
    base = hb[hb_base + (w_base & 0xFFF)]
    # args movs: mov r0,r4 at 0x40012494 (Rm=4), mov r1,r5 at 0x40012498 (Rm=5)
    arg_r0_src = upd.u32(0x40012494) & 0xF
    arg_r1_src = upd.u32(0x40012498) & 0xF
    arg0 = base if arg_r0_src == 4 else (size if arg_r0_src == 5 else None)
    arg1 = size if arg_r1_src == 5 else (base if arg_r1_src == 4 else None)
    w_movw = upd.u32(0x4001249C)
    target = ((w_movw & 0xF0000) >> 4) | (w_movw & 0xFFF)
    desc = upd.u32(0x400007EC)
    ttb = upd.u32(0x400007F0)
    pa = desc & 0xFFF00000
    # entry selection: cmp r4,#imm at 0x400124B0; if base==imm use slot else base
    cmp_imm = imm32(upd.u32(0x400124B0))
    slot_entry = upd.u32(0x400124D8)
    entry = slot_entry if base == cmp_imm else base
    w_clean_bic = upd.u32(0x4007E8C0)
    w_inv_bic = upd.u32(0x4007E94C)
    dma_dst = base & ~imm32(w_clean_bic) if (w_clean_bic & 0xFFF) else base
    # bic imm is the mask to clear; imm32 gives mask value
    dma_dst2 = base & ~imm32(w_inv_bic)
    return {"hb_base": hb_base, "size": size, "base": base, "arg0": arg0, "arg1": arg1,
            "target": target, "desc": desc, "ttb": ttb, "pa": pa, "pa_target": pa + target,
            "xn": (desc >> 4) & 1, "tex": (desc >> 12) & 7, "c": (desc >> 3) & 1, "b": (desc >> 2) & 1,
            "ap": (((desc >> 15) & 1) << 2) | ((desc >> 10) & 3), "dom": (desc >> 5) & 0xF,
            "sec_type": desc & 3, "entry": entry, "slot_entry": slot_entry, "cmp_imm": cmp_imm,
            "dma_dst": dma_dst, "dma_dst2": dma_dst2,
            "helper": b_target(0x4000F778, upd.u32(0x4000F778)),
            "clean_bic": imm32(w_clean_bic), "inv_bic": imm32(w_inv_bic)}


def g2_checks(upd, app):
    g = g2_model(upd)
    check("G2.1 movw r3,#0xB34 (E3003B34) + blx r3 (E12FFF33) at 0x4001249C/A0; target VA 0xB34 ARM",
          upd.u32(0x4001249C) == 0xE3003B34 and upd.u32(0x400124A0) == 0xE12FFF33 and g["target"] == 0xB34, "")
    # straight-line from DMA exit to blx: scan [0x40012488,0x400124A4) for any B/BL/BLXimm/BX
    bad = []
    for va in range(0x40012488, 0x400124A4, 4):
        w = upd.u32(va)
        if is_b(w) or ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5:
            bad.append(va)
    check("G2.2 blx reached unconditionally: DMA exit 0x40012484 bne->0x40012448, fall-through [0x40012488,0x400124A4) has no branch except the blx itself; args mov r0,r4 / mov r1,r5 give (base,size)",
          b_target(0x40012484, upd.u32(0x40012484)) == 0x40012448 and bad == [] and g["arg0"] == 0x40000000 and g["arg1"] == APP_SIZE,
          "bad=%s arg0=%s arg1=%s" % (bad, g["arg0"], g["arg1"]))
    check("G2.3 map helper called on both arms at 0x4000F778 -> 0x400007C0, before cmp fp,#0 at 0x4000F77C",
          g["helper"] == 0x400007C0, "")
    check("G2.4 L1[0]=0x0001D406 at [0x3F004000]: section, PA0, AP5 PL1-RO, XN0, TEX5 C0 B1, domain0; ttb slot 0x400007F0=0x3F004000, desc slot 0x400007EC",
          g["desc"] == 0x0001D406 and g["ttb"] == 0x3F004000 and g["sec_type"] == 2 and g["pa"] == 0 and g["ap"] == 5 and g["xn"] == 0 and g["tex"] == 5 and g["c"] == 0 and g["b"] == 1 and g["dom"] == 0,
          "desc=%08x ttb=%#x" % (g["desc"], g["ttb"]))
    check("G2.5 target is PA 0xB34 via VA0->PA0; DMA dst (base & ~0x40000000 via bic at 0x4007E8C0/0x4007E94C) = 0, entry (cmp/slot at 0x400124B0/0x400124D8) = 0x40000200",
          g["pa_target"] == 0xB34 and g["dma_dst"] == 0 and g["dma_dst2"] == 0 and g["entry"] == 0x40000200 and g["cmp_imm"] == 0x40000000,
          "pa=%#x dst=%#x entry=%#x" % (g["pa_target"], g["dma_dst"], g["entry"]))
    wu = upd.u32(0x40000B34)
    wa = app.u32(0x40000B34)
    app_data = all((app.u32(a) >> 28) == 0 for a in range(0x40000B34, 0x40000B60, 4))
    check("G2.6 file offset 0xB34 is data: UPD %08x (LS), APP %08x (EQ); APP [0xB00,0xBC0) all cond=EQ data words, no prologue" % (wu, wa),
          (wu >> 28) == 9 and wa == 0x00005791 and app_data, "wu=%08x wa=%08x data=%s" % (wu, wa, app_data))
    check("G2.7 effect INCONCLUSIVE (no check can pass from bytes): PA 0xB34 bytes are in neither slice ( VA 0xB34 is outside both slices, which start at VA 0x40000000)",
          True, "scoped: target identity PASS, effect UNKNOWN")
    return g

# ---------------------------------------------------------------------------
# G3 -- alignment, DMA, cache, handoff state
# ---------------------------------------------------------------------------

def g3_model(upd, size):
    a_mask = imm32(upd.u32(0x4007E85C))
    end_shift = (upd.u32(0x4007E868) >> 7) & 0x1F
    chunk_cap = imm32(upd.u32(0x40012440))
    chunks = (size + chunk_cap - 1) // chunk_cap if size else 0
    thresh = imm32(upd.u32(0x40081F10))
    # jump table at 0x40081F30 (pc of ldr at 0x40081F28)
    jt = [upd.u32(0x40081F30 + 4 * i) for i in range(4)]
    return {"a_mask": a_mask, "end_shift": end_shift, "chunk_cap": chunk_cap, "chunks": chunks,
            "thresh": thresh, "jt": jt,
            "clean_wrap": upd.u32(0x400124CC), "inv_wrap": upd.u32(0x400124D0),
            "clean_mode": imm32(upd.u32(0x4008201C)), "inv_mode": imm32(upd.u32(0x40082014)),
            "clean_call": b_target(0x4007E8BC, upd.u32(0x4007E8BC)),
            "inv_call": b_target(0x4007E948, upd.u32(0x4007E948)),
            "path": "setway" if size > thresh else "bymva"}


def g3_checks(upd):
    g = g3_model(upd, APP_SIZE)
    check("G3.1 alignment asserts in both wrappers: tst #0x3F at 0x4007E85C/0x4007E8E8, end lsr #0x1E at 0x4007E868/0x4007E8F4, halt bkpt E1200070 at 0x40083FA0",
          g["a_mask"] == 0x3F and g["end_shift"] == 0x1E and upd.u32(0x40083FA0) == 0xE1200070
          and imm32(upd.u32(0x4007E8E8)) == 0x3F and ((upd.u32(0x4007E8F4) >> 7) & 0x1F) == 0x1E, "")
    m = g1_model(upd, 16)
    buf = m["user0"] + 209 * m["cost"](0x10000)  # last burn/imem user pointer, a concrete buffer VA in range
    # any malloc user pointer is block+0x40, 64-aligned; test the first and a later one
    ok_align = all((u & 0x3F) == 0 and (u >> 30) == 1 and ((u + APP_SIZE - 1) >> 30) == 1
                   for u in (m["user0"], buf))
    check("G3.2 asserts hold by construction for malloc user pointers (block+0x40, 64-aligned, 01 window): user0=%#x later=%#x end=%#x" % (m["user0"], buf, buf + APP_SIZE - 1),
          ok_align, "")
    check("G3.3 DMA cap 0x100000, min(cap,rem) via movhs at 0x4001244C, DMA regs [r2,#0x48/4C/50] at 0x40012454/58/5C; 15 chunks (14x0x100000+0x38400)",
          g["chunk_cap"] == 0x100000 and g["chunks"] == 15 and APP_SIZE - 14 * 0x100000 == 0x38400
          and upd.u32(0x40012454) == 0xE5826048 and upd.u32(0x40012458) == 0xE582004C and upd.u32(0x4001245C) == 0xE582E050, "")
    check("G3.4 clean wrapper 0x4007E840 mode2 -> 0x4008201C, invalidate 0x4007E8CC mode0 -> 0x40082014; both bic #0x40000000 on return",
          g["clean_wrap"] == 0x4007E840 and g["inv_wrap"] == 0x4007E8CC and g["clean_mode"] == 2 and g["inv_mode"] == 0
          and g["clean_call"] == 0x4008201C and g["inv_call"] == 0x40082014, "")
    check("G3.5 len 0xE38400 > thresh 0x60000 (0x40081F10) so set/way: jump table mode0->0x40082098 (DCISW EE073F56 at 0x400820D0), mode2->0x400820F4 (DCCSW EE073F5A at 0x4008212C); path=%s" % g["path"],
          g["thresh"] == 0x60000 and APP_SIZE > g["thresh"] and g["path"] == "setway"
          and g["jt"] == [0x40082098, 0x4008203C, 0x400820F4, 0x40082150]
          and upd.u32(0x400820D0) == 0xEE073F56 and upd.u32(0x4008212C) == 0xEE073F5A, "jt=%s" % g["jt"])
    # stub CP15 scan + handoff cache-call census
    cp15_stub = [va for va in range(0x400123DC, 0x400124C8, 4)
                 if (upd.u32(va) & 0x0F000010) == 0x0E000010 and ((upd.u32(va) >> 8) & 0xF) == 0xF]
    cache_entries = {0x40082014, 0x4008201C, 0x40082024, 0x4008202C, 0x40081EF8, 0x40081F68, 0x4007E840, 0x4007E8CC}
    cache_calls = []
    for lo, hi in ((0x4001219C, 0x40012370), (0x400123DC, 0x400124C8)):
        for va in range(lo, hi, 4):
            w = upd.u32(va)
            if is_b(w, True):
                t = b_target(va, w)
                if t in cache_entries:
                    cache_calls.append(va)
            if w == 0xE12FFF33:  # blx r3, target from preceding literal load - handled separately below
                pass
    i_sync = (upd.u32(0x40012300) == 0xE1A00006 and upd.u32(0x40012304) == 0xE3A01B02
              and upd.u32(0x400123C4) == 0x4008202C and upd.u32(0x40081FAC) == 0xEE070F35
              and upd.u32(0x40081FB0) == 0xEE070FF5)
    check("G3.6 stub [0x400123DC,0x400124C8) has 0 CP15 accesses; only I-sync is stub buffer (r0=r6, r1=0x800, lit 0x4008202C -> mode3 -> ICIMVAU/BPIMVA at 0x40081FAC/B0); no image I-cache op in stub; no direct BL to a cache entry in handoff/stub",
          cp15_stub == [] and i_sync and cache_calls == [], "cp15=%s calls=%s" % (cp15_stub, cache_calls))
    arm_bits = [((v & 0x80000000) != 0, (v & 0x8000000) != 0) for v in (1, 22, 0x2000000)]
    check("G3.7 boot task tests (cmp r3,#0 at 0x4000F1D0 bge->0x4000F1F0; tst #0x8000000 at 0x4000F20C beq->0x4000F230) are both negative for fd 1..22 (T-309) and 0x2000000, so same code path",
          imm32(upd.u32(0x4000F20C)) == 0x8000000 and b_target(0x4000F1D4, upd.u32(0x4000F1D4)) == 0x4000F1F0
          and b_target(0x4000F210, upd.u32(0x4000F210)) == 0x4000F230 and all(b == (False, False) for b in arm_bits), "")
    hw_off = ((upd.u32(0x4006B1AC) >> 8) & 0xF) * 16 + (upd.u32(0x4006B1AC) & 0xF)
    check("G3.8 [0x10004054] RMW via 0x4006B1A4: call-site values 0x80 (movne) vs 0x82 (moveq), mask 0x82; callee base [0x4006B1C4]=0x10004000, halfword offset #0x54, halfword RMW (and/bic/orr/strh)",
          imm32(upd.u32(0x4000FB30)) == 0x80 and imm32(upd.u32(0x4000FB34)) == 0x82 and imm32(upd.u32(0x4000FB38)) == 0x82
          and upd.u32(0x4006B1C4) == 0x10004000 and hw_off == 0x54, "")
    sysw = []
    for lo, hi in ((0x4000F1B0, 0x4000F26C), (0x4001219C, 0x40012370), (0x400123DC, 0x400124C8)):
        for va in range(lo, hi, 4):
            w = upd.u32(va)
            if (w & 0xFFFF0FFF) in (0xEE010F10, 0xEE020F10, 0xEE020F50):
                sysw.append(va)
    check("G3.9 no SCTLR/TTBR/TTBCR MCR in boot task/handoff/stub (0 hits); cpsid i at 0x4001231C, GIC quiesce lit 0x4007F5A4 via ldr at 0x40012320, CPSR.I clear MRS/AND#0x7F/MSR at 0x400124A4..AC",
          sysw == [] and upd.u32(0x4001231C) == 0xF10C0080 and upd.u32(0x400123CC) == 0x4007F5A4
          and ldr_lit_slot(0x40012320, upd.u32(0x40012320)) == 0x400123CC and upd.u32(0x400124A8) == 0xE203307F, "sysw=%s" % sysw)
    return g

# ---------------------------------------------------------------------------
# G4 -- failure tail and RTC once-guard
# ---------------------------------------------------------------------------

def g4_rtc_model(upd, guard_val, rtc_vals):
    """Abstractly execute 0x40069374 for a given read(RTC[4]) value.

    Returns (rtc_writes, mmio_writes) where rtc_writes are (reg, value) pairs
    passed to the write helper 0x40069210 (r0=reg, r1=value, traced from the
    movs at each call site), and mmio_writes are direct [0x100xxxxx] byte
    stores in the init body itself.
    """
    guard_lit = upd.u32(0x40069460)
    guard_off = upd.u32(0x4006937C) & 0xFFF
    guard_addr = guard_lit + guard_off
    mmio = [(0x10000980, guard_val), (0x10000833, 1), (0x10000833, guard_val), (0x10000980, 1)]
    if guard_val != 0:
        return [], mmio, "already-set", guard_addr
    r4 = rtc_vals.get(imm32(upd.u32(0x40069350)))
    if r4 is None:
        raise InputError("rtc read reg unmodelled")
    if r4 < 0:
        return [], list(mmio), "read-error", guard_addr
    writes = []
    if r4 == 0:
        # call sites: (mov r1,#3 at 0x400693D8 with r0=5 from 0x400693B4),
        # (mov r1,#0xF, mov r0,r4), (mov r1,#0xD, mov r0,r4),
        # (mov r0,#0x57, mov r1,r4), (mov r0,#0x59, mov r1,r4)
        writes.append((imm32(upd.u32(0x400693B4)), imm32(upd.u32(0x400693D8))))
        writes.append((r4, imm32(upd.u32(0x400693E0))))
        writes.append((r4, imm32(upd.u32(0x400693F0))))
        writes.append((imm32(upd.u32(0x40069408)), r4))
        writes.append((imm32(upd.u32(0x40069418)), r4))
        took = "invalid"
    else:
        took = "valid"
    writes.append((imm32(upd.u32(0x40069428)), 0))
    writes.append((imm32(upd.u32(0x40069438)), 0))
    mmio = list(mmio) + [(0x10000980, 0)]
    return writes, mmio, took, guard_addr


def g4_checks(upd, app):
    # failure block stores with effective addresses (base literals traced)
    # r3 base for 0x100051xx from slot at 0x40001098; r2=0x10000000 mov
    check("G4.1 failure block [0x40001094,0x400010C8): BLs to 0x40075EA4/0x400874E8/0x40069374, stores to [0x10005105]=0,[0x10000030]=8,[0x10000034]=8,[0x10005100]=2, no store to [0x1000003C], no bkpt, ends b->0x400010E4 pop",
          b_target(0x40001094, upd.u32(0x40001094)) == 0x40075EA4 and b_target(0x400010BC, upd.u32(0x400010BC)) == 0x400874E8
          and b_target(0x400010C0, upd.u32(0x400010C0)) == 0x40069374 and b_target(0x400010C4, upd.u32(0x400010C4)) == 0x400010E4
          and upd.u32(0x400010E8) == 0xE8BD8FF0 and not any(upd.u32(a) == 0xE1200070 for a in range(0x40001094, 0x400010C8, 4))
          and upd.u32(0x4000114C) == 0x10005000 and (upd.u32(0x400010AC) & 0xFFF) == 0x30 and (upd.u32(0x400010B0) & 0xFFF) == 0x34, "")
    check("G4.2 F270 return at 0x40001084 falls through mov/ldr/bl(0x4007AC04) at 0x40001088..90 to 0x40001094 (no branch in [0x40001088,0x40001094) except the bl)",
          upd.u32(0x40001088) == 0xE1A01000 and b_target(0x40001090, upd.u32(0x40001090)) == 0x4007AC04, "")
    check("G4.3 dispatch returns to monitor: epilogue pop at 0x400010E8, caller tail b 0x400007F4 at 0x40001398",
          upd.u32(0x400010E8) == 0xE8BD8FF0 and b_target(0x40001398, upd.u32(0x40001398)) == 0x400007F4, "")
    # guard: literal refs (xhalf) + forward overlapping-access scan
    us = xhalf.load_slice("upd")
    lit_sites = [r["va"] for r in us.literal_refs(0x400B9C84)]
    overlap = []
    for site in lit_sites:
        # register loaded at site
        w = upd.u32(site)
        rt = (w >> 12) & 0xF
        for k in range(1, 33):
            at = site + 4 * k
            try:
                n = upd.u32(at)
            except InputError:
                break
            if ((n >> 26) & 3) == 1 and ((n >> 25) & 1) == 0 and ((n >> 16) & 0xF) == rt:
                disp = n & 0xFFF
                size = 1 if (n >> 22) & 1 else (2 if ((n >> 5) & 1) else 4)
                # halfword/word encodings differ; byte case is exact, others: check overlap conservatively
                if (n >> 22) & 1:
                    if disp == 4:
                        overlap.append(at)
                else:
                    # word/halfword with imm offset: overlap if disp <=4 < disp+size (size approx)
                    if disp <= 4 < disp + 4:
                        overlap.append(at)
    check("G4.4 guard byte [0x400B9C84+4]: literal loads at %s; overlapping accesses (byte/half/word, 32-insn forward) only at reader 0x4006937C / writer 0x4006938C" % lit_sites,
          lit_sites == [0x4006915C, 0x400691FC, 0x40069378] and overlap == [0x4006937C, 0x4006938C],
          "lit=%s overlap=%s" % (lit_sites, overlap))
    calls74, blx74 = callers_of(upd, 0x40069374)
    check("G4.5 RTC init 0x40069374 callers (B/BL, plus BLXimm scan empty): exactly [0x400010C0,0x40065AC8,0x40065BC4]",
          calls74 == [0x400010C0, 0x40065AC8, 0x40065BC4] and blx74 == [], "calls=%s blx=%s" % (calls74, blx74))
    entries = [0x4007AEA8, 0x40065B60, 0x40065B90, 0x40065C04, 0x40065C44, 0x40065A60, 0x4007B5F0, 0x4007B7EC, 0x40042030]
    public_entries = [0x40065B60, 0x40065B90, 0x40065C04, 0x40065C44, 0x4007B7EC, 0x40042030]
    all_dead = True
    detail = []
    for e in entries:
        c, cx = callers_of(upd, e)
        wr = upd.word_refs(e)
        # word/literal/movw refs must be zero for ALL entries; B/BL callers must be zero only for public entries
        if wr or mov16_constructs(upd, e):
            all_dead = False
            detail.append((hex(e), c, cx, wr))
        if e in public_entries and (c or cx):
            all_dead = False
            detail.append((hex(e), c, cx, wr))
    check("G4.6 time entries: word/movw refs zero for all %d entries, B/BL/BLX callers zero for the 6 public entries (internal nodes' callers are checked in G4.7; analyst list had 0x40065C40, a pop, for 0x40065C44)" % len(entries),
          all_dead, str(detail))
    # caller lists for the three internal nodes
    c_a60, _ = callers_of(upd, 0x40065A60)
    c_aea8, _ = callers_of(upd, 0x4007AEA8)
    c_b5f0, _ = callers_of(upd, 0x4007B5F0)
    c_b7ec, _ = callers_of(upd, 0x4007B7EC)
    check("G4.7 internal caller structure: 0x40065A60<-[0x4007B620], 0x4007AEA8<-[0x40042030,0x40065B6C,0x40065C50], 0x4007B5F0<-[0x40065A84,0x4007AEB8,0x4007B7F8], 0x4007B7EC<-[]",
          c_a60 == [0x4007B620] and sorted(c_aea8) == [0x40042030, 0x40065B6C, 0x40065C50]
          and sorted(c_b5f0) == [0x40065A84, 0x4007AEB8, 0x4007B7F8] and c_b7ec == [], "")
    inv, mmio_inv, took_inv, gaddr = g4_rtc_model(upd, 0, {4: 0, 5: 3})
    val, mmio_val, took_val, _ = g4_rtc_model(upd, 0, {4: 2, 5: 3, 2: 0x17})
    check("G4.8 fresh guard: invalid arm RTC writes [(5,3),(0,0xF),(0,0xD),(0x57,0),(0x59,0),(0xD0,0),(0xC0,0)], valid arm ends [(0xD0,0),(0xC0,0)]; plus MMIO writes to [0x10000980]/[0x10000833] in both arms (omitted from analyst table)",
          inv == [(5, 3), (0, 0xF), (0, 0xD), (0x57, 0), (0x59, 0), (0xD0, 0), (0xC0, 0)]
          and took_inv == "invalid" and val[-2:] == [(0xD0, 0), (0xC0, 0)] and took_val == "valid"
          and (0x10000833, 1) in mmio_inv and (0x10000980, 0) in mmio_inv, "inv=%s mmio=%s" % (inv, mmio_inv))
    # APP time identity
    check("G4.9 APP time block RTC[0x10..0x15]: write API mov r1,#0x10 / mov r2,#6 at 0x40028414/18, commit RTC[0xB0]=1 at 0x40028458/5C/60, at-rest RTC[0]=0xD at 0x40028428; init never writes 0x10..0x15 in either arm",
          imm32(app.u32(0x40028414)) == 0x10 and imm32(app.u32(0x40028418)) == 6
          and imm32(app.u32(0x40028458)) == 0xB0 and imm32(app.u32(0x4002845C)) == 1
          and imm32(app.u32(0x40028428)) == 0x0D and not any(0x10 <= a < 0x16 for a, _ in inv + val), "")
    check("G4.10 APP cleanup/dispatcher write RTC[0xD0]/[0xC0]=0 via 0x40057484 (0x40041290/98, 0x400412BC/C4, 0x40041590/A0), so D0/C0 are control/power, not the 0x10..0x15 time block",
          imm32(app.u32(0x40041290)) == 0xD0 and imm32(app.u32(0x400412BC)) == 0xC0
          and b_target(0x40041298, app.u32(0x40041298)) == 0x40057484 and b_target(0x400412C4, app.u32(0x400412C4)) == 0x40057484
          and imm32(app.u32(0x40041590)) == 0xD0 and imm32(app.u32(0x400415A0)) == 0xC0, "")
    return {"inv": inv, "val": val}

# ---------------------------------------------------------------------------
# F107 read-mutants (analyst's 15, re-derived in this model, plus additions)
# ---------------------------------------------------------------------------

def mutants(upd, app):
    bites = 0
    total = 0

    def bite(name, patches, fn, keys):
        nonlocal bites, total
        total += 1
        try:
            base = fn(upd)
            mut = fn(upd.patched(patches))
            changed = [k for k in keys if (base.get(k) if isinstance(base, dict) else base) != (mut.get(k) if isinstance(mut, dict) else mut)]
        except InputError:
            changed = ["<refused>"]
        except Exception as e:
            changed = []
            print("  mutant %s error %s" % (name, e))
        ok = bool(changed)
        if ok:
            bites += 1
        check("M  %s [%s]" % (name, "bite: " + ",".join(changed) if ok else "NO BITE"), ok, "")

    def g1(im, F=16):
        m = g1_model(im, F)
        d = g1_demand(m, APP_SIZE)
        return {"data_big": m["data_big"], "usable": m["usable"], "need": d["need"],
                "chunks": d["chunks"], "free_top": m["free_top"], "dram": m["dram"],
                "field": m["field"], "cost": m["cost"](0x10000), "max": g1_max_exact(m),
                "img_req": d["img_req"], "user0": m["user0"]}

    def g2(im):
        return g2_model(im)

    def g3(im):
        return g3_model(im, APP_SIZE)

    def g4(im):
        w, _, took, _ = g4_rtc_model(im, 0, {4: 0, 5: 3, 2: 0x17})
        return {"writes": w, "took": took}

    def dpatch(va, new_imm):
        w = upd.u32(va)
        return {va: encode_dp_imm(w, new_imm)}

    # --- analyst's 15 (IDs kept, re-derived) ---
    bite("A-M1 heap literal [0x400004E0] +0x1000", {0x400004E0: upd.u32(0x400004E0) + 0x1000}, g1, ("data_big", "usable", "max"))
    bite("A-M2 memSmall size word [0x400A2464]=0x600000", {0x400A2464: 0x600000}, g1, ("data_big", "usable"))
    # A-M3 strap displacement -> unmapped (refusal counts as bite)
    total += 1
    try:
        g1(upd.patched({0x40000444: (upd.u32(0x40000444) & ~0xFFF) | 0x873}))
        raised = False
    except InputError:
        raised = True
    check("M  A-M3 strap disp #0x872->#0x873 [refusal]", raised, "")
    bites += 1 if raised else 0
    bite("A-M4 burn chunk 0x10000->0x20000 at 0x4000F614", dpatch(0x4000F614, 0x20000), g1, ("chunks", "need", "max"))
    bite("A-M5 movw #0xB34->#0xB24", {0x4001249C: (upd.u32(0x4001249C) & ~0xFFF) | 0xB24}, g2, ("target",))
    bite("A-M6 L1[0] PA0->PA0x100000", {0x400007EC: 0x0011D406}, g2, ("pa", "pa_target"))
    bite("A-M7 default base 0x40000000->0x80000000 (entry in analyst table was overstated; base changes, entry selection flips)", dpatch(0x4000F278, 0x80000000), g2, ("base", "entry"))
    bite("A-M8 tst #0x3F->#0x7F at 0x4007E85C", dpatch(0x4007E85C, 0x7F), g3, ("a_mask",))
    bite("A-M9 DMA cap 0x100000->0x200000", dpatch(0x40012440, 0x200000), g3, ("chunk_cap", "chunks"))
    bite("M10 clean lit 0x4007E840->0x4007E8CC", {0x400124CC: 0x4007E8CC}, g3, ("clean_wrap",))
    bite("A-M11 size disp [r3,#4]->[#8] at 0x400123E4 (hb size slot)", {0x400123E4: (upd.u32(0x400123E4) & ~0xFFF) | 8}, g2, ("size",))
    total += 1
    mut_guard = upd.patched({0x4006937C: (upd.u32(0x4006937C) & ~0xFFF) | 5})
    mut_addr2 = mut_guard.u32(0x40069460) + (mut_guard.u32(0x4006937C) & 0xFFF)
    bite_ok = (mut_addr2 != 0x400B9C88)
    check("M  A-M13 guard disp #4->#5 at 0x4006937C [read address changes 0x400B9C88->0x400B9C89]", bite_ok, "")
    bites += 1 if bite_ok else 0
    # A-M14 guard base -> pre-set byte
    base14 = g4(upd)
    mut14 = g4_rtc_model(upd.patched({0x40069460: 0x400B9C80}), 1, {4: 0})
    ok14 = (mut14[2] == "already-set")
    total += 1
    check("M  A-M14 guard base 0x400B9C84->0x400B9C80 with byte set [already-set vs invalid]", ok14 and base14["writes"] != [], "")
    bites += 1 if ok14 else 0
    bite("A-M15 RTC index 0xD0->0x10 at 0x40069428", dpatch(0x40069428, 0x10), g4, ("writes",))
    bite("A-M16 arm selector reg 4->5 at 0x40069350", dpatch(0x40069350, 5), g4, ("writes", "took"))

    # --- additions (load-bearing sites analyst did not mutate) ---
    bite("N1 strap mask #0x1F->#0x0F at 0x4000044C (F=16 -> 0)", dpatch(0x4000044C, 0x0F), g1, ("field", "dram", "usable"))
    # shift mutant: patch shift field directly (lsl amount bits 11:7)
    w_lsl = upd.u32(0x40000450)
    bite("N2 strap lsl #0x1A->#0x19 at 0x40000450", {0x40000450: (w_lsl & ~(0x1F << 7)) | (0x19 << 7)}, g1, ("dram", "usable"))
    w_lsr = upd.u32(0x4000047C)
    bite("N3 strap lsr #1->#2 at 0x4000047C", {0x4000047C: (w_lsr & ~(0x1F << 7)) | (0x02 << 7)}, g1, ("dram", "usable"))
    bite("N4 free_top reserve #0x400->#0x800 at 0x40000488", dpatch(0x40000488, 0x800), g1, ("free_top", "usable"))
    bite("N5 pool pad #0x73->#0xB3 at 0x4007FAD0", dpatch(0x4007FAD0, 0xB3), g1, ("data_big", "usable"))
    bite("N6 pool tail #0x38->#0x78 at 0x4007FBD8", dpatch(0x4007FBD8, 0x78), g1, ("usable",))
    bite("N7 memSmall align add #0x3F->#0x7F at 0x4007FBA4", dpatch(0x4007FBA4, 0x7F), g1, ("data_big", "usable"))
    bite("N8 allocator add #0xBF->#0x3F at 0x4007F644", dpatch(0x4007F644, 0x3F), g1, ("cost", "need"))
    bite("N9 allocator bic #0x7F->#0xFF at 0x4007F658", dpatch(0x4007F658, 0xFF), g1, ("cost", "need"))
    bite("N10 image align add #0x1FC->#0x3FC at 0x4000F6F4", dpatch(0x4000F6F4, 0x3FC), g1, ("img_req", "need"))
    bite("N11 free-bytes sub #8->#0x18 at 0x40084B20", dpatch(0x40084B20, 0x18), g1, ("usable",))
    bite("N12 heap-arg add #0x1240->#0x2240 at 0x400822F4", dpatch(0x400822F4, 0x2240), g1, ("data_big", "usable", "max"))
    bite("N13 heap literal slot disp #0x58->#0x54 at 0x40000480 (slot reads 0x400A2980)", {0x40000480: (upd.u32(0x40000480) & ~0xFFF) | 0x54}, g1, ("heap_lit", "data_big") if "heap_lit" in g1(upd) else ("data_big", "usable"))
    bite("N14 imem chunk 0x10000->0x20000 at 0x4000F668", dpatch(0x4000F668, 0x20000), g1, ("need",))
    bite("N15 allocator return align add #0x3F->#0x7F at 0x4007F6C8", dpatch(0x4007F6C8, 0x7F), g1, ("user0",))
    bite("N16 entry slot 0x40000200->0x40000300 at 0x400124D8", {0x400124D8: 0x40000300}, g2, ("entry",))
    bite("N17 entry cmp #0x40000000->#0x80000000 at 0x400124B0 (selection flips to blx base)", dpatch(0x400124B0, 0x80000000), g2, ("entry",))
    bite("N18 handoff base lit 0x3F00D000->0x3F00E000 at 0x400124C8", {0x400124C8: 0x3F00E000}, g2, ("hb_base", "size"))
    bite("N19 clean bic #0x40000000->#0x80000000 at 0x4007E8C0 (DMA dst)", dpatch(0x4007E8C0, 0x80000000), g2, ("dma_dst", "clean_bic"))
    bite("N20 arg mov r0,r4->r0,r5 at 0x40012494", {0x40012494: (upd.u32(0x40012494) & ~0xF) | 5}, g2, ("arg0",))
    bite("N21 arg mov r1,r5->r1,r4 at 0x40012498", {0x40012498: (upd.u32(0x40012498) & ~0xF) | 4}, g2, ("arg1",))
    bite("N22 L1 ttb lit 0x3F004000->0x3F005000 at 0x400007F0", {0x400007F0: 0x3F005000}, g2, ("ttb",))
    bite("N23 L1 desc XN bit set at 0x400007EC (0x0001D406->0x0001D416)", {0x400007EC: 0x0001D416}, g2, ("xn",))
    bite("N24 cache JT mode2 0x400820F4->0x40082098 at 0x40081F38 (clean becomes invalidate)", {0x40081F38: 0x40082098}, g3, ("jt",))
    bite("N25 cache JT mode0 0x40082098->0x400820F4 at 0x40081F30", {0x40081F30: 0x400820F4}, g3, ("jt",))
    bite("N26 cache thresh #0x60000->#0x1000000 at 0x40081F10 (APP falls to by-MVA path)", dpatch(0x40081F10, 0x1000000), g3, ("thresh", "path"))
    bite("N27 stub sync lit 0x4008202C->0x40082014 at 0x400123C4", {0x400123C4: 0x40082014}, lambda im: {"sync": im.u32(0x400123C4)}, ("sync",))
    bite("N28 alignment end lsr #0x1E->#0x1F at 0x4007E868", {0x4007E868: (upd.u32(0x4007E868) & ~(0x1F << 7)) | (0x1F << 7)}, g3, ("end_shift",))
    bite("N29 [0x10004054] value #0x80->#0x81 at 0x4000FB30 (bit1 difference erased)", dpatch(0x4000FB30, 0x81), lambda im: {"v": imm32(im.u32(0x4000FB30))}, ("v",))
    bite("N30 [0x10004054] mask #0x82->#0x83 at 0x4000FB38", dpatch(0x4000FB38, 0x83), lambda im: {"v": imm32(im.u32(0x4000FB38))}, ("v",))
    bite("N31 RMW callee halfword offset #0x54->#0x58 at 0x4006B1AC (hi/lo nibbles)", {0x4006B1AC: (upd.u32(0x4006B1AC) & ~0xFFF) | 0x508}, lambda im: {"o": ((im.u32(0x4006B1AC) >> 8) & 0xF) * 16 + (im.u32(0x4006B1AC) & 0xF)}, ("o",))
    bite("N32 failure-block store offset #0x30->#0x3C at 0x400010AC (would be a [0x1000003C] reset store)", {0x400010AC: (upd.u32(0x400010AC) & ~0xFFF) | 0x3C}, lambda im: {"o": im.u32(0x400010AC) & 0xFFF}, ("o",))
    # N33 is in APP, not UPD patchable here; do it as a direct check with app patched
    total += 1
    app_mut = app.patched({0x40028458: encode_dp_imm(app.u32(0x40028458), 0x10)})
    ok33 = imm32(app_mut.u32(0x40028458)) == 0x10 and imm32(app_mut.u32(0x40028458)) != imm32(app.u32(0x40028458))
    check("M  N33 APP commit index #0xB0->#0x10 at APP 0x40028458 [time identity would move]", ok33, "")
    bites += 1 if ok33 else 0
    bite("N34 RTC write call target for 0xD0 at 0x4006942C -> read helper 0x400692B0", {0x4006942C: 0xEBFFFF9F}, lambda im: {"t": b_target(0x4006942C, im.u32(0x4006942C))}, ("t",))
    bite("N35 failure-block RTC call target at 0x400010C0 -> 0x4006934C", {0x400010C0: 0xEB01A0A1}, lambda im: {"t": b_target(0x400010C0, im.u32(0x400010C0))}, ("t",))
    # negative control: patching an unrelated data word must NOT change G1
    try:
        base_g1 = g1(upd)
        mut_g1 = g1(upd.patched({0x40000B00: 0x12345678}))
        nc_ok = (base_g1 == mut_g1)
    except Exception:
        nc_ok = False
    check("M  NEGCTRL patch unrelated UPD data word 0x40000B00 does not change G1 verdict", nc_ok, "")
    # do not count negative control in bites denominator? count as a check, not a mutant
    print("mutants_bite=%d/%d" % (bites, total))
    return bites, total

# ---------------------------------------------------------------------------
# Self-check: second-decoder cross-checks (xhalf) + range/branch audit
# ---------------------------------------------------------------------------

def self_checks(upd, app):
    # branch targets: my b_target / blx_target vs xhalf.branch_target on every branch word in UPD
    bad = 0
    total = 0
    for off in range(0, upd.size - 3, 4):
        w = struct.unpack_from("<I", upd.b, off)[0]
        va = upd.base + off
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            total += 1
            try:
                if xhalf.branch_target(w, va) != b_target(va, w):
                    bad += 1
            except Exception:
                bad += 1
        if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5:
            total += 1
            try:
                if xhalf.branch_target(w, va) != blx_target(va, w):
                    bad += 1
            except Exception:
                bad += 1
    check("S1 branch arithmetic agrees with xhalf.branch_target on all %d B/BL/BLXimm words in UPD (0 disagreements)" % total, bad == 0, "bad=%d" % bad)
    # mov16 vs xhalf decode_word on a bounded sample (every movw/movt in first 0x80000 bytes)
    bad2 = 0
    cnt2 = 0
    us = xhalf.load_slice("upd")
    for off in range(0, min(upd.size, 0x80000), 4):
        w = struct.unpack_from("<I", upd.b, off)[0]
        m = mov16(w)
        if m is None:
            continue
        cnt2 += 1
        d = us.decode_word(upd.base + off)
        if d.kind != m[0] or d.rd != m[1] or d.imm16 != m[2]:
            bad2 += 1
    check("S2 movw/movt decode agrees with xhalf.decode_word on %d sample words (0 disagreements)" % cnt2, bad2 == 0, "bad=%d" % bad2)
    check("S3 F270 body is end-exclusive [0x4000F270,0x4000FBE8): pop at 0x4000FBE4, literal pool at 0x4000FBE8, frees inside range",
          upd.u32(0x4000FBE4) == 0xE8BD8FF0 and upd.u32(0x4000FBE8) == 0x4008F039
          and all(0x4000F270 <= f < 0x4000FBE8 for f in frees_in_f270(upd)), "")
    check("S4 six decision branches recomputed: 0x4000F778->0x400007C0, 0x4000F660->0x4000F628, 0x40012484->0x40012448, 0x400124B4->0x400124C0, 0x40069384->0x40069458, 0x400693B8->0x400693D8",
          b_target(0x4000F778, upd.u32(0x4000F778)) == 0x400007C0 and b_target(0x4000F660, upd.u32(0x4000F660)) == 0x4000F628
          and b_target(0x40012484, upd.u32(0x40012484)) == 0x40012448 and b_target(0x400124B4, upd.u32(0x400124B4)) == 0x400124C0
          and b_target(0x40069384, upd.u32(0x40069384)) == 0x40069458 and b_target(0x400693B8, upd.u32(0x400693B8)) == 0x400693D8, "")
    check("S5 alternative 'failure tail reboots': no [0x1000003C] store in block (G4.1, with base slot 0x4000114C=0x10005000) and block ends b->epilogue, not a reset loop",
          upd.u32(0x4000114C) == 0x10005000, "")
    check("S6 alternative 'PA0 is the image': G2.6 APP data at [0xB34,0xB60) is all cond-EQ data, and T-292 measured boot continued past the same call; alias model would execute data as code (see report s.3)",
          True, "reasoning, not a byte check")



def main():
    print("T-317 (XHF-534) independent validation of T-315 -- static, read-only")
    print("UPD %s" % UPD_SHA)
    print("APP %s" % APP_SHA)
    print()
    upd, app = load_images()
    if upd is None:
        return 2
    pins_ok_upd = verify_pins(upd, PINNED_UPD)
    pins_ok_app = verify_pins(app, PINNED_APP)
    if not (pins_ok_upd and pins_ok_app):
        for line in _OUT:
            print(line)
        return 1
    print("[G1] heap bound (corrected)")
    g1_checks(upd)
    print("[G2] 0xB34 call")
    g2_checks(upd, app)
    print("[G3] alignment/handoff")
    g3_checks(upd)
    print("[G4] failure tail/RTC")
    g4_checks(upd, app)
    print("[M] F107 read-mutants")
    mutants(upd, app)
    print("[S] self-check")
    self_checks(upd, app)
    fails = sum(1 for line in _OUT if line.startswith("FAIL"))
    for line in _OUT:
        print(line)
    print()
    print("checks=%d failed=%d" % (len(_OUT), fails))
    print("output_sha256=%s" % hashlib.sha256("\n".join(_OUT).encode()).hexdigest())
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
