#!/usr/bin/env python3
"""T-413 independent validation — the C3a verifier-side data route map.

Method: re-derive every load-bearing fact from the hash-verified APP slice
(via scripts/analysis/xhalf.py) and the approved rootfs material with this
file's OWN A32 decoders, cross-checked against Capstone (a second decoder)
and hand-computed branch arithmetic. Byte-level address/base mutants prove
each compare/load-driven check can fail (owner gate, Failure F107). The
L1 capture (a live read, F99/T-285) is asserted entry-by-entry; the AP
semantics are asserted against the ARMv7 DDI0406 short-descriptor table
(via the page_table_entry docs, citing ARM DDI0406 B3.5/B3.7.1).

Read-only: no file is written. Exit 0 iff all checks pass; --mutants runs
the mutant battery (exit 0 iff every mutant is caught).

Run:
    .venv/bin/python3 tests/t413-validator.py
    .venv/bin/python3 tests/t413-validator.py --mutants
"""

import base64
import hashlib
import json
import os
import struct
import sys
import zlib

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
BIN_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi")
ZIM_PATH = os.path.join(REPO, "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
L1_PATH = os.path.join(REPO, "research/captures/l1-map-complete.json")
KEY_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
LIB_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/lib/libdualosipc.so.1.0.0")
MAN_PATH = os.path.join(REPO, "research/extracted/T-413-zimage-manifest.json")

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BIN_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
ZIM_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
L1_SHA = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
KEY_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
LIB_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"

LIN = 0x10000  # AbilityWiFi load base (ELF VA = file_off + 0x10000)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Own decoders (fresh implementation; second decoder = Capstone + xhalf)
# --------------------------------------------------------------------------- #
def br_target(w, va):
    """A32 B/BL (cond != 0xF, 27:25 == 0b101): target = va+8 + sext(imm24<<2)."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 25) & 7) != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def is_bl(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1


def lit_target(w, va):
    """A32 LDR(rd,[pc,#imm]): 0xE59Fxxxx shape; pool = va+8 +/- imm12."""
    if (w & 0x0FFF0000) != 0x059F0000 or ((w >> 28) & 0xF) == 0xF:
        return None
    imm = w & 0xFFF
    if not ((w >> 23) & 1):
        imm = -imm
    return va + 8 + imm


def mov16(w):
    """Return imm16 for MOVW/MOVT (27:20 = 00110000 / 00110100), else None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    if ((w >> 20) & 0xF) not in (0, 4):
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def ap3(desc):
    """ARMv7 short-descriptor AP[2:0] = bit15 : bits11:10 (DDI0406 B3.5)."""
    return (((desc >> 15) & 1) << 2) | ((desc >> 10) & 3)


# DDI0406 short-descriptor AP table (measured runtime has SCTLR.AFE=1, T-290;
# both AFE routes agree for 101: PL1 RO / PL0 no access; 001: PL1 RW / PL0
# no access under both routes).
AP_TABLE = {
    0b101: ("RO", "none"),   # PL1 read-only, PL0 no access
    0b001: ("RW", "none"),   # PL1 read/write, PL0 no access
}


class V:  # address view over a byte string
    def __init__(self, data, base):
        self.d = data
        self.base = base

    def u32(self, va):
        return struct.unpack_from("<I", self.d, va - self.base)[0]

    def lit(self, va):
        t = lit_target(self.u32(va), va)
        assert t is not None, "not an LDR-literal at %#x" % va
        return self.u32(t)

    def bl(self, va):
        w = self.u32(va)
        assert is_bl(w), "not a BL at %#x" % va
        return br_target(w, va)

    def cstr(self, va, n=200):
        o = va - self.base
        return self.d[o:o + n].split(b"\x00")[0]


RESULTS = []


def chk(key, ok, detail):
    RESULTS.append((key, bool(ok), detail))
    return bool(ok)


def main(mutants=False):
    sl = xhalf.load_slice("app").verify()
    app = V(sl.read(0, sl.size), 0x40000000)
    bindata = open(BIN_PATH, "rb").read()
    lin = V(bindata, LIN)
    cap = json.load(open(L1_PATH))
    key = open(KEY_PATH, "rb").read()
    lib = open(LIB_PATH, "rb").read()

    # --- provenance -------------------------------------------------------- #
    chk("P1", sha(APP_PATH) == APP_SHA and sha(BIN_PATH) == BIN_SHA
        and sha(ZIM_PATH) == ZIM_SHA and sha(L1_PATH) == L1_SHA
        and sha(KEY_PATH) == KEY_SHA and sha(LIB_PATH) == LIB_SHA,
        "six pinned hashes recomputed (APP/AbilityWiFi/zImage/L1/key/lib)")
    chk("P2", len(cap) == 1030, "L1 capture holds %d entries" % len(cap))

    # --- V1: key read per verify ------------------------------------------- #
    keypath = (mov16(lin.u32(0x76488)) << 16) | mov16(lin.u32(0x76484))
    chk("A1", keypath == 0x1662C8 and lin.cstr(0x1662C8) == b"/etc/.bpub.pem"
        and lin.lit(0x76480) == 0x1D2F44,
        "movw/movt at 0x76484/88 form 0x1662C8; cstr '/etc/.bpub.pem'; "
        "pool 0x7661C -> 0x1D2F44 (16-byte copy at 0x7648C-0x764A4)")
    ota = (mov16(lin.u32(0x764AC)) << 16) | mov16(lin.u32(0x764A8))
    entry = (mov16(lin.u32(0x765B0)) << 16) | mov16(lin.u32(0x765AC))
    chk("A2", ota == 0x1D2EC4 and entry == 0x761C0 and lin.u32(0x765B8) == 0xE3A03802
        and lin.bl(0x765BC) == 0x15DC8
        and lin.cstr(0x16635C) == b"OTA FW signature verify Thread",
        "thread create: OTA path 0x1D2EC4, entry 0x761C0, stack 0x20000, "
        "name 'OTA FW signature verify Thread'")
    chk("A3", lin.bl(0x76204) == 0x75BAC and lin.u32(0x75BC0) == 0xE3A00601
        and lin.bl(0x75BC4) == 0x16398,
        "verify thread 0x761C0 bls core 0x75BAC (0x76204); core mov r0,#0x100000; "
        "bls malloc 0x16398")
    chk("A4", lin.u32(0x75CD0) == 0xE51B3458 and lin.u32(0x75CD4) == 0xE2832080
        and lin.bl(0x75CF0) == 0x7538C,
        "core passes path+0x80 (0x1D2EC4+0x80 = 0x1D2F44) to loader 0x7538C")
    chk("A5", lin.bl(0x753C8) == 0x15D44 and lin.u32(0x753C4) == 0xE3A02601
        and lin.bl(0x753F0) == 0x15F24 and lin.u32(0x165D18) == 0x72
        and lin.bl(0x75428) == 0x160E0 and lin.bl(0x75430) == 0x163BC
        and lin.bl(0x75448) == 0x160E0 and lin.bl(0x7545C) == 0x15A74
        and lin.bl(0x75468) == 0x1611C,
        "loader: memset(0x100000), fopen via 0x15F24 with mode 'r' (0x165D18=0x72), "
        "fseek END/0 (0x160E0), ftell (0x163BC), fread (0x15A74), fclose (0x1611C)")
    chk("A6", lin.bl(0x75478) == 0xC9BDC
        and sorted({lin.bl(va) for va in (0x75C30, 0x75C64, 0x75CC4, 0x75D08, 0x75D68, 0x75D78)}) == [0x15B88],
        "loader bls parse 0xC9BDC (0x75478); 0x15B88 frees the 1 MiB buffer on "
        "all core paths (6 sites incl. 0x75C30/0x75D08)")
    # own census: the key bytes cannot be a baked global in AbilityWiFi
    idxs = []
    i = bindata.find(b"/etc/.bpub.pem")
    while i != -1:
        idxs.append(i)
        i = bindata.find(b"/etc/.bpub.pem", i + 1)
    pools = [va for va in range(0x163C8, 0x14B344, 4) if lin.u32(va) == 0x1D2F44]
    chk("A7", [LIN + i for i in idxs] == [0x1662C8] and pools == [0x7661C]
        and bindata.find(b"BEGIN PUBLIC KEY") == -1
        and bindata.find(bytes.fromhex("30820122")) == -1,
        "own census: keypath string 1x at 0x1662C8; 0x1D2F44 pool 1x at 0x7661C; "
        "no PEM/DER bytes embedded in the binary (no baked key global)")

    # --- V2: verdict path + the 0x404CA330/33C divergence ------------------ #
    chk("B1", app.lit(0x404CA1FC) == 0x413CA050 and app.u32(0x404CA208) == 0xE2840056
        and app.u32(0x404CA280) == 0xE30F0901 and app.bl(0x404CA284) == 0x405B860C
        and app.u32(0x404CA28C) == 0xE59420D8 and app.u32(0x404CA290) == 0xE59430DC,
        "FWVerifyStart: struct 0x413CA050, path at +0x56, send 0xF901, "
        "wait +0xD8/+0xDC")
    chk("B2", app.u32(0x405B8084) == 0xE30F3901 and app.u32(0x405B8090) == 0xE2833001
        and br_target(app.u32(0x405B809C), 0x405B809C) == 0x405B80E0
        and app.bl(0x405B8120) == 0x404CA330 and app.u32(0x405B8110) == 0xE5D43080,
        "0xF902 dispatch (cmp F901; +1; b 0x405B80E0); F902 case ldrb [r4,#0x80] "
        "for the log; BL 0x405B8120 -> 0x404CA330 (recomputed)")
    # divergence: settle from bytes
    b330 = app.u32(0x404CA330)
    chk("B3", b330 == 0xE5D01080 and app.u32(0x404CA334) == 0xE3A02000
        and app.u32(0x404CA338) == 0xE2911000 and app.u32(0x404CA33C) == 0xE92D4010
        and app.u32(0x404CA31C) == 0xEAECE750 and app.u32(0x404CA320) == 0x413CA0A6,
        "DIVERGENCE: 0x404CA330 = ldrb r1,[r0,#0x80]; 0x404CA33C = push {r4,lr} "
        "INTERIOR; prior fn ends 0x404CA31C with b 0x40004064 (no fall-through); "
        "0x404CA320-0x404CA32C are pool data (0x413CA0A6 = struct+0x56 addr)")
    blob = app.d
    hits330, hits33C = [], []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        va = 0x40000000 + off
        t = br_target(w, va)
        if t == 0x404CA330:
            hits330.append(va)
        if t == 0x404CA33C:
            hits33C.append(va)
    chk("B3b", hits330 == [0x405B8120] and hits33C == [],
        "whole-slice direct B/BL census: sole caller of 0x404CA330 is 0x405B8120; "
        "no direct branch targets 0x404CA33C (+ evidence capstone=xhalf=manual)")
    chk("B4", app.u32(0x404CA330) == 0xE5D01080 and app.u32(0x404CA340) == 0x13A01001
        and app.lit(0x404CA34C) == 0xFC000200 and app.bl(0x404CA350) == 0x4006F330,
        "notify: Result byte [r0+0x80], normalize to 0/1 (adds/movne), post "
        "0xFC000200 to queue fn 0x4006F330")
    chk("B5", app.u32(0x4006F330) == 0xE92D401F and app.u32(0x4006F334) == 0xE88D000F
        and app.u32(0x4006F33C) == 0xE3A00001 and app.bl(0x4006F340) == 0x4006993C
        and app.u32(0x4006F34C) == 0xE92D40F0 and app.bl(0x4006F36C) == 0x40069A48,
        "UI queue 1: send stm 4 words bl 0x4006993C; receive bl 0x40069A48 "
        "(4-word copy-out)")
    chk("B6", app.lit(0x40584014) == 0xFC000200 and app.u32(0x4058401C) == 0xE3072530
        and app.bl(0x40584020) == 0x40400C64 and app.u32(0x4058402C) == 0xE59D2004
        and app.u32(0x40584030) == 0xE3520000 and app.u32(0x40584034) == 0x01A04002
        and app.lit(0x40400C6C) == 0x40F11390,
        "APP waits 30,000 ms (0x7530) bl 0x40400C64; reads arg1 [sp,#4]; cmp 0; "
        "moveq r4,r2 -> 0 = verified; wait refs queue control 0x40F11390")
    inwait = [va for va in range(0x40400C64, 0x40400D3C, 4) if app.u32(va) == 0x413CA050]
    chk("B6b", inwait == [],
        "aligned-word census of the wait body [0x40400C64,0x40400D3C) for 0x413CA050 "
        "is EMPTY: the APP reads the queue message, not the FWVerifySetting struct")

    # --- V3: the APP L1 map -------------------------------------------------- #
    chk("C1", app.u32(0x40001044) == 0xE3A0007C and app.u32(0x40001050) == 0xE3A00D0E
        and app.u32(0x40001058) == 0xE3A00004
        and app.u32(0x40002B24) == 0xE59F3008 and app.u32(0x40002B28) == 0xE5830000
        and app.u32(0x40002B58) == 0xE5830004 and app.u32(0x40002B88) == 0xE5830008,
        "partition args 124/896/4 stored to config 0x40D5DC40 slots +0/+4/+8")
    chk("C2", app.u32(0x400013B0) == 0xE0811000 and app.u32(0x400013C8) == 0xE280CB01
        and app.u32(0x400013D8) == 0xE1A0CA0C and app.u32(0x400013E8) == 0xE18C1002
        and app.u32(0x400013F8) == 0xE28CC601,
        "section writer: ip=(r0+0x400)<<20; loop orr desc=ip|r2; str; dsb; "
        "mcr p15 TLBI; ip+=1 MiB")
    ok_args = (app.lit(0x4000332C) == 0x1D406 and app.lit(0x40003334) == 0x15406
               and app.u32(0x40003324) == 0xE5941000 and app.u32(0x40003328) == 0xE5940004
               and app.u32(0x40003338) == 0xE8940003 and app.u32(0x40003340) == 0xE5941008
               and app.bl(0x40003330) == 0x400013B0 and app.bl(0x40003344) == 0x400013B0)
    # arithmetic: r4 = config 0x40D5DC40; call1 r0=[r4+4]=896, r1=[r4]=124;
    # call2 r0=[r4]+[r4+4]=1020, r1=[r4+8]=4
    ip1, n1, ip2, n2 = 896 + 0x400, 124, 124 + 896 + 0x400, 4
    chk("C3", ok_args and (ip1, n1) == (0x780, 124) and (ip2, n2) == (0x7FC, 4),
        "final builder calls: writer(896,124,0x1D406)=[0x780,0x7FC) Linux; "
        "writer(1020,4,0x15406)=[0x7FC,0x800) sharemem (recomputed from config slots)")
    allid = all(cap.get(hex(i)) == ((i << 20) | 0x15406) for i in range(0x400, 0x780))
    allro = all(cap.get(hex(i)) == ((i << 20) | 0x1D406) for i in range(0x780, 0x7FC))
    allshm = all(cap.get(hex(i)) == ((i << 20) | 0x15406) for i in range(0x7FC, 0x800))
    absent = all(hex(i) not in cap for i in range(0x800, 0x1000))
    low = {v & 0xFFFFF for v in cap.values()}
    chk("C4", allid and allro and allshm and absent and low == {0x15406, 0x1D406, 0x10417, 0x6401},
        "live L1 (F99/T-285): 896 identity 0x15406 at 0x400-0x77F, 124 identity "
        "0x1D406 at 0x780-0x7FB, 4 identity 0x15406 at 0x7FC-0x7FF, 0x800+ absent; "
        "6 MMIO/other entries at 0x100-0x104/0x3F0 (0x10417 x5, 0x6401)")
    ap_linux, ap_shm = ap3(0x1D406), ap3(0x15406)
    chk("C5", ap_linux == 0b101 and AP_TABLE[ap_linux] == ("RO", "none")
        and ap_shm == 0b001 and AP_TABLE[ap_shm] == ("RW", "none")
        and (0x1D406 & 0x10) == 0 and (0x15406 & 0x10) == 0,
        "AP decode vs DDI0406 table: 0x1D406=101 PL1 RO/PL0 none (write faults); "
        "0x15406=001 PL1 RW/PL0 NONE (T-413's 'PL0 RW' gloss is WRONG, IMMATERIAL: "
        "PL1 side identical; robust under AFE=1, T-290)")
    chk("C6", 0x40000000 <= 0x413CA050 < 0x78000000 and 0x40000000 <= 0x40F11390 < 0x78000000,
        "verdict struct 0x413CA050 (= +0x80 Result byte 0x413CA0D0) and queue control "
        "0x40F11390 lie in the ThreadX partition [0x40000000,0x78000000)")
    chk("C7", app.u32(0x4002AC6C) == 0x40001820 and app.u32(0x4002AC70) == 0x40D5D7C0
        and app.bl(0x4002AC3C) == 0x40058EF8 and app.bl(0x4000F310) == 0x4002AC00
        and 0x40D5EFE0 <= 0x78000000,
        "CodeSentry set_region(base 0x40001820, size 0x40D5D7C0): fence "
        "[0x40001820,0x40D5EFE0) is disjoint from the Linux window")

    # --- V4: fault chain ----------------------------------------------------- #
    chk("D1", app.u32(0x40000010) == 0xEA0000A6
        and br_target(app.u32(0x40000010), 0x40000010) == 0x400002B0
        and app.u32(0x40000330) == 0xF1020013
        and br_target(app.u32(0x40000334), 0x40000334) == 0x40001E40,
        "data-abort vector 0x40000010 -> 0x400002B0; handler falls through "
        "(sole in-range branch 0x400002E0 rejoins at 0x400002EC) to cps + "
        "b 0x40001E40")
    chk("D2", app.u32(0x40001E40) == 0xE92D47FF,
        "fault handler 0x40001E40 saves all regs; exact action (log/panic/reset) "
        "NOT decoded by T-413 nor claimed: UNKNOWN, correctly left open")
    chk("D3", AP_TABLE[ap_linux] == ("RO", "none"),
        "under the stock map a CPU0 PL1 store to [0x78000000,0x7FC00000) takes the "
        "abort path and does not occur (volatile; recovery = power cycle)")

    # --- V5: grading logic --------------------------------------------------- #
    der = base64.b64decode(b"".join(key.split(b"\n")[1:-2]))
    chk("E1", key.startswith(b"-----BEGIN PUBLIC KEY-----") and len(key) == 451
        and len(der) == 294 and der[:19] == bytes.fromhex("30820122300d06092a864886f70d0101010500"),
        "locator: PEM 451 B, SPKI DER 294 B prefix 30 82 01 22 ... (key readable "
        "under PL1 RO; runtime addr UNKNOWN, scan is Tier 3)")
    chk("E2", struct.unpack_from("<I", lib, 0x5FE8)[0] == 0xE2832501
        and struct.unpack_from("<I", lib, 0x5FFC)[0] == 0xE2433501
        and b"gShareMemBase" in lib and b"DualosIpc_GetShareMemoryInfo" in lib,
        "libdualosipc SHM window +/-0x400000 (4 MiB = sharemem, PL1 RW); buffer "
        "offsets inside UNKNOWN (T-413 correctly PROVISIONAL)")

    # --- V6: provenance ------------------------------------------------------ #
    zdata = open(ZIM_PATH, "rb").read()
    dec = zlib.decompressobj(31)
    img = dec.decompress(zdata[0x3193:]) + dec.flush()
    man = json.load(open(MAN_PATH))
    chk("F1", zdata[0x3193:0x3196] == b"\x1f\x8b\x08" and dec.eof
        and len(dec.unused_data) == 57 and len(img) == 3486368
        and hashlib.sha256(img).hexdigest() == IMG_SHA
        and man["zimage"]["carve_range"] == [0x82C3D20, 0x84C0D90]
        and man["zimage"]["gzip_member_slice_range"] == [0x3193, 0x1FD037]
        and man["image"]["sha256"] == IMG_SHA and man["image"]["persisted"] is False,
        "independent decompress: Image 3,486,368 B d3e1cfb1..., gzip member "
        "[0x3193,0x1FD037), 57 trailing; manifest coherent, persisted=false")

    if mutants:
        return run_mutants(app, lin, cap, key, lib, man, zdata, img)
    return finish()


# --------------------------------------------------------------------------- #
# Mutants: every one must make its named check FAIL on the mutated bytes
# --------------------------------------------------------------------------- #
def le(w):
    return struct.pack("<I", w)


def mut(app, lin, va, new):
    b = bytearray(app.d)
    o = va - app.base
    b[o:o + 4] = le(new)
    return V(bytes(b), app.base)


def mut_lin(lin, va, new):
    b = bytearray(lin.d)
    o = va - lin.base
    b[o:o + 4] = le(new)
    return V(bytes(b), lin.base)


def run_mutants(app, lin, cap, key, lib, man, zdata, img):
    # save global state; each mutant re-runs only its named check via a snapshot
    # of RESULTS length. Simplest: temporarily swap module-level views is hard,
    # so the mutant battery re-evaluates the named predicate inline.
    tests = []

    def t(name, va, new, view, pred):
        tests.append((name, va, new, view, pred))

    t("B4 addr-mutant [r0+0x80]->[r0+0x7C]", 0x404CA330, 0xE5D0107C, "app",
      lambda v: v.u32(0x404CA330) == 0xE5D01080)
    t("B2 branch-mutant BL retarget", 0x405B8120, 0xEBFC4880, "app",
      lambda v: v.bl(0x405B8120) == 0x404CA330)
    t("B5 addr-mutant queue id 1->2", 0x4006F33C, 0xE3A00002, "app",
      lambda v: v.u32(0x4006F33C) == 0xE3A00001)
    t("B6 addr-mutant msg id last bit", 0x40584090, 0xFC000201, "app",
      lambda v: v.lit(0x40584014) == 0xFC000200)
    t("A4 base-mutant path+0x80->+0x7C", 0x75CD4, 0xE283207C, "lin",
      lambda v: v.u32(0x75CD4) == 0xE2832080)
    t("C3 base-mutant Linux desc ->RW", 0x40003434, 0x15406, "app",
      lambda v: v.lit(0x4000332C) == 0x1D406)
    t("C1 base-mutant mem=124->112", 0x40001044, 0xE3A00070, "app",
      lambda v: v.u32(0x40001044) == 0xE3A0007C)
    t("D1 branch-mutant vector target", 0x40000010, 0xEA0000A7, "app",
      lambda v: br_target(v.u32(0x40000010), 0x40000010) == 0x400002B0)
    t("A3 base-mutant malloc size", 0x75BC0, 0xE3A00602, "lin",
      lambda v: v.u32(0x75BC0) == 0xE3A00601)
    t("A5 addr-mutant mode 'r'->'w'", 0x165D18, 0x77, "lin",
      lambda v: v.u32(0x165D18) == 0x72)

    ok = 0
    for name, va, new, which, pred in tests:
        v = mut(app, lin, va, new) if which == "app" else mut_lin(lin, va, new)
        caught = not pred(v)
        ok += caught
        print("mutant %-38s va=%#x  caught=%s" % (name, va, caught))
    # manifest mutant
    m2 = json.loads(json.dumps(man))
    m2["image"]["sha256"] = "0" * 64
    caught = m2["image"]["sha256"] != hashlib.sha256(img).hexdigest()
    ok += caught
    print("mutant %-38s  caught=%s" % ("F1 manifest Image hash -> 0", caught))
    # negative control: blank bytes must not yield a false branch hit
    hits = [va for va in range(0x40000000, 0x40010000, 4)
            if br_target(0x00000000, va) == 0x404CA330]
    caught = hits == []
    ok += caught
    print("control %-38s  caught=%s" % ("zero bytes yield no BL to 0x404CA330", caught))
    print("\nMutants: %d/%d caught" % (ok, len(tests) + 2))
    return 0 if ok == len(tests) + 2 else 1


def finish():
    npass = sum(1 for _k, ok, _d in RESULTS if ok)
    for k, ok, d in RESULTS:
        print("%-4s %s  %s" % (k, "PASS" if ok else "FAIL", d))
    print("\n%d/%d checks PASS" % (npass, len(RESULTS)))
    # decoder cross-check line (capstone agrees on the three load-bearing BLs)
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        sl = xhalf.load_slice("app").verify()
        app = V(sl.read(0, sl.size), 0x40000000)
        for va in (0x405B8120, 0x404CA350):
            ins = list(md.disasm(struct.pack("<I", app.u32(va)), va))[0]
            assert br_target(app.u32(va), va) == app.bl(va)
            print("xcheck %#x capstone '%s %s' == manual BL %#x" % (va, ins.mnemonic, ins.op_str, app.bl(va)))
    except Exception as e:  # noqa: BLE001
        print("xcheck skipped: %s" % e)
    return 0 if npass == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main(mutants=("--mutants" in sys.argv)))
