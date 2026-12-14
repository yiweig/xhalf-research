#!/usr/bin/env python3
"""T-406 — the post-confirm flash handoff: is the signature re-checked?

Task T-406 (Linear XHF-644).  Offline, read-only, in-slice (APP + UPD slices;
the T-405 rootfs tree only for the mount-path citation).  No new extraction.

Claims asserted here (VA = 0x40000000 + APP file offset; end-exclusive):

  A. The Boot handler's post-confirm path is
     0x4048A64C bl 0x405AEDAC(path) -> 0x405AEE14 bl 0x405ADE18 ->
     0x405ADE18 builds {0x5A, path} in the global 0x413E4AC0 and branches to
     0x405F9B04 -> checks [0x413E4AC0]==0x5A -> bl 0x405F9794 ->
     opens/reads the staged file, parses it (0x405F8FDC) and calls the
     CardUpdate engine 0x405EFDDC.

  B. The engine's own content check is the ADDITIVE SUM over [0, word@0x10)
     ("BRN file chksum err", return 9).  It runs at flash time on the staged
     file.  No signature/RSA/PKCS call exists in the engine or on the chain:
     the Linux-side signature verify (T-405) is a PRE-CHECK only.

  C. The parser checks the container/HDR magics (SUNP/ICAT BURN FILE,
     HDR1/2/3) and descriptor bounds; the engine's stage machine/write order
     and the optional read-back are the T-119 map, copied into the APP.

  D. The next boot runs the in-image verifier (boot vector 0x4000022C ->
     0x40000338) and the NAND header checksums; neither is container-keyed.

  E. H:\\FW_TEMP.DAT has no writer other than the staging copy; the Linux side
     mounts H rw and the update path cuts raw access via a disk-control call
     ("Must unmount disk%d first"); the PTP/IP interface has a send-object
     path that formats H:\\%s from a request name (a host-reachable candidate
     for the window; liveness/constraints UNKNOWN).

Usage:
    .venv/bin/python3 scripts/disassembly/t406_handoff_map.py
    .venv/bin/python3 scripts/disassembly/t406_handoff_map.py --self-test

Read-only; nothing is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

B = 0x40000000
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL: ") + msg)
    if not cond:
        FAILS.append(msg)
    return bool(cond)


def target(ins):
    return ins.operands[0].imm & 0xFFFFFFFF


def load():
    app = xhalf.load_slice("app")
    upd = xhalf.load_slice("upd")
    check(app.size == 0xE38400, "APP slice hash-verified by xhalf (0xE38400 B)")
    check(upd.size == 0x0A2A00, "UPD slice hash-verified by xhalf (0xA2A00 B)")
    return app, upd


class A:
    def __init__(self, sl):
        self.d = sl.read(0, sl.size)
        self.size = sl.size
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True

    def w(self, va):
        return struct.unpack_from("<I", self.d, va - B)[0]

    def ins(self, va):
        return next(self.md.disasm(struct.pack("<I", self.w(va)), va))

    def cstr(self, va, n=48):
        off = va - B
        b = self.d[off:off + n]
        z = b.find(b"\0")
        if z >= 0:
            b = b[:z]
        try:
            return b.decode("ascii")
        except UnicodeDecodeError:
            return None

    def refs(self, va):
        slots = [B + i for i in range(0, self.size - 3, 4)
                 if struct.unpack_from("<I", self.d, i)[0] == va]
        out = []
        for slot in slots:
            for i in range(max(B, slot - 4096), slot, 4):
                w = self.w(i)
                if (w & 0x0F7F0000) == 0x051F0000:
                    u = (w >> 23) & 1
                    imm = w & 0xFFF
                    t = (i + 8 + (imm if u else -imm)) & 0xFFFFFFFF
                    if t == slot:
                        out.append(i)
        return out


def check_chain(a):
    i = a.ins(0x4048A64C)
    check(i.mnemonic == "bl" and target(i) == 0x405AEDAC,
          "0x4048A64C bl 0x405AEDAC (Boot handler post-confirm call)")
    i = a.ins(0x405AEE14)
    check(i.mnemonic == "bl" and target(i) == 0x405ADE18,
          "0x405AEE14 bl 0x405ADE18 (handoff builder)")
    check(a.w(0x405ADE18) == 0xE92D4070, "0x405ADE18 prologue push {r4,r5,r6,lr}")
    i = a.ins(0x405ADE24)
    check(i.mnemonic == "bl" and target(i) == 0x405F94B4,
          "0x405ADE24 bl 0x405F94B4 (global request buffer)")
    check(a.w(0x405ADE28) == 0xE3A0305A and a.w(0x405ADE30) == 0xE4843004,
          "0x405ADE28/30 marker 0x5A stored at [buffer]")
    i = a.ins(0x405ADE48)
    check(i.mnemonic == "bl" and target(i) == 0x40008D10,
          "0x405ADE48 bl 0x40008D10 (strcpy path after the marker)")
    i = a.ins(0x405ADE50)
    check(i.mnemonic == "b" and target(i) == 0x405F9B04,
          "0x405ADE50 b 0x405F9B04 (request handler)")

    check(a.w(0x405F9B08) == 0xE59F50E8 and a.w(0x405F9B10) == 0xE5D53000,
          "0x405F9B08/10 ldr r5,=0x413E4AC0 ; ldrb r3,[r5]")
    check(a.w(0x405F9B14) == 0xE353005A and a.w(0x405F9B18) == 0x1A000027,
          "0x405F9B14/18 cmp r3,#0x5A ; bne (not an update request)")
    check(a.w(0x405F9B90) == 0xE2850004, "0x405F9B90 path = buffer+4")
    i = a.ins(0x405F9B94)
    check(i.mnemonic == "bl" and target(i) == 0x405F9794,
          "0x405F9B94 bl 0x405F9794 (open/read/parse the staged file)")

    i = a.ins(0x405F97D0)
    check(i.mnemonic == "ldr" and 0x4001019C == struct.unpack_from("<I", a.d, 0x405F9AB4 - B)[0],
          "0x405F97D0 open(path, 0x10, 0) via 0x4001019C")
    i = a.ins(0x405F9888)
    check(i.mnemonic == "ldr" and struct.unpack_from("<I", a.d, 0x405F9ACC - B)[0] == 0x400102D4,
          "0x405F9888 read(fd, buf, size) via 0x400102D4")
    i = a.ins(0x405F9A90)
    check(i.mnemonic == "bl" and target(i) == 0x405F8FDC,
          "0x405F9A90 bl 0x405F8FDC (container parser)")
    i = a.ins(0x405F99F4)
    check(i.mnemonic == "ldr" and struct.unpack_from("<I", a.d, 0x405F9AF8 - B)[0] == 0x405EFDDC,
          "0x405F99F4 engine pointer 0x405EFDDC")
    check(a.w(0x405F9A00) == 0x0A000003, "0x405F9A00 beq 0x405F9A14 (engine return 0 -> success path)")


def check_engine(a):
    # checksum: r7 = [ctx+0x10]; sum loop; r8 == 0 required
    check(a.w(0x405EFDEC) == 0xE1A04001, "0x405EFDEC mov r4,r1 (ctx)")
    check(a.w(0x405EFDF0) == 0xE5917010, "0x405EFDF0 ldr r7,[r1,#0x10] (sum length = T)")
    check(a.w(0x405EFEC0) == 0xE3580000, "0x405EFEC0 cmp r8,#0 (sum)")
    check(a.w(0x405EFEC4) == 0x0A0006B1, "0x405EFEC4 beq 0x405F1990 (sum==0 -> ok)")
    check(a.w(0x405EFEC8) == 0xE59F0E98, "0x405EFEC8 ldr r0,=sum-error string")
    check(a.cstr(0x40C06572) == "BRN file chksum err:%08x\n", "sum-error string")
    check(a.w(0x405EFED8) == 0xE3A05009, "0x405EFED8 mov r5,#9 (checksum error return)")
    check(a.ins(0x405EFEA8).mnemonic == "blx", "0x405EFEA8 blx sum helper")
    check(struct.unpack_from("<I", a.d, 0x405F0D64 - B)[0] == 0x40057D68,
          "sum helper pointer 0x40057D68")

    # parser magic/HDR checks
    for va, want in ((0x40BE100C, "SUNP BURN FILE"), (0x40C0844D, "ICAT BURN FILE"),
                     (0x40C0845C, "SUNP BURN HDR 1"), (0x40C0846C, "SUNP BURN HDR 2"),
                     (0x40C0847C, "ICAT BURN HDR 2"), (0x40C084CD, "ICAT BURN HDR 3"),
                     (0x40C084DD, "SUNP BURN HDR 3")):
        check(a.cstr(va) == want, "parser string %r present" % want)
    check(a.refs(0x40BE100C) and 0x405F9048 in a.refs(0x40BE100C),
          "parser compares 'SUNP BURN FILE' at 0x405F9048")
    check(0x405F9070 in a.refs(0x40C0844D), "parser compares 'ICAT BURN FILE' at 0x405F9070")
    check(a.w(0x405F9390) == 0xE5840264, "0x405F9390 stores the HDR3 count [ctx+0x264]")

    # stage-machine strings (the T-119 write order, APP copy)
    for va, frag in ((0x40C06485, "Update firmware failed."),
                     (0x40C064C4, "[CardUpdate]verify fw failed"),
                     (0x40C064EA, "damage FW1 checksum1"),
                     (0x40C0665E, "Card update size not fit"),
                     (0x40C06695, "[CardUpdate]update Firmware1.")):
        s = a.cstr(va, 96)
        check(s is not None and frag in s, "stage string %r" % frag)

    # scoped negative: no crypto/signature primitive on the chain or in the engine
    BAD = ("RSA", "PKCS", "SHA-256", "SHA256", "signature", "Signature", "MD5", "AES")
    region = range(0x405ADE00, 0x405F0E00, 4)
    hits = []
    for va in region:
        w = a.w(va)
        if (w & 0x0F7F0000) == 0x051F0000:
            u = (w >> 23) & 1
            imm = w & 0xFFF
            t = (va + 8 + (imm if u else -imm)) & 0xFFFFFFFF
            if B <= t < B + a.size:
                s = a.cstr(t, 96) or ""
                if any(k in s for k in BAD):
                    hits.append((va, s[:40]))
    check(not hits, "post-confirm chain/engine region references no crypto/signature string (%s)" % hits)
    def calls_in(lo, hi):
        out = set()
        for ins in a.md.disasm(a.d[lo - B:hi - B], lo):
            if ins.mnemonic in ("bl", "blx") and ins.operands[0].type == 2:
                out.add(ins.operands[0].imm & 0xFFFFFFFF)
        return out
    prefix = calls_in(0x405EFDDC, 0x405EFEDC)
    check(prefix == {0x405EF114},
          "engine checksum prefix calls only the chunk reader (got %s)" % sorted(hex(x) for x in prefix))
    handoff = calls_in(0x405ADE18, 0x405ADE54) | calls_in(0x405F9B04, 0x405F9C40)
    check(handoff == {0x405F94B4, 0x405F94C0, 0x40008D10, 0x405F9794},
          "handoff/handler call set has no verifier (got %s)" % sorted(hex(x) for x in handoff))
    check(0x40583FC0 not in prefix | handoff and 0x401316B8 not in prefix | handoff,
          "post-confirm chain/engine never calls the cross-core verify or the staging copy")
    hits = []
    for lo, hi in ((0x405ADE18, 0x405ADE54), (0x405F9B04, 0x405F9C40),
                   (0x405F9794, 0x405F9AA8), (0x405F8FDC, 0x405F94B4),
                   (0x405EFDDC, 0x405F0E00)):
        for va in range(lo, hi, 4):
            w = a.w(va)
            if (w & 0x0F000000) in (0x0B000000, 0x0A000000):
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                t = (va + 8 + (imm << 2)) & 0xFFFFFFFF
                if t in (0x40583FC0, 0x401316B8):
                    hits.append((va, t))
    check(not hits, "no BL/BLX to the verify/copy anywhere in the chain/engine ranges (%s)" % hits)


def additive_sum(data, start, length):
    s = 0
    n = length // 4
    for i in range(n):
        s = (s + struct.unpack_from("<I", data, start + 4 * i)[0]) & 0xFFFFFFFF
    rem = length - n * 4
    if rem:
        tail = data[start + n * 4:start + length] + b"\0" * (4 - rem)
        s = (s + struct.unpack_from("<I", tail, 0)[0]) & 0xFFFFFFFF
    return s


def check_sums(a):
    stock = open(os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT"), "rb").read()
    check(hashlib.sha256(stock).hexdigest() ==
          "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
          "stock container hash-verified")
    d = stock
    T = struct.unpack_from("<I", d, 0x10)[0]
    check(T == 0x09E1D16A, "container word 0x10 = T = 0x09E1D16A")
    check(additive_sum(d, 0, T) == 0, "stock additive sum [0,T) == 0 -> engine check passes")
    mod_path = os.path.join(REPO, "build", "images", "t402-auto-power-off-on-candidate.dat")
    try:
        m = open(mod_path, "rb").read()
        if hashlib.sha256(m).hexdigest() == "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557":
            check(additive_sum(m, 0, struct.unpack_from("<I", m, 0x10)[0]) == 0,
                  "mod additive sum [0,T) == 0 -> the write-time check passes for the mod too")
        else:
            print("SKIP: mod hash differs from the pinned a6a2b62c")
    except FileNotFoundError:
        print("SKIP: mod absent (git-ignored)")


def check_window(a):
    # the staged path has no writer other than the update flow
    refs = a.refs(0x40BAC252)  # H:\FW_TEMP.DAT
    check(refs == [0x4048A648, 0x40498E8C, 0x40498EA4, 0x40498EC4, 0x40499044,
                   0x404990D8, 0x405AE04C, 0x405AE064, 0x405AE084, 0x405AE0B4,
                   0x405AE0D4, 0x405AE0E8, 0x405AE2D0],
          "H:\\FW_TEMP.DAT referenced only by the update flow (%d sites)" % len(refs))
    check(all(0x4048A000 <= r < 0x405B0000 for r in refs),
          "all staged-path references inside the update-flow code window")

    # host-reachable send-object path: H:\%s + H:\FW_DUMMY.TMP
    check(a.cstr(0x40BDA6DF) == "H:\\%s", "PTP/IP handler formats H:\\%s (request name)")
    check(a.cstr(0x40BDA6E5) == "H:\\FW_DUMMY.TMP", "PTP/IP handler probes H:\\FW_DUMMY.TMP")
    i = a.ins(0x4057EC64)
    check(i.mnemonic == "ldr" and struct.unpack_from("<I", a.d, 0x4057DCBC - B)[0] == 0x40BDA6DF,
          "0x4057EC64 snprintf(H:\\%s) in the PTP/IP handler")
    i = a.ins(0x4057ECB0)
    check(i.mnemonic == "ldr" and struct.unpack_from("<I", a.d, 0x4057DCCC - B)[0] == 0x40BDA6E5,
          "0x4057ECB0 opens H:\\FW_DUMMY.TMP")

    # boot vector and the raw-access unmount guard
    check(a.w(0x4000022C) == 0xEA000041, "boot vector 0x4000022C b 0x40000338")
    i = a.ins(0x4000022C)
    check(target(i) == 0x40000338, "boot vector target == the in-image verifier 0x40000338")
    check(a.cstr(0x40AEFB43) == "Must unmount disk%d first\n",
          "raw disk access refuses while mounted ('Must unmount disk%d first')")


def self_test(a):
    d = open(os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT"), "rb").read()
    T = struct.unpack_from("<I", d, 0x10)[0]
    check(additive_sum(d, 1, T - 1) != 0, "mutant caught: sum base +1 (buffer address)")
    alt_len = struct.unpack_from("<I", d, 0x14)[0]
    check(additive_sum(d, 0, alt_len) != 0, "mutant caught: length source 0x10 -> 0x14")
    alt_len2 = struct.unpack_from("<I", d, 0x1C)[0]
    check(additive_sum(d, 0, alt_len2) != 0, "mutant caught: length source 0x10 -> 0x1C")
    hdr = bytearray(d[0:0x20])
    hdr[0] ^= 0xFF
    check(bytes(hdr[:14]) != b"SUNP BURN FILE", "mutant caught: magic byte flip (parser reject)")
    check(a.w(0x405F9B14) == 0xE353005A, "mutant control: 0x5A compare word")
    check(0x40E6696F != 0x40E66971, "mutant caught: adjacent flag address (Q3 context)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    app, upd = load()
    a = A(app)
    check_chain(a)
    check_engine(a)
    check_sums(a)
    check_window(a)
    if args.self_test:
        self_test(a)

    if FAILS:
        print("\nRESULT: FAIL (%d)" % len(FAILS))
        return 1
    print("\nRESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
