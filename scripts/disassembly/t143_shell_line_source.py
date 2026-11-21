#!/usr/bin/env python3
"""T-143 - ThreadX debug-shell line source: bounded, fail-closed checks.

Question: where does the command dispatcher at 0x4067880C get the line it
parses, and is the ``wifi json 100 1`` path operator-only or externally
settable from host data?

This script asserts, instruction-word by instruction-word, the static chain
documented in ``research/disassembly/T-143-debug-shell-line-source.md``:

  A. console lane   UART0 RX (0x10000911/0x1000091C) -> 0x40296BB8
                    -> generic getc 0x4002A650 -> line reader 0x401EF994
                    -> parse/dispatch 0x401EFACC
  B. EUC lane       0x40645900 (registered as EUC post-out id 1)
                    -> 0x401EFACC(pSR+4)
  C. dispatch       FUN_401EFACC -> 0x401EFA00(default 0x40296A60)
                    -> 0x40295948 -> 0x40296810 -> [0x412C702C]
                    -> 0x4067880C -> table entry 115 "wifi"
  G. enable gate    cmdTaskInit 0x401EFC94 is conditional on byte 0x40E38074;
                    the default handler is enabled only by 0x40295888 ->
                    0x401EFC70 -> [0x40FD1210+0x2ac] = 1.

It also records the exact static negatives (single reader of the global,
single caller of the dispatcher) with their blind spots.

Read-only.  Fails closed (exit 2) on a slice hash/size mismatch before
decoding a word; exits 1 if any check fails; exits 0 otherwise.  Writes
nothing.  Deterministic (no timestamps, no environment reads).

Run:  python3 scripts/disassembly/t143_shell_line_source.py
"""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, os.pardir, "analysis"))

import xhalf  # noqa: E402

SLICE = "app"
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14_910_464
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

VA_BASE = 0x40000000

# Context object (console/monitor) and shell descriptor are in RAM beyond the
# extracted slice end (0x40E38400); only their addresses are used here.
CONSOLE_CTX = 0x40FD1210
CONSOLE_DESC = 0x40D7ABA8
CONSOLE_GETC_HOOK = 0x40E4B3B4       # generic getc/putc hook record
CONSOLE_CHANNEL_STRUCT = 0x40E490A4   # per-UART-channel record; override fn at +0x80
DISPATCHER_GLOBAL = 0x412C702C

PASS = 0
FAIL = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS  {name}" + (f"  [{detail}]" if detail else ""))
    else:
        FAIL += 1
        print(f"FAIL  {name}" + (f"  [{detail}]" if detail else ""))


def eq(name: str, got, want) -> None:
    check(name, got == want, f"got 0x{got:X} want 0x{want:X}" if isinstance(got, int) and isinstance(want, int) else f"got {got!r} want {want!r}")


def main() -> int:
    # ------------------------------------------------------------------
    # C0. Provenance: hash and size, before any decode.
    # ------------------------------------------------------------------
    sl = xhalf.load_slice(SLICE)
    try:
        sl.verify()
    except xhalf.ArtifactError as exc:
        print(f"FATAL slice verification failed: {exc}", file=sys.stderr)
        return 2
    if sl.sha256 != SLICE_SHA256 or sl.size != SLICE_SIZE:
        print(
            "FATAL slice mismatch: size=%d sha256=%s" % (sl.size, sl.sha256),
            file=sys.stderr,
        )
        return 2

    def w32(va: int) -> int:
        return int.from_bytes(sl.read(va - VA_BASE, 4), "little")

    def bytes_at(va: int, n: int) -> bytes:
        return sl.read(va - VA_BASE, n)

    def cstr(va: int, n: int = 160) -> bytes:
        return bytes_at(va, n).split(b"\x00")[0]

    eq("T143-C0.1 slice size", sl.size, SLICE_SIZE)
    eq("T143-C0.2 slice sha256", sl.sha256, SLICE_SHA256)
    index_path = os.path.join(
        os.path.dirname(os.path.dirname(_HERE)),
        "research", "tooling", "firmware-2.00-app-index.json",
    )
    if os.path.exists(index_path):
        import hashlib

        with open(index_path, "rb") as fh:
            idx_sha = hashlib.sha256(fh.read()).hexdigest()
        eq("T143-C0.3 index sha256", idx_sha, INDEX_SHA256)

    # ------------------------------------------------------------------
    # C0.4 Decoder controls: the raw-word decoder is the basis of every
    # branch/literal assertion below.  Show it accepts and rejects known
    # forms before using it.
    # ------------------------------------------------------------------
    check("C0.4a 0xE1A00000 is not a branch", not xhalf._is_branch(0xE1A00000))
    eq("C0.4b BL 0x40296A18 -> 0x40295948",
       xhalf.branch_target(0xEBFFFBCA, 0x40296A18), 0x40295948)
    eq("C0.4c B  0x40296B9C -> 0x40295948",
       xhalf.branch_target(0xEAFFFB69, 0x40296B9C), 0x40295948)
    eq("C0.4d LDR literal 0x40296810 -> 0x402969F8",
       xhalf._ldr_literal_fields(w32(0x40296810), 0x40296810), (3, 0x402969F8))
    eq("C0.4e word at 0x40296810", w32(0x40296810), 0xE59F31E0)

    # ------------------------------------------------------------------
    # C1. Dispatcher invocation: 0x4067880C is reached only through the
    #     global pointer 0x412C702C, read at 0x40296810.
    # ------------------------------------------------------------------
    eq("C1.1 0x40296810 ldr r3,[pc,#0x1e0]", w32(0x40296810), 0xE59F31E0)
    eq("C1.2 0x40296814 mov r0,r6", w32(0x40296814), 0xE1A00006)
    eq("C1.3 0x40296818 ldr r3,[r3]", w32(0x40296818), 0xE5933000)
    eq("C1.4 0x4029681C mov r1,r4", w32(0x4029681C), 0xE1A01004)
    eq("C1.5 0x40296820 add r2,sp,#0xb8", w32(0x40296820), 0xE28D20B8)
    eq("C1.6 0x40296824 blx r3", w32(0x40296824), 0xE12FFF33)
    eq("C1.7 ldr pool 0x402969F8", w32(0x402969F8), DISPATCHER_GLOBAL)
    eq("C1.8 0x40296794 branch", w32(0x40296794), 0x1A00001D)
    eq("C1.9 branch target 0x40296794", xhalf.branch_target(w32(0x40296794), 0x40296794), 0x40296810)
    check("C1.10 no direct B/BL to 0x4067880C",
          not _branch_sites(sl, 0x4067880C), "scanned every aligned word")
    refs = sorted(r["va"] for r in sl.literal_refs(DISPATCHER_GLOBAL))
    eq("C1.11 literal refs to 0x412C702C", refs, [0x40296810, 0x4067D3DC])
    eq("C1.12 writer pool 0x4067D3E8", w32(0x4067D3E8), 0x4067880C)
    eq("C1.13 writer store 0x4067D3E0", w32(0x4067D3E0), 0xE5832000)

    # ------------------------------------------------------------------
    # C2. The executor 0x40295948 forwards non-"customize" / non-"pwrw"
    #     commands to the global dispatcher.
    # ------------------------------------------------------------------
    eq("C2.1 pool 'pwrw'", w32(0x402969CC), 0x40B310A9)
    eq("C2.2 pool 'customize'", w32(0x402969D4), 0x40B310C1)
    eq("C2.3 string 'pwrw'", cstr(0x40B310A9), b"pwrw")
    eq("C2.4 string 'customize'", cstr(0x40B310C1), b"customize")
    check("C2.5 0x40296A18 BL -> executor",
          xhalf.branch_target(w32(0x40296A18), 0x40296A18) == 0x40295948)
    check("C2.6 0x40296B9C B -> executor",
          xhalf.branch_target(w32(0x40296B9C), 0x40296B9C) == 0x40295948)

    # ------------------------------------------------------------------
    # C3. Default handler enable: 0x401EFACC uses [CONSOLE_CTX+0x2ac] to
    #     choose default 0x40296A60; only writer is 0x401EFC74 via
    #     0x401EFC70, whose only caller is the tail of 0x40295888.
    # ------------------------------------------------------------------
    eq("C3.1 0x401EFAEC ldr r2,[pc,#0x20]", w32(0x401EFAEC), 0xE59F2020)
    eq("C3.2 pool 0x401EFB14", w32(0x401EFB14), CONSOLE_CTX)
    eq("C3.3 0x401EFAF0 ldr r3,[pc,#0x20]", w32(0x401EFAF0), 0xE59F3020)
    eq("C3.4 pool 0x401EFB18", w32(0x401EFB18), 0x40296A60)
    eq("C3.5 0x401EFAF4 ldr ip,[r2,#0x2ac]", w32(0x401EFAF4), 0xE592C2AC)
    eq("C3.6 0x401EFB08 bl 0x401EFA00",
       xhalf.branch_target(w32(0x401EFB08), 0x401EFB08), 0x401EFA00)
    eq("C3.7 0x401EFC74 str r0,[r3,#0x2ac]", w32(0x401EFC74), 0xE58302AC)
    eq("C3.8 0x401EFC70 pool", w32(0x401EFC7C), CONSOLE_CTX)
    eq("C3.9 0x402958F0 mov r0,#1", w32(0x402958F0), 0xE3A00001)
    eq("C3.10 0x402958F8 b 0x401EFC70",
       xhalf.branch_target(w32(0x402958F8), 0x402958F8), 0x401EFC70)
    check("C3.11 no other branch to 0x401EFC70",
          _branch_sites(sl, 0x401EFC70) == [0x402958F8],
          str([hex(a) for a in _branch_sites(sl, 0x401EFC70)]))
    eq("C3.12 Cmd task main calls 0x40295888",
       xhalf.branch_target(w32(0x401EFC44), 0x401EFC44), 0x40295888)
    eq("C3.13 Cmd task main entry literal", w32(0x401EFD48), 0x401EFC38)
    eq("C3.14 Cmd task main calls 0x401EFC18",
       xhalf.branch_target(w32(0x401EFC40), 0x401EFC40), 0x401EFC18)

    # ------------------------------------------------------------------
    # C4. Enable gate: cmdTaskInit is conditional on byte 0x40E38074 at
    #     sysAppInit; the byte is written early at 0x400039BC from bit 0.
    # ------------------------------------------------------------------
    eq("C4.1 0x400035FC ldr r3,[pc,#0x148]", w32(0x400035FC), 0xE59F3148)
    eq("C4.2 pool 0x4000374C", w32(0x4000374C), 0x40E38074)
    eq("C4.3 0x40003600 ldrb r4,[r3]", w32(0x40003600), 0xE5D34000)
    eq("C4.4 0x40003604 cmp r4,#0", w32(0x40003604), 0xE3540000)
    eq("C4.5 0x40003608 beq", xhalf.branch_target(w32(0x40003608), 0x40003608), 0x4000361C)
    eq("C4.6 0x4000360C bl 0x401EFC90",
       xhalf.branch_target(w32(0x4000360C), 0x4000360C), 0x401EFC90)
    eq("C4.7 0x400039B0 ldr r3,[pc,#0x19c]", w32(0x400039B0), 0xE59F319C)
    eq("C4.8 pool 0x40003B54", w32(0x40003B54), 0x40E38074)
    eq("C4.9 0x400039B4 and r0,r0,#1", w32(0x400039B4), 0xE2000001)
    eq("C4.10 0x400039BC strb r0,[r3]", w32(0x400039BC), 0xE5C30000)
    eq("C4.11 0x40001034 b 0x400037E8",
       xhalf.branch_target(w32(0x40001034), 0x40001034), 0x400037E8)
    check("C4.12 image byte at 0x40E38074 == 0x09",
          bytes_at(0x40E38074, 1) == b"\x09", bytes_at(0x40E38074, 4).hex())

    # ------------------------------------------------------------------
    # C5. Console lane: shell task installs a direct UART0 getc, which
    #     reads 0x10000911 bit 1 and 0x1000091C.
    # ------------------------------------------------------------------
    eq("C5.1 0x401EFB1C BL line reader",
       xhalf.branch_target(w32(0x401EFB20), 0x401EFB20), 0x401EF994)
    eq("C5.2 0x401EFB2C BL parse/dispatch",
       xhalf.branch_target(w32(0x401EFB2C), 0x401EFB2C), 0x401EFACC)
    eq("C5.3 0x401EFB38 ldr r0,[pc,#4]", w32(0x401EFB38), 0xE59F0004)
    eq("C5.4 prompt buffer pool", w32(0x401EFB44), 0x40D7ABB0)
    eq("C5.4a prompt buffer initial 'cmd>'", bytes_at(0x40D7ABB0, 4), b"cmd>")
    eq("C5.4b 0x401EFB64 ldr r1,[pc,#0x1c]", w32(0x401EFB64), 0xE59F101C)
    eq("C5.4c 0x401EFB68 ldr r3,[pc,#0x1c]", w32(0x401EFB68), 0xE59F301C)
    eq("C5.4d prompt source pool", w32(0x401EFB8C), 0x40B18810)
    eq("C5.4e prompt source 'DEAD>'", cstr(0x40B18810), b"DEAD>")
    eq("C5.4f 0x401EFB6C ldrd r2,r3,[r3]", w32(0x401EFB6C), 0xE1C320D0)
    eq("C5.4g 0x401EFB70 strd r2,r3,[r1,#8]", w32(0x401EFB70), 0xE1C120F8)
    eq("C5.5 0x401EFB4C ldr r0,[pc,#0x2c]", w32(0x401EFB4C), 0xE59F002C)
    eq("C5.6 getc override literal", w32(0x401EFB80), 0x40296BB8)
    eq("C5.7 0x401EFB50 BL 0x4000E620",
       xhalf.branch_target(w32(0x401EFB50), 0x401EFB50), 0x4000E620)
    eq("C5.8 0x4000E620 ldr r3,[pc,#0xc]", w32(0x4000E620), 0xE59F300C)
    eq("C5.9 0x4000E624 ldr r2,[r3,#0x80]", w32(0x4000E624), 0xE5932080)
    eq("C5.10 0x4000E628 str r0,[r3,#0x80]", w32(0x4000E628), 0xE5830080)
    eq("C5.11 console channel struct", w32(0x4000E634), CONSOLE_CHANNEL_STRUCT)
    eq("C5.12 0x40296BB8 mov r2,#0x10000000", w32(0x40296BB8), 0xE3A02201)
    eq("C5.13 0x40296BBC ldrb r3,[r2,#0x911]", w32(0x40296BBC), 0xE5D23911)
    eq("C5.14 0x40296BC0 and r3,r3,#2", w32(0x40296BC0), 0xE2033002)
    eq("C5.15 0x40296BCC beq 0x40296BBC",
       xhalf.branch_target(w32(0x40296BCC), 0x40296BCC), 0x40296BBC)
    eq("C5.16 0x40296BD0 mov r3,#0x10000000", w32(0x40296BD0), 0xE3A03201)
    eq("C5.17 0x40296BD4 ldrb r0,[r3,#0x91c]", w32(0x40296BD4), 0xE5D3091C)
    eq("C5.18 0x40296BD8 cmp r0,#0xd", w32(0x40296BD8), 0xE350000D)
    eq("C5.19 0x40296BDC moveq r0,#0xa", w32(0x40296BDC), 0x03A0000A)
    eq("C5.19a 0x401EF9E4 add r0,r0,#0x210", w32(0x401EF9E4), 0xE2800E21)
    eq("C5.19b 0x401EF9F4 add r0,r0,#0x2a8", w32(0x401EF9F4), 0xE2800FAA)
    eq("C5.19c 0x401EF540 line buffer base", w32(0x401EF540), 0xE2835E21)
    eq("C5.20 0x401EFB74 BL 0x40296BE4 (drain)",
       xhalf.branch_target(w32(0x401EFB74), 0x401EFB74), 0x40296BE4)
    eq("C5.21 0x401EF994 BL 0x4002A650",
       xhalf.branch_target(w32(0x401EF998), 0x401EF998), 0x4002A650)
    eq("C5.22 0x401EF9FC console ctx", w32(0x401EF9FC), CONSOLE_CTX)
    eq("C5.23 0x4002A654 ldr r3,[pc,#0x28]", w32(0x4002A654), 0xE59F3028)
    eq("C5.24 0x4002A658 ldr r2,[r3]", w32(0x4002A658), 0xE5932000)
    eq("C5.25 0x4002A668 ldr r3,[r3,#4]", w32(0x4002A668), 0xE5933004)
    eq("C5.26 0x4002A674 blx r3", w32(0x4002A674), 0xE12FFF33)
    eq("C5.27 0x4002A684 hook base", w32(0x4002A684), CONSOLE_GETC_HOOK)
    eq("C5.28 0x4002A688 ldr r3,[pc,#4]", w32(0x4002A688), 0xE59F3004)
    check("C5.29 getc hook setter installs at +4",
          w32(0x4002A68C) == 0xE5830004, hex(w32(0x4002A68C)))
    eq("C5.30 uartInit getc-install literal", w32(0x4000E458), 0x4000E5C8)
    eq("C5.31 uartInit putc-install literal", w32(0x4000E45C), 0x4000E240)
    eq("C5.32 uartInit hook BL", xhalf.branch_target(w32(0x4000E42C), 0x4000E42C), 0x4002A688)
    eq("C5.33 uartInit putc BL", xhalf.branch_target(w32(0x4000E434), 0x4000E434), 0x4002A6D4)
    eq("C5.34 channel-0 test", w32(0x4000E418), 0xE3540000)
    eq("C5.35 channel-0 skip", xhalf.branch_target(w32(0x4000E41C), 0x4000E41C), 0x4000E43C)
    check("C5.36 getc default tail calls queued UART getc",
          xhalf.branch_target(w32(0x4000E5E4), 0x4000E5E4) == 0x4000E55C)
    check("C5.37 queued getc calls 0x4002A3CC",
          xhalf.branch_target(w32(0x4000E57C), 0x4000E57C) == 0x4002A3CC)

    # ------------------------------------------------------------------
    # C6. EUC lane: 0x40645900 executes pSR+4 for service No 0x20 / 0xff.
    # ------------------------------------------------------------------
    eq("C6.1 0x40645904 ldrb r1,[r0,#1]", w32(0x40645904), 0xE5D01001)
    eq("C6.2 0x40645924 cmp r1,#0x20", w32(0x40645924), 0xE3510020)
    eq("C6.3 0x40645928 beq FWD_CMD", xhalf.branch_target(w32(0x40645928), 0x40645928), 0x40645938)
    eq("C6.4 0x4064592C cmp r1,#0xff", w32(0x4064592C), 0xE35100FF)
    eq("C6.5 0x40645938 ldr r0,[pc,#0x48]", w32(0x40645938), 0xE59F0048)
    eq("C6.6 0x40645940 add r0,r4,#4", w32(0x40645940), 0xE2840004)
    eq("C6.7 0x40645970 BL 0x401EFACC",
       xhalf.branch_target(w32(0x40645970), 0x40645970), 0x401EFACC)
    eq("C6.8 0x4064595C add r4,r0,#4", w32(0x4064595C), 0xE2804004)
    eq("C6.9 0x4064596C mov r0,r4", w32(0x4064596C), 0xE1A00004)
    eq("C6.10 FWD_CMD format", cstr(0x40C1476A), b"EUC_SERVNO_FWD_CMD `%s`\n")
    eq("C6.11 FromPcProc log", cstr(0x40C14783), b"FromPcProc_Rca>>> pSR->No=0x%X\n")
    eq("C6.12 share source name", cstr(0x40C145BD), b"Hce/openpv/app_uvc_req_share.c")
    check("C6.13 USBUVC module string present",
          b"A:\\RO_RES\\USBUVC.BIN" in bytes_at(0x40B57F0F, 22))
    eq("C6.14 registration id", w32(0x4061B0C8), 0xE3000501)  # movw r0,#0x501
    eq("C6.15 registration sub", w32(0x4061B0C0), 0xE3A01001)  # mov r1,#1
    eq("C6.16 registration handler literal", w32(0x4061B144), 0x4061B004)
    eq("C6.17 registration BL", xhalf.branch_target(w32(0x4061B0CC), 0x4061B0CC), 0x4038DDB0)
    eq("C6.18 cmd 0x500/0x501 movw", w32(0x4038DECC), 0xE3001501)
    eq("C6.19 case 0x501 beq", xhalf.branch_target(w32(0x4038DED4), 0x4038DED4), 0x4038E1A4)
    eq("C6.20 0x4038E1A4 ldrb r0,[r3]", w32(0x4038E1A4), 0xE5D30000)
    eq("C6.21 0x4038E1A8 ldr r1,[r3,#4]", w32(0x4038E1A8), 0xE5931004)
    eq("C6.22 0x4038E1AC BL 0x401C16B8",
       xhalf.branch_target(w32(0x4038E1AC), 0x4038E1AC), 0x401C16B8)
    eq("C6.23 post-out table base literal", w32(0x401C16C8), 0x40FC84C0)
    eq("C6.24 post-out table store", w32(0x401C16C0), 0xE58013FC)
    eq("C6.25 dispatcher table base", w32(0x401C1710), 0x40FC84C0)
    eq("C6.26 dispatcher post-out load", w32(0x401C16DC), 0x1591C3FC)
    eq("C6.27 dispatch blx", w32(0x401C16FC), 0xE12FFF3C)
    eq("C6.28 post-out call site ip", w32(0x401E2078), 0x401C16CC)
    eq("C6.29 post-out direction", w32(0x401E1EB4), 0xE3A00001)
    check("C6.30 USBUVC registration path",
          xhalf.branch_target(w32(0x405E2E28), 0x405E2E28) == 0x405E67B8)
    check("C6.31 USBUVC -> EUC registration",
          xhalf.branch_target(w32(0x405E67D4), 0x405E67D4) == 0x4061B0BC)

    # ------------------------------------------------------------------
    # C7. The dispatcher table entry 115 is "wifi"; the handler is the
    #     validated 0x4067D380.  "json" is absent from the image.
    # ------------------------------------------------------------------
    eq("C7.1 entry 115 name ptr", w32(0x40E18028), 0x40CE5600)
    eq("C7.2 entry 115 name", cstr(0x40CE5600), b"wifi")
    eq("C7.3 entry 115 help", cstr(0x40CE5605), b"Deb_WiFiTest")
    eq("C7.4 entry 115 handler", w32(0x40E18030), 0x4067D380)
    check("C7.5 'json' absent", sl.read(0, sl.size).lower().find(b"json") < 0)
    check("C7.6 'wifi' present", sl.read(0, sl.size).find(b"wifi") >= 0)

    print(f"\n{PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


def _branch_sites(sl, target: int) -> list[int]:
    """Every aligned B/BL/BLX(imm) word in the slice whose target is target."""
    out: list[int] = []
    blob = sl.read(0, sl.size)
    for off in range(0, sl.size - 3, 4):
        word = int.from_bytes(blob[off:off + 4], "little")
        if xhalf._is_branch(word) and xhalf.branch_target(word, VA_BASE + off) == target:
            out.append(VA_BASE + off)
    return out


if __name__ == "__main__":
    sys.exit(main())
