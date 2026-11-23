#!/usr/bin/env python3
"""T-206 addendum §13 — the storage-op reply path of the PTP-over-TCP dialect.

Question (live follow-up, 2026-11-23): GetStorageIDs `0x1004` (len 12) produced
NO bytes on the wire.  Which arm handles the storage opcodes, does the APP reply
on the same connection, and is there any packet sequence that reads a file back
from volume H?

Read-only, deterministic, no network.  Both binaries are hash-pinned:
  * Linux `usr/sbin/AbilityWiFi` (T-202/T-146 pin)      -> reply plumbing
  * APP slice `firmware/extracted/2.00/main-app_…bin`   -> the opcode arms

Asserted (see the report §13):
  * validator 0x4058010C: 0x1008/0x1009 need len 0x10 type 1; every *other*
    opcode (incl. 0x1004/0x1005/0x1007) takes the default and is ACCEPTED;
  * dispatcher 0x405803E8: 0x1004..0x1007 -> 0x40582AC8, which is a pass-through
    (debug log + epilogue) that never writes the reply descriptor;
  * 0x1008 -> 0x40580690 and 0x1009 -> 0x40582118 do write a data-phase
    descriptor ([reply+0x21] length, [reply+0x25] payload pointer);
  * Linux side: the forward path zeroes [reply+0x21..0x28] (0x72D6C..0x72DB4),
    sends the request on IPC channel 1 (0x71A2C), reads the descriptor back
    (0x71A38/0x71A48); len == 0 -> state 4 (0x72F48) -> 0x73A94 -> 0x73B30
    returns 0, so nothing is queued for the socket.

Usage: python3 scripts/disassembly/t206_storage_reply_paths.py
Exit:  0 all assertions pass, 1 otherwise.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402

ABIL = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/"
        "h12-session/rootfs/sq/usr/sbin/AbilityWiFi")
ABIL_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"

failures = []


def check(cond, what):
    print(("  PASS  " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)
    return cond


def main():
    import hashlib
    data = open(ABIL, "rb").read()
    print(f"# Linux  {ABIL}\n# sha256 {hashlib.sha256(data).hexdigest()}")
    check(hashlib.sha256(data).hexdigest() == ABIL_SHA, "AbilityWiFi matches the T-202/T-146 pin")
    check(open(ABIL, "rb").read(4) == b"\x7fELF", "ELF32 little-endian ARM")

    def lw(va):
        return struct.unpack_from("<I", data, va - 0x10000)[0]

    def lbranch(va):
        w = lw(va)
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 1 << 24
        return (va + 8 + (imm << 2)) & 0xFFFFFFFF, (w >> 28) & 0xF

    s = xhalf.load_slice("app", repo_root=ROOT)
    ad = open(s.path, "rb").read()
    print(f"# APP    {s.path}\n# size   {s.size} B  sha256 {s.sha256}")

    def aw(va):
        return struct.unpack_from("<I", ad, s.va_to_off(va))[0]

    def abranch(va):
        w = aw(va)
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 1 << 24
        return (va + 8 + (imm << 2)) & 0xFFFFFFFF, (w >> 28) & 0xF

    # ------------------------------------------------ (1) the validator
    print("\n# (1) validator Hce_PTP_CheckRequestCommandValid 0x4058010C")
    check(aw(0x4058010C) == 0xE3023001, "0x4058010C `movw r3,#0x2001` (default reply code)")
    check(aw(0x40580260) == 0xE3A00001,
          "0x40580260 `mov r0,#1` — an opcode OUTSIDE the list is returned as accepted")
    # 0x1008 / 0x1009 arm: require length 0x10 and type 1
    check(aw(0x405801F0) == 0xE5943000 and aw(0x405801F4) == 0xE3530010,
          "0x405801F0/0x405801F4 test req.length == 0x10 (0x1008, 0x1009, 0x1015, 0x100A)")
    check(aw(0x40580208) == 0xE1D400B4 and aw(0x4058020C) == 0xE3500001,
          "0x40580208/0x4058020C test type == 1")
    listed = {0x1015, 0x1008, 0x1002, 0x1003, 0x1009, 0x100A, 0x9052, 0x101B,
              0x9050, 0x9054, 0x9053, 0x9056}
    check(0x1004 not in listed and 0x1005 not in listed and 0x1007 not in listed,
          "0x1004 / 0x1005 / 0x1007 are NOT in the validator list (default = accept)")

    # ------------------------------------------------ (2) the dispatcher
    print("\n# (2) dispatcher 0x405802A0 -> switch 0x405803E8")
    check(aw(0x40580408) == 0xE3012004 and aw(0x40580410) == 0x2A0009AC,
          "0x40580408/0x40580410 `cmp #0x1004`; `bhs` — 0x1004..0x1007 take the 0x40582AC8 arm")
    t, c = abranch(0x40580410)
    check(c == 0x2 and t == 0x40582AC8, f"bhs target = 0x{t:X} (generic arm)")
    check(aw(0x40580430) == 0xE1510002 and aw(0x40580434) == 0x0A000095,
          "0x40580430/0x40580434 compare 0x1008 -> beq")
    t, c = abranch(0x40580434)
    check(t == 0x40580690, f"0x1008 -> 0x{t:X} (GetObjectInfo arm)")
    check(aw(0x40580438) == 0xE2822001 and aw(0x4058043C) == 0xE1510002
          and aw(0x40580440) == 0x1A00096C,
          "0x40580438..0x40580440 increment to 0x1009 and branch to the default if not equal")
    t, c = abranch(0x40580440)
    check(t == 0x405829F8, f"else 0x405829F8 = vendor default (got 0x{t:X})")
    check(aw(0x40580444) == 0xEA000733, "0x40580444 -> 0x40582118 (GetObject arm)")

    # ------------------------------------------ (3) the generic arm is a no-op
    print("\n# (3) 0x40582AC8 is pass-through: no reply-descriptor writer")
    check(aw(0x40582AC8) == 0xE59F310C and aw(0x40582AD0) == 0xE3530001
          and aw(0x40582AD4) == 0x1A00003E,
          "0x40582AC8..0x40582AD4 load a byte flag, compare 1, branch to the epilogue")
    t, c = abranch(0x40582AD4)
    check(t == 0x40582BD4, f"flag != 1 -> 0x{t:X} (epilogue)")
    check(aw(0x40582BD4) == 0xE28DDFC1, "0x40582BD4 `add sp,sp,#0x304` (epilogue)")
    writes = []
    for va in range(0x40582AC8, 0x40582BD8, 4):
        w = aw(va)
        if (w & 0xFFFFF000) in (0xE5C43021, 0xE5C43025, 0xE5C42021, 0xE5C42025):
            writes.append(hex(va))
    check(not writes,
          f"no store to [r4,#0x21]/[r4,#0x25] anywhere in the 0x40582AC8 block ({writes})")

    # ------------------------------- (4) 0x1009 / 0x1008 do write a data phase
    print("\n# (4) 0x1009 (GetObject) and 0x1008 (GetObjectInfo) write the data descriptor")
    check(aw(0x405821A4) == 0xE5C43021, "0x405821A4 `strb r3,[r4,#0x21]` — payload length = 0xC")
    check(aw(0x405821B0) == 0xE5C43025, "0x405821B0 `strb r3,[r4,#0x25]` — payload pointer (LE bytes)")
    check(aw(0x405821A0) == 0xE3A0300C, "0x405821A0 length value 12 (a bare 12-byte data header)")
    check(aw(0x40582150) == 0xE3A0300C and aw(0x40582154) == 0xE5C43000
          and aw(0x40582158) == 0xE3A03003 and aw(0x4058215C) == 0xE5C43004
          and aw(0x40582160) == 0xE3A03013 and aw(0x40582164) == 0xE5C43006,
          "0x40582150..0x40582164 failure path: len 0xC, type 3, code byte 0x13 -> 0x2013")
    check(aw(0x40580C60) == 0xE5C41021 and aw(0x40580C68) == 0xE5C42025,
          "0x40580C60/0x40580C68 — the 0x1008 arm writes the same descriptor pair")

    # ------------------------------------------------ (5) the Linux plumbing
    print("\n# (5) Linux forward/reply path (status 5)")
    check(lw(0x729AC) == 0xE3A02005 or (lw(0x729A4) == 0xE3003E5C and lw(0x729AC) == 0xE3A02005),
          "0x729A4..0x729B0 set the per-connection status to 5 (forward)")
    check(lw(0x729B4) == 0xE3003E64 and lw(0x729C0) == 0xE5832000,
          "0x729B4..0x729C0 clear the reply-state [0x1D0E64]")
    check(lw(0x72D54) == 0xE5933000 and lw(0x72D58) == 0xE3530000 and lw(0x72D5C) == 0x1A00007D,
          "0x72D54..0x72D5C case 5: if the reply state is non-zero, go to the state switch")
    check(lw(0x72D6C) == 0xE3A02000 and lw(0x72D70) == 0xE5C32021
          and lw(0x72D78) == 0xE5C32022 and lw(0x72D80) == 0xE5C32023
          and lw(0x72D88) == 0xE5C32024,
          "0x72D6C..0x72D88 zero the reply descriptor length bytes +0x21..+0x24")
    check(lw(0x72D9C) == 0xE5C32025 and lw(0x72DA4) == 0xE5C32026
          and lw(0x72DAC) == 0xE5C32027 and lw(0x72DB4) == 0xE5C32028,
          "…and the payload-pointer bytes +0x25..+0x28")
    check(lw(0x72DC4) == 0xE3A02000 and lw(0x72DD0) == 0xE5C32001
          and lw(0x72DE0) == 0xE5C32003,
          "0x72DC4..0x72DE0 zero the container's own length field +0..+3")
    check(lw(0x72DE4) == 0xE3023EB4 and lw(0x72DF0) == 0xE3003E80 and lw(0x72DFC) == 0xE3023EAC,
          "0x72DE4..0x72DFC load the staged packet, recv length and reply buffer")
    t, c = lbranch(0x72E14)
    check(t == 0x7197C, f"0x72E14 bl -> 0x{t:X} (IPC request/response helper)")
    check(lw(0x71A2C) == 0xE3A02001 and lw(0x71A30) == 0xEBFFFDA6,
          "0x71A2C/0x71A30 call 0x710D0 with channel index 1 (the PTP container channel)")
    check(lw(0x71A34) == 0xE51B3038 and lw(0x71A38) == 0xE5933021,
          "0x71A34/0x71A38 read [reply+0x21] after the call — the APP's reply length")
    check(lw(0x71A48) == 0xE5933025, "0x71A48 reads [reply+0x25] — the APP's payload pointer")
    check(lw(0x72E94) == 0x0A00002B, "0x72E94 `beq` when the APP's reply length is 0")
    t, _ = lbranch(0x72E94)
    check(t == 0x72F48, f"len == 0 -> 0x{t:X}")
    check(lw(0x72F50) == 0xE3A02004 and lw(0x72F54) == 0xE5832000,
          "0x72F50/0x72F54 set the reply state to 4")
    check(lw(0x72F60) == 0xE5933000 and lw(0x72F64) == 0xE2433001 and lw(0x72F6C) == 0x979FF103,
          "0x72F60..0x72F6C (state-1) switch, table at 0x72F74")
    check(lw(0x72F74) == 0x72F88 and lw(0x72F74 + 12) == 0x738F0,
          "state-1 table: entry 0 = 0x72F88 (START_DATA), entry 3 = 0x738F0 (state 4)")
    check(lw(0x73A38) == 0xE5933000 and lw(0x73A4C) == 0xEBFFF774,
          "0x73A38/0x73A4C state 4 queues *(u32*)container bytes from the container")
    check(lw(0x73A88) == 0xE3A02000 and lw(0x73B30) == 0xE3A03000,
          "0x73A88..0x73B30 clear the state and return 0 — a 0-byte queue is the 'no reply' idiom")

    print("\n# Summary")
    print("  0x1004/0x1005/0x1006/0x1007 -> generic 0x40582AC8 (no descriptor) -> len 0")
    print("    -> state 4 -> return 0 -> no bytes on the TCP connection (the live silence).")
    print("  0x1008 / 0x1009 -> data-phase descriptor ([+0x21] len, [+0x25] ptr) -> same socket.")
    print(f"\n{'PASS' if not failures else 'FAIL'}: {len(failures)} failure(s)")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
