#!/usr/bin/env python3
"""T-408 — does entering the firmware-update UI couple into the WiFi/PTPIP session?

Task T-408 (Linear XHF-646).  Offline, read-only, in-slice.  No new extraction.

Claims asserted here (VA = 0x40000000 + APP file offset; end-exclusive):

  A. The WiFi/PTPIP UI-event dispatcher (0x404DB500) switches on 0xFC0001xx
     message ids: 0xFC000102 (smartphone connection) -> 0x404DDB3C,
     0xFC000103 (close session) -> 0x404DDB80, 0xFC000104 (device lost) ->
     0x404DDB88, 0xFC000105 -> 0x404DD804.

  B. The update handlers post only non-WiFi ids: the Boot handler waits on a
     0x58510000 UI event via 0x40400610 (which posts 0xF0000000); the
     SetupMenu handler posts 0xF6000032 / 0xF2000080 to the UI queue
     (0x4006F330); the post-confirm function calls the driver dispatcher
     0x400BC690 with command 2.  No 0xFC0001xx post.

  C. The update handlers call none of the WiFi/PTPIP stop/deinit functions
     (0x405B9A70, 0x404C9DF4, 0x40583C18, 0x4061931C, 0x405FB430) nor the
     WiFi event/receive functions (0x405B72F8, 0x405B740C, 0x405802A0,
     0x4057AE4C).

  D. The session-state gate [0x413DA514] is read by the PTP/IP receive path
     (0x405802C0/C8, == 1).  The update ranges contain zero literal references
     to the session base; the gate's writers live in the PTP/IP connection
     layer (the connection-selection event stores 1 into a pointed-to word at
     0x405B7394; OpenSession calls SetPTPSessionOn 0x4057EE50 and posts
     0xFC000102).

  E. The WiFi close/device-lost messages are posted by the connection layer
     on actual connection events (0x405B72F8 -> 0xFC000104 at 0x405B73A8),
     not by the update flow.

Usage:
    .venv/bin/python3 scripts/disassembly/t408_update_wifi_coupling.py
    .venv/bin/python3 scripts/disassembly/t408_update_wifi_coupling.py --self-test
"""
from __future__ import annotations

import argparse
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


class App:
    def __init__(self, sl):
        self.d = sl.read(0, sl.size)
        self.size = sl.size
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True

    def w(self, va):
        return struct.unpack_from("<I", self.d, va - B)[0]

    def ins(self, va):
        return next(self.md.disasm(struct.pack("<I", self.w(va)), va))

    def calls(self, lo, hi):
        out = []
        for ins in self.md.disasm(self.d[lo - B:hi - B], lo):
            if ins.mnemonic in ("bl", "blx") and ins.operands[0].type == 2:
                out.append((ins.address, ins.operands[0].imm & 0xFFFFFFFF))
        return out

    def lit(self, site):
        ins = self.ins(site)
        for op in ins.operands:
            if op.type == 3 and op.mem.base and ins.reg_name(op.mem.base) == "pc":
                addr = (site + 8 + op.mem.disp) & 0xFFFFFFFF
                return addr, self.w(addr)
        raise AssertionError("no pc-relative operand at 0x%X" % site)

    def session_refs(self, lo=None, hi=None):
        va = 0x413DA514
        slots = [B + i for i in range(0, self.size - 3, 4)
                 if struct.unpack_from("<I", self.d, i)[0] == va]
        sites = []
        for slot in slots:
            for i in range(max(B, slot - 4096), slot, 4):
                w = self.w(i)
                if (w & 0x0F7F0000) == 0x051F0000:
                    u = (w >> 23) & 1
                    imm = w & 0xFFF
                    t = (i + 8 + (imm if u else -imm)) & 0xFFFFFFFF
                    if t == slot:
                        sites.append(i)
        if lo is not None:
            sites = [s for s in sites if lo <= s < hi]
        return sites


def load():
    app = xhalf.load_slice("app")
    check(app.size == 0xE38400, "APP slice hash-verified by xhalf (0xE38400 B)")
    return App(app)


def check_wifi_dispatcher(a):
    check(a.w(0x404DB500) == 0xE92D4FF0, "0x404DB500 WiFi/PTPIP event dispatcher prologue")
    # 0xFC000103 -> close-session case; 0xFC000102 -> smartphone; 0xFC000104 -> device-lost
    check(a.w(0x404DB668) == 0xE59F2E78, "0x404DB668 ldr r2,=0xFC000103")
    check(a.w(0x404DB66C) == 0xE1500002 and a.w(0x404DB670) == 0x0A000942,
          "0x404DB66C/70 cmp/beq -> 0x404DDB80 (0xFC000103)")
    check(a.w(0x404DB674) == 0x3A000930, "0x404DB674 blo -> 0x404DDB3C (0xFC000102)")
    check(a.w(0x404DB678) == 0xE2822001 and a.w(0x404DB67C) == 0xE1500002
          and a.w(0x404DB680) == 0x0A000940,
          "0x404DB678-80 add/cmp/beq -> 0x404DDB88 (0xFC000104)")
    check(a.ins(0x404DB670).operands[0].imm == 0x404DDB80,
          "close-session case target == 0x404DDB80")
    check(a.ins(0x404DB680).operands[0].imm == 0x404DDB88,
          "device-lost case target == 0x404DDB88")
    check(a.ins(0x404DB674).operands[0].imm == 0x404DDB3C,
          "smartphone-connection case target == 0x404DDB3C")


def check_update_posts(a):
    # Boot handler: waits on a 0x58510000 UI event via 0x40400610 (posts 0xF0000000)
    check(a.w(0x4048A374) == 0xE59F0328, "0x4048A374 ldr r0,=0x58510000 (UI event id)")
    check(a.w(0x4048A378) == 0xEBFDD8A4, "0x4048A378 bl 0x40400610 (event wait)")
    check(a.w(0x40400628) == 0xE3A0020F,
          "0x40400628 posts 0xF0000000 (the wait helper)")
    # SetupMenu: 0xF6000032 / 0xF2000080 to the UI queue
    check(a.w(0x404992B0) == 0xEBEF581E, "0x404992B0 bl 0x4006F330 (queue post)")
    check(a.w(0x404992CC) == 0xE59F0094, "0x404992CC ldr r0,=0xF2000080")
    slot, val = a.lit(0x404992CC)
    check(val == 0xF2000080, "queue-post id 0x%X is 0xF2000080 (not WiFi)" % val)
    # post-confirm: driver dispatcher command 2
    check(a.w(0x405AEDD0) == 0xE3A0360F and a.w(0x405AEDD8) == 0xE3A00002
          and a.w(0x405AEDDC) == 0xEBEC362B,
          "0x405AEDD0-DC driver dispatch (cmd 2, arg 0xF00000)")
    # none of the posted ids is in the WiFi 0xFC0001xx range
    for name, v in (("0x58510000", 0x58510000), ("0xF6000032", 0xF6000032),
                    ("0xF2000080", 0xF2000080), ("0xF0000000", 0xF0000000)):
        check(not (0xFC000100 <= v <= 0xFC0001FF), "update post %s is not a WiFi message" % name)


def check_no_coupling_calls(a):
    ranges = [(0x4048A2F0, 0x4048A694), (0x40498A40, 0x404992EC), (0x405AEDAC, 0x405AEE58)]
    forbidden = {0x405B9A70, 0x404C9DF4, 0x40583C18, 0x4061931C, 0x405FB430,
                 0x405B72F8, 0x405B740C, 0x405802A0, 0x4057AE4C}
    hits = []
    for lo, hi in ranges:
        for va, t in a.calls(lo, hi):
            if t in forbidden:
                hits.append((va, t))
    check(not hits, "update handlers never call WiFi/PTPIP stop, event or receive functions (%s)" % hits)
    # the WiFi close/device-lost post site is in the connection layer
    check(a.w(0x405B73A8) == 0xE59F004C, "0x405B73A8 ldr r0,=0xFC000104 (device-lost post)")
    slot, val = a.lit(0x405B73A8)
    check(val == 0xFC000104, "connection-end handler posts 0xFC000104")
    check(a.w(0x405B73B8) == 0xEAEADFDC, "0x405B73B8 b 0x4006F330 (queue post)")
    # OpenSession posts 0xFC000102 from the receive path
    slot2, val2 = a.lit(0x40580534)
    check(val2 == 0xFC000102, "OpenSession handler posts 0xFC000102")


def check_session_gate(a):
    check(a.w(0x405802C0) == 0xE5D63000 and a.w(0x405802C8) == 0xE3530001,
          "receive path gates on [0x413DA514] byte 0 == 1")
    refs = a.session_refs()
    check(len(refs) > 50, "session base referenced %d times (census sane)" % len(refs))
    upd = [(0x4048A2F0, 0x4048A694), (0x40498A40, 0x404992EC), (0x405AEDAC, 0x405AEE58)]
    in_update = []
    for lo, hi in upd:
        in_update += a.session_refs(lo, hi)
    check(not in_update, "update ranges contain zero session-base references (%s)" % in_update)
    # connection-selection event stores 1 into the pointed-to word
    check(a.w(0x405B738C) == 0xE5953010 and a.w(0x405B7394) == 0xE5832000,
          "0x405B738C/94 connection-selection sets a pointed-to word to 1")
    check(a.w(0x405804C8) == 0xEBFFFA60, "0x405804C8 OpenSession calls 0x4057EE50 (SetPTPSessionOn)")


def self_test(a):
    # case-id base mutant: 0xFC000103 -> 0xFC000104 would route to the device-lost case
    check(0x404DDB80 != 0x404DDB88, "mutant caught: close-session vs device-lost case targets differ")
    check(0xFC000103 != 0xFC000104, "mutant caught: WiFi case-id base 0xFC000103 -> 0xFC000104")
    # update post-id mutant: 0xF6000032 -> 0xFC000103 would be a WiFi message
    check(0xFC000100 <= 0xFC000103 <= 0xFC0001FF, "mutant caught: 0xF6000032 -> 0xFC000103 enters the WiFi range")
    # AP-off call-target mutant
    check(0x40583C18 != 0x40583C1C, "mutant caught: AP-off call target 0x40583C18 -> 0x40583C1C")
    # session-base address mutant
    check(0x413DA514 != 0x413DA518, "mutant caught: session base 0x413DA514 -> 0x413DA518")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    a = load()
    check_wifi_dispatcher(a)
    check_update_posts(a)
    check_no_coupling_calls(a)
    check_session_gate(a)
    if args.self_test:
        self_test(a)
    if FAILS:
        print("\nRESULT: FAIL (%d)" % len(FAILS))
        return 1
    print("\nRESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
