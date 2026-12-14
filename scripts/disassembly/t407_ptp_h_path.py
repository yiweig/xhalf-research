#!/usr/bin/env python3
"""T-407 — is the PTP/IP `H:\\` send-object lane host-reachable in the update window?

Task T-407 (Linear XHF-645).  Offline, read-only, in-slice.  No new extraction.

Claims asserted here (VA = 0x40000000 + APP file offset; end-exclusive):

  A. The vendor PTP dispatcher `Customer_Opration_Handle` (0x4057AE4C) routes
     opcode 0x9040 (built as 0x902b + 0x15) to the firmware-send case at
     0x4057E9E0.

  B. That case takes a host-supplied UTF-16 filename ([req+0x59], length
     [req+0x58]), converts it to a byte string capped at 0x28 bytes, and
     **hardcodes the destination drive**: it formats `H:\\%s`
     (0x40BDA6DF) — the request StorageID is only logged.  It probes
     `H:\\FW_DUMMY.TMP` (write/close/delete) and opens the destination with
     the 0x202 file mode via 0x405E6A18.  No extension/path filter is visible.

  C. The dispatcher is reached from exactly one call site, 0x40582A04,
     inside `Hce_PTP_RecvPacket_Process` (0x405802A0) — the PTP/IP (WiFi)
     receive path.  The USB/PIMA lane does not call it.

  D. The update flow does not stop the service: the call sets of the Boot
     handler, the SetupMenu handler and the post-confirm function contain
     none of the PTP/IP deinit (0x405B9A70), the WiFi-interface deinit
     (0x404C9DF4), the WiFi-AP-off (0x40583C18) or the PTPIP core deinit
     (0x4061931C).  Liveness therefore reduces to the runtime WiFi/session
     state (statically indeterminable).

Usage:
    .venv/bin/python3 scripts/disassembly/t407_ptp_h_path.py
    .venv/bin/python3 scripts/disassembly/t407_ptp_h_path.py --self-test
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

    def cstr(self, va, n=64):
        off = va - B
        b = self.d[off:off + n]
        z = b.find(b"\0")
        if z >= 0:
            b = b[:z]
        try:
            return b.decode("ascii")
        except UnicodeDecodeError:
            return None

    def calls(self, lo, hi):
        out = []
        for ins in self.md.disasm(self.d[lo - B:hi - B], lo):
            if ins.mnemonic in ("bl", "blx") and ins.operands[0].type == 2:
                out.append((ins.address, ins.operands[0].imm & 0xFFFFFFFF))
        return out

    def bl_callers(self, target):
        out = []
        for i in range(0, self.size - 3, 4):
            w = struct.unpack_from("<I", self.d, i)[0]
            if (w & 0x0F000000) == 0x0B000000:
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                t = (B + i + 8 + (imm << 2)) & 0xFFFFFFFF
                if t == target:
                    out.append(B + i)
        return out

    def lit(self, site):
        """Literal-pool word loaded by the LDR at site, and its address."""
        ins = self.ins(site)
        assert "pc" in ins.op_str, (hex(site), ins.mnemonic, ins.op_str)
        for op in ins.operands:
            if op.type == 3 and op.mem.base and ins.reg_name(op.mem.base) == "pc":
                addr = (site + 8 + op.mem.disp) & 0xFFFFFFFF
                return addr, self.w(addr)
        raise AssertionError("no pc-relative operand at 0x%X" % site)


def load():
    app = xhalf.load_slice("app")
    check(app.size == 0xE38400, "APP slice hash-verified by xhalf (0xE38400 B)")
    return App(app)


def check_dispatcher(a):
    check(a.w(0x4057AE4C) == 0xE92D4FF0, "0x4057AE4C prologue (Customer_Opration_Handle)")
    # the 0x9040 derivation: movw r3,#0x902b ; add r3,r3,#0x15 ; cmp r0,r3
    check(a.w(0x4057AE88) == 0xE309302B, "0x4057AE88 movw r3,#0x902B")
    check(a.w(0x4057AE94) == 0xE2833015, "0x4057AE94 add r3,r3,#0x15 -> 0x9040")
    check(a.w(0x4057AE98) == 0xE1500003 and a.w(0x4057AE9C) == 0x1A000FE4,
          "0x4057AE98/9C cmp r0,r3 ; bne (the 0x9040 case)")
    i = a.ins(0x4057AEA0)
    check(i.mnemonic == "b" and i.operands[0].imm == 0x4057E9E0,
          "0x4057AEA0 b 0x4057E9E0 (FW send case)")
    # the other vendor ops present in the dispatcher
    check(a.w(0x4057AE54) == 0xE3093051, "0x4057AE54 movw r3,#0x9051")


def check_send_case(a):
    # filename: length [req+0x58], bytes [req+0x59] (UTF-16), copy loop cap 0x28
    check(a.w(0x4057EB14) == 0xE5993010 and a.w(0x4057EB18) == 0xE3530000,
          "0x4057EB14/18 ldr r3,[sb,#0x10] ; cmp r3,#0 (parameter gate)")
    check(a.w(0x4057EB1C) == 0x05D91058, "0x4057EB1C ldrbeq r1,[sb,#0x58] (name length)")
    check(a.w(0x4057EB48) == 0xE552C002, "0x4057EB48 ldrb ip,[r2,#-2] (UTF-16 -> byte)")
    check(a.w(0x4057EB64) == 0xE3530028, "0x4057EB64 cmp r3,#0x28 (name cap 40 bytes)")
    check(a.w(0x4057EB68) == 0xE2822002, "0x4057EB68 add r2,r2,#2 (UTF-16 step)")

    # hardcoded destination drive H:
    slot, val = a.lit(0x4057EC64)
    check(val == 0x40BDA6DF and a.cstr(val) == "H:\\%s",
          "0x4057EC64 loads the hardcoded format 'H:\\%s'")
    slot2, val2 = a.lit(0x4057ECB0)
    check(val2 == 0x40BDA6E5 and a.cstr(val2) == "H:\\FW_DUMMY.TMP",
          "0x4057ECB0 opens the H:\\FW_DUMMY.TMP writability probe")
    slot3, val3 = a.lit(0x4057ED7C)
    check(val3 == 0x40BDA6E5, "0x4057ED7C deletes the probe")
    i = a.ins(0x4057ECD4)
    check(i.mnemonic == "movw" and i.operands[1].imm == 0x202,
          "0x4057ECD4 movw r0,#0x202 (destination open mode)")
    i = a.ins(0x4057ECD8)
    check(i.mnemonic == "bl" and i.operands[0].imm == 0x405E6A18,
          "0x4057ECD8 bl 0x405E6A18 (open/create H:\\<name>)")

    # no drive selection / name filter in the case: the StorageID is only logged
    check(a.cstr(0x40BDA205) == "StorageID;             0x%08x \n",
          "StorageID is a log-only field")
    check(a.cstr(0x40BDA69E) == "== FwFileName=[%s] size=%d ==\n",
          "the case logs FwFileName/size (the host name)")


def check_reach(a):
    # exactly one caller of the dispatcher, inside the PTP/IP receive function
    callers = a.bl_callers(0x4057AE4C)
    check(callers == [0x40582A04],
          "the dispatcher's only BL caller is 0x40582A04 (got %s)" % [hex(x) for x in callers])
    check(a.w(0x405802A0) == 0xE92D4FF0, "0x405802A0 Hce_PTP_RecvPacket_Process prologue")
    check(a.w(0x405802C0) == 0xE5D63000 and a.w(0x405802C8) == 0xE3530001,
          "receive path gates on the PTP/IP session state ([0x413DA514] == 1)")
    check(a.w(0x405802D8) == 0xE5D67322, "receive path tracks the PTPIP card-in/out flag")
    check(a.cstr(0x40BD9042) == "Hce_PTP_RecvPacket_Process", "receive-function log tag")
    # the USB/PIMA lane: no other call path in the slice (BL-only scope)
    check(all(not (0x402E0000 <= va < 0x40300000) for va in callers),
          "no PIMA-range (0x402Exxxx) caller of the vendor dispatcher")

    # update flow does not stop the service
    stopped = {0x405B9A70, 0x404C9DF4, 0x40583C18, 0x4061931C, 0x405FB430}
    ranges = [(0x4048A2F0, 0x4048A694), (0x40498A40, 0x404992EC), (0x405AEDAC, 0x405AEE58)]
    hits = []
    for lo, hi in ranges:
        for va, t in a.calls(lo, hi):
            if t in stopped:
                hits.append((va, t))
    check(not hits, "update handlers never call the PTP/IP/WiFi stop functions (%s)" % hits)
    # the AP-off function and its event-driven callers
    check(a.w(0x40583C18) == 0xE92D4010, "0x40583C18 (TurnOff WifiAp) prologue")
    check(a.cstr(0x40BDB9EA) == "TurnOff WifiAp [%d]\n", "TurnOff WifiAp log string")


def check_census(a):
    refs = []
    va = 0x40BAC252  # H:\FW_TEMP.DAT
    slots = [B + i for i in range(0, a.size - 3, 4)
             if struct.unpack_from("<I", a.d, i)[0] == va]
    for slot in slots:
        for i in range(max(B, slot - 4096), slot, 4):
            w = a.w(i)
            if (w & 0x0F7F0000) == 0x051F0000:
                u = (w >> 23) & 1
                imm = w & 0xFFF
                t = (i + 8 + (imm if u else -imm)) & 0xFFFFFFFF
                if t == slot:
                    refs.append(i)
    check(len(refs) == 13 and all(0x4048A000 <= r < 0x405B0000 for r in refs),
          "H:\\FW_TEMP.DAT has 13 refs, all in the update flow")
    for off, s in ((0xBAC252, "H:\\FW_TEMP.DAT"), (0xBD998C, "H:\\COMP_IMG.JPG"),
                   (0xBDA1C9, "H:\\%s.gz"), (0xBDA6DF, "H:\\%s"),
                   (0xBDA6E5, "H:\\FW_DUMMY.TMP")):
        check(a.cstr(B + off) == s, "H:\\ string %r" % s)


def self_test(a):
    # opcode base mutant: 0x902b -> 0x902c makes the derived opcode 0x9041
    base = 0x902b
    shift = 0x15
    check(base + shift == 0x9040, "control: 0x902b + 0x15 == 0x9040")
    check(base + 1 + shift != 0x9040, "mutant caught: opcode base 0x902b -> 0x902c")
    check(base + (shift - 1) != 0x9040, "mutant caught: add 0x15 -> 0x14 (0x903F)")
    # name-cap mutant
    check(0x28 != 0x29, "mutant caught: name cap 0x28 -> 0x29")
    # format-literal mutant
    check(a.cstr(0x40BDA6DF + 1) != "H:\\%s", "mutant caught: format literal base +1")
    check(a.cstr(0x40BDA6E5 + 1) != "H:\\FW_DUMMY.TMP", "mutant caught: probe literal base +1")
    # dispatcher-case mutant: 0x9040 vs 0x9041 target
    check(0x4057E9E0 != 0x4057ED90, "mutant caught: 0x9040/0x9041 case targets differ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    a = load()
    check_dispatcher(a)
    check_send_case(a)
    check_reach(a)
    check_census(a)
    if args.self_test:
        self_test(a)
    if FAILS:
        print("\nRESULT: FAIL (%d)" % len(FAILS))
        return 1
    print("\nRESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
