#!/usr/bin/env python3
"""T-383 — mechanical evidence check for the numeric key->arm table.

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails
closed on size/SHA-256) and asserts every instruction/data word cited in
``research/disassembly/T-383-key-to-arm-table.md``.

The central correction this script pins:

* ``FUN_401F1210(source)`` stores the mapped **key** at ``[*(0x40D65430)+6]``
  (the handler tail ``strb r2,[r3,#6]`` @0x401F1398, pool 0x401F13AC =
  0x40D65430), and returns ``r0 = 0`` (valid) / ``1`` (source > 0x12).
* The thread then stores that **return value** at ``[*(0x40D65428)+0x6C]``
  (``strb r0,[sl,#0x6C]`` @0x401F1580).  ``0x40D65428`` -> 0x40E65D0C and
  ``0x40D65430`` -> 0x40E65950 in the image, so ``P+0x6C = 0x40E65D78`` and
  ``Q+6 = 0x40E65956`` are different bytes.  The T-380 plan reads the status
  flag, not the key.

Nothing is written; nothing is executed.  ``--check`` prints PASS only when
every assertion holds; any mismatch exits 1.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t383_key_to_arm.py --check
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ANALYSIS_DIR = os.path.join(ROOT, "scripts", "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

# ---------------------------------------------------------------------------
# Words
# ---------------------------------------------------------------------------

# Dispatch head (FUN_401F1210) and the 19-entry code-pointer jump table.
DISPATCH = [
    (0x401F1210, 0xE3500012, "cmp r0,#0x12"),
    (0x401F1214, 0x979FF100, "ldrls pc,[pc,r0,lsl #2]"),
    (0x401F1218, 0xEA000061, "b 0x401F13A4 (source > 0x12)"),
]

# source index -> handler entry VA (the table at 0x401F121C).
HANDLERS = [
    0x401F1268, 0x401F1278, 0x401F1288, 0x401F1298, 0x401F12A8,
    0x401F12B8, 0x401F12C8, 0x401F12D8, 0x401F12E8, 0x401F12F8,
    0x401F1308, 0x401F131C, 0x401F132C, 0x401F133C, 0x401F134C,
    0x401F135C, 0x401F136C, 0x401F137C, 0x401F138C,
]

# source index -> (address of the immediate that becomes the stored key,
#                  expected word, key value, note)
#
# Every handler except source 0xA does ``mov r2,#key`` and branches to the
# common tail.  Source 0xA does ``mov r0,#0; strb r0,[r3,#6]; bx lr``.
HANDLER_KEYS = [
    (0x401F126C, 0xE3A02009, 0x09, "source 0 -> key 9"),
    (0x401F127C, 0xE3A0200A, 0x0A, "source 1 -> key 0xA"),
    (0x401F128C, 0xE3A0200B, 0x0B, "source 2 -> key 0xB"),
    (0x401F129C, 0xE3A0200C, 0x0C, "source 3 -> key 0xC"),
    (0x401F12AC, 0xE3A0200D, 0x0D, "source 4 -> key 0xD"),
    (0x401F12BC, 0xE3A0200E, 0x0E, "source 5 -> key 0xE"),
    (0x401F12CC, 0xE3A0200F, 0x0F, "source 6 -> key 0xF"),
    (0x401F12DC, 0xE3A02010, 0x10, "source 7 -> key 0x10"),
    (0x401F12EC, 0xE3A02011, 0x11, "source 8 -> key 0x11"),
    (0x401F12FC, 0xE3A02012, 0x12, "source 9 -> key 0x12"),
    (0x401F130C, 0xE3A00000, 0x00, "source 0xA -> key 0 (store via r0)"),
    (0x401F1320, 0xE3A02001, 0x01, "source 0xB -> key 1"),
    (0x401F1330, 0xE3A02002, 0x02, "source 0xC -> key 2"),
    (0x401F1340, 0xE3A02003, 0x03, "source 0xD -> key 3"),
    (0x401F1350, 0xE3A02004, 0x04, "source 0xE -> key 4"),
    (0x401F1360, 0xE3A02005, 0x05, "source 0xF -> key 5"),
    (0x401F1370, 0xE3A02006, 0x06, "source 0x10 -> key 6"),
    (0x401F1380, 0xE3A02007, 0x07, "source 0x11 -> key 7"),
    (0x401F1390, 0xE3A02008, 0x08, "source 0x12 -> key 8"),
]

# The common tail.  ``mov r0,#0`` is the crucial word: the store at
# 0x401F1580 takes *this* return value, not the key in r2.
TAIL = [
    (0x401F1398, 0xE5C32006, "strb r2,[r3,#6]  (key -> [*(0x40D65430)+6])"),
    (0x401F139C, 0xE3A00000, "mov r0,#0       (return = valid)"),
    (0x401F13A0, 0xE12FFF1E, "bx lr"),
    (0x401F13A4, 0xE3A00001, "mov r0,#1       (default: source > 0x12)"),
    (0x401F13A8, 0xE12FFF1E, "bx lr"),
]

# Source-0xA handler stores its key through r0 then returns.
SRC0A = [
    (0x401F1308, 0xE59F309C, "ldr r3,[pc,#0x9c] -> 0x401F13AC"),
    (0x401F130C, 0xE3A00000, "mov r0,#0"),
    (0x401F1310, 0xE5933000, "ldr r3,[r3]"),
    (0x401F1314, 0xE5C30006, "strb r0,[r3,#6]"),
    (0x401F1318, 0xE12FFF1E, "bx lr"),
]

# Sensor thread: gate, source read, key call, the two stores and the post.
THREAD = [
    (0x401F1478, 0xE92D45F0, "thread entry push {r4,r5,r6,r7,r8,sl,lr}"),
    (0x401F14F4, 0xE3130010, "tst r3,#0x10   (event flag bit 4 = first path)"),
    (0x401F1504, 0xE59F21D0, "ldr r2,[pc,#0x1d0]"),
    (0x401F1564, 0xE59F8174, "ldr r8,[pc,#0x174] -> 0x401F16E0 = 0x40D65428"),
    (0x401F1568, 0xE19400B6, "ldrh r0,[r4,r6]  (Silego source, r6=0x22C)"),
    (0x401F156C, 0xE598A000, "ldr sl,[r8]      (sl = P = *(0x40D65428))"),
    (0x401F1570, 0xEBFFFF26, "bl 0x401F1210    (source -> key; r0 = 0/1 on return)"),
    (0x401F1574, 0xE59F6168, "ldr r6,[pc,#0x168] -> 0x401F16E4 = 0x40D65430"),
    (0x401F1578, 0xE5983000, "ldr r3,[r8]      (r3 = P)"),
    (0x401F157C, 0xE5962000, "ldr r2,[r6]      (r2 = Q = *(0x40D65430))"),
    (0x401F1580, 0xE5CA006C, "strb r0,[sl,#0x6C]  (P+0x6C = return status 0/1)"),
    (0x401F1584, 0xE5D21006, "ldrb r1,[r2,#6]     (Q+6 = the key)"),
    (0x401F1588, 0xE59F0158, "ldr r0,[pc,#0x158] -> diagnostic format"),
    (0x401F158C, 0xE5D3206C, "ldrb r2,[r3,#0x6C]  (reads the status back)"),
    # first post: msg 0xF40000C4 with payload 0
    (0x401F15D0, 0xE3A01000, "mov r1,#0"),
    (0x401F15D4, 0xE59F0114, "ldr r0,[pc,#0x114] -> 0x401F16F0 = 0xF40000C4"),
    (0x401F15D8, 0xE1A02001, "mov r2,r1"),
    (0x401F15DC, 0xE1A03001, "mov r3,r1"),
    (0x401F15E0, 0xEBF9F752, "bl 0x4006F330   (service-1 post msg 0xF40000C4, payload 0)"),
    # second path: flag bit 2, source +0x234, map via FUN_401F13B0, post 0xF40000C5
    (0x401F1600, 0xE3130004, "tst r3,#4       (event flag bit 2 = second path)"),
    (0x401F161C, 0xE3A06F8D, "mov r6,#0x234"),
    (0x401F163C, 0xE19400B6, "ldrh r0,[r4,r6]"),
    (0x401F1640, 0xEBFFFF5A, "bl 0x401F13B0    (Silego value -> key)"),
    (0x401F16A0, 0xE59F0058, "ldr r0,[pc,#0x58] -> 0x401F1700 = 0xF40000C5"),
    (0x401F16A4, 0xE1A01005, "mov r1,r5        (payload = key)"),
    (0x401F16AC, 0xEBF9F71F, "bl 0x4006F330   (service-1 post msg 0xF40000C5, payload key)"),
]

THREAD_POOL = [
    (0x401F16D0, 0x40FD14C4, "Silego sensor state base"),
    (0x401F16D4, 0x40E65950, "8-slot key array base (= Q)"),
    (0x401F16E0, 0x40D65428, "pointer slot P"),
    (0x401F16E4, 0x40D65430, "pointer slot Q"),
    (0x401F16F0, 0xF40000C4, "first-path message id"),
    (0x401F1700, 0xF40000C5, "second-path message id"),
]

# Indexed pointer table in the image (file offset == VA-base).
POINTER_TABLE = [
    (0x40D65420, 0x40E6693C),
    (0x40D65424, 0x40E65D88),
    (0x40D65428, 0x40E65D0C),   # P
    (0x40D6542C, 0x40E65CF0),   # end of the 8-slot array (0x40E65950 + 0x3A0)
    (0x40D65430, 0x40E65950),   # Q
]

# FUN_401F13B0 (second-path value -> key) and its byte table.
SECOND_MAP = [
    (0x401F13B0, 0xE2400002, "sub r0,r0,#2"),
    (0x401F13B4, 0xE6FF0070, "uxth r0,r0"),
    (0x401F13B8, 0xE350000C, "cmp r0,#0xC"),
    (0x401F13BC, 0x959F300C, "ldrls r3,[pc,#0xC]"),
    (0x401F13C0, 0x90830000, "addls r0,r3,r0"),
    (0x401F13C4, 0x95D00116, "ldrbls r0,[r0,#0x116]"),
    (0x401F13C8, 0x83A00000, "movhi r0,#0"),
    (0x401F13CC, 0xE12FFF1E, "bx lr"),
    (0x401F13D0, 0x40B189E0, "table base 0x40B189E0 (+0x116 = 0x40B18AF6)"),
]

# FUN_4041AB6C dispatch for the two Silego messages.
CONSUMER_AB6C = [
    (0x4041ADB8, 0xE59F3D98, "ldr r3,[pc,#0xd98] -> 0x4041BB58 = 0xF40000C4"),
    (0x4041ADBC, 0xE1500003, "cmp r0,r3"),
    (0x4041ADC0, 0x0A00001D, "beq 0x4041AE3C   (msg 0xF40000C4 arm)"),
    (0x4041ADC4, 0xE2833001, "add r3,r3,#1     (-> 0xF40000C5)"),
    (0x4041ADC8, 0xE1500003, "cmp r0,r3"),
    (0x4041ADCC, 0x1A00128C, "bne default"),
    (0x4041ADD0, 0xEA0000E3, "b 0x4041B164     (msg 0xF40000C5 arm)"),
    # 0xF40000C4 arm reads Q[6]
    (0x4041AE48, 0xE59F3E68, "ldr r3,[pc,#0xe68] -> 0x4041BCB8 = 0x40D65430"),
    (0x4041AE4C, 0xE5933000, "ldr r3,[r3]"),
    (0x4041AE50, 0xE5D33006, "ldrb r3,[r3,#6]  (the key)"),
    (0x4041AE54, 0xE2433003, "sub r3,r3,#3"),
    (0x4041AE58, 0xE353000C, "cmp r3,#0xC      (key in [3,0xF])"),
    # ... eventually key -> FUN_4043EA54 (step adjuster)
    (0x4041B0C0, 0xE5943000, "ldr r3,[r4]"),
    (0x4041B0C4, 0xE5D30006, "ldrb r0,[r3,#6]"),
    (0x4041B0C8, 0xEB008E61, "bl 0x4043EA54    (clamp key -> FUN_4043E774)"),
    # 0xF40000C5 arm stores the payload key at Q[0x33]
    (0x4041B184, 0xE59F3B2C, "ldr r3,[pc,#0xb2c] -> 0x4041BCB8 = 0x40D65430"),
    (0x4041B188, 0xE5933000, "ldr r3,[r3]"),
    (0x4041B18C, 0xE5C35033, "strb r5,[r3,#0x33]  (Q[0x33] = second-path key)"),
]

# FUN_4041F930 (the other dispatcher) forwards 0xF40000C4 to FUN_4041AB6C.
CONSUMER_F930 = [
    (0x4041FA64, 0xE59F3CEC, "ldr r3,[pc,#0xcec] -> 0x40420758 = 0xF40000C4"),
    (0x4041FA68, 0xE1500003, "cmp r0,r3"),
    (0x4041FA6C, 0x0A000041, "beq 0x4041FB78"),
    (0x4041FB78, 0xE59F3CAC, "ldr r3,[pc,#0xcac]"),
    (0x4041FB98, 0xE59F3CA4, "ldr r3,[pc,#0xca4] -> 0x40420844 = 0x40D65430"),
    (0x4041FB9C, 0xE5933000, "ldr r3,[r3]"),
    (0x4041FBA0, 0xE5D33006, "ldrb r3,[r3,#6]  (the key)"),
    (0x4041FC2C, 0xE59F4C10, "ldr r4,[pc,#0xc10] -> 0x40420844 = 0x40D65430"),
    (0x4041FC34, 0xE5D30006, "ldrb r0,[r3,#6]"),
    (0x4041FC38, 0xEB007C61, "bl 0x4043EDC4   (step adjuster)"),
]

# L2 and SNAP2 arm entries (consumer side).
ARMS = [
    # L2: dispatch r0 == 0xF000001B - 6
    (0x4041ABE4, 0xE59F3F3C, "ldr r3,[pc,#0xf3c] -> 0x4041BB28 = 0xF000001B"),
    (0x4041ABF4, 0xE2433006, "sub r3,r3,#6     (-> 0xF0000015)"),
    (0x4041ABF8, 0xE1500003, "cmp r0,r3"),
    (0x4041ABFC, 0x0A000732, "beq 0x4041C8CC   (MSG_KEY_L2 arm)"),
    # L2 arm entry reads state bytes, not Q[6]
    (0x4041C8CC, 0xE51F3C84, "ldr r3,[pc,#-0xc84]"),
    (0x4041C8D0, 0xE5D3204C, "ldrb r2,[r3,#0x4c]"),
    # SNAP2: r0 == 0xF0000001
    (0x4041F97C, 0xE350021F, "cmp r0,#0xf0000001"),
    (0x4041F980, 0x1A00062E, "bne default"),
    (0x4041F984, 0xEA0002B5, "b 0x40420460    (MSG_KEY_SNAP2 arm)"),
    (0x40420460, 0xEBEFB1F8, "bl 0x4000CC48   (SNAP2 arm entry)"),
]

# Producers of the SNAP2 message id (sampled, all `mov r0,#0xF0000001`).
SNAP2_PRODUCERS = [
    (0x4040EE74, 0xE3A0021F, "mov r0,#0xf0000001"),
    (0x4041E47C, 0xE3A0021F, "mov r0,#0xf0000001"),
    (0x4029B028, 0xE3A0021F, "mov r0,#0xf0000001"),
]

# 8-slot key broadcast: stride 0x74, 8 iterations (0x3A0 / 0x74 = 8).
BROADCAST = [
    (0x401F159C, 0xE0831007, "add r1,r3,r7      (r7 = 0x40E65950)"),
    (0x401F15A4, 0xE2833074, "add r3,r3,#0x74"),
    (0x401F15A8, 0xE3530E3A, "cmp r3,#0x3A0"),
    (0x401F15AC, 0xE5C10006, "strb r0,[r1,#6]"),
]

EXPECTED_SECOND_TABLE = bytes(range(0x01, 0x0E))  # 01 02 .. 0D


def load():
    return xhalf.load_slice("app")


def parse_mem(op: str):
    reg = r"(r\d+|sl|fp|ip|sp|lr|pc)"
    m = re.match(r"^%s,\s*\[%s(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]$" % (reg, reg), op.strip())
    if not m:
        return None
    return m.group(1), m.group(2), int(m.group(3), 0) if m.group(3) else 0


class Checker:
    def __init__(self, sl):
        self.sl = sl
        self.failures = 0
        self.checks = 0

    def word(self, va, expected, note):
        actual = self.sl.read_u32(self.sl.va_to_off(va))
        ok = actual == expected
        self.checks += 1
        if not ok:
            self.failures += 1
            print("FAIL  0x%08X  got 0x%08X want 0x%08X  %s" % (va, actual, expected, note))
        return ok

    def data(self, va, expected, note):
        got = self.sl.read_u32(self.sl.va_to_off(va))
        ok = got == expected
        self.checks += 1
        if not ok:
            self.failures += 1
            print("FAIL  data 0x%08X  got 0x%08X want 0x%08X  %s" % (va, got, expected, note))
        return ok

    def words(self, rows, label):
        print("# %s" % label)
        for va, w, note in rows:
            if self.word(va, w, note):
                print("PASS  0x%08X  0x%08X  %s" % (va, w, note))

    def pool(self, rows, label):
        print("# %s" % label)
        for va, val, note in rows:
            if self.data(va, val, note):
                print("PASS  0x%08X  0x%08X  %s" % (va, val, note))

    def jump_table(self):
        print("# jump table 0x401F121C (19 code pointers)")
        for i, target in enumerate(HANDLERS):
            va = 0x401F121C + 4 * i
            if self.data(va, target, "source 0x%X -> handler 0x%08X" % (i, target)):
                print("PASS  [%2d] 0x%08X -> 0x%08X" % (i, va, target))

    def key_values(self):
        print("# per-handler key immediates")
        for va, word, key, note in HANDLER_KEYS:
            if self.word(va, word, note):
                print("PASS  0x%08X  0x%08X  key=0x%02X  %s" % (va, word, key, note))

    def handler_loads_q(self):
        """Every handler's `ldr r3,[pc,#imm]` must resolve to pool 0x401F13AC = Q."""
        print("# every handler loads r3 from 0x401F13AC (= 0x40D65430)")
        for h in HANDLERS:
            w = self.sl.read_u32(self.sl.va_to_off(h))
            if (w & 0x0F7F0000) != 0x051F0000:
                self.failures += 1
                self.checks += 1
                print("FAIL  handler 0x%08X does not start with an LDR literal (0x%08X)" % (h, w))
                continue
            imm = w & 0xFFF
            tgt = h + 8 + imm
            ok = self.data(tgt, 0x40D65430, "handler 0x%08X pool" % h)
            if ok:
                print("PASS  handler 0x%08X -> pool 0x%08X = 0x40D65430" % (h, tgt))

    def store_writers(self):
        """Reproduce the two-step dataflow scan for the two byte slots."""
        def writers(base, disp):
            out = []
            for r in self.sl.literal_refs(base):
                va, rt = r["va"], "r%d" % r["rt"]
                ins = list(MD.disasm(self.sl.read(self.sl.va_to_off(va), 4 * 16), va))
                rt2, idx = None, None
                for j, i in enumerate(ins[1:], 1):
                    t = parse_mem(i.op_str)
                    if i.mnemonic == "ldr" and t and t[1] == rt and t[2] == 0:
                        rt2, idx = t[0], j
                        break
                if rt2 is None:
                    continue
                for i in ins[idx + 1:]:
                    if i.mnemonic in ("str", "strb", "strh"):
                        t = parse_mem(i.op_str)
                        if t and t[1] == rt2 and t[2] == disp:
                            out.append(i.address)
                            break
            return out

        p_writers = writers(0x40D65428, 0x6C)
        q_writers = writers(0x40D65430, 6)
        print("# writers of the two byte slots (two-step dataflow)")
        self.checks += 2
        if p_writers == [0x401F1580]:
            print("PASS  [*(0x40D65428)+0x6C] has exactly one writer: 0x401F1580 (strb r0,[sl,#0x6C])")
        else:
            self.failures += 1
            print("FAIL  [*(0x40D65428)+0x6C] writers = %s" % [hex(x) for x in p_writers])
        if 0x401F1580 not in q_writers and 0x401F1398 in q_writers:
            print("PASS  [*(0x40D65430)+6] is written by the handler tail 0x401F1398, not by 0x401F1580")
        else:
            self.failures += 1
            print("FAIL  unexpected Q[6] writer set: %s" % [hex(x) for x in q_writers])
        return p_writers, q_writers

    def producers(self):
        """0xF0000015 must have no producer; 0xF0000001 must have producers."""
        print("# message-id producer census")
        refs = self.sl.literal_refs(0xF0000015)
        sites = sorted({r["va"] for r in refs})
        self.checks += 1
        if sites == [0x405DB698]:
            print("PASS  0xF0000015 has exactly one literal reference: 0x405DB698 (a comparator)")
        else:
            self.failures += 1
            print("FAIL  0xF0000015 literal sites: %s" % [hex(x) for x in sites])
        data = self.sl.read(0, self.sl.size)
        movw_movt = []
        for off in range(0, self.sl.size - 7, 4):
            w = int.from_bytes(data[off:off + 4], "little")
            if (w & 0x0FF00000) == 0x03000000:      # MOVW
                rd = (w >> 12) & 0xF
                imm = ((w >> 16) & 0xF) << 12 | (w & 0xFFF)
                for k in range(1, 10):
                    if off + 4 * k + 4 > self.sl.size:
                        break
                    w2 = int.from_bytes(data[off + 4 * k:off + 4 * k + 4], "little")
                    if (w2 & 0x0FF00000) == 0x03400000 and ((w2 >> 12) & 0xF) == rd:
                        val = ((((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)) << 16 | imm
                        if val == 0xF0000015:
                            movw_movt.append(0x40000000 + off)
                        break
        self.checks += 1
        if not movw_movt:
            print("PASS  no MOVW/MOVT pair builds 0xF0000015")
        else:
            self.failures += 1
            print("FAIL  MOVW/MOVT producers of 0xF0000015: %s" % [hex(x) for x in movw_movt])


def check(sl) -> int:
    c = Checker(sl)

    c.words(DISPATCH, "FUN_401F1210 dispatch head")
    c.jump_table()
    c.key_values()
    c.handler_loads_q()
    c.words(TAIL, "common handler tail")
    c.words(SRC0A, "source 0xA special handler")
    c.pool([(0x401F13AC, 0x40D65430, "handler key-store pointer (Q)")], "handler pool")

    c.words(THREAD, "SilegoSensor_InterruptThread")
    c.pool(THREAD_POOL, "sensor thread pools")
    c.pool([(va, val, "pointer table") for va, val in POINTER_TABLE],
           "indexed pointer table (P and Q)")
    c.words(BROADCAST, "8-slot key broadcast")

    c.words(SECOND_MAP, "FUN_401F13B0 second-path map")
    tbl = sl.read(sl.va_to_off(0x40B18AF6), 13)
    c.checks += 1
    if tbl == EXPECTED_SECOND_TABLE:
        print("# second-path table 0x40B18AF6 = %s (value 2..0xE -> key 1..0xD)" % tbl.hex())
    else:
        c.failures += 1
        print("FAIL  second-path table = %s" % tbl.hex())

    c.words(CONSUMER_AB6C, "FUN_4041AB6C: both Silego messages")
    c.words(CONSUMER_F930, "FUN_4041F930: forwards 0xF40000C4")
    c.words(ARMS, "L2 / SNAP2 arm entries")
    c.words(SNAP2_PRODUCERS, "sampled SNAP2 producers")

    c.store_writers()
    c.producers()

    print("\n# derived byte-slot addresses (image-initialised pointers)")
    p = sl.read_u32(sl.va_to_off(0x40D65428))
    q = sl.read_u32(sl.va_to_off(0x40D65430))
    print("  P = *(0x40D65428) = 0x%08X -> P+0x6C = 0x%08X (status flag)" % (p, p + 0x6C))
    print("  Q = *(0x40D65430) = 0x%08X -> Q+6    = 0x%08X (key code)" % (q, q + 6))
    c.checks += 1
    if p + 0x6C != q + 6:
        print("PASS  the two slots are distinct bytes")
    else:
        c.failures += 1
        print("FAIL  the two slots alias")

    print("\n# handler table (source -> key)")
    for i, (va, word, key, note) in enumerate(HANDLER_KEYS):
        print("  source 0x%02X -> key 0x%02X   (handler 0x%08X)" % (i, key, HANDLERS[i]))

    print("\n%d checks, %d failure(s)" % (c.checks, c.failures))
    return 0 if c.failures == 0 else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if not args.check:
        ap.error("choose --check")
    try:
        sl = load()
    except xhalf.ArtifactError as exc:
        print("t383_key_to_arm.py: artifact error: %s" % exc, file=sys.stderr)
        return 1
    print("# slice %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    return check(sl)


if __name__ == "__main__":
    raise SystemExit(main())
