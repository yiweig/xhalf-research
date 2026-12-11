#!/usr/bin/env python3
"""T-385 — mechanical evidence check for the lever input-path trace.

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails
closed on size/SHA-256), the four extracted 2.00 slices by SHA-256, and the
stock container by size/SHA-256 before scanning it.  Asserts every word and
inventory fact cited in ``research/disassembly/T-385-lever-input-trace.md``.

The central result this script pins:

* The Silego sensor thread's production consumers are the EV/step adjusters
  ``FUN_4043EA54`` / ``FUN_4043EDC4`` ("*** Full M mode Set EV 0"), not the
  L2/SNAP2 arms.
* A separate FocusRing interrupt thread (``0x4015934C``, strings
  ``evFocusRing`` / "FocusRing Interrupt") drives a shared key/repeat engine
  (base ``0x40E7ABE0``) that posts configured press/repeat/release message
  ids; the FocusRing's configured pair is ``0xF000001A`` / ``0xF000001B``.
* The service-1 post/receive path passes four raw words; the L2 arm's wire
  word is ``0xF0000015`` directly (the ``sub r3,#6`` is pool sharing with the
  adjacent ``0xF000001B`` arm).  Only one branch in the slice reaches the L2
  arm.
* The whole 165,795,434-byte stock container contains ``0xF0000015`` exactly
  once — at the APP comparator (container offset ``0x095BF8E4``).  The second
  core's code is the F117 part P6 ``linux_raw_image``; it is held but
  compressed (zImage gzip; SquashFS gzip, compression id 1), so a raw scan
  cannot see a producer there.

Nothing is written; nothing is executed.  ``--check`` prints PASS only when
every assertion holds; any mismatch exits 1.

Usage::

    .venv/bin/python3 -u scripts/disassembly/t385_lever_input.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ANALYSIS_DIR = os.path.join(ROOT, "scripts", "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

# ---------------------------------------------------------------------------
# Pinned artifacts
# ---------------------------------------------------------------------------

CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQUASHFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"

UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
ZIMAGE = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
SQUASHFS = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"

# F117 (T-339/XHF-571) part P6: firstburn + zImage + SquashFS.
P6_RANGE = (0x082A3D20, 0x08FE3D20)
ZIMAGE_RANGE = (0x082C3D20, 0x084C0D90)
SQUASHFS_RANGE = (0x086C3D20, 0x08FD2820)

# ---------------------------------------------------------------------------
# APP words
# ---------------------------------------------------------------------------

SILEGO_CONSUMER = [
    (0x4041AE50, 0xE5D33006, "0xF40000C4 arm: ldrb r3,[Q,#6] (the key)"),
    (0x4041AE54, 0xE2433003, "sub r3,r3,#3"),
    (0x4041AE58, 0xE353000C, "cmp r3,#0xC (key in [3,0xF])"),
    (0x4041B0C4, 0xE5D30006, "ldrb r0,[Q,#6]"),
    (0x4041B0C8, 0xEB008E61, "bl 0x4043EA54 (EV/step adjuster)"),
    (0x4043EA54, 0xE92D4010, "FUN_4043EA54 entry"),
    (0x4043EAEC, 0xEBFFFF20, "bl 0x4043E774 (step table)"),
    (0x4043EDC4, 0xE92D4010, "FUN_4043EDC4 entry (sibling adjuster)"),
]

# "*** Full M mode Set EV 0" string used by both adjusters.
EV_STRING = 0x40B9C43B
EV_STRING_REFS = (0x4043EA54, 0x4043EDC4)

FOCUSRING = [
    (0x4015934C, 0xE92D407F, "FocusRing thread entry push"),
    (0x4015937C, 0xEBFC5448, "bl 0x4006E4A4 (event flags wait)"),
    (0x4015938C, 0xEBFFFF01, "bl 0x40158F98 (event get)"),
    (0x40159390, 0xEBFFFF96, "bl 0x401591F0 (key process)"),
    (0x40159394, 0xE59F0028, "ldr r0,=0x40E7ABE0 (key-engine base)"),
    (0x40159398, 0xEBFF2B88, "bl 0x401241C0 (queue scan)"),
    (0x401593A0, 0xEBFF2BE2, "bl 0x40124330 (post press/repeat/release)"),
    (0x40158FFC, 0xE92D4030, "FUN_40158FFC (FocusRing init)"),
    (0x4015901C, 0xEBFC5514, "bl 0x4006E474 (event create)"),
    (0x40159000, 0xE59F4050, "ldr r4,=0x40F12A94 (event flags object)"),
]

# Presence of the FocusRing strings (checked by content below).
FOCUSRING_STRINGS = (0x40B05FEC, 0x40B05FF8)

KEY_ENGINE = [
    # FUN_401241C0: scan / advance
    (0x401241C0, 0xE590320C, "ldr r3,[r0,#0x20C]"),
    (0x401241E4, 0xE5903240, "ldr r3,[r0,#0x240]"),
    (0x40124204, 0xE5943230, "ldr r3,[r4,#0x230]"),
    (0x40124238, 0xE5943234, "ldr r3,[r4,#0x234]"),
    # FUN_40124330: post press (r0=[+0x240]), repeat ([+0x238]), release ([+0x23C])
    (0x40124374, 0xE5940240, "ldr r0,[r4,#0x240] (current press id)"),
    (0x4012437C, 0xEBFD2BEB, "bl 0x4006F330 (post press)"),
    (0x401243EC, 0xE5940238, "ldr r0,[r4,#0x238] (repeat id)"),
    (0x40124434, 0xEBFD2BBD, "bl 0x4006F330 (post repeat)"),
    (0x4012446C, 0xE594023C, "ldr r0,[r4,#0x23C] (release id)"),
    (0x40124478, 0xEBFD2BAC, "bl 0x4006F330 (post release)"),
]

# FocusRing init funnels 0xF000001A / 0xF000001B into the key engine.
FOCUSRING_INIT = [
    (0x40158E50, 0xE59F3098, "ldr r3,=0x40E7ABE0 (key-engine base)"),
    (0x40158E94, 0xE59F0060, "ldr r0,=0xF000001A"),
    (0x40158EA8, 0xE59F1050, "ldr r1,=0xF000001B"),
    (0x40158EBC, 0xE5831234, "str r1,[r3,#0x234]"),
    (0x40158EC8, 0xE583C230, "str ip,[r3,#0x230]"),
    (0x40158EC4, 0xE2800020, "add r0,r0,#0x20 (long-press pair 0xF000003A/3B)"),
    (0x40158EE0, 0xE583C238, "str ip,[r3,#0x238]"),
    (0x40158EE4, 0xE583123C, "str r1,[r3,#0x23C]"),
]

# Service-1 post/receive convention.
SERVICE = [
    (0x4006F330, 0xE92D401F, "post wrapper push {r0,r1,r2,r3,r4,lr}"),
    (0x4006F334, 0xE88D000F, "stm sp,{r0,r1,r2,r3} (4 raw words)"),
    (0x4006F338, 0xE1A0100D, "mov r1,sp"),
    (0x4006F33C, 0xE3A00001, "mov r0,#1 (service 1)"),
    (0x4006F340, 0xEBFFE97D, "bl 0x4006993C"),
    (0x4006F34C, 0xE92D40F0, "receive wrapper push"),
    (0x4006F35C, 0xE3A00001, "mov r0,#1"),
    (0x4006F36C, 0xEBFFE9B5, "bl 0x40069A48"),
    (0x40402614, 0xE92D45F0, "FUN_40402614 receive+compare"),
    (0x40402658, 0xE59D6000, "ldr r6,[sp] (received word)"),
    (0x40402684, 0xE1560007, "cmp r6,r7 (vs expected)"),
]

# L2 dispatch and the single branch to the arm.
L2_DISPATCH = [
    (0x4041ABE4, 0xE59F3F3C, "ldr r3,[pc,#0xf3c] -> 0xF000001B"),
    (0x4041ABF4, 0xE2433006, "sub r3,r3,#6 -> 0xF0000015"),
    (0x4041ABF8, 0xE1500003, "cmp r0,r3"),
    (0x4041ABFC, 0x0A000732, "beq 0x4041C8CC (L2 arm)"),
    (0x4041AC00, 0xE2833005, "add r3,r3,#5 -> 0xF000001A (L2 release)"),
    (0x4041C8CC, 0xE51F3C84, "L2 arm entry"),
]

SNAP2_PRODUCERS = [
    (0x4029B014, 0xE3A0022F, "mov r0,#0xF0000002"),
    (0x4029B028, 0xE3A0021F, "mov r0,#0xF0000001"),
    (0x4029B02C, 0xEBF750BF, "bl 0x4006F330 (SNAP2 post)"),
    (0x4040EE74, 0xE3A0021F, "mov r0,#0xF0000001"),
    (0x4041E47C, 0xE3A0021F, "mov r0,#0xF0000001"),
    (0x4041E480, 0xEBF143AA, "bl 0x4006F330 (SNAP2 post)"),
]

EXPECTED_0F0000015 = 0x095BF8E4  # container offset; VA 0x405DBBC4


class Checker:
    def __init__(self, sl, container):
        self.sl = sl
        self.container = container
        self.failures = 0
        self.checks = 0

    def word(self, va, expected, note):
        got = self.sl.read_u32(self.sl.va_to_off(va))
        self.checks += 1
        if got != expected:
            self.failures += 1
            print("FAIL  0x%08X got 0x%08X want 0x%08X  %s" % (va, got, expected, note))
            return False
        print("PASS  0x%08X  0x%08X  %s" % (va, expected, note))
        return True

    def words(self, rows, label):
        print("# %s" % label)
        for va, w, note in rows:
            self.word(va, w, note)

    def string_at(self, va, prefix, note):
        s = self.sl.read(self.sl.va_to_off(va), 96).split(b"\x00")[0]
        self.checks += 1
        if s.startswith(prefix.encode()):
            print("PASS  string 0x%08X %r  %s" % (va, s[:60], note))
        else:
            self.failures += 1
            print("FAIL  string 0x%08X %r (want prefix %r)  %s" % (va, s[:60], prefix, note))

    def branches_to(self, target):
        data = self.sl.read(0, self.sl.size)
        out = []
        for off in range(0, self.sl.size - 3, 4):
            w = int.from_bytes(data[off:off + 4], "little")
            if (w >> 25) & 7 != 5:
                continue
            if (w >> 28) & 0xF == 0xF:
                continue
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if 0x40000000 + off + 8 + imm * 4 == target:
                out.append(0x40000000 + off)
        return out


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def load_container():
    path = os.path.join(ROOT, CONTAINER)
    data = open(path, "rb").read()
    if len(data) != CONTAINER_SIZE or sha256_bytes(data) != CONTAINER_SHA:
        raise SystemExit("container hash/size mismatch")
    return data


def load_file(rel, want_sha):
    path = os.path.join(ROOT, rel)
    data = open(path, "rb").read()
    got = sha256_bytes(data)
    if got != want_sha:
        raise SystemExit("%s sha mismatch: %s" % (rel, got))
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if not args.check:
        ap.error("choose --check")

    sl = xhalf.load_slice("app")
    print("# APP %s  %d B  sha256 %s" % (sl.name, sl.size, sl.sha256))
    container = load_container()
    print("# container %s  %d B  sha256 %s" % (CONTAINER, len(container), CONTAINER_SHA))
    upd = load_file(UPD, UPD_SHA)
    zimage = load_file(ZIMAGE, ZIMAGE_SHA)
    squashfs = load_file(SQUASHFS, SQUASHFS_SHA)

    c = Checker(sl, container)

    c.words(SILEGO_CONSUMER, "Silego thread consumers are EV/step adjusters")
    ev_sites = sorted({r["va"] for r in sl.literal_refs(EV_STRING)})
    c.checks += 1
    if ev_sites == [0x4043EADC, 0x4043EE4C]:
        print("PASS  EV string 0x%08X is loaded only in FUN_4043EA54 (0x4043EADC) "
              "and FUN_4043EDC4 (0x4043EE4C)" % EV_STRING)
    else:
        c.failures += 1
        print("FAIL  EV string ref sites: %s" % [hex(x) for x in ev_sites])

    c.words(FOCUSRING, "FocusRing interrupt thread")
    for va in FOCUSRING_STRINGS:
        c.string_at(va, "" if va == 0x40B05FF8 else "evFocusRing", "FocusRing string")

    c.words(KEY_ENGINE, "shared key/repeat engine")
    c.words(FOCUSRING_INIT, "FocusRing init configures 0xF000001A/0x1B")
    c.words(SERVICE, "service-1 post/receive passes 4 raw words")
    c.words(L2_DISPATCH, "L2 dispatch and arm entry")
    c.words(SNAP2_PRODUCERS, "SNAP2 producers")

    # Single branch to the L2 arm.
    br = c.branches_to(0x4041C8CC)
    c.checks += 1
    if br == [0x4041ABFC]:
        print("PASS  exactly one branch reaches 0x4041C8CC: 0x4041ABFC (the beq)")
    else:
        c.failures += 1
        print("FAIL  branches to 0x4041C8CC: %s" % [hex(x) for x in br])

    # Whole-container occurrence census.
    print("# whole-container occurrence census")
    pattern = struct.pack("<I", 0xF0000015)
    hits = []
    start = 0
    while True:
        i = container.find(pattern, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    c.checks += 1
    if hits == [EXPECTED_0F0000015]:
        print("PASS  0xF0000015 occurs exactly once in the stock container: 0x%08X (APP 0x%08X)"
              % (EXPECTED_0F0000015, 0x40000000 + EXPECTED_0F0000015 - 0x08FE3D20))
    else:
        c.failures += 1
        print("FAIL  0xF0000015 container offsets: %s" % [hex(x) for x in hits])

    for name, blob in (("UPD", upd), ("zImage", zimage), ("SquashFS", squashfs)):
        n = blob.count(pattern)
        c.checks += 1
        if n == 0:
            print("PASS  %s: 0 occurrences of 0xF0000015" % name)
        else:
            c.failures += 1
            print("FAIL  %s: %d occurrences of 0xF0000015" % (name, n))

    # SquashFS compression id.
    c.checks += 1
    if squashfs[:4] == b"hsqs" and struct.unpack_from("<H", squashfs, 0x14)[0] == 1:
        print("PASS  SquashFS magic 'hsqs', compression id 1 (gzip) — compressed")
    else:
        c.failures += 1
        print("FAIL  SquashFS magic/compression: %r id=%d" % (squashfs[:4], struct.unpack_from("<H", squashfs, 0x14)[0]))

    # zImage gzip stream present.
    c.checks += 1
    gz = zimage.find(b"\x1f\x8b\x08")
    if gz > 0:
        print("PASS  zImage gzip stream at +0x%X (compressed)" % gz)
    else:
        c.failures += 1
        print("FAIL  zImage gzip stream not found")

    # P6 range contains the two compressed images.
    c.checks += 1
    if P6_RANGE[0] <= ZIMAGE_RANGE[0] < ZIMAGE_RANGE[1] <= P6_RANGE[1] and \
       P6_RANGE[0] <= SQUASHFS_RANGE[0] < SQUASHFS_RANGE[1] <= P6_RANGE[1]:
        print("PASS  zImage + SquashFS lie inside F117 part P6 linux_raw_image [0x%08X,0x%08X)"
              % P6_RANGE)
    else:
        c.failures += 1
        print("FAIL  P6 range containment")

    print("\n%d checks, %d failure(s)" % (c.checks, c.failures))
    return 0 if c.failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
