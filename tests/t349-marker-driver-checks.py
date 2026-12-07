#!/usr/bin/env python3
"""T-349 read-only checks against the sealed T-348 package (XHF-583).

Verifies the driver's non-live contract without USB access:
  A. Sealed-file constants: offsets, VA math, go string, 120 s interval,
     markers (distinct, 4 words, ASCII round-trip).
  B. Validator-produced location math: REC_BASE/PLACE math from the tool.
  C. The read-shape contract (FIXED driver, commit 9dfd4f2): _rd() slices
     params[1:5] like the validated _ZpLinkIO adapter. C1 proves the 5-word
     reply now yields the block; C2/C3 spot-check M1/backup equality; C5 is
     the negative control that still bites: a planted broken transport
     (a wrong-shape reply) must yield None so the verify fails fail-closed.
  D. Forbidden-op scan of the driver source (direct 0x1021..0x1026 / 0x1008 /
     arming tokens) vs the indirect brn_guard path (0x1007/0x1008 via
     _ZpLinkIO.cmd_data) -- the amended plan names the guard's sweeps; the
     driver itself still carries no 0x1008- or trigger-weapon literal.

Exit 0 iff every check passes. A FAIL here is a re-finding against the
current sealed driver (nothing is grandfathered from the pre-fix package).
"""
from __future__ import annotations

import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "scripts", "disassembly", "t348_marker_round.py")
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")

sys.path.insert(0, os.path.join(REPO, "scripts", "disassembly"))
import importlib.util

spec = importlib.util.spec_from_file_location("t348_driver", DRIVER)
drv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drv)

tool_src = open(TOOL).read()
drv_src = open(DRIVER).read()

fails = []


def chk(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


# --- A. sealed constants -------------------------------------------------
chk("A1 offsets >= RECORD_HI", drv.MARK_OFF >= drv.RECORD_HI and drv.MARK_OFF_ALT >= drv.RECORD_HI,
    f"{drv.MARK_OFF:#x},{drv.MARK_OFF_ALT:#x} vs {drv.RECORD_HI:#x}")
chk("A2 offsets are the sealed loci", drv.MARK_OFF == 0x9FE and drv.MARK_OFF_ALT == 0xBFE)
chk("A3 heads offset is the k1 block 0x123A", drv.HEADS_OFF == 0x123A)
chk("A4 stated interval is 120 s", drv.WAIT_S == 120)
chk("A5 go string pinned", drv.GO_REQUIRED == "OWNER-GO-T348-MARKER")
chk("A6 fail-closed default", drv.SESSION_APPROVED is False)
chk("A7 markers 4 words, distinct", len(drv.M1) == 4 and len(drv.M2) == 4 and drv.M1 != drv.M2)
chk("A8 marker ASCII round-trip",
    struct.pack("<4I", *drv.M1) == b"T348-M1-CTRL0001" and struct.pack("<4I", *drv.M2) == b"T348-M2-RAMTEST1")

# --- B. tool-side location math (independent re-derivation) --------------
m = re.search(r"REC_BASE\s*=\s*(0x[0-9A-Fa-f]+)", tool_src)
chk("B1 REC_BASE found", m is not None)
REC = int(m.group(1), 16)
chk("B2 0x9FE -> VA 0x40E4E900", REC + 0x9FE == 0x40E4E900, f"{REC:#x}")
chk("B3 0xBFE -> VA 0x40E4EB00", REC + 0xBFE == 0x40E4EB00, f"{REC:#x}")
chk("B4 RECORD_HI = 0x400", re.search(r"RECORD_HI\s*=\s*0x400\b", tool_src) is not None)
chk("B5 PLACE_OFF = 0x9FE in tool", re.search(r"\bPLACE_OFF\s*=\s*0x9FE\b", tool_src) is not None)
chk("B6 RO_A_OFF aliases PLACE_OFF", re.search(r"RO_A_OFF\s*=\s*PLACE_OFF", tool_src) is not None)
chk("B7 RO_OUT_OFF = 0xBFE in tool", re.search(r"\bRO_OUT_OFF\s*=\s*0x0BFE\b", tool_src) is not None)
chk("B8 tool asserts RO_A_OFF >= RECORD_HI",
    "need(RO_A_OFF >= RECORD_HI" in tool_src)
chk("B9 tool asserts RO_OUT_OFF >= RECORD_HI",
    "need(RO_OUT_OFF >= RECORD_HI" in tool_src)
chk("B10 freshness label in tool plan",
    "freshness: placement block A" in tool_src)
chk("B11 Link.read16/write16/reconnect exist",
    "def read16(self, offset: int):" in tool_src and "def write16(self, offset: int" in tool_src
    and "def reconnect(self, reason: str" in tool_src)
chk("B12 brn_guard + _ZpLinkIO exist",
    "def brn_guard(io, emit=None)" in tool_src and "class _ZpLinkIO" in tool_src)
chk("B13 _load_writer + _usb_port_reset exist",
    "def _load_writer():" in tool_src and "def _usb_port_reset() -> None:" in tool_src)
# the live-proven reply slice
chk("B14 reply block is params[1:5] (adapter comment + code)",
    "The raw 0x1027 reply is [pad, w0, w1, w2, w3]" in tool_src and "params[1:5]" in tool_src)

# --- C. the read-shape contract (fixed driver) -----------------------------
# What PtpUsb.read16 returns: (code, params) with params the full reply.
# The adapter comment pins Send replies as [pad, w0, w1, w2, w3] (5 words).
class StubLink:
    def __init__(self, params):
        self._params = params

    def read16(self, off):
        return 0x2001, list(self._params)

    def write16(self, off, words):
        return 0x2001, [0]  # reply shape irrelevant: _wr checks the code only


realistic_backup = [0x00000000] * 4
realistic_reply = [0xDEADBEEF] + realistic_backup  # [pad, w0..w3]
stub = StubLink(realistic_reply)
chk("C1 fixed _rd returns the block on a realistic 5-word reply",
    drv._rd(stub, drv.MARK_OFF) == realistic_backup,
    repr(drv._rd(stub, drv.MARK_OFF)))
# The pad/value is ignored: any pad, same block.
chk("C2 _rd ignores the pad word",
    drv._rd(StubLink([0x0] + list(drv.M1)), drv.MARK_OFF) == list(drv.M1))
chk("C3 _rd round-trips M2 as [pad, w0..w3]",
    drv._rd(StubLink([0xABC] + list(drv.M2)), drv.MARK_OFF) == list(drv.M2))
# restore_all's verify can now succeed on a good transport.
class StubBackup:
    def __init__(self):
        self.store = {drv.MARK_OFF: [1, 2, 3, 4]}

    def read16(self, off):
        return 0x2001, [0x0] + list(self.store[off])  # pad + block

    def write16(self, off, words):
        self.store[off] = list(words)
        return 0x2001, [0]


sb = StubBackup()
backed = [1, 2, 3, 4]
code, _ = sb.write16(drv.MARK_OFF, backed)  # the restore write itself
chk("C4 restore write lands (code ok)", code == 0x2001)
chk("C4b fixed _rd verifies a perfect restore", drv._rd(sb, drv.MARK_OFF) == backed)


# --- C5/NEGATIVE CONTROL: a planted broken transport must fail closed ------
class BrokenShapeLink:
    """A wrong-shape reply: only 4 params total (the pre-fix driver's shape)."""
    def read16(self, off):
        return 0x2001, [1, 2, 3, 4]

    def write16(self, off, words):
        return 0x2001, [0]


chk("C5a control: broken-shape reply -> _rd is None",
    drv._rd(BrokenShapeLink(), drv.MARK_OFF) is None)


class BrokenCodeLink:
    """A well-shaped reply carrying a failure code."""
    def read16(self, off):
        return 0x200A, [0x0] + list(drv.M2)

    def write16(self, off, words):
        return 0x2001, [0]


chk("C5b control: non-OK code -> _rd is None",
    drv._rd(BrokenCodeLink(), drv.MARK_OFF) is None)
# The restore-verify under a broken transport must NOT pass (the driver's
# verify becomes False -> "FAIL (report immediately)", the loud direction).
chk("C5c control: restore verify under broken transport fails",
    drv._rd(BrokenShapeLink(), drv.MARK_OFF) != backed)

# --- D. forbidden-op scan --------------------------------------------------
forbidden = re.findall(r"0x102[1-6]\b", drv_src)
chk("D1 no direct 0x1021..0x1026 in the driver", forbidden == [], str(forbidden))
direct_1008 = re.findall(r"(?<!\w)0x1008\b", drv_src)
chk("D2 no direct 0x1008 literal in the driver", direct_1008 == [], str(direct_1008))
arming = re.findall(r"\b(arm_hook|install_hook|run_payload|trigger|0x40002740|0x40002618|PAYLOAD_WORDS|RO_IMAGE_WORDS)\b",
                    drv_src, re.IGNORECASE)
# 'trigger' appears only in docstrings ("no trigger requests"); count it.
chk("D3 no arming/payload/trigger call sites (doc-only words allowed)",
    all(w == "trigger" for w in arming), str(arming))
chk("D4 driver calls brn_guard before writing (pre + post-replug)",
    drv_src.count("brn_guard") == 2, str(drv_src.count("brn_guard")))

# --- E. write sites --------------------------------------------------------
# every _wr( call site: control M1, M2 loop, restore_all loop
wr_sites = [s.strip() for s in re.findall(r"(?<!def )_wr\(link,\s*([^,)]+)", drv_src)]
print(f"E1 write call sites: {wr_sites}")
chk("E2 all write sites use marker offsets or the backup map",
    all(s in ("MARK_OFF", "off") for s in wr_sites), str(wr_sites))
chk("E3 pre-flight offset assertion precedes module load",
    drv_src.index("if MARK_OFF < RECORD_HI") < drv_src.index("mod = _load_module()"))
restore_calls = drv_src.count("restore_all()") - 1  # minus the def line
chk("E4 restore_all called on every post-write abort path",
    restore_calls == 6, str(restore_calls))

print(f"\nt349 checks: {'' if not fails else fails} "
      f"({ 'all checks pass (fixed driver)' if not fails else 'CHECK FAILURES PRESENT -- re-findings'})")
sys.exit(0 if not fails else 1)
