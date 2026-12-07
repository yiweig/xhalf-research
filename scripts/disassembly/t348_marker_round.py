#!/usr/bin/env python3
"""T-348 (XHF-582): the RAM-persistence marker round driver - PLAN STAGE, FAIL-CLOSED.

Existing validated capabilities ONLY: op 0x1027 window reads/writes via the validated
module's Link (tools/h12/sidc-payload.py, SHA 5cc2c9b5...).  No arming, no hooks, no
payload image, no trigger requests, nothing below window offset 0x400.

    python3 -I scripts/disassembly/t348_marker_round.py            # the plan summary
    python3 -I scripts/disassembly/t348_marker_round.py --self-test
    python3 -I scripts/disassembly/t348_marker_round.py --run --go OWNER-GO-T348-MARKER

Exit codes: 0 = the round completed with a classified outcome; 1 = a gate failed
(restore attempted); 2 = refused (no go / bad arguments); 3 = INCONCLUSIVE (a
read/write failed; restore attempted).

The plan: research/plans/2026-12-07-t348-ram-persistence-marker.md.  The owner's
pre-declared outcomes are classified exactly as printed - no improvisation.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")

# --- fail-closed pins -------------------------------------------------------
SESSION_APPROVED = False          # T-101: drivers rest fail-closed; set only under --run+--go
GO_REQUIRED = "OWNER-GO-T348-MARKER"

# The marker locations (see the plan §2 for the safety citations).
MARK_OFF = 0x9FE                 # VA 0x40E4E900 - the T-236 placement block A (primary)
MARK_OFF_ALT = 0xBFE             # VA 0x40E4EB00 - the T-245 output block (OPTIONAL auxiliary)
RECORD_HI = 0x400                # never write below this window offset (COLDDATA)
HEADS_OFF = 0x123A               # the pool-head words (the outcome-2 discriminator)

WAIT_S = 120                     # the stated fixed in-USB-mode interval (the control)

# Distinct 16-byte markers (ASCII-packed, LE words; exactly 16 bytes each).
M1 = list(struct.unpack("<4I", b"T348-M1-CTRL0001"))
M2 = list(struct.unpack("<4I", b"T348-M2-RAMTEST1"))

KEEP_AUX = True                  # the optional auxiliary marker (the plan §2; strike by editing)

OK = 0x2001


def _fail_closed(msg: str, rc: int) -> int:
    print(f"T348 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True)
    return rc


def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rd(link, off: int):
    # D1 fix (T-349): the raw Link.read16 returns the 5-word [pad, w0..w3] reply;
    # the validated adapter (_ZpLinkIO.read16) slices params[1:5] -- this does the same.
    code, params = link.read16(off)
    if code != OK or params is None or len(params) < 5:
        return None
    return [int(w) & 0xFFFFFFFF for w in params[1:5]]


def _wr(link, off: int, words) -> bool:
    code, _ = link.write16(off, list(words))
    return code == OK


def self_test() -> int:
    fails = 0
    def chk(name, ok):
        nonlocal fails
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            fails += 1
    chk("offsets above the no-write zone", MARK_OFF >= RECORD_HI and MARK_OFF_ALT >= RECORD_HI)
    chk("markers are 4 words and distinct", len(M1) == 4 and len(M2) == 4 and M1 != M2)
    chk("marker words round-trip", struct.pack("<4I", *M1) == b"T348-M1-CTRL0001"
        and struct.pack("<4I", *M2) == b"T348-M2-RAMTEST1")
    chk("the go string is not the default", GO_REQUIRED != "")
    print(f"self-test: {4 - fails}/4 pass" + ("" if fails == 0 else f" ({fails} FAILED)"))
    return 0 if fails == 0 else 1


def main() -> int:
    global SESSION_APPROVED
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true", help="execute the round (needs --go)")
    ap.add_argument("--go", default="", help="the owner's go string")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test()
    if not args.run:
        print(__doc__)
        print("PLAN ONLY - no live run. The plan: "
              "research/plans/2026-12-07-t348-ram-persistence-marker.md")
        return 0
    if args.go != GO_REQUIRED:
        return _fail_closed(f"--go does not match the required go string; nothing sent", 2)
    if MARK_OFF < RECORD_HI or MARK_OFF_ALT < RECORD_HI:
        return _fail_closed("a marker offset is below the no-write zone; refusing", 2)

    mod = _load_module()
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    SESSION_APPROVED = True
    locations = [MARK_OFF] + ([MARK_OFF_ALT] if KEEP_AUX else [])
    backups: dict[int, list[int]] = {}
    heads_before = None

    def restore_all() -> bool:
        ok = True
        for off, words in backups.items():
            ok = _wr(link, off, words) and _rd(link, off) == words and ok
        print("RESTORE+VERIFY: " + ("PASS" if ok else "FAIL (report immediately)"))
        return ok

    try:
        link.reconnect("the T-348 marker round: open a session")
        # --- the .brn guard (the standing rule; fail-closed) ---
        if not mod.brn_guard(mod._ZpLinkIO(link), print):
            return _fail_closed("the .brn guard refused; nothing written", 1)

        # --- 1. backup + the heads fingerprint (the outcome-2 discriminator) ---
        for off in locations:
            cur = _rd(link, off)
            if cur is None:
                return _fail_closed(f"backup read at {off:#x} failed", 3)
            backups[off] = cur
            print(f"BACKUP {off:#x}: " + " ".join(f"{w:08x}" for w in cur)
                  + "  (expected zero-fill per the freshness records)")
        heads_before = _rd(link, HEADS_OFF)
        print(f"HEADS before (free/in-use/stride/cap): "
              + " ".join(f"{w:08x}" for w in (heads_before or [])))

        # --- 2. the control: M1, readback, WAIT, read again ---
        if not _wr(link, MARK_OFF, M1) or _rd(link, MARK_OFF) != M1:
            restore_all()
            return _fail_closed("the control write/readback failed", 3)
        print(f"CONTROL: M1 written and read back at {MARK_OFF:#x}; "
              f"waiting {WAIT_S}s in USB mode...", flush=True)
        for left in range(WAIT_S, 0, -10):
            print(f"  ... {left}s", flush=True)
            time.sleep(min(10, left))
        got = _rd(link, MARK_OFF)
        if got != M1:
            restore_all()
            print("OUTCOME: CONTROL FAILS - the location does not hold a value in USB "
                  "mode; pick another location and re-plan (pre-declared outcome 3).")
            return 1
        print("CONTROL: PASS - the location holds M1 in USB mode.")

        # --- 3. the test: M2 ---
        for off in locations:
            if not _wr(link, off, M2) or _rd(link, off) != M2:
                restore_all()
                return _fail_closed(f"the M2 write/readback at {off:#x} failed", 3)
        print("TEST: M2 written and read back at " + ", ".join(f"{o:#x}" for o in locations))

        # --- 4. the owner's arc (no host involvement) ---
        input("UNPLUG NOW: shoot once (Classic Negative) + one lever review; RE-PLUG; "
              "then press Enter here... ")
        link.reconnect("the replug after the owner's arc (a fresh session)")
        if not mod.brn_guard(mod._ZpLinkIO(link), print):
            restore_all()
            return _fail_closed("the post-replug .brn guard refused; restore attempted", 1)

        # --- 5. read + classify (the pre-declared outcomes) ---
        heads_after = _rd(link, HEADS_OFF)
        print(f"HEADS after  (free/in-use/stride/cap): "
              + " ".join(f"{w:08x}" for w in (heads_after or [])))
        results = {}
        for off in locations:
            got = _rd(link, off)
            if got is None:
                restore_all()
                return _fail_closed(f"the post-replug read at {off:#x} failed "
                                    "(INCONCLUSIVE; restore attempted)", 3)
            results[off] = got
            print(f"READ {off:#x}: " + " ".join(f"{w:08x}" for w in got))
        intact = [off for off in locations if results[off] == M2]
        lost = [off for off in locations if results[off] != M2]

        # --- 6. restore + verify (fail-closed after) ---
        if not restore_all():
            return _fail_closed("the restore verification failed - report immediately", 1)

        # --- the outcome table (verbatim from the plan §4) ---
        if len(intact) == len(locations):
            print("OUTCOME 1: M2 INTACT - RAM persists across USB-mode exit. "
                  "Proceed to the owner's §2 (the sink-logger redesign; the patch-engineer, "
                  "artifacts only, full gate set, NO work until the owner's go).")
            return 0
        if len(intact) > 0:   # the auxiliary differential: lost at one, intact at the other
            print("OUTCOME 2 (auxiliary differential): M2 lost at " + ", ".join(f"{o:#x}" for o in lost)
                  + " but intact at " + ", ".join(f"{o:#x}" for o in intact)
                  + " - region reuse at the lost location(s) is the leading reading "
                    "(NOT a restart conclusion). Report; the discriminator evidence follows.")
            return 0
        print("OUTCOME 2: M2 LOST/CHANGED WITH THE CONTROL INTACT - AMBIGUOUS. "
              "Do NOT conclude 'restart'. The proposed discriminators: (1) the heads "
              f"fingerprint (before {' '.join('%08x' % w for w in (heads_before or []))} / "
              f"after {' '.join('%08x' % w for w in (heads_after or []))} - fresh-boot values "
              "favor a restart, unchanged values favor region reuse - leaning only, never "
              "proof); (2) a repeat with a different region class. Report both and stop.")
        return 0
    finally:
        SESSION_APPROVED = False
        try:
            link.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
