#!/usr/bin/env python3
"""T-449 validation V5 -- contamination exhibits, audited.

Re-runs the engineer's emulation (88/88) AND re-derives the three
live-contamination cases with the validator's own arithmetic:
patched-at-drawer returns CONVERTER(stale bf) whenever the pb
gate passes; stock returns the live selector value.  The pairs
(bf -> converter index) are the bitfield table both designs use.

Exit 0 iff the exhibits reproduce and the engineer's suite is green.
"""
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

# Converter bitfield pairs (bitfield -> icon index), as transcribed
# in both designs' emulation harnesses (bytes: [pb+0x5E] decode).
PAIRS = {0x120: 2, 0x200: 1, 0x600: 3, 0x700: 7, 0x800: 5, 0xA00: 6, 0xB00: 4}
EARLY = {0x310: 0xC, 0x500: 8, 0x501: 0xA, 0x502: 9, 0x503: 0xB}

def stock_index(live6):
    return live6 if 0 <= live6 <= 9 else None   # >9: no draw (return)

def patched_index(live6, stale_bf):
    # pb gate passes (non-null, section, family) -> converter wins
    return PAIRS[stale_bf] if stale_bf in PAIRS else EARLY.get(stale_bf, 0)

cases = [
    ("live Provia(0) + stale bf=0x200", 0, 0x200),
    ("live CNEG(5) + stale bf=0x200", 5, 0x200),
    ("live CNEG(5) + stale bf=0xB00", 5, 0xB00),
]
want = [(0, 1), (5, 1), (5, 4)]
for (label, live, bf), (ws, wp) in zip(cases, want):
    s, p = stock_index(live), patched_index(live, bf)
    chk(f"exhibit: {label} -> patched {p} vs stock {s} (diverges)",
        (s, p) == (ws, wp) and s != p, f"stock={s} patched={p}")

r = subprocess.run([os.path.join(REPO, ".venv", "bin", "python3"),
                    os.path.join(REPO, "scripts/patches/t448_drawerside_emulation.py")],
                   capture_output=True, text=True, cwd=REPO)
chk("engineer emulation re-run: exit 0", r.returncode == 0, r.stderr[-200:] if r.returncode else "")
chk("engineer emulation: 88 PASS, 0 FAIL", "88 PASS, 0 FAIL" in r.stdout, r.stdout.strip().splitlines()[-1] if r.stdout else "")
for needle in ("LIVE-CONTAMINATION 1: live Provia(0) + stale pb(bf=0x200) diverges (1 vs 0)",
               "LIVE-CONTAMINATION 2: live CNEG(5) + stale pb(bf=0x200) diverges (1 vs 5)",
               "LIVE-CONTAMINATION 3: live CNEG(5) + stale pb(bf=0xB00) diverges (4 vs 5)",
               "lr-alias: menu lr 0x4022AB34 == review-via-callback alias"):
    chk(f"engineer log contains: {needle[:50]}...", needle in r.stdout)

print(f"\nt448-contamination: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
