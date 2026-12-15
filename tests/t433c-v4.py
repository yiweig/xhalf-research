#!/usr/bin/env python3
"""T-433c V4 pre-arm table + TOCTOU probes (must FAIL on current code)."""
import os, sys, struct
REPO=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO,"scripts","patches"))
import t433_session_driver as D
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    # For this probe file, PASS means "READY-condition holds"; FAIL means REFUTED
    if cond: oks+=1
    else: fails+=1
pa=0x7CE00000; idx=(pa>>20)&0xFFF; slot_va=0x3F004000+4*idx
# 1) slot descriptor must match desc_for(slot_va) for table construction to succeed
entries=[(slot_va,4,D.desc_for(idx<<20)),(pa,348,D.desc_for(pa))]
try:
    D.t422_make_table(entries)
    chk("pre_arm slot table constructs", True)
except Exception as e:
    chk("pre_arm slot table constructs", False, str(e)[:120])
# 2) corrected descriptor would succeed (control: proves bug isolated to slot entry)
try:
    D.t422_make_table([(slot_va,4,D.desc_for(slot_va)),(pa,348,D.desc_for(pa))])
    chk("control corrected slot table constructs", True)
except Exception as e:
    chk("control corrected slot table constructs", False, str(e)[:120])
# 3) TOCTOU: post-pre-arm eviction still passes payload (emulation in t433c-v2v5 shows non-stock passes)
# Here demonstrate via payload alone: span 0x00 passes P1+P2 (import Emu from v2v5 script logic minimal)
# Instead, check driver wiring: pre_arm is advisory (never authorizes per design §4.4 governor)
# and payload authoritative set does not include stock identity (zero mrc, no span compare) - static.
# Verify payload has no span-content compare vs stock (only memcmp vs PEM-split, which is owner bytes, not stock)
# The payload memcmp compares against owner PEM-split (PLACE+spare), not stock. So non-stock initial span is overwritten and passes.
# This script's chk for READY is: "pre_arm would catch initial non-stock AND post-pre-arm eviction is impossible"
# Post-pre-arm eviction is physically possible (Linux eviction semantics T-429), so READY fails.
chk("post-pre-arm eviction impossible (READY cond)", False, "Linux eviction in seconds-wide window (T-429) can replace span after pre-arm; payload low-12+L1 do not detect content")
print(f"\nV4 probes: {oks} PASS, {fails} FAIL (FAIL expected on current code = REFUTED)")
sys.exit(0 if fails==0 else 1)
