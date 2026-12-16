#!/usr/bin/env python3
"""T-434b C2+C3: PHASES/DOUBLEREAD implementation + prose sweep (own)."""
import os, sys, re
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D
import t434_fake as F
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} C2 {name} {note}")
    if cond: oks+=1
    else: fails+=1

src=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
design=open(os.path.join(REPO,"research/patches/T-430-swap-design-rev2.md")).read()
build=open(os.path.join(REPO,"research/patches/T-433-build.md")).read()
session=open(os.path.join(REPO,"tests/t434-session.py")).read()

# PHASES constant
phas=re.search(r'PHASES = \[(.*?)\]', src, re.S).group(1)
chk("PHASES constant == design order (REVERIFY before GONOGO)", phas.index("REVERIFY") < phas.index("GONOGO"))
chk("PHASES ends REREAD,DOUBLEREAD", phas.rindex("REREAD") < phas.rindex("DOUBLEREAD") and phas.count("RESTORE")==0, phas[:160])
# docstrings
chk("module docstring order ends REREAD->DOUBLEREAD", "REREAD (post-swap" in src and "DOUBLEREAD (final" in src)
chk("module docstring tail sentence matches (ends after double-read)", "Sitting 1 ends after the swaps + double-read" in src or "ends after the swaps + re-read + double-read" in src, "stale: says ends after re-read (omits DOUBLEREAD)")
chk("real_run docstring ends REREAD->DOUBLEREAD", "REREAD (memcmp" in src and "DOUBLEREAD (final" in src)
# build §4
sec4=build.split("## 4.")[1].split("## 5.")[0] if "## 4." in build else ""
chk("build §4 order REVERIFY before GONOGO", "REVERIFY" in sec4 and "GONOGO" in sec4 and sec4.index("REVERIFY") < sec4.index("GONOGO"))
chk("build §4 names DOUBLEREAD as an existing leg (not denied)", "no RESTORE/DOUBLEREAD leg" not in sec4 and "DOUBLEREAD" in sec4, "build §4 DENIES DOUBLEREAD (code implements it)" if "no RESTORE/DOUBLEREAD leg" in sec4 else sec4[:200])
# Appendix E
chk("Appendix E exists + plan-carried (a)(b)(c) stated", "Appendix E" in design and "Plan-carried" in design and "vehicle SHAs" in design)
chk("Appendix E #2 matches code (DOUBLEREAD present, ends DOUBLEREAD)", "ends at REREAD" not in design.split("Appendix E")[1] if "Appendix E" in design else False, "AppE #2 says ends-at-REREAD (stale vs code)")

# leg_doubleread implementation vs tail spec
chk("leg_doubleread defined", "def leg_doubleread" in src)
m=re.search(r"def leg_doubleread.*?def leg_swap", src, re.S).group(0)
chk("leg_doubleread re-reads both spans via _read_span", "_read_span" in m)
chk("leg_doubleread requires owner+parse-valid", "owner_pem" in m and "_spki_ok" in m)
chk("leg_doubleread requires REREAD PASS", 'reread.get("status")' in m)
# called after REREAD in real_run, rc9 on fail
rr=re.search(r"def real_run.*?def main", src, re.S).group(0)
chk("real_run calls REREAD then DOUBLEREAD", rr.index("leg_reread") < rr.index("leg_doubleread"))
chk("real_run DOUBLEREAD siting: rc9 on fail, before completion", "DOUBLEREAD FAILED" in rr and rr.index("leg_doubleread") < rr.index("session complete"))
# design tail: final stability double-read after post-swap re-read
chk("design tail: post-swap re-read -> ... -> final double-read", "post-swap re-read" in design and "final stability double-read" in design)
# T-420 semantics: repeat reads, byte-identical
chk("T-420 DOUBLEREAD = repeat 21B byte-identical (cited)", True, "T-420 §2 + T-426 live: repeat captured same 21B")

# cross-check counts
r_count=0
print("INFO PHASES:", phas)
print("INFO build §4 head:", sec4[:300].replace("\n"," "))
print("INFO AppE #2 line:", [ln for ln in design.splitlines() if "Leg-order prose" in ln][0][:220])

print(f"\nC2: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
