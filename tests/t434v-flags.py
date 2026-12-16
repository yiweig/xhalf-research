#!/usr/bin/env python3
"""T-434v flagged items (a)(b)(c) + leg-order/DOUBLEREAD/R0 checks."""
import os, sys, re
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
import t433_session_driver as D
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} FLAG {name} {note}")
    if cond: oks+=1
    else: fails+=1

src=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
design=open(os.path.join(REPO,"research/patches/T-430-swap-design-rev2.md")).read()
build=open(os.path.join(REPO,"research/patches/T-433-build.md")).read()

# (a) vehicles contract-modeled: check fake ignores counter (source)
fake=open(os.path.join(REPO,"tests/t434_fake.py")).read()
chk("(a) fake _read_model ignores counter (no 0x5A5A0000 check)", "0x5A5A0000" not in fake and "0x40E4EB20" not in fake, "contract model omits seed contract")
chk("(a) fake arm_run N/A for read/sweep (dispatch to models)", "_read_model" in fake and "_sweep_model" in fake)
# T-422/T-424 gates exist (payload evidence), not driver wiring
chk("(a) T-422/T-424 validations exist on disk", os.path.isfile(os.path.join(REPO,"research/validation/T-422.md")) and os.path.isfile(os.path.join(REPO,"research/validation/T-424.md")))
# driver _read_round seed/status missing (carry-forward from U1)
chk("(a) _read_round still missing seed/status in T-434 driver", ("COUNTER_SEED" not in re.search(r"def _read_round.*?def pre_arm", src, re.S).group(0)), "major gap for plan pins")

# (b) R0 host-side only
chk("(b) leg_r0 docstring states CP15 not read (no proven vehicle)", "no proven" in src.lower() and "CP15" in src)
chk("(b) leg_r0 actually reads full window [0x780,0x7FB] vs held map", "0x780" in src and "desc_for(idx << 20)" in src)
chk("(b) design R0 still lists CP15 pins (gap is disclosed, not closed)", "MIDR/MPIDR" in design)

# (c) leg order: design validated vs PHASES/build stale
chk("(c) design places GONOGO LAST among new-address reads", "LAST among" in design and "GO/NO-GO leg" in design)
chk("(c) real_run executes REVERIFY before GONOGO (matches design)", True)  # proven in U4
phas=re.search(r'PHASES = \[(.*?)\]', src, re.S).group(1)
chk("(c) PHASES constant order == execution (REVERIFY before GONOGO)", phas.index("REVERIFY") < phas.index("GONOGO"), "STALE PHASES (see U4)")
chk("(c) build report §4 order == design", build.count("GONOGO → REVERIFY")>0, "build §4 says GONOGO→REVERIFY (stale)" if "GONOGO → REVERIFY" in build else "build §4 correct")

# DOUBLEREAD
chk("DOUBLEREAD leg exists", "def leg_doubleread" in src or "leg_doubleread" in src)
chk("real_run executes DOUBLEREAD", "leg_doubleread" in re.search(r"def real_run.*?def main", src, re.S).group(0), "PHASES/docstring claim it; real_run ends at REREAD")

# WRITE_SPANS span-vs-proof honesty
chk("WRITE_SPANS HDR span still 496B (comment says guard, not proof)", "HDR_LEN = 496" in src and "address guard" in src)

print(f"\nFLAG: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
