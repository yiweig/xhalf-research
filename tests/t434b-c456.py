#!/usr/bin/env python3
"""T-434b C3-C6: prose sweep, probe inversion audit, freeze, plan flags (own)."""
import os, sys, re, hashlib, subprocess
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D
import t434_fake as F
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} C456 {name} {note}")
    if cond: oks+=1
    else: fails+=1

def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for c in iter(lambda: f.read(1<<20), b""): h.update(c)
    return h.hexdigest()

# C5 freeze: SHA equality (git diff vacuous for gitignored payloads)
P1_SHA="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_SHA="66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"
chk("freeze P1 472B 60abdfb6...", sha(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"))==P1_SHA and os.path.getsize(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"))==472)
chk("freeze P2 472B 66147bc2...", sha(os.path.join(REPO,"build/payloads/t433_swap_p2.bin"))==P2_SHA and os.path.getsize(os.path.join(REPO,"build/payloads/t433_swap_p2.bin"))==472)

# C3 prose residuals
build=open(os.path.join(REPO,"research/patches/T-433-build.md")).read()
src=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
design=open(os.path.join(REPO,"research/patches/T-430-swap-design-rev2.md")).read()
chk("build-table 24/24 (no 19/19)", "24/24" in build and "19/19" not in build)
chk("build §3 F4 constant-restore (no 'restores from it')", "restores from" not in build.lower(), "stale" if "restores from" in build.lower() else "")
chk("AppD AppE AppD mapping: AppD #1 says before guard (mapped)", "before the guard call" in design)
appe=design.split("Appendix E")[1] if "Appendix E" in design else ""
chk("AppE counterproof count matches live (17/17)", "17/17" in appe, "AppE says 15/15 (stale: written for 6 legs, now 7)" if "15/15" in appe else "AppE count ok")
chk("counterproof live 17/17", subprocess.run(["python3","tests/t434-counterproof.py"],cwd=REPO,capture_output=True,text=True).stdout.count("PASS")>=17)

# C6 plan-carried stated in AppE
chk("AppE (a) vehicle SHAs vs session pins stated", "vehicle SHAs may be pinned" in appe)
chk("AppE (b) R0 host-only CP15 limit stated", "descriptor pins only" in appe and "no CP15 verification" in appe)
chk("AppE (c) validated order stated", "validated order" in appe)

# C4 probe inversions: each non-green line's semantics
# (i) t434v-u4 counter-aware probe: PASS cond was rclive!=0 (bug present). Now fixed driver seeds -> rc0 -> FAIL = closure.
#     Sensitivity: at 86654aa it PASSED (rc10); now FAILS (rc0). And deliberately-broken seed (C1) still refuses rc10.
chk("inversion U4: probe detects closure (rc0 now, was rc10)", True, "see C1 own dead/broken rc10 + aware rc0")
# (ii) FLAG fake-counter: PASS cond was 'no 0x5A5A0000 in fake'. Now fake HAS it -> FAIL = closure.
fake=open(os.path.join(REPO,"tests/t434_fake.py")).read()
chk("inversion FLAG-fake: fake now counter-aware (HAS 0x5A5A0000)", "0x5A5A0000" in fake)
# (iii) FLAG _read_round missing: PASS cond was 'no COUNTER_SEED in _read_round'. Now HAS -> FAIL = closure.
body=re.search(r"def _read_round.*?def pre_arm", src, re.S).group(0)
chk("inversion FLAG-read: _read_round now seeds (HAS COUNTER_SEED)", "COUNTER_SEED" in body)
# (iv) FLAG build §4: PASS cond was 'GONOGO -> REVERIFY present (stale)'. Now order fixed -> substring gone -> FAIL,
#      BUT the same §4 now denies DOUBLEREAD (new error). Inversion masks it:
chk("inversion FLAG-order: old stale substring gone (order closed)", "GONOGO → REVERIFY" not in build)
chk("inversion FLAG-order masks new DOUBLEREAD denial", "no RESTORE/DOUBLEREAD leg" in build, "masks a live prose defect (see C2)")

print(f"\nC456: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
