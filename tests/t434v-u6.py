#!/usr/bin/env python3
"""T-434v U6: pin hygiene sweep (own re-derivation)."""
import os, sys, json, subprocess, hashlib
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} U6 {name} {note}")
    if cond: oks+=1
    else: fails+=1

P1_SHA="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_SHA="66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"
def sha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for c in iter(lambda: f.read(1<<20), b""): h.update(c)
    return h.hexdigest()

p1p=os.path.join(REPO,"build/payloads/t433_swap_p1.bin")
p2p=os.path.join(REPO,"build/payloads/t433_swap_p2.bin")
chk("files: P1 472B 60abdfb6...", os.path.getsize(p1p)==472 and sha(p1p)==P1_SHA)
chk("files: P2 472B 66147bc2...", os.path.getsize(p2p)==472 and sha(p2p)==P2_SHA)

# freeze: git diff empty on payloads vs 0074acd (and vs HEAD)
r1=subprocess.run(["git","diff","0074acd..HEAD","--","build/payloads/"],cwd=REPO,capture_output=True,text=True)
chk("git diff 0074acd..HEAD empty on build/payloads (freeze)", r1.stdout.strip()=="", r1.stdout[:200])
r2=subprocess.run(["git","diff","HEAD","--","build/payloads/"],cwd=REPO,capture_output=True,text=True)
chk("git diff HEAD empty (working tree clean on payloads)", r2.stdout.strip()=="")

# manifest agrees with files
man=json.load(open(os.path.join(REPO,"build/payloads/t433-manifest.json")))
# find swap entries (keys may vary; search text for shas)
mtext=open(os.path.join(REPO,"build/payloads/t433-manifest.json")).read()
chk("manifest carries P1 sha", P1_SHA in mtext)
chk("manifest carries P2 sha 66147bc2...", P2_SHA in mtext)
chk("manifest does NOT carry old P2 0ef5affb", "0ef5affb60ae18c47a4582d63ce3ca0b3708c4f7153be543a1fd8350322ec91b" not in mtext)

# sweep for stale pins/sizes across design/build/driver/roundtrip
files={
 "design": os.path.join(REPO,"research/patches/T-430-swap-design-rev2.md"),
 "build": os.path.join(REPO,"research/patches/T-433-build.md"),
 "driver": os.path.join(REPO,"scripts/patches/t433_session_driver.py"),
 "roundtrip": os.path.join(REPO,"tests/t433-roundtrip.py"),
}
texts={k:open(v).read() for k,v in files.items()}

# 1. old P2 hash must not appear as a pin (only as historical note in changelog if allowed)
for k,t in texts.items():
    chk(f"{k}: no old P2 hash 0ef5affb as pin", "0ef5affb60ae18c47a4582d63ce3ca0b3708c4f7153be543a1fd8350322ec91b" not in t)
# 2. stale sizes as pin claims: "456 B" for P2, "448 B" + "420 B" for phases, "472/456", "472 B + 456 B"
# allowed: Appendix D changelog describing the fix itself ("§3.1's stale 448/420, Appendix C's stale 472+456") — not a pin
def pin_claims(t):
    bad=[]
    for i,ln in enumerate(t.splitlines(),1):
        if "456" in ln and "472 B" in ln:
            low=ln.lower()
            if "stale" in low and ("changelog" in low or "pin hygiene" in low or "§3.1" in ln or "appendix" in low):
                continue  # self-description of the fix, not a pin
            bad.append((i,ln.strip()[:160]))
    return bad
for k,t in texts.items():
    bad=pin_claims(t)
    chk(f"{k}: no '472...456' stale pin lines (excl. changelog self-desc)", len(bad)==0, str(bad)[:300])

# 3. design §3.1 + AppC must say 472+472
d=texts["design"]
chk("design §3.1 says phase-1 472 + phase-2 472", "phase-1 **472 B**" in d and "phase-2 **472 B**" in d)
chk("design AppC says 472 B + 472 B", "472 B + 472 B" in d)
# 448/420 as sizes (exclude T-420 citations and Appendix D self-description)
stale448=[]
for i,ln in enumerate(d.splitlines(),1):
    if ("448 B" in ln or "420 B" in ln) and "stale" not in ln.lower() and "T-420" not in ln and "Appendix D" not in ln:
        stale448.append((i,ln.strip()[:120]))
chk("design has no 448/420 stale phase sizes (excl. T-420 + AppD self-desc)", len(stale448)==0, str(stale448)[:300])
chk("design AppD #6 names 472/66147bc2...", "66147bc2" in d)

# 4. build report pins
b=texts["build"]
chk("build table P2 472B + 66147bc2...", "472 B" in b and "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4" in b)
chk("build gates 75/75", "75/75" in b or "75 PASS" in b)
chk("build simulate 24/24", "24/24" in b)
# stale: table still says 19/19? (known issue to report)
chk("build table simulate count current (24/24, not 19/19)", "19/19" not in b, "STALE 19/19 present" if "19/19" in b else "")
chk("build §3 F4 wording restores-constant (not 'restores from it' tautology)", "restores from" not in b.lower() or "CONSTANT" in b or "constant" in b.lower())

# 5. driver/roundtrip docstrings: 496B blob stale? (must say 32B header only, never 496 blob)
dr=texts["driver"]
chk("driver docstring says 32B REQ header (not 496B blob as write)", "32B REQ header" in dr)
chk("driver code writes REQ 32B only (no 496 blob write)", "wr_data_exact(link, HDR_OFF, req)" in dr)
rt=texts["roundtrip"]
chk("roundtrip docstring says 472B each (not 472/456)", "472 B each" in rt and "456" not in rt)

# 6. gate/simulate counts: re-run and compare to prose
r=subprocess.run(["python3","scripts/patches/t433_session_driver.py","--simulate"],cwd=REPO,capture_output=True,text=True)
chk("simulate 24/24 live", "24 pass" in r.stdout, r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr[:200])
r2=subprocess.run(["python3","scripts/patches/t433_gates.py"],cwd=REPO,capture_output=True,text=True)
chk("gates 75/75 live", "75 PASS" in r2.stdout, r2.stdout.strip().splitlines()[-1] if r2.stdout else r2.stderr[:200])

print(f"\nU6: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
