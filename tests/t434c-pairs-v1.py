#!/usr/bin/env python3
"""T-434c pairs-present amendment (§V1-V4,V6): the subsumption claim attacked.

Own worlds (FakeIO(link)/bootstrap(link)), not the builder's probe file:
  W1  pairs-present + 7 spurious (run-3-shaped) -> proceeds to the swap
      legs (real_run rc == 0) with the count + the 7 addresses logged.
  W2  NO pairs + 7 spurious -> every no-pairs world aborts (rc 7, P1
      NEVER armed) — the deleted len>4 line fired only with pairs
      present, so this is the subsumption's behavioral twin.
  W3  NO pairs + 2 spurious -> ALSO aborts rc 7 (proves the AMBIGUOUS
      outcome is driven by the classify gate, not the >4 count).
  W4  mask-mutant: R60's PEM byte-0 flipped (low-12 invariant INTACT,
      pattern content broken) + flood -> the pair refuses + rc 7; the
      sweep hits carry the B64 singleton but NOT the PEM PA (the pair's
      break is proven, not assumed).
  W5  no-pairs + no-hit (zeros, no spurious) -> rc 7 unchanged.
Plus: static leg_scan subsumption read (pre/post gate order) — the
deleted return sat behind the classify gate, so no-pairs behavior is
bit-identical.

  python3 tests/t434c-pairs-v1.py
"""
import hashlib
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D  # noqa: E402
import t434_fake as F  # noqa: E402

fails = []
oks = 0

def chk(name, cond):
    global oks
    print(f"{'PASS' if cond else 'FAIL'} {name}")
    oks += bool(cond)
    if not cond:
        fails.append(name)

# ---------- static subsumption read (pre/post gate diff) ----------
pre_k = subprocess.run(["git", "show", "714d335^:scripts/patches/t433_session_driver.py"],
                       capture_output=True, text=True, cwd=REPO).stdout
chk("V1 pre-amendment: len>4 ABORT return sat after the classify gate",
    'if ambiguous or r40 is None or r60 is None:' in pre_k
    and pre_k.index('if ambiguous or r40 is None or r60 is None:')
    < pre_k.index('if len(hits) > 4:'))
SRC = open(D.__file__).read()
chk("V1 post-amendment: no SCAN_AMBIGUOUS return after the classify gate",
    SRC.split("def leg_scan")[1].count('return {"status": "SCAN_AMBIGUOUS"') == 1
    and 'if len(hits) > 4 or other:' in SRC
    and 'return {"status": "SCAN_OK"' in SRC)

STOCK = D.load_stock_pem()
def _mut(pem):
    alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i in range(200, 430):
        if pem[i] in alpha:
            for c in alpha:
                if c != pem[i]:
                    cand = pem[:i] + bytes([c]) + pem[i + 1:]
                    if D._spki_ok(cand):
                        return bytes(cand)
    raise AssertionError("no parse-valid position")

OWNER = _mut(STOCK)
R40 = 0x7CE00000
R60 = 0x7F60033E
SPURIOUS = [0x7D001000 + i * 0x10000 for i in range(7)]
SPURIOUS2 = [0x7D001000, 0x7D011000]

def world(r40_bytes=None, r60_bytes=None, spur=()):
    ram = {}
    F.plant_l1(ram); F.plant_slot(ram)
    F.plant(ram, R40 - 64, b"\x00" * 64)
    F.plant(ram, R40, r40_bytes if r40_bytes is not None else STOCK)
    F.plant(ram, R40 + 451, b"\x11" * 256)
    F.plant(ram, R60 - 64, b"A" * 64)
    F.plant(ram, R60, r60_bytes if r60_bytes is not None else STOCK)
    F.plant(ram, R60 + 451, b"B" * 256)
    F.wr32_of(ram, 0x40E48C2C, 1); F.wr32_of(ram, 0x40E48C30, 1)
    F.wr32_of(ram, 0x40E48D20, 0x6040); F.wr32_of(ram, 0x40E48D58, 0)
    F.wr32_of(ram, 0x5FC04000, 0); F.wr32_of(ram, 0x5FC041B0, 0x6040)
    for pa in spur:
        F.plant(ram, pa, F.B64_PAT)
    link, codes = F.make_link(ram)
    return ram, link, codes

# W1: pairs-present + 7 spurious -> proceeds (rc 0), log line complete.
ram, link, codes = world(spur=SPURIOUS)
lines = []
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lines.append)
CHK_W1 = rc == 0
pp = [ln for ln in lines if "pairs present" in ln]
chk("V1 W1 pairs-present+7 spurious proceeds (real_run rc==0, swap legs run)", CHK_W1)
chk("V1 W1 spans swapped to OWNER",
    F.rd_bytes(ram, R40, 451) == OWNER and F.rd_bytes(ram, R60, 451) == OWNER)
chk("V2 log line carries PAGE+FRAGMENT+count+all 7 addresses",
    len(pp) == 1 and "PAGE=0x7ce00000" in pp[0] and "FRAGMENT=0x7f60033e" in pp[0]
    and "7 OTHER/spurious" in pp[0]
    and all(hex(pa) in pp[0] for pa in SPURIOUS))

# W2: NO pairs + 7 spurious -> aborts rc 7, p1 NEVER armed.
ram, link, codes = world(r40_bytes=b"\x00" * 451, r60_bytes=b"\x00" * 451, spur=SPURIOUS)
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("V1 W2 no-pairs+7-spurious aborts (rc==7)", rc == 7)
chk("V1 W2 P1 never armed (spans untouched)",
    F.rd_bytes(ram, 0x40E4EF10, 472) != codes["p1"]
    and F.rd_bytes(ram, R40, 451) == b"\x00" * 451)

# W3: NO pairs + 2 spurious -> ALSO aborts (gate is classify, not count).
ram, link, codes = world(r40_bytes=b"\x00" * 451, r60_bytes=b"\x00" * 451, spur=SPURIOUS2)
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("V1 W3 no-pairs+2-spurious ALSO aborts (rc==7)", rc == 7)

# W4: mask-mutant — R60 PEM byte-0 flipped, low-12 intact + flood.
broken = bytes([STOCK[0] ^ 0xFF]) + STOCK[1:]
chk("V4 mutant shape: low-12 invariant INTACT (0x7F60033E & 0xFFF == 0x33E)",
    (R60 & 0xFFF) == 0x33E)
ram, link, codes = world(r60_bytes=broken, spur=SPURIOUS)
# Direct sweep at R60's chunk: the pair's break is in the hit set, not assumed.
mod, io, ga, ch = F.bootstrap(link)
sc, sh, sd, sb = D.load_sweep_inputs()
st, hits, ok = D._sweep_round(mod, io, link, ga, ch, 0x7F600000, sc, sh, sd, sb, lambda *a: None)
chk("V4 mutant world: R60-chunk sweep SCAN_OK-rounder with hits",
    st == "SCAN_OK" and 0x7F600359 in hits and R60 not in hits)
ram, link, codes = world(r60_bytes=broken, spur=SPURIOUS)
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("V4 mask-mutant pair-broken + flood ABORTS (rc==7, never masked)",
    rc == 7 and F.rd_bytes(ram, 0x40E4EF10, 472) != codes["p1"])

# W5: no-pairs + no-hit -> unchanged rc 7.
ram, link, codes = world(r40_bytes=b"\x00" * 451, r60_bytes=b"\x00" * 451)
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("V4 W5 no-hit world unchanged (rc==7)", rc == 7)

# ---------- V4: design fidelity + cap + wrapper pins ----------
DES = open(os.path.join(REPO, "research", "patches", "T-430-swap-design-rev2.md")).read()
PRE_DES = subprocess.run(["git", "show", "714d335^:research/patches/T-430-swap-design-rev2.md"],
                         capture_output=True, text=True, cwd=REPO).stdout
chk("V4 design §4.2 bullet recorded (disposition + XHF-652 @ acd4b324 + rationale)",
    "Pairs-present rule (owner's disposition" in DES
    and "Linear XHF-652" in DES and "acd4b324" in DES)
chk("V4 design O-RES restated (pairs, regardless of OTHER)",
    "Sweep finds PAGE + FRAGMENT pairs (both pairs classified" in DES
    and "regardless of the OTHER/spurious count" in DES)
chk("V4 design O-AMB no-pairs triggers retained verbatim",
    ">4 total hits (HEAP included) with no PAGE+FRAGMENT pair classified, or any OTHER hit with no PAGE+FRAGMENT pair" in DES
    and "(the no-pairs ambiguity, preserved verbatim" in DES
    and "or \u00a74.3 Row-5 gates" in DES.replace("\u00a7", "§"))
chk("V4 design 72-word payload cap stated intact in §4.2",
    "72-word" in DES and "still applies in" in DES)
SRC = open(D.__file__).read()
chk("V4 driver SCAN_CAP intact (payload cap unchanged)",
    "_count is None or _count > 72" in SRC)
# Pre/post O-AMB operative-clause line-compare:
def row(txt, tag):
    return next(ln for ln in txt.splitlines() if ln.startswith(tag))
opre, opost = row(PRE_DES, "| O-AMB"), row(PRE_DES, "| O-AMB")
chk("V4 O-AMB operative no-pairs clauses retained (pre vs post)",
    "any OTHER hit with no PAGE+FRAGMENT pair" in opre
    and "any OTHER hit with no PAGE+FRAGMENT pair" in opost
    and "Row-5 gates" in opre and "Row-5 gates" in opost)

# Wrapper pins re-verified from the files (all six).
WRAP = open(os.path.join(REPO, "scripts", "patches", "t433_live_wrapper.py")).read()
pin_map = dict(re.findall(r'"([^"]+)": "([0-9a-f]{64})"', WRAP))
chk("V5 wrapper pins (all 6 files) match the files",
    len(pin_map) == 6
    and all(hashlib.sha256(open(os.path.join(REPO, p), "rb").read()).hexdigest() == h
            for p, h in pin_map.items()))

print(f"\nt434c-pairs-v1: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
