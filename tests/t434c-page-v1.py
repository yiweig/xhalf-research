#!/usr/bin/env python3
"""T-434c PAGE-classifier (§V1-V4,V6): the attacks and the residual.

Own worlds (FakeIO(link)/bootstrap(link)):
  [A] HEAP-residue attack: a stale-heap residue at the aligned invariant
      PA (0x7CE00000, stocked PEM + PEM head + continuation, present
      in place of a page-cache copy) + a genuine fragment pair ->
      WATCH the residual: scan classes it PAGE and the session swaps
      THERE. Bounded live cost only (RAM-only, power-cycle clears, no
      flash) — proved end-to-end in-world.
  [B] Two-PAGE pairs (residue + genuine page copy) -> AMBIGUOUS rc 7
      (the exactly-one guard in classify_hits): the residue case is
      caught when the true page copy is also visible.
  [C] Run-4 live shape (malloc-shaped before + zero tail + head) ->
      PAGE (the retired veto verified dead in source, and behaviorally).
  [D] Head wrong (zeros) -> OTHER fail-closed.
  [E] Singleton (invariant hit, no continuation) -> OTHER / AMBIGUOUS.
  [F] Harvest origin: _harvest_context's head == the span's first 64 B
      (the second R-final read's bytes at the PA itself; no new reads).
  [G] Design fidelity: §4.2 + E-row-9; O-NR HEAP retired; "(HEAP
      included)" parentheticals kept (my disposition: history, operative
      triggers character-identical — see checks).

  python3 tests/t434c-page-v1.py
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
MAL = b"\x40\x00\x00\x00" + b"\x00" * 60  # size word: nonzero, 8-aligned, 0x40

def world(r40_before=None, r40_after=None, extra_pem_pages=(0x7D000000,)):
    ram = {}
    F.plant_l1(ram); F.plant_slot(ram)
    F.plant(ram, R40 - 64, r40_before if r40_before is not None else b"\x00" * 64)
    F.plant(ram, R40, STOCK)
    F.plant(ram, R40 + 451, r40_after if r40_after is not None else b"\x11" * 256)
    F.plant(ram, R60 - 64, b"A" * 64)
    F.plant(ram, R60, STOCK)
    F.plant(ram, R60 + 451, b"B" * 256)
    F.plant(ram, 0x7D000000 - 64, b"\x00" * 64)
    for p in extra_pem_pages:
        F.plant(ram, p, STOCK)
        F.plant(ram, p + 451, b"\x11" * 256)
    for (gate, res, bA, state, mbox, bB) in [(1, 1, 0x6040, 0, 0, 0x6040)]:
        F.wr32_of(ram, 0x40E48C2C, gate); F.wr32_of(ram, 0x40E48C30, res)
        F.wr32_of(ram, 0x40E48D20, bA); F.wr32_of(ram, 0x40E48D58, state)
        F.wr32_of(ram, 0x5FC04000, mbox); F.wr32_of(ram, 0x5FC041B0, bB)
    link, codes = F.make_link(ram)
    return ram, link, codes

# [C] run-4 live shape first: the veto is retired, behaviorally and in source.
SRC = open(D.__file__).read()
fn = SRC.split("def classify_hits", 1)[1].split("def _looks_like_malloc", 1)[0]
chk("C classify_hits never calls the retired surroundings (source)",
    "_looks_like_malloc" not in fn and "pagebase_ok" not in fn.replace("pagebase_ok\": data2", "X"))
chk("C classify_hits depends on pairing + invariant + head only",
    "head_ok" in fn and "0x000" in fn and "0x33E" in fn
    and "pa + 27" in fn)
# context with the run-4 live shape (malloc surroundings + zero tail + head)
HEAD = b"-----BEGIN PUBLIC KEY-----" + STOCK[26:64]
hits = [R40, R40 + 27, R60, R60 + 27]
ctx_live = {
    R40: {"before": MAL, "after": b"\x00" * 256, "head": HEAD, "pagebase_ok": False, "zerorun": True},
    R60: {"before": b"\x22" * 64, "after": b"\x33" * 256, "head": HEAD, "pagebase_ok": True, "zerorun": False},
}
r40, r60, other, labels, _ = D.classify_hits(hits, ctx_live)
chk("C run-4 live shape -> PAGE+FRAGMENT (surroundings ignored)",
    r40 == R40 and r60 == R60 and labels[R40] == "PAGE")

# [D] head wrong -> OTHER fail-closed.
ctx_bad = dict(ctx_live)
ctx_bad[R40] = {"before": MAL, "after": b"\x00" * 256, "head": b"\x00" * 64, "pagebase_ok": False, "zerorun": True}
r40d, r60d, _, labels_d, _ = D.classify_hits(hits, ctx_bad)
chk("D wrong PEM head -> OTHER (r40 None)", r40d is None and labels_d[R40] == "OTHER")

# [E] singleton: invariant hit without continuation -> never a class.
sing = [R60, R60 + 27]  # only the fragment pair; no page pair at all
r40e, r60e, other_e, labels_e, _ = D.classify_hits(
    [0x7CE00000, R60, R60 + 27],
    {0x7CE00000: ctx_live[R40], R60: ctx_live[R60]})
chk("E singleton page (no continuation) is OTHER, not PAGE",
    r40e is None and labels_e[0x7CE00000] == "OTHER" and 0x7CE00000 in other_e and r60e == R60)
# and a full-session singleton world (no page PA anywhere) aborts rc 7.
ram, link, codes = world(extra_pem_pages=())
# remove R40's PEM by zeroing it (no continuation appears)
for a in range(R40, R40 + 451):
    ram[a] = 0
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("E singleton world aborts rc 7 (no arm)", rc == 7)

# [A] HEAP-residue attack proven end-to-end.
ram, link, codes = world(r40_before=MAL, r40_after=b"\x00" * 256, extra_pem_pages=())
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("A residue world (heap surroundings + head + continuation) swaps in-world (rc 0)",
    rc == 0)
# [B] two PAGE pairs -> ambiguous abort (the exactly-one constraint).
ram, link, codes = world(extra_pem_pages=(0x7D000000,))  # second pem page at 0x7D000000
rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
chk("B two PAGE pairs -> AMBIGUOUS abort (rc 7, exactly-one guard)", rc == 7)

# [F] harvest origin: head == span's first 64 B, same R-final reads.
H = open if False else None
chk("F harvest reads (pa-64,64),(pa+451,256),(page,64),(pa,64) + head=data2[64:]",
    '@@' not in SRC and '[(pa - 64, 64, desc_for(pa - 64)),' in SRC
    and "(pa + 451, 256, desc_for(pa + 451))" in SRC
    and "[(page, 64, desc_for(page)), (pa, 64, desc_for(pa))]" in SRC
    and '"head": data2[64:]' in SRC)
# Behavioral: harvest on the session world yields the span's first 64 B.
ram, link, codes = world()
mod, io, ga, ch = F.bootstrap(link)
ctxg = D._harvest_context(mod, io, link, ga, ch, R40, lambda *a: None)
chk("F _harvest_context head == span's first 64 B (PEM heads at +0)",
    ctxg is not None and ctxg["head"] == STOCK[:64]
    and ctxg["head"][:26] == b"-----BEGIN PUBLIC KEY-----")

# [G] design fidelity.
DES = open(os.path.join(REPO, "research", "patches", "T-430-swap-design-rev2.md")).read()
PRE_DES = subprocess.run(["git", "show", "f0a3dd4^:research/patches/T-430-swap-design-rev2.md"],
                         capture_output=True, text=True, cwd=REPO).stdout
chk("G §4.2 restated (low-12 primary + head confirmation + veto retired)",
    "the low-12 invariant is the PRIMARY class" in DES
    and "surroundings veto is retired" in DES)
chk("G Appendix E row 9 present", "| 9 |" in DES and "signal priority" in DES)
nrows = [ln for ln in DES.splitlines() if ln.startswith("| O-NR |")]
chk("G O-NR's HEAP sentence retired (line names OTHER-classification now)",
    nrows and "HEAP retired" in nrows[0] and "heap-surroundings hits are OTHER-classified" in nrows[0])
nocc = DES.count("(HEAP included)")
chk("G '(HEAP included)' parentheticals kept as history (present > 0)",
    nocc >= 2)
PRE_OAMB = next(ln for ln in PRE_DES.splitlines() if ln.startswith("| O-AMB |"))
POST_OAMB = next(ln for ln in DES.splitlines() if ln.startswith("| O-AMB |"))
chk("G O-AMB operative no-pairs clause unchanged (pre/post identical core)",
    "any OTHER hit with no PAGE+FRAGMENT pair" in PRE_OAMB
    and "any OTHER hit with no PAGE+FRAGMENT pair" in POST_OAMB
    and "Row-5 gates" in PRE_OAMB and "Row-5 gates" in POST_OAMB
    and "(HEAP included)" in PRE_OAMB and "(HEAP included)" in POST_OAMB)
print(f"(note: {nocc} '(HEAP included)' in design; operative triggers identical — my disposition: dead history, KEEP.)")

print(f"\nt434c-page-v1: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
