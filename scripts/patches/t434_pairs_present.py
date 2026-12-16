#!/usr/bin/env python3
"""T-434 pairs-present probes (offline; no hardware) — the owner's
disposition of the scan gate (XHF-652 @ acd4b324), enforced in the
driver's leg_scan gate.

The validation's arithmetic condition: the run-3 boot's ~9 spurious
B64/DER matches are GENUINE memory occurrences — the fixed scan finds
both true pairs AND would still trip the >4-OTHER abort. The pairs-
present rule: if the scan classifies the PAGE+FRAGMENT pairs (the
low-12 invariants R40 & 0xFFF == 0x000 / R60 & 0xFFF == 0x33E), the
spurious OTHERs do not block; the >4-OTHER abort remains for the
no-pairs case (the genuine ambiguity).

This file proves against the fake harness (tests/t434_fake.py):
  * run-3-shaped world (2 true pairs + 7 planted spurious) -> PASSES
    the scan gate to the swap legs (rc 0; OTHER count + spurious
    addresses in the log line)
  * no-pairs + spurious flood -> SCAN_AMBIGUOUS abort (rc 7), no swap
  * pair-broken mutant (one pair corrupted) + flood -> abort (rc 7):
    the pairs-present rule must not mask a broken pair
  * clean-boot world (2 true pairs, no spurious) -> unchanged (rc 0,
    no pairs-present log line)
  * no-hit world (zeros, no spurious) -> abort (rc 7), unchanged

  python3 scripts/patches/t434_pairs_present.py
"""
import os, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import t433_session_driver as D
import t434_fake as F

R40 = 0x7CE00000
R60 = 0x7F60033E
STOCK = D.load_stock_pem()


def _mutate_parse_valid(pem, start=200):
    """Flip one body character to a different valid base64 character
    (byte outside the swept pattern prefixes), keeping the PEM
    parse-valid as SPKI."""
    alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i in range(start, 430):
        if pem[i] in alpha:
            for c in alpha:
                if c != pem[i]:
                    cand = pem[:i] + bytes([c]) + pem[i + 1:]
                    if D._spki_ok(cand):
                        return bytes(cand)
    raise AssertionError("no parse-valid position found")


OWNER = _mutate_parse_valid(STOCK)
assert D._spki_ok(OWNER) and OWNER != STOCK

# 7 spurious pattern homes: lone B64-pattern copies (unpaired singletons
# -> OTHER), far from the true pairs and from each other, inside the
# swept window. (A planted spurious home needs no context plants: the
# fake read vehicle serves sparse-RAM zeros, and classification never
# reaches context for an unpaired hit.)
SPURIOUS = [0x7D001000 + i * 0x10000 for i in range(7)]


def build_world(ram, r40_bytes=None, r60_bytes=None):
    F.plant_l1(ram)
    F.plant_slot(ram)
    F.plant(ram, R40 - 64, b"\x00" * 64)          # R40 before (not malloc)
    F.plant(ram, R40, r40_bytes if r40_bytes is not None else STOCK)
    F.plant(ram, R40 + 451, b"\x11" * 256)        # R40 after (non-zero)
    F.plant(ram, R60 - 64, b"A" * 64)             # R60 before (not malloc)
    F.plant(ram, R60, r60_bytes if r60_bytes is not None else STOCK)
    F.plant(ram, R60 + 451, b"B" * 256)           # R60 after (non-zero)
    F.wr32_of(ram, 0x40E48C2C, 1)      # gate=1
    F.wr32_of(ram, 0x40E48C30, 1)      # result=1 (RESTORE-A)
    F.wr32_of(ram, 0x40E48D20, 0x6040) # blobA bit6=1
    F.wr32_of(ram, 0x40E48D58, 0)      # state=0
    F.wr32_of(ram, 0x5FC04000, 0)      # mailbox=0 (no B)
    F.wr32_of(ram, 0x5FC041B0, 0x6040) # blobB


def plant_spurious(ram):
    for pa in SPURIOUS:
        F.plant(ram, pa, F.B64_PAT)


def run_pairs_present():
    ram = {}
    build_world(ram)
    plant_spurious(ram)
    link, _ = F.make_link(ram)
    lines = []
    rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lines.append)
    assert rc == 0, f"pairs-present session rc={rc} (expected 0)"
    assert F.rd_bytes(ram, R40, 451) == OWNER, "R40 span != owner PEM"
    assert F.rd_bytes(ram, R60, 451) == OWNER, "R60 span != owner PEM"
    assert any("pairs present" in ln and "7 OTHER/spurious" in ln
               for ln in lines), "pairs-present log line missing"
    assert any(all(hex(pa) in ln for pa in SPURIOUS) for ln in lines), \
        "spurious addresses not recorded in the log line"
    print("pairs-present PASS: rc=0 to the swap legs, 7 OTHERs recorded with addresses")


def run_no_pairs_flood():
    ram = {}
    build_world(ram, r40_bytes=b"\x00" * 451, r60_bytes=b"\x00" * 451)
    plant_spurious(ram)
    link, codes = F.make_link(ram)
    rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
    assert rc == 7, f"no-pairs flood rc={rc} (expected 7)"
    assert F.rd_bytes(ram, R40, 451) == b"\x00" * 451, "no-pairs session swapped anyway"
    assert F.rd_bytes(ram, 0x40E4EF10, 472) != codes["p1"], "P1 written despite AMBIGUOUS"
    print("no-pairs-flood PASS: rc=7, P1 never armed")


def run_pair_broken_mutant():
    ram = {}
    broken = bytes([STOCK[0] ^ 0xFF]) + STOCK[1:]  # R60 PEM pattern broken
    build_world(ram, r60_bytes=broken)
    plant_spurious(ram)
    link, codes = F.make_link(ram)
    rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
    assert rc == 7, f"pair-broken flood rc={rc} (expected 7)"
    assert F.rd_bytes(ram, R40, 451) == STOCK, "pair-broken session swapped anyway"
    assert F.rd_bytes(ram, 0x40E4EF10, 472) != codes["p1"], "P1 written despite broken pair"
    print("pair-broken-mutant PASS: rc=7, broken pair not masked by the flood")


def run_clean_boot():
    ram = {}
    build_world(ram)
    link, _ = F.make_link(ram)
    lines = []
    rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lines.append)
    assert rc == 0, f"clean-boot rc={rc} (expected 0)"
    assert not any("pairs present" in ln for ln in lines), \
        "clean boot emitted a pairs-present line"
    print("clean-boot PASS: rc=0, unchanged (no spurious to record)")


def run_no_hit():
    ram = {}
    build_world(ram, r40_bytes=b"\x00" * 451, r60_bytes=b"\x00" * 451)
    link, codes = F.make_link(ram)
    rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, lambda *a: None)
    assert rc == 7, f"no-hit rc={rc} (expected 7)"
    assert F.rd_bytes(ram, R40, 451) == b"\x00" * 451, "no-hit session swapped anyway"
    print("no-hit PASS: rc=7, unchanged")


if __name__ == "__main__":
    run_pairs_present()
    run_no_pairs_flood()
    run_pair_broken_mutant()
    run_clean_boot()
    run_no_hit()
    print("t434-pairs-present ALL PASS")
    sys.exit(0)
