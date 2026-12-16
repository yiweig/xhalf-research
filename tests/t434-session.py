#!/usr/bin/env python3
"""T-434 unit-4 session proof (offline; no hardware): a fake-link
full-session run of the driver's real_run showing every leg
executing (R0 -> SCAN -> REVERIFY-advisory -> GONOGO -> SWAP ->
REREAD), the classification harvested via classify_hits, the
payload status read at OUT+0x24 and gated (abort on any non-1),
and the REAL hook-restore result in every record — plus the
validator's session-level refutations as negative cases.

  python3 tests/t434-session.py

Order note: REVERIFY runs BEFORE GONOGO per design §4/§4.4 (the
advisory re-reads are new-address reads ahead of the GO leg, which
is LAST among them); the charter's shorthand listed GONOGO first.
Negative cases (each must abort, never report OK):
  * two PAGE pairs          -> SCAN AMBIGUOUS abort (rc 7), no swap
  * go/no-go NO-GO flags    -> NO-GO abort (rc 8), no swap
  * in-gap span corruption  -> P2 F0, abort + restored (rc 5)
  * non-stock span          -> pre-arm REFUSE (rc 6), no swap
  * P2 without P1           -> E1 / PAYLOAD_REFUSED, never OK
  * failed hook restore     -> record hook_restore=FAIL (not PASS)
"""
import os, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import t433_session_driver as D
import t434_fake as F

R40 = 0x7CE00000
R60 = 0x7F60033E
STOCK = D.load_stock_pem()
# One byte outside the swept pattern prefixes (PEG header at +0,
# B64 prefix at +27..+58): the owner span classifies as a valid PAGE
# pair but differs from stock, so the pre-arm MUST refuse it.
def _mutate_parse_valid(pem, start=200):
    """Flip one body character to a different valid base64 character
    (byte outside the swept pattern prefixes: PEM header at +0, B64
    prefix at +27..+58), keeping the PEM parse-valid as SPKI."""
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


def build_world(ram, second_page=False, gonogo=(1, 1, 0x6040, 0, 0, 0x6040),
                r40_bytes=None, r60_bytes=None):
    F.plant_l1(ram)
    F.plant(ram, R40 - 64, b"\x00" * 64)          # R40 before (not malloc)
    F.plant(ram, R40, r40_bytes if r40_bytes is not None else STOCK)
    F.plant(ram, R40 + 451, b"\x11" * 256)        # R40 after (non-zero)
    F.plant(ram, R60 - 64, b"A" * 64)             # R60 before (not malloc)
    F.plant(ram, R60, r60_bytes if r60_bytes is not None else STOCK)
    F.plant(ram, R60 + 451, b"B" * 256)           # R60 after (non-zero)
    if second_page:
        P2 = 0x7CF00000
        F.plant(ram, P2 - 64, b"\x00" * 64)
        F.plant(ram, P2, STOCK)
        F.plant(ram, P2 + 451, b"\x11" * 256)
    gate, result, blobA, state, mailbox, blobB = gonogo
    F.wr32_of(ram, 0x40E48C2C, gate)
    F.wr32_of(ram, 0x40E48C30, result)
    F.wr32_of(ram, 0x40E48D20, blobA)
    F.wr32_of(ram, 0x40E48D58, state)
    F.wr32_of(ram, 0x5FC04000, mailbox)
    F.wr32_of(ram, 0x5FC041B0, blobB)


def run_nominal():
    ram = {}
    build_world(ram)
    link, codes = F.make_link(ram)
    lines = []
    rc = D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lines.append)
    assert rc == 0, f"nominal session rc={rc}"
    assert F.rd_bytes(ram, R40, 451) == OWNER, "R40 span != owner PEM"
    assert F.rd_bytes(ram, R60, 451) == OWNER, "R60 span != owner PEM"
    assert F.rd32_of(ram, 0x3F004000 + 4 * 0x7CE) == 0x7CE1D406, "R40 slot not stock"
    assert F.rd32_of(ram, 0x3F004000 + 4 * 0x7F6) == 0x7F61D406, "R60 slot not stock"
    order = ["leg R0", "leg SCAN", "leg REVERIFY (advisory)", "leg GONOGO",
             "leg SWAP", "leg REREAD", "leg DOUBLEREAD"]
    pos = [next(i for i, ln in enumerate(lines) if ln.startswith(t)) for t in order]
    assert pos == sorted(pos), f"leg order wrong: {pos}"
    assert any("GONOGO_GO" in ln or ("RESTORE-A" in ln) for ln in lines), "GO evidence missing"
    assert any(ln.startswith("scan:") and f"PAGE={0x7CE00000}" in ln
               and f"FRAGMENT={0x7F60033E}" in ln for ln in lines), \
        "classification not harvested"
    assert any("session complete" in ln for ln in lines), "completion line missing"
    print(f"nominal PASS: rc=0, all 6 legs in order, spans==owner, slots=stock "
          f"({link.triggers} rounds)")


def run_ambiguous():
    ram = {}
    build_world(ram, second_page=True)
    link, codes = F.make_link(ram)
    rc = D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lambda *a: None)
    assert rc == 7, f"ambiguous session rc={rc} (expected 7)"
    assert F.rd_bytes(ram, R40, 451) == STOCK, "ambiguous session swapped anyway"
    p1w = [e for e in link.log if e[0] == "write" and e[1] == D.INST_OFF]
    assert F.rd_bytes(ram, 0x40E4EF10, 472) != codes["p1"], "P1 image written despite AMBIGUOUS"
    print("ambiguous PASS: rc=7, P1 never armed")


def run_nogo():
    ram = {}
    build_world(ram, gonogo=(1, 0, 0, 0, 0, 0))  # gate=1, result=0 -> RELEASE-FAILED
    link, codes = F.make_link(ram)
    rc = D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lambda *a: None)
    assert rc == 8, f"NO-GO session rc={rc} (expected 8)"
    assert F.rd_bytes(ram, R40, 451) == STOCK, "NO-GO session swapped anyway"
    print("nogo PASS: rc=8 (RELEASE-FAILED), no swap")


def run_gap_evict():
    ram = {}
    build_world(ram)
    link, codes = F.make_link(ram)
    done = {"hit": False}

    def evict(link, n):
        img = F.rd_bytes(link.ram, 0x40E4EF10, 472)
        if img == codes["p1"] and not done["hit"]:
            done["hit"] = True
            link.ram[R40 + 100] ^= 0xFF  # in-gap eviction: span no longer owner bytes

    link.on_trigger.append(evict)
    rc = D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lambda *a: None)
    assert done["hit"], "P1 never ran (eviction hook never fired)"
    assert rc == 5, f"gap-evict session rc={rc} (expected 5)"
    assert F.rd32_of(ram, 0x3F004000 + 4 * 0x7CE) == 0x7CE1D406, "F0 did not restore the slot"
    assert F.rd_bytes(ram, R60, 451) == STOCK, "session continued past the refusal"
    print("gap-evict PASS: rc=5 (P2 F0 refused), slot restored, R60 untouched")


def run_nonstock():
    ram = {}
    build_world(ram, r40_bytes=OWNER)  # span already owner bytes: pre-arm MUST refuse
    link, codes = F.make_link(ram)
    rc = D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lambda *a: None)
    assert rc == 6, f"non-stock session rc={rc} (expected 6)"
    assert F.rd_bytes(ram, 0x40E4EF10, 472) != codes["p1"], "P1 written despite pre-arm refusal"
    print("nonstock PASS: rc=6 (PREARM_REFUSE), no swap round armed")


def run_status_gating():
    # P2 alone (not-live): payload E1 must surface as PAYLOAD_REFUSED.
    ram = {}
    F.plant_l1(ram)
    link, codes = F.make_link(ram)
    rec, _ = D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p2"], R40, OWNER, lambda *a: None)
    assert rec["status"] == "PAYLOAD_REFUSED", rec
    assert rec["payload_status"] == 0xE1, rec
    assert rec["hook_restore"] == "PASS", rec

    class BadRestore(F.FakeMod):
        def _zp_restore(self, io):
            return 0

    ram2 = {}
    F.plant_l1(ram2)
    link2, codes2 = F.make_link(ram2)
    rec2, _ = D.run_round(link2, F.FakeIO(), BadRestore(), 0, codes2["p1"], R40, OWNER, lambda *a: None)
    assert rec2["hook_restore"] == "FAIL", f"failed restore not recorded: {rec2}"
    print("status-gating PASS: P2-alone E1 -> PAYLOAD_REFUSED; failed restore -> hook_restore=FAIL")


if __name__ == "__main__":
    run_nominal()
    run_ambiguous()
    run_nogo()
    run_gap_evict()
    run_nonstock()
    run_status_gating()
    print("t434-session ALL PASS")
    sys.exit(0)
