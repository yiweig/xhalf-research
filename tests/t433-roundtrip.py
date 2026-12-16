#!/usr/bin/env python3
"""T-433/T-434 fake-link round-trip (the validator's named single best
next experiment): P1-enter -> P2-restore-stock through the REAL
transport path with readback, driving the driver's run_round for
BOTH phases (T-434 unit 3: phase-2 is transported, not re-injected).

  python3 tests/t433-roundtrip.py

Proves (offline; no hardware): the pinned phase images (472 B each,
phase-2 sha 66147bc2...) write through the driver's exact-length
4-word transport (wr_data_exact: while i+16<n blocks + n-16 overlap
tail) with per-block readback — byte-exact; the 32 B REQ header
writes ONLY at the HDR gap; emulating the TRANSPORTED bytes from RAM
(no file re-injection, no direct-RAM counter reseeding — each round
seeds itself through the driver's wr_blocks seed) ends memcmp-exact
+ restored-stock + verified (status 1 at OUT+0x24).
"""
import os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import t433_session_driver as D
import t434_fake as F

P1_SHA = "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_SHA = "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"


def main():
    ram = {}
    F.plant_l1(ram)
    F.plant_slot(ram)
    link, codes = F.make_link(ram)
    mod, io, guarded_at, chosen = F.bootstrap(link)
    assert D._sha(codes["p1"]) == P1_SHA and D._sha(codes["p2"]) == P2_SHA, \
        "frozen payload bytes drifted (fail-closed)"
    assert len(codes["p1"]) == 472 and len(codes["p2"]) == 472, "frozen phase sizes drifted"

    pa = 0x7CE00000
    pem = bytes((i * 11 + 7) & 0xFF for i in range(451))
    stock_slot = D.l1_word_for(pa)

    # PHASE-1 through run_round: transport (wr_data_exact + readback)
    # + driver counter seed + emulation of the transported image.
    rec1, _ = D.run_round(link, io, mod, guarded_at, chosen, codes["p1"], pa, pem)
    assert rec1["status"] == "OK", f"P1 round failed: {rec1}"
    assert F.rd_bytes(ram, 0x40E4EF10, 472) == codes["p1"], \
        "P1 transported window != file bytes (transport broke)"
    st1 = F.rd32_of(ram, 0x40E4EB24)
    assert st1 == 1, f"P1 status {st1:#x} != 1 (P1-enter failed)"
    assert F.rd32_of(ram, 0x3F004000 + 4 * ((pa >> 20) & 0xFFF)) == \
        ((pa >> 20) << 20) | 0x15406, "P1 did not leave the remap live"

    # PHASE-2 through run_round: P2 is transported through the same
    # wr_data_exact path (not loaded from file into RAM); run_round
    # reseeds the counter itself; the transported P2 bytes execute.
    rec2, _ = D.run_round(link, io, mod, guarded_at, chosen, codes["p2"], pa, pem)
    assert rec2["status"] == "OK", f"P2 round failed: {rec2}"
    assert F.rd_bytes(ram, 0x40E4EF10, 472) == codes["p2"], \
        "P2 transported window != file bytes (P2 never transported)"
    st2 = F.rd32_of(ram, 0x40E4EB24)
    slot = F.rd32_of(ram, 0x3F004000 + 4 * ((pa >> 20) & 0xFFF))
    assert st2 == 1, f"P2 status {st2:#x} != 1 (P2 restore failed)"
    assert slot == stock_slot, f"slot {slot:#x} != stock {stock_slot:#x}"
    assert F.rd_bytes(ram, pa, 451) == pem, "span != PEM"
    assert link.pops >= 2, f"expected pops >= 2, got {link.pops}"
    # Each round's counter seed went through the driver path (a write
    # to the +0x20 seed block per round — the test never reseeds RAM).
    seeds = [e for e in link.log if e[0] == "write" and e[1] == D.OUT_OFF + 0x20]
    assert len(seeds) == 2, f"expected 2 driver-path counter seeds, got {len(seeds)}"
    print(f"round-trip PASS: P1 status=1 remap-live, P2 status=1 restored={stock_slot:#x}, "
          f"span==PEM, both phases transported byte-exact via run_round")
    return 0


if __name__ == "__main__":
    sys.exit(main())
