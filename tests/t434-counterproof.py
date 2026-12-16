#!/usr/bin/env python3
"""T-434 closure re-proof: every READ leg is counter-aware.

The shipped read/sweep vehicles guard-enter only on counter ==
0x5A5A0000 at OUT+0x20 (validator-proven, ARM-executed). The
driver now seeds + accepts (status==1, counter==SEED+1, count==need)
in _read_round, mirroring T-422's run_one_round and run_round.

This test proves BOTH directions against the fake harness
(tests/t434_fake.py): against the counter-aware vehicle (aware):
every read leg accepts on stock bytes; against the dead vehicle
(dead — never enters, the unseeded live no-op): every read leg
REFUSES instead of presenting stale bytes as fresh. A driver
*without* _read_round's acceptance (the T-434 defect) would pass on
the aware fake only while the fake stayed counter-blind; the
two-way result here is what closes the session-pin gap (flag (a)).

  python3 tests/t434-counterproof.py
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
def _mutate_parse_valid(pem, start=200):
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


def build_world(ram):
    import importlib.util
    s = importlib.util.spec_from_file_location("sess", os.path.join(REPO, "tests", "t434-session.py"))
    m = importlib.util.module_from_spec(s)
    # Build the world without running its __main__ assertions.
    F.plant_l1(ram)
    F.plant_slot(ram)
    F.plant(ram, R40 - 64, b"\x00" * 64)
    F.plant(ram, R40, STOCK)
    F.plant(ram, R40 + 451, b"\x11" * 256)
    F.plant(ram, R60 - 64, b"A" * 64)
    F.plant(ram, R60, STOCK)
    F.plant(ram, R60 + 451, b"B" * 256)
    F.wr32_of(ram, 0x40E48C2C, 1)      # gate=1
    F.wr32_of(ram, 0x40E48C30, 1)      # result=1 (RESTORE-A)
    F.wr32_of(ram, 0x40E48D20, 0x6040) # blobA bit6=1
    F.wr32_of(ram, 0x40E48D58, 0)      # state=0
    F.wr32_of(ram, 0x5FC04000, 0)      # mailbox=0 (no B)
    F.wr32_of(ram, 0x5FC041B0, 0x6040) # blobB


def one(fn, vehicle):
    try:
        return fn(vehicle)
    except Exception as e:
        print(f"  EXC {type(e).__name__}: {str(e)[:100]}")
        return None


def main():
    fails = 0
    oks = 0

    def chk(name, cond):
        nonlocal oks, fails
        print(f"{'PASS' if cond else 'FAIL'} {name}")
        oks += bool(cond)
        fails += (not cond)

    quiet = lambda *a: None
    # Per-leg direct exercise: leg function(vehicle) -> outcome marker
    def leg_r0(v):
        ram = {}
        build_world(ram)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        return D.leg_r0(mod, io, link, ga, ch, quiet)["status"]

    def leg_scan(v):
        ram = {}
        build_world(ram)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        return D.leg_scan(mod, io, link, ga, ch, quiet)["status"]

    def leg_reverify(v):
        ram = {}
        build_world(ram)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        return D.leg_reverify(mod, io, link, ga, ch, (R40, R60), STOCK, quiet)["status"]

    def leg_gonogo(v):
        ram = {}
        build_world(ram)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        return D.leg_gonogo(mod, io, link, ga, ch, (R40, R60), quiet)["status"]

    def leg_prearm(v):
        ram = {}
        build_world(ram)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        return D.pre_arm(mod, io, link, ga, ch, R40, STOCK, quiet)["status"]

    def leg_reread(v):
        ram = {}
        build_world(ram)
        F.plant(ram, R40, OWNER)
        F.plant(ram, R60, OWNER)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        return D.leg_reread(mod, io, link, ga, ch, (R40, R60), OWNER, quiet)["status"]

    legs = [
        ("R0", leg_r0, "R0_PASS", "R0_FAIL"),
        ("SCAN", leg_scan, "SCAN_OK", "SCAN_STATUS"),
        ("REVERIFY", leg_reverify, "REVERIFY_ADVISORY_PASS", "REVERIFY_WARN"),
        ("GONOGO", leg_gonogo, "GONOGO_GO", "GONOGO_FAULT"),
        ("pre-arm", leg_prearm, "PREARM_PASS", "PREARM_REFUSE"),
        ("REREAD", leg_reread, "REREAD_PASS", "REREAD_FAIL"),
    ]
    def leg_doubleread(v):
        ram = {}
        build_world(ram)
        F.plant(ram, R40, OWNER)
        F.plant(ram, R60, OWNER)
        link, _ = F.make_link(ram, vehicle=v)
        mod, io, ga, ch = F.bootstrap(link)
        rr = {"status": "REREAD_PASS"}
        return D.leg_doubleread(mod, io, link, ga, ch, (R40, R60), OWNER, rr, quiet)["status"]

    legs.append(("DOUBLEREAD", leg_doubleread, "DOUBLEREAD_PASS", "DOUBLEREAD_FAIL"))
    for name, fn, want_ok, want_dead in legs:
        got = one(lambda v, fn=fn: fn(v), "aware")
        chk(f"{name} accepts on the counter-aware vehicle", got == want_ok)
        got2 = one(lambda v, fn=fn: fn(v), "dead")
        chk(f"{name} refuses on the dead (never-enter) vehicle", got2 == want_dead)

    # M1-class request corruption: a sweep request whose HDR carries
    # zeros in place of the 26-byte PEM pattern (the run-3 signature:
    # 9 B64 hits / 0 PEM hits live) must never produce a PEM pair.
    ram3 = {}
    build_world(ram3)
    F.plant(ram3, R40, STOCK)
    F.plant(ram3, R60, STOCK)
    link3, _ = F.make_link(ram3)
    bad = bytearray(40)
    struct_root = __import__("struct")
    struct_root.pack_into("<III", bad, 0, 0x31505753, R40, 0x200000)
    assert D.wr_data_exact(link3, D.HDR_OFF, bytes(bad)), "corrupt HDR write"
    F.wr32_of(ram3, 0x40E4EB20, 0x5A5A0000)
    link3._sweep_model()
    cnt = F.rd32_of(ram3, 0x40E4EB28)
    hits = [F.rd32_of(ram3, 0x40E4EB40 + 4 * i) for i in range(cnt)]
    pem_hits = [h for h in hits if F.rd_bytes(ram3, h, 26) == F.PEM_PAT]
    b64_hits = [h for h in hits if F.rd_bytes(ram3, h, 32) == F.B64_PAT]
    chk("M1 truncated-PEM request: zero PEM hits", pem_hits == [])
    chk("M1 truncated-PEM request: B64 still hits (request-class discrimination)",
        len(b64_hits) > 0)

    # Full session: aware -> rc 0 (every read leg READ_OK on stock);
    # dead -> the sitting must not proceed (fails at R0; never rc 0).
    ram = {}
    build_world(ram)
    link, _ = F.make_link(ram, vehicle="aware")
    rc = D.real_run(F.FakeMod(), F.FakeIO(link), link, OWNER, quiet)
    chk("full session rc==0 on the counter-aware vehicle", rc == 0)
    assert rc == 0, f"aware session rc={rc}"
    ram2 = {}
    build_world(ram2)
    link2, _ = F.make_link(ram2, vehicle="dead")
    rc2 = D.real_run(F.FakeMod(), F.FakeIO(link2), link2, OWNER, quiet)
    chk("full session never proceeds on the dead vehicle (rc!=0)", rc2 != 0)
    chk("full session fails at R0 on the dead vehicle (rc==10)", rc2 == 10)

    print(f"\ncounter-proof: {oks} PASS, {fails} FAIL")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
