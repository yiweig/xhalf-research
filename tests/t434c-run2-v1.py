#!/usr/bin/env python3
"""T-434c run-2 V1+V2: acceptance verified against BOTH live logs.

Primary data (the logs, not the builder's code):
  run 1 (unconsumed seed): [1515847680, 2781070245, 0, 0]  = [SEED, SENTINEL, 0, 0]
  run 2 (healthy):         [1515847682, 1, 352, 0] / [1515847682, 1, 160, 0]
                           = [SEED+2, status 1, exact counts]

Checks (own re-derivation, new-shape harnesses FakeIO(link)/bootstrap(link)):
  [accept]  healthy run-2 shapes ACCEPT (end-to-end _read_round on the fake,
            and the accepted end-state RAM words pinned to the log tuples);
  [reject]  run-1 shape + genuine no-op REJECT (READ_STATUS, None data);
  [compare] T-422 run_one_round's check line == the driver's loosened shape;
  [fakes]   counter model advances SEED+2 with sources cited (T-283/X122);
  [mutants] M1 (hasattr-trigger) and M2 (tuple-int) still bite on the
            corrected fakes.

  python3 tests/t434c-run2-v1.py
"""
import hashlib
import os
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

SRC433 = open(D.__file__).read()
SRC422 = open(os.path.join(REPO, "scripts", "patches", "t422_session_driver.py")).read()
SRC424 = open(os.path.join(REPO, "scripts", "patches", "t424_session_driver.py")).read()
FAKESRC = open(os.path.join(REPO, "tests", "t434_fake.py")).read()

SEED = 0x5A5A0000
chk("V1 T-422 reference shape present (_status/_ctr/_count)",
    "if _status != 1 or _ctr == COUNTER_SEED or _count != total:" in SRC422)
chk("V1 driver read acceptance == T-422 shape (loosened counter)",
    "sb[1] != 1 or sb[0] == COUNTER_SEED or sb[2] != need" in SRC433)
chk("V1 driver swap acceptance loosened (status + unadvanced-counter refuse)",
    "payload_status != 1 or (status_words is not None" in SRC433
    and "status_words[0] == COUNTER_SEED" in SRC433)
chk("V1 driver swap acceptance records counter", 'rec["counter"]' in SRC433)
chk("V1 driver sweep acceptance already advanced-only (F5, T-424 parity)",
    "_status != 1 or _ctr == COUNTER_SEED" in SRC433)
chk("V1 no remaining +1-exactness demand in driver acceptance",
    "sb[0] != COUNTER_SEED + 1" not in SRC433)
chk("V2 fake read model advances SEED+2", "wr32_of(self.ram, 0x40E4EB20, SEED + 2)" in FAKESRC)
chk("V2 fake sweep model advances SEED+2", "0x5A5A0002" in FAKESRC)
chk("V2 fake sources cited (T-283 double-invocation, X122 datum)",
    "T-283" in FAKESRC and "X122" in FAKESRC)

STOCK = D.load_stock_pem()
R40 = 0x7CE00000
R60 = 0x7F60033E

def world(vehicle="aware"):
    ram = {}
    F.plant_l1(ram); F.plant_slot(ram)
    F.plant(ram, R40, STOCK)
    F.plant(ram, R40 + 451, b"\x11" * 256)
    link, codes = F.make_link(ram, vehicle=vehicle)
    return ram, link, codes

# ---- healthy: run-2 tuples accepted end-to-end ----
ram, link, codes = world()
mod, io, ga, ch = F.bootstrap(link)
st, data, ok = D._read_round(mod, io, link, ga, ch, [(R40, 352, D.desc_for(R40))], lambda *a: None)
chk("V1 healthy fake round ACCEPTS (READ_OK)", st == "READ_OK" and data is not None)
chk("V1 accepted end-state == run-2 log tuple [SEED+2, 1, 352]",
    F.rd32_of(ram, 0x40E4EB20) == 1515847682 and F.rd32_of(ram, 0x40E4EB24) == 1
    and F.rd32_of(ram, 0x40E4EB28) == 352)
chk("V1 healthy data == stock span (352 B)", data == STOCK[:352])

# ---- run-1 / no-op shapes refused ----
ram, link, codes = world(vehicle="dead")
mod, io, ga, ch = F.bootstrap(link)
lines = []
st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 352, D.desc_for(R40))], lines.append)
chk("V1 genuine no-op REFUSES (READ_STATUS, None data)", st == "READ_STATUS" and data is None)
refuse_line = next((ln for ln in lines if "did not enter acceptably" in ln), "")
chk("V1 refused block == run-1 log tuple [SEED, SENTINEL, 0, 0]",
    "[1515847680, 2781070245, 0, 0]" in refuse_line)

# ---- M1/M2 mutants still bite on the corrected fakes ----
o_pop, o_rest = D.warm_pop, D.restore_and_verify
ram, link, codes = world()
mod, io, ga, ch = F.bootstrap(link)
D.warm_pop = lambda io_, ch_: (
    (lambda link_: (link_.trigger() if hasattr(link_, "trigger") else None, True)[1])(link))
try:
    stM1, dataM1, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.warm_pop = o_pop
chk("V2 M1 hasattr-trigger mutant still BITES (refuses, no data)",
    stM1 != "READ_OK" and dataM1 is None)

ram, link, codes = world()
mod, io, ga, ch = F.bootstrap(link)
def _legacy(mod_, io_):
    try:
        return mod_._zp_restore(io_) == 1
    except Exception:
        return False
D.restore_and_verify = lambda mod_, io_, print_fn=print: _legacy(mod_, io_)
try:
    stM2, dataM2, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.restore_and_verify = o_rest
chk("V2 M2 tuple-int restore mutant still BITES (never READ_OK)",
    stM2 != "READ_OK" and dataM2 is None)

print(f"\nt434c-run2-v1: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
