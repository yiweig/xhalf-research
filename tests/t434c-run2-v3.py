#!/usr/bin/env python3
"""T-434c run-2 V3: the owner's two revisions, verified in the bytes.

  (a) leg_r0 gates on round-1 restore BEFORE round 2 starts: a restore
      failure inside round 1 ends all camera traffic at once. Negative:
      first-restore-fails => R0_FAIL, the "round 1 hook restore failed"
      line, and D._read_round is invoked exactly ONCE (round 2 never armed).
      Positive control: healthy world => R0_PASS with exactly 2 calls.
  (b) restore_and_verify exception path prints RESTORE+VERIFY: ERROR.
      Negative: a _zp_restore raising Exception => False AND the ERROR
      line (with the exception repr) reaches print_fn.

  python3 tests/t434c-run2-v3.py
"""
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

SRC = open(D.__file__).read()
chk("V3 leg_r0 carries the round-1 gate before round 2",
    "if not ok1:" in SRC and "R0 FAILED: round 1 hook restore failed" in SRC)
chk("V3 leg_r0 keeps the round-2 gate",
    "if not ok2:" in SRC and "R0 FAILED: hook restore failed" in SRC)
chk("V3 no combined ok1/ok2 conjunction remains",
    "if not (ok1 and ok2)" not in SRC)
chk("V3 exception path prints ERROR",
    'RESTORE+VERIFY: ERROR' in SRC)

STOCK = D.load_stock_pem()
R40 = 0x7CE00000

def world():
    ram = {}
    F.plant_l1(ram); F.plant_slot(ram)
    for pa in (R40, 0x7F60033E):
        F.plant(ram, pa, STOCK)
    link, _ = F.make_link(ram)
    return ram, link

def count_read_rounds(body):
    calls = {"n": 0}
    orig = D._read_round
    def counted(mod, io, link, ga, ch, entries, print_fn=print):
        calls["n"] += 1
        return orig(mod, io, link, ga, ch, entries, print_fn)
    D._read_round = counted
    try:
        res = body()
    finally:
        D._read_round = orig
    return res, calls["n"]

# ---- (a) negative: round-1 restore fails => round 2 never armed ----
# leg_r0's ok1 is the _read_round-returned (finally) restore of round 1:
# restore #2 of the round (#1 is the body-internal gadget restore, which
# aborts the round's data but the reported restore is the finally's).
class FailSecond(F.FakeMod):
    def __init__(self):
        self.n = 0
    def _zp_restore(self, io, emit=print):
        self.n += 1
        if self.n == 2:
            return (False, None)
        return super()._zp_restore(io, emit)

ram, link = world()
mod, io, ga, ch = F.bootstrap(link)
# FailFirst must also serve gate semantics the legs need (bootstrap used
# FakeMod only for jpg_handle; swap in FailFirst for leg_r0 — identical
# except failure ordinal, no state to break).
lines = []
D_jpg = D.jpg_handle(F.FakeMod(), io)
res, n_calls = count_read_rounds(
    lambda: D.leg_r0(FailSecond(), io, link, ga, ch, lines.append))
chk("V3(a) round-1 restore failure => R0_FAIL", res["status"] == "R0_FAIL")
chk("V3(a) the round-1 gate line printed",
    any("round 1 hook restore failed" in ln for ln in lines))
chk("V3(a) round 2 NEVER ran (one _read_round call)", n_calls == 1)

# ---- (a) positive control: healthy world => 2 rounds, R0_PASS ----
ram, link = world()
mod, io, ga, ch = F.bootstrap(link)
lines = []
D_jpg = D.jpg_handle(F.FakeMod(), io)
res, n_calls = count_read_rounds(
    lambda: D.leg_r0(F.FakeMod(), io, link, ga, ch, lines.append))
chk("V3(a) healthy world => R0_PASS with exactly 2 rounds",
    res["status"] == "R0_PASS" and n_calls == 2)

# ---- (b) negative: _zp_restore raising => ERROR line + False ----
class RaisesMod(F.FakeMod):
    def _zp_restore(self, io, emit=print):
        raise RuntimeError("boom-secret-42")

ram, link = world()
mod, io, ga, ch = F.bootstrap(link)
lines = []
ok = D.restore_and_verify(RaisesMod(), io, lines.append)
chk("V3(b) raising restore => False (fail-closed)", ok is False)
chk("V3(b) the ERROR line prints the exception",
    any("RESTORE+VERIFY: ERROR" in ln and "boom-secret-42" in ln for ln in lines))

# ---- (b) control: healthy restore still prints PASS, no ERROR ----
ram, link = world()
mod, io, ga, ch = F.bootstrap(link)
lines = []
ok = D.restore_and_verify(F.FakeMod(), io, lines.append)
chk("V3(b) healthy restore => True + PASS line, no ERROR line",
    ok is True and any(ln.endswith("PASS") for ln in lines)
    and not any("ERROR" in ln for ln in lines))

print(f"\nt434c-run2-v3: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
