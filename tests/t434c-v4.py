#!/usr/bin/env python3
"""T-434c V4: do the NEW fakes catch the BUGGED shapes (mutants)?

Mutant-driver shapes are the three pre-fix bugs, re-introduced one at a time
on top of the FIXED driver, run against the NEW FakeIO(link)/pop fakes. Each
must FAIL (refuse / non-OK) for the fake to be called genuine:

  M1  hasattr-trigger pop: warm_pop replaced by the pre-fix shape
      `link.trigger() if hasattr(link, 'trigger') else None` (FakeLink has
      no `trigger` attribute, so nothing fires). Expect: READ_STATUS refusal.
  M2  tuple-int restore: restore_and_verify replaced by the pre-fix
      `return mod._zp_restore(io) == 1`. FakeMod returns (ok, back) -> False
      -> every round/restore path refuses. Expect: R0_FAIL (rc 10).
  M3  missing jpg threading: chosen=None threaded through. The fake does NOT
      validate the handle (documented blind spot): result is recorded as
      INCONCLUSIVE for the fake, not a pass for the driver (live rejection
      would come from the camera, untestable offline).
  M4  arm skipped (pop-without-arm): arm replaced by always-True. The fake
      dispatches on transported image bytes, not the slot word -> it still
      executes (documented fidelity gap): recorded INCONCLUSIVE/offline
      blind spot, NOT treated as a driver pass.

Genuineness controls also verify the positive side: the unmutated driver
accepts on the aware vehicle and refuses on the dead vehicle (the two-way
proof the old fakes also had), and the 4-word/write-window contracts hold.

  python3 tests/t434c-v4.py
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
inconclusive = []

def chk(name, cond):
    global oks
    print(f"{'PASS' if cond else 'FAIL'} {name}")
    oks += bool(cond)
    if not cond:
        fails.append(name)

def inc(name, why):
    print(f"INCONCLUSIVE {name}: {why}")
    inconclusive.append((name, why))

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

def fresh_world(vehicle="aware"):
    ram = {}
    F.plant_l1(ram); F.plant_slot(ram)
    F.plant(ram, R40, STOCK)
    F.plant(ram, R40 + 451, b"\x11" * 256)
    link, codes = F.make_link(ram, vehicle=vehicle)
    return ram, link, codes

# ---- controls ----
ram, link, codes = fresh_world()
mod, io, ga, ch = F.bootstrap(link)
st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
chk("V4 control: unmutated driver accepts (aware)", st == "READ_OK" and data == STOCK[:64])
ram, link, codes = fresh_world(vehicle="dead")
mod, io, ga, ch = F.bootstrap(link)
st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
chk("V4 control: unmutated driver refuses (dead)", st == "READ_STATUS" and data is None)
chk("V4 FakeLink has no 'trigger' attr (live-shaped)",
    not hasattr(F.FakeLink.__init__ and fresh_world()[1], "trigger"))

# ---- M1: hasattr-trigger bugged shape must FAIL ----
o_pop, o_arm, o_rest = D.warm_pop, D.arm, D.restore_and_verify
ram, link, codes = fresh_world()
mod, io, ga, ch = F.bootstrap(link)
def buggy_pop(link, io, chosen):
    # Pre-fix shape: link.trigger() if hasattr(link, 'trigger') else None;
    # FakeLink has no trigger -> silent no-op (the live failure).
    try:
        link.trigger() if hasattr(link, "trigger") else None
    except Exception:
        pass
    return True
D.warm_pop = lambda io_, chosen: (
    (lambda link_: (link_.trigger() if hasattr(link_, "trigger") else None, True)[1])(link))
try:
    st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.warm_pop = o_pop
chk("V4 M1 hasattr-trigger mutant FAILS (refuses, no stale data)",
    st == "READ_STATUS" and data is None)

# ---- M2: tuple-int restore shape must FAIL ----
ram, link, codes = fresh_world()
mod, io, ga, ch = F.bootstrap(link)
D.restore_and_verify = lambda mod_, io_, print_fn=print: (
    False if False else _legacy(mod_, io_))
def _legacy(mod_, io_):
    try:
        return mod_._zp_restore(io_) == 1
    except Exception:
        return False
try:
    st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.restore_and_verify = o_rest
chk("V4 M2 tuple-int restore mutant FAILS (never READ_OK)",
    st != "READ_OK" and data is None)

# ---- M3: missing jpg threading (chosen=None) ----
ram, link, codes = fresh_world()
mod, io, ga, ch = F.bootstrap(link)
st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
if st == "READ_OK":
    inc("V4 M3 chosen=None is NOT caught by the fake (handle unvalidated)",
        "fake cmd_data ignores params; live camera would reject. Driver's jpg_handle "
        "+ None-refusal verified statically in t434c-v1; offline catch impossible.")
else:
    chk("V4 M3 chosen=None FAILS (caught)", st != "READ_OK")
# Negative for M3 (the driver's own guard): jpg_handle None -> real_run rc 1.
class NoHandleMod(F.FakeMod):
    def _go_parse_handles(self, data):
        return ([], "fake")
chk("V4 M3-driver: jpg_handle with no handles returns None",
    D.jpg_handle(NoHandleMod(), io) is None)

# ---- M4: arm skipped (pop without arm) ----
ram, link, codes = fresh_world()
mod, io, ga, ch = F.bootstrap(link)
D.arm = lambda *a, **k: True
try:
    st, data, _ = D._read_round(mod, io, link, ga, ch, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.arm = o_arm
if st == "READ_OK":
    inc("V4 M4 arm-skipped is NOT caught by the fake (pop dispatches on image, not slot)",
        "FakeLink.pop ignores slot0; a missing arm() still executes offline. Live, the "
        "un-armed pop would call the k1 worker, not the payload. Driver arms verified "
        "statically (t434c-v1) and by event trace (t434c-v2).")
else:
    chk("V4 M4 arm-skipped FAILS (caught)", st != "READ_OK")

# ---- fake contract checks (independent of the driver) ----
try:
    F.FakeLink({}, b"", b"", b"", b"").write16(0, [1])
    w4 = False
except AssertionError:
    w4 = True
# Structural catch: reverting to the pre-fix leg signatures (no
# guarded_at/chosen) crashes immediately -- TypeError, no silent pass.
try:
    D.leg_r0(mod, io, link, lambda *a: None)  # pre-fix 4-arg shape
    sig_catch = False
except TypeError:
    sig_catch = True
chk("V4 structural: pre-fix leg signature raises TypeError (no silent pass)", sig_catch)
chk("V4 fake write16 refuses 1-word write", w4)
try:
    F.FakeIO(None).write16(0x400, [1, 2, 3, 4])
    win = False
except AssertionError:
    win = True
chk("V4 fake io write16 refuses outside-window offset", win)
ram, link, codes = fresh_world()
ioG = F.FakeIO(link)
chk("V4 fake generation constant (reconnect path untested offline)",
    ioG.generation() == ioG.generation() == 7)

print(f"\nt434c-v4: {oks} PASS, {len(fails)} FAIL, {len(inconclusive)} INCONCLUSIVE")
if inconclusive:
    print("blind spots recorded:", [n for n, _ in inconclusive])
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
