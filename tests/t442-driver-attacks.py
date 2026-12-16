#!/usr/bin/env python3
"""T-442 independent validation -- check 2 (TableConstructionRefused
escape) + check 4 (driver/wrapper regressions).

Pure host-side: no USB, no camera, no Linear.  Imports the pinned
driver modules, then:
  * check 2: calls t440_session_driver.pre_arm / live_slot_invariant
    with a refusal-forcing PA (section absent from the held L1 map)
    and shows the delegated D437.TableConstructionRefused escapes the
    local-class except blocks as an unhandled exception, instead of
    the intended PREARM_REFUSE dict / False.
  * check 4a: _spki_ok -- t437 real_run refuses a 451 B non-SPKI
    owner_pem (rc 6) before touching the link; t440 real_run lets it
    through the length gate and proceeds to the link (rc 1 here,
    because the patched jpg_handle finds no handle -- proving the
    SPKI gate was passed).
  * check 4b: READ_RESTORE -- leg_reverify / leg_reread /
    leg_doubleread keep reading the next PA after a READ_RESTORE
    (continue), whereas leg_r0 returns immediately (break).
  * check 4c: run_round -- (i) t1 is captured BEFORE the armed
    warm_pop, so a slow armed pop cannot trip the 30 s ceiling
    (breach uses t1-t0); (ii) the arm / armed-pop failure paths call
    restore_and_verify twice (explicit call + try/finally).

Exit 0 iff every check passes; any failure exits 1.
"""
import hashlib
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATCHES = os.path.join(REPO, "scripts", "patches")
sys.path.insert(0, PATCHES)

fails = 0
oks = 0

def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond)
    fails += (not cond)

PINS = {
    "scripts/patches/t440_session_driver.py":
        "afe0182d5a6572d32da573625b62ed5b5df8702f842c1f414239ba1bfbd8c1d7",
    "scripts/patches/t437_session_driver.py":
        "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152",
    "scripts/patches/t440_live_wrapper.py":
        "fc7047c113c4becfe98fa3bafcadccf3cdc320852abc32fc8f85182c9a407c5c",
}

for rel, want in PINS.items():
    got = hashlib.sha256(open(os.path.join(REPO, rel), "rb").read()).hexdigest()
    chk(f"pin {rel}", got == want, got[:16])

import t437_session_driver as D437
import t440_session_driver as D440

# ---------------------------------------------------------------- check 2
print("=== 2. TableConstructionRefused escape ===")
chk("local class is distinct from delegated class",
    D440.TableConstructionRefused is not D437.TableConstructionRefused)
chk("neither is a subclass of the other",
    not issubclass(D440.TableConstructionRefused, D437.TableConstructionRefused)
    and not issubclass(D437.TableConstructionRefused, D440.TableConstructionRefused))
chk("both subclass ValueError (explains why generic except still works)",
    issubclass(D440.TableConstructionRefused, ValueError)
    and issubclass(D437.TableConstructionRefused, ValueError))
chk("t440 desc_for body is `return D437.desc_for(va)`",
    "return D437.desc_for(va)" in open(os.path.join(PATCHES, "t440_session_driver.py")).read())

REFUSE_PA = 0x00000000    # section 0x000 is absent from the held L1 map
try:
    D437.desc_for(REFUSE_PA)
    chk("desc_for(0) refuses", False, "it returned a value")
except D437.TableConstructionRefused as e:
    chk("desc_for(0) refuses with D437 class", True, str(e)[:60])
except Exception as e:
    chk("desc_for(0) refuses with D437 class", False, repr(e))

# pre_arm: refusal happens while building the read rounds, before any
# mod/io/link use -- so all hardware handles can be None.
try:
    out = D440.pre_arm(None, None, None, None, None, REFUSE_PA, b"S" * 451,
                       print_fn=lambda *a: None)
    chk("pre_arm refusal -> PREARM_REFUSE dict", False,
        f"returned {out!r} (no escape, but also not a refusal)")
except D437.TableConstructionRefused as e:
    chk("pre_arm refusal ESCAPES as D437.TableConstructionRefused", True,
        f"{type(e).__module__}.{type(e).__name__}: {e}")
except Exception as e:
    chk("pre_arm refusal escapes", False, f"wrong type {type(e).__module__}.{type(e).__name__}: {e}")

# control: if the except clause named the D437 class, the same call
# would be caught (demonstrates the intended behaviour is reachable)
# -- emulate by catching D437 explicitly around desc_for.
caught = False
try:
    D440.desc_for(REFUSE_PA)
except D437.TableConstructionRefused:
    caught = True
chk("control: except D437.TableConstructionRefused catches it", caught)

# live_slot_invariant, two escape routes (both demonstrated):
# (a) the actually-triggerable one with real inputs: l1_word_for(pa)
#     at the return line is OUTSIDE the try block, so a refusal there
#     raises instead of returning False.  Fake the read round to
#     succeed so execution reaches that line.
orig_rr440 = D440._read_round
D440._read_round = lambda *a, **k: ("READ_OK", struct.pack("<I", 0), True)
try:
    out = D440.live_slot_invariant(None, None, None, None, None, REFUSE_PA,
                                   print_fn=lambda *a: None)
    chk("live_slot_invariant l1_word_for refusal -> False", False, f"returned {out!r}")
except D437.TableConstructionRefused as e:
    chk("live_slot_invariant l1_word_for refusal ESCAPES (outside try)", True,
        f"{type(e).__module__}.{type(e).__name__}: {e}")
except Exception as e:
    chk("live_slot_invariant l1_word_for refusal escapes", False, repr(e))
finally:
    D440._read_round = orig_rr440

# (b) the except-block class mismatch itself: any D437 refusal raised
#     inside the try (e.g. from desc_for) is not caught by the local
#     class.  Trigger it by making the delegated desc_for raise.
orig_desc = D440.desc_for
def raising_desc(va):
    raise D437.TableConstructionRefused("REFUSED (forced for except-block test)")
D440.desc_for = raising_desc
try:
    out = D440.live_slot_invariant(None, None, None, None, None, 0x7CE00000,
                                   print_fn=lambda *a: None)
    chk("live_slot_invariant except-block mismatch", False, f"returned {out!r}")
except D437.TableConstructionRefused as e:
    chk("live_slot_invariant except-block mismatch ESCAPES", True,
        f"{type(e).__module__}.{type(e).__name__}: {e}")
except Exception as e:
    chk("live_slot_invariant except-block mismatch escapes", False, repr(e))
finally:
    D440.desc_for = orig_desc

# source locations (line numbers may drift; the structure is the claim)
src440 = open(os.path.join(PATCHES, "t440_session_driver.py")).read().splitlines()
chk("t440 local class defined", src440[116].strip() == "class TableConstructionRefused(ValueError):",
    f"line 117: {src440[116].strip()}")
chk("t440 pre_arm except names the local class",
    src440[232].strip() == "except TableConstructionRefused as e:",
    f"line 233: {src440[232].strip()}")
chk("t440 live_slot_invariant except names the local class",
    src440[268].strip() == "except TableConstructionRefused:",
    f"line 269: {src440[268].strip()}")
chk("t440 desc_for body delegates", "return D437.desc_for(va)" in src440[121],
    f"line 122: {src440[121].strip()}")

# ---------------------------------------------------------------- check 4a
print("=== 4a. _spki_ok drop ===")
src437 = open(os.path.join(PATCHES, "t437_session_driver.py")).read().splitlines()
chk("t437 real_run SPKI gate at line 1414",
    "_spki_ok(owner_pem)" in src437[1413], src437[1413].strip())
chk("t440 real_run checks length only at line 446",
    src437 is not None and "len(owner_pem) != 451" in src440[445]
    and "_spki_ok" not in src440[445], src440[445].strip())

GARBAGE = b"X" * 451        # 451 B, not an SPKI PEM
chk("_spki_ok(garbage451) is False", D437._spki_ok(GARBAGE) is False)
good = open(os.path.join(REPO, "owner_pub.pem"), "rb").read()
chk("owner_pub.pem is 451 B and SPKI-ok (control)", len(good) == 451 and D437._spki_ok(good))

class ExplodingIO:
    def __init__(self):
        self.touched = False
    def generation(self):
        self.touched = True
        raise AssertionError("link touched")
    def cmd_data(self, *a):
        self.touched = True
        raise AssertionError("link touched")

io437 = ExplodingIO()
rc437 = D437.real_run(None, io437, None, GARBAGE, print_fn=lambda *a: None)
chk("t437 real_run refuses garbage BEFORE the link (rc 6, untouched)",
    rc437 == 6 and not io437.touched, f"rc={rc437} touched={io437.touched}")

# t440: patch the jpg_handle lookup (in D437, which t440 calls) to
# find-no-handle, so the run stops at rc 1 AFTER the SPKI gate would
# have had to refuse.  Reaching rc 1 proves the garbage passed the
# t440 length-only gate; the io generation call also proves progress.
orig_jpg = D437.jpg_handle
D437.jpg_handle = lambda mod, io: None
class GenIO:
    def __init__(self):
        self.gen_calls = 0
    def generation(self):
        self.gen_calls += 1
        return 1
io440 = GenIO()
try:
    rc440 = D440.real_run(None, io440, None, GARBAGE, print_fn=lambda *a: None)
finally:
    D437.jpg_handle = orig_jpg
chk("t440 real_run lets garbage through the length gate (rc 1, past SPKI)",
    rc440 == 1 and io440.gen_calls == 1, f"rc={rc440} gen_calls={io440.gen_calls}")

# wrapper pre-flight: neither wrapper pins owner_pub.pem's hash
for wrap in ("t437_live_wrapper.py", "t440_live_wrapper.py"):
    wsrc = open(os.path.join(PATCHES, wrap)).read()
    chk(f"{wrap}: no owner_pub.pem hash pin (length only)",
        "owner_pub.pem" in wsrc and "owner_pub" not in wsrc.split("pins = {")[1].split("}")[0]
        if "pins = {" in wsrc else False)

# ---------------------------------------------------------------- check 4b
print("=== 4b. READ_RESTORE continue vs leg_r0 break ===")
RESTORE_PA = 0x7CE00000
GOOD_PA = 0x7CF34000

def fake_read_span_factory(calls):
    def fake(mod, io, link, guarded_at, chosen, pa, print_fn=print):
        calls.append(pa)
        if pa == RESTORE_PA:
            return "READ_RESTORE", None
        return "READ_OK", b"S" * 451
    return fake

orig_read_span = D437._read_span
for leg, pas in (("leg_reverify", (RESTORE_PA, GOOD_PA)),
                 ("leg_reread", (RESTORE_PA, GOOD_PA)),
                 ("leg_doubleread", (RESTORE_PA, GOOD_PA))):
    calls = []
    D437._read_span = fake_read_span_factory(calls)
    try:
        if leg == "leg_reverify":
            out = D437.leg_reverify(None, None, None, None, None, pas, b"S" * 451,
                                    print_fn=lambda *a: None)
        elif leg == "leg_reread":
            out = D437.leg_reread(None, None, None, None, None, pas, b"S" * 451,
                                  print_fn=lambda *a: None)
        else:
            out = D437.leg_doubleread(None, None, None, None, None, pas, b"S" * 451,
                                      {"status": "REREAD_PASS"}, print_fn=lambda *a: None)
    finally:
        D437._read_span = orig_read_span
    chk(f"{leg}: READ_RESTORE on PA1 does NOT stop PA2 read (continue)",
        calls == [RESTORE_PA, GOOD_PA], f"calls={[hex(c) for c in calls]} out_status={out['status']}")
    if leg == "leg_reverify":
        chk("leg_reverify still reports REVERIFY_FAULT after the extra read",
            out["status"] == "REVERIFY_FAULT", out["status"])

# leg_r0 contrast: _read_round ok=False on round 1 -> immediate return
r0_calls = []
orig_read_round = D437._read_round
def fake_read_round(mod, io, link, guarded_at, chosen, entries, print_fn=print):
    r0_calls.append(entries)
    return "READ_OK", b"\x00" * 352, False   # read fine, restore FAILED
D437._read_round = fake_read_round
try:
    out = D437.leg_r0(None, None, None, None, None, print_fn=lambda *a: None)
finally:
    D437._read_round = orig_read_round
chk("leg_r0: restore failure stops immediately (round 2 never runs)",
    out["status"] == "R0_FAIL" and len(r0_calls) == 1,
    f"calls={len(r0_calls)} status={out['status']}")

# ---------------------------------------------------------------- check 4c
print("=== 4c. run_round timing gap + double restore ===")
# source-order facts
rr_src = "\n".join(src437[439:537])
t1_idx = rr_src.index("t1 = time.time()")
armed_pop_idx = rr_src.index("if not warm_pop(io, chosen):", t1_idx)
breach_idx = rr_src.index("if breach(t1 - t0):")
chk("t1 captured BEFORE the armed warm_pop; breach uses t1-t0",
    t1_idx < armed_pop_idx < breach_idx,
    f"t1@{t1_idx} pop@{armed_pop_idx} breach@{breach_idx}")
chk("_read_round contrast: breach uses live time AFTER its pop",
    "if breach(time.time() - t0):" in "\n".join(src437[561:700]))

# dynamic: fake the whole round.  The armed warm_pop (3rd call)
# advances the fake clock by 100 s; a correct ceiling would return
# CEILING, the actual code returns OK (t1 predates the pop).
clock = [1000.0]
class FakeTime:
    def time(self):
        return clock[0]
restore_calls = []
warm_calls = [0]

orig = {k: getattr(D437, k) for k in
        ("guard", "wr_data_exact", "warm_pop", "arm", "rd", "wr_blocks",
         "restore_and_verify", "time")}

def fake_warm_pop(io, chosen):
    warm_calls[0] += 1
    if warm_calls[0] == 3:            # the armed pop
        clock[0] += 100.0
    else:
        clock[0] += 1.0
    return True

def fake_rd(link, off):
    if off == D437.HDR_OFF:
        return [D437.REQ_MAGIC, 0, 0, 0]
    return [D437.COUNTER_SEED + 1, 1]   # counter advanced, status 1

D437.guard = lambda mod, io, print_fn=print: True
D437.wr_data_exact = lambda link, off, data: True
D437.warm_pop = fake_warm_pop
D437.arm = lambda mod, link, io, guarded_at, target, expect0: True
D437.rd = fake_rd
D437.wr_blocks = lambda link, off, data: True
D437.restore_and_verify = lambda mod, io, print_fn=print: (restore_calls.append(1), True)[1]
D437.time = FakeTime()
try:
    rec, _cap = D437.run_round(None, None, None, None, None,
                               b"\x00" * 16, 0x7CE00000, b"A" * 451,
                               print_fn=lambda *a: None)
finally:
    for k, v in orig.items():
        setattr(D437, k, v)
elapsed = clock[0] - 1000.0
chk("slow armed pop (+100 s) does NOT trip the 30 s ceiling (defect)",
    rec.get("status") == "OK" and elapsed > 30,
    f"status={rec.get('status')} elapsed={elapsed:.0f}s "
    f"recorded_span={rec.get('end_wall', 0) - rec.get('start_wall', 0):.0f}s")
chk("successful round: 1 gadget restore + 1 finally restore = 2 (distinct arms)",
    len(restore_calls) == 2, f"restore_calls={len(restore_calls)}")

# arm-failure path: explicit restore + finally restore = 2
restore_calls.clear()
warm_calls[0] = 0
clock[0] = 1000.0
orig2 = {k: getattr(D437, k) for k in ("arm", "restore_and_verify", "time")}
D437.guard = lambda mod, io, print_fn=print: True
D437.wr_data_exact = lambda link, off, data: True
D437.warm_pop = lambda io, chosen: True
def arm_payload_only(mod, link, io, guarded_at, target, expect0):
    if target == D437.CODE_VA:
        restore_calls.clear()      # count only the payload-phase restores
        return False
    return True
D437.arm = arm_payload_only
D437.rd = fake_rd
D437.wr_blocks = lambda link, off, data: True
D437.restore_and_verify = lambda mod, io, print_fn=print: (restore_calls.append(1), True)[1]
D437.time = FakeTime()
try:
    rec2, _ = D437.run_round(None, None, None, None, None,
                             b"\x00" * 16, 0x7CE00000, b"A" * 451,
                             print_fn=lambda *a: None)
finally:
    for k, v in orig2.items():
        setattr(D437, k, v)
    for k in ("guard", "wr_data_exact", "warm_pop", "arm", "rd", "wr_blocks", "time"):
        setattr(D437, k, orig[k])
chk("arm-failure path calls restore_and_verify TWICE (explicit + finally)",
    rec2.get("status") == "ARM_FAIL" and len(restore_calls) == 2,
    f"status={rec2.get('status')} restore_calls={len(restore_calls)}")

# armed-pop failure path: same double restore
restore_calls.clear()
warm_calls[0] = 0
clock[0] = 1000.0
def pop_fail_warm(io, chosen):
    warm_calls[0] += 1
    if warm_calls[0] == 3:          # armed pop: reset the counter so
        restore_calls.clear()       # only payload-phase restores count
        return False
    return True
D437.guard = lambda mod, io, print_fn=print: True
D437.wr_data_exact = lambda link, off, data: True
D437.warm_pop = pop_fail_warm
D437.arm = lambda mod, link, io, guarded_at, target, expect0: True
D437.rd = fake_rd
D437.wr_blocks = lambda link, off, data: True
D437.restore_and_verify = lambda mod, io, print_fn=print: (restore_calls.append(1), True)[1]
D437.time = FakeTime()
try:
    rec3, _ = D437.run_round(None, None, None, None, None,
                             b"\x00" * 16, 0x7CE00000, b"A" * 451,
                             print_fn=lambda *a: None)
finally:
    for k, v in orig.items():
        setattr(D437, k, v)
chk("armed-pop-failure path calls restore_and_verify TWICE",
    rec3.get("status") == "POP_FAIL" and len(restore_calls) == 2,
    f"status={rec3.get('status')} restore_calls={len(restore_calls)}")

# t440 inherits all of run_round by delegation
chk("t440 run_round delegates to D437.run_round",
    "return D437.run_round(" in "\n".join(src440[187:200]))

print(f"\nt442-driver-attacks: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
