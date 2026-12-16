#!/usr/bin/env python3
"""T-444 independent validation (V2, V3, V6) -- driver/wrapper
attacks, Re-proven from source + host-side fakes only.

V2: single TableConstructionRefused class; pre_arm/live_slot
refusals return PREARM_REFUSE/False (incl. the pattern-mismatch
probe for pre_arm's checks-dict lookup); READ_RESTORE immediate
break with TWO PAs per leg; run_round real-end-wall timing (slow
armed pop -> CEILING) and payload-phase double-restore absence;
pre-link _spki_ok garbage refusal; joint-coverage statement in
the build report (critic residual 1).
V3: wrapper 10-pin set, each pin vs the actual file, fail-closed
pre-link loop, owner_pub.pem pin vs working tree, two-directional
verify non-substitution statement.
V6: critic residuals 1-3 in the build report; leg-qualified
wedge readouts + completes definition; failure-mode table present.

Exit 0 iff all pass.  NOTE: the pre_arm pattern-mismatch probe
is expected to document an escape (see report) -- the check
asserts the *observed* behaviour so the record is exact.
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATCHES = os.path.join(REPO, "scripts", "patches")
sys.path.insert(0, PATCHES)
fails = oks = 0

def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

PINS = {
    "scripts/patches/t443_session_driver.py":
        "b00ea5e4ed187d789c7c828d09fd9b26f1fd70ecb66f2df60d528884d0dd3497",
    "scripts/patches/t443_live_wrapper.py":
        "0ca6612369509a12d32b1cc5fda7d6d8f35a2ea0ecccc481bb5f41705b384112",
    "scripts/patches/t437_session_driver.py":
        "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152",
    "owner_pub.pem":
        "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}
for rel, want in PINS.items():
    got = hashlib.sha256(open(os.path.join(REPO, rel), "rb").read()).hexdigest()
    chk(f"pin {rel}", got == want, got[:16])

import t437_session_driver as D437
import t443_session_driver as D4

print("=== V2 refusal class + handlers ===")
chk("single class: D4.TableConstructionRefused is D437's",
    D4.TableConstructionRefused is D437.TableConstructionRefused)
src = open(os.path.join(PATCHES, "t443_session_driver.py")).read()
chk("no local class definition in t443 driver",
    "class TableConstructionRefused" not in src)
# desc_for refusal (pa=0): PREARM_REFUSE / False, no escape
pre = D4.pre_arm(None, None, None, None, None, 0x00000000, b"S" * 451, lambda *a: None)
chk("pre_arm desc_for refusal -> PREARM_REFUSE", pre.get("status") == "PREARM_REFUSE", str(pre))
inv = D4.live_slot_invariant(None, None, None, None, None, 0x00000000, lambda *a: None)
chk("live_slot_invariant desc/l1 refusal -> False", inv is False)
# live_slot l1_word_for inside try: pattern-mismatch PA (0x10000000,
# section present in map, word 0x10010417 != pattern) with a faked
# successful read round -> False, no escape
orig_rr = D4._read_round
D4._read_round = lambda *a, **k: ("READ_OK", struct.pack("<I", 0), True)
try:
    inv2 = D4.live_slot_invariant(None, None, None, None, None, 0x10000000, lambda *a: None)
    chk("live_slot_invariant pattern-mismatch -> False (lookup inside try)",
        inv2 is False, str(inv2))
except Exception as e:
    chk("live_slot_invariant pattern-mismatch -> False (lookup inside try)",
        False, f"ESCAPED {type(e).__name__}: {e}")
finally:
    D4._read_round = orig_rr
# pre_arm checks-dict l1_word_for (line 305) is OUTSIDE the try:
# a pattern-mismatch PA (section present in the map, held word not
# matching (idx<<20)|0x1D406) escapes as an unhandled exception
# instead of PREARM_REFUSE.  This check asserts the required
# behaviour (no escape); on the current bytes it FAILS -- that is
# the residual defect carried in the validation report (scan PAs
# are all pattern-matching, so it is unreachable live; see report).
D4._read_round = lambda *a, **k: ("READ_OK", b"\x00" * 451, True)
try:
    out = D4.pre_arm(None, None, None, None, None, 0x10000000, b"S" * 451, lambda *a: None)
    chk("pre_arm pattern-mismatch -> PREARM_REFUSE (no escape)",
        out.get("status") == "PREARM_REFUSE", f"returned {out!r}")
except D437.TableConstructionRefused as e:
    chk("pre_arm pattern-mismatch -> PREARM_REFUSE (no escape)",
        False, f"ESCAPES: {e}")
except Exception as e:
    chk("pre_arm pattern-mismatch -> PREARM_REFUSE (no escape)", False, repr(e))
finally:
    D4._read_round = orig_rr

print("=== V2 READ_RESTORE (two PAs per leg) ===")
PA1, PA2 = 0x7CE00000, 0x7CF34000
def fake_span(calls):
    def f(mod, io, link, guarded_at, chosen, pa, print_fn=print):
        calls.append(pa)
        return ("READ_RESTORE", None) if pa == PA1 else ("READ_OK", b"S" * 451)
    return f
orig_span = D4._read_span
for leg in ("leg_reverify", "leg_reread", "leg_doubleread"):
    calls = []
    D4._read_span = fake_span(calls)
    try:
        if leg == "leg_reverify":
            out = D4.leg_reverify(None, None, None, None, None, [PA1, PA2], b"S" * 451, lambda *a: None)
            want = "REVERIFY_FAULT"
        elif leg == "leg_reread":
            out = D4.leg_reread(None, None, None, None, None, [PA1, PA2], b"S" * 451, lambda *a: None)
            want = "REREAD_FAIL"
        else:
            out = D4.leg_doubleread(None, None, None, None, None, [PA1, PA2], b"S" * 451,
                                    {"status": "REREAD_PASS"}, lambda *a: None)
            want = "DOUBLEREAD_FAIL"
    finally:
        D4._read_span = orig_span
    chk(f"{leg}: exactly ONE _read_span call (immediate break, PA2 never read)",
        calls == [PA1] and out["status"] == want, f"calls={calls} status={out['status']}")

print("=== V2 _spki_ok pre-link ===")
GARBAGE = b"X" * 451
chk("_spki_ok(garbage451) False", D4._spki_ok(GARBAGE) is False)
good = open(os.path.join(REPO, "owner_pub.pem"), "rb").read()
chk("owner_pub.pem 451B SPKI-ok (control)", len(good) == 451 and D4._spki_ok(good))
class ExplodingIO:
    touched = False
    def generation(self): self.touched = True; raise AssertionError("link touched")
io = ExplodingIO()
rc = D4.real_run(None, io, None, GARBAGE, print_fn=lambda *a: None)
chk("t443 real_run refuses garbage pre-link (rc 6, link untouched)",
    rc == 6 and not getattr(io, "touched", False), f"rc={rc}")

print("=== V2 run_round timing + restore counts ===")
clock = [1000.0]
class FakeTime:
    def time(self): return clock[0]
restore_calls = []
warm_calls = [0]
orig_g = {k: getattr(D4, k) for k in ("guard", "wr_data_exact", "warm_pop", "arm", "rd", "wr_blocks", "restore_and_verify", "time")}

def fake_warm_slow(io_, chosen):
    warm_calls[0] += 1
    clock[0] += 100.0 if warm_calls[0] == 3 else 1.0   # 3rd = armed pop
    return True

def fake_rd(link, off):
    if off == D4.HDR_OFF: return [D4.REQ_MAGIC, 0, 0, 0]
    return [D4.COUNTER_SEED + 1, 1]

def setup_common():
    D4.guard = lambda mod, io, print_fn=print: True
    D4.wr_data_exact = lambda link, off, data: True
    D4.wr_blocks = lambda link, off, data: True
    D4.rd = fake_rd
    D4.restore_and_verify = lambda mod, io, print_fn=print: (restore_calls.append(1), True)[1]
    D4.time = FakeTime()

setup_common()
D4.warm_pop = fake_warm_slow
D4.arm = lambda *a, **k: True
try:
    rec, _ = D4.run_round(None, None, None, None, None, b"\x00" * 16, 0x7CE00000, b"A" * 451, lambda *a: None)
finally:
    for k, v in orig_g.items(): setattr(D4, k, v)
chk("slow armed pop (+100s) NOW trips CEILING (real end wall)",
    rec.get("status") == "CEILING", f"status={rec.get('status')}")
chk("successful-shape round: gadget + finally = 2 restores (distinct arms)",
    len(restore_calls) == 2, f"calls={len(restore_calls)}")

# payload-phase ARM_FAIL: no explicit restore -> finally only
restore_calls.clear(); warm_calls[0] = 0; clock[0] = 1000.0
setup_common()
D4.warm_pop = lambda io_, chosen: True
def arm_payload_fail(mod, link, io_, guarded_at, target, expect0):
    if target == D4.CODE_VA: restore_calls.clear(); return False
    return True
D4.arm = arm_payload_fail
try:
    rec2, _ = D4.run_round(None, None, None, None, None, b"\x00" * 16, 0x7CE00000, b"A" * 451, lambda *a: None)
finally:
    for k, v in orig_g.items(): setattr(D4, k, v)
chk("payload ARM_FAIL: exactly ONE payload-phase restore (finally only)",
    rec2.get("status") == "ARM_FAIL" and len(restore_calls) == 1,
    f"status={rec2.get('status')} calls={len(restore_calls)}")

# payload-phase POP_FAIL: same
restore_calls.clear(); warm_calls[0] = 0; clock[0] = 1000.0
setup_common()
def pop_fail(io_, chosen):
    warm_calls[0] += 1
    if warm_calls[0] == 3: restore_calls.clear(); return False
    return True
D4.warm_pop = pop_fail
D4.arm = lambda *a, **k: True
try:
    rec3, _ = D4.run_round(None, None, None, None, None, b"\x00" * 16, 0x7CE00000, b"A" * 451, lambda *a: None)
finally:
    for k, v in orig_g.items(): setattr(D4, k, v)
chk("payload POP_FAIL: exactly ONE payload-phase restore (finally only)",
    rec3.get("status") == "POP_FAIL" and len(restore_calls) == 1,
    f"status={rec3.get('status')} calls={len(restore_calls)}")

# Gadget-phase double restore (residual, outside the builder's
# claimed payload-phase fix scope): gadget arm failure still does
# explicit + finally.  Documented, not counted as a required fix.
restore_calls.clear(); warm_calls[0] = 0; clock[0] = 1000.0
setup_common()
D4.warm_pop = lambda io_, chosen: True
def arm_gadget_fail(mod, link, io_, guarded_at, target, expect0):
    restore_calls.clear() if target == D4.MERGED_GADGET else None
    return target != D4.MERGED_GADGET
D4.arm = arm_gadget_fail
try:
    recg, _ = D4.run_round(None, None, None, None, None, b"\x00" * 16, 0x7CE00000, b"A" * 451, lambda *a: None)
finally:
    for k, v in orig_g.items(): setattr(D4, k, v)
print(f"NOTE gadget-phase GADGET_FAIL restore calls (payload-phase counter reset at gadget arm): status={recg.get('status')} calls={len(restore_calls)}")
chk("gadget-phase double restore documented (residual, not claimed fixed)",
    recg.get("status") == "GADGET_FAIL" and len(restore_calls) == 2,
    f"calls={len(restore_calls)} -- explicit (line 217) + finally (line 258)")

print("=== V3 wrapper pins ===")
wsrc = open(os.path.join(PATCHES, "t443_live_wrapper.py")).read()
pins = {
    "build/payloads/t443_slice.bin": "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629",
    "build/payloads/t443_verify.bin": "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada",
    "scripts/patches/t443_session_driver.py": "b00ea5e4ed187d789c7c828d09fd9b26f1fd70ecb66f2df60d528884d0dd3497",
    "scripts/patches/t437_session_driver.py": "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152",
    "build/payloads/t422_read_code.bin": "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2",
    "build/payloads/t424_sweep_code.bin": "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f",
    "scripts/patches/t433_candidate_build.py": "606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd",
    "build/images/t433-resigned-stock.dat": "866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}
for rel, want in pins.items():
    in_wrapper = f'"{rel}": "{want}"' in wsrc
    actual = hashlib.sha256(open(os.path.join(REPO, rel), "rb").read()).hexdigest()
    chk(f"pin present + matches file: {rel}", in_wrapper and actual == want,
        f"in_wrapper={in_wrapper} match={actual == want}")
chk("wrapper pin loop is fail-closed pre-link (sys.exit(2) before link opens)",
    "PRE-FLIGHT FAILED" in wsrc and "sys.exit(2)" in wsrc
    and wsrc.index("sys.exit(2)") < wsrc.index('link.reconnect("the T-443'))
chk("owner_pub.pem pin matches working tree (14a06c83…)",
    hashlib.sha256(good).hexdigest() == "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608")
chk("two-directional verify stated as NOT substituting for the pin",
    "does NOT substitute" in wsrc and "replacement key passes it" in wsrc)
chk("driver hash-pin property rests on wrapper pin + _spki_ok JOINTLY (stated)",
    "JOINTLY" in wsrc)

print("=== V6 build report: residuals, readouts, failure table ===")
brep = open(os.path.join(REPO, "research/patches/T-443-slice-lrclean-build.md")).read()
chk("residual 1: joint-coverage statement explicit (wrapper pin + driver _spki_ok jointly)",
    "Joint coverage (critic residual 1" in brep and "jointly" in brep
    and "does NOT substitute" in brep)
chk("residual 2(i): verify rebuild named in Option-1 body",
    "verify payload REBUILT" in brep or "Verify (read-only)" in brep)
chk("residual 2(ii): 'Completes' defined (swap + REREAD/DOUBLEREAD + terminus)",
    '"Completes" means:' in brep and "REREAD/DOUBLEREAD" in brep)
chk("residual 2(iii): n=1 scoping carried on completes (one round, one boot)",
    "(one round, one boot, n=1)" in brep)
chk("residual 3: no 'strictly dominates' claim in build report",
    "strictly dominates" not in brep.lower())
chk("leg-qualified readouts: slice-completes / slice-wedges / read-leg INCONCLUSIVE",
    "If the SLICE leg completes" in brep and "If the SLICE leg wedges" in brep
    and "READ-leg wedge" in brep and "INCONCLUSIVE" in brep)
chk("failure-mode table present with power-cycle recovery rows",
    "Failure modes (mandatory table)" in brep and "Power cycle" in brep)
chk("SBZ graded as hygiene, not wedge cause",
    "not a claimed wedge cause" in brep.lower() or "hygiene" in brep.lower())
chk("completion not single-variable (SBZ + scratch ride along)",
    "not a single-variable experiment" in brep)
chk("unanimity not claimed (T-442 either/or)",
    "NOT unanimous" in brep)
chk("joint coverage + pre-swap-only nuance stated",
    "pre-swap" in brep.lower() and "post-swap" in brep.lower())

print(f"\nt443-driver-attacks: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
