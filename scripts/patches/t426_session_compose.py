#!/usr/bin/env python3
"""t426_session_compose.py — the composed per-phase procedure for the T-426 read
sitting (the lead's runbook, implementing the critic's F2 spec verbatim:
research/critiques/2026-12-14-t424-s5-signoff.md F2(a)/(b)).

What this is: the two legs that neither pinned driver's --run delivers on its own —
  * the R0 executable gate: the 124 live L1 window descriptors (slots 0x780..0x7FB
    at 0x3F005E00..0x3F005FF0, 496 B in two <=352 B rounds) read live, then
    compared host-side against research/captures/l1-map-complete.json (the same
    _L1MAP the pinned drivers gate their tables on) as a HARD gate:
    ALL 124 must match (live == held) or the sweep must not start (outcome FAULT);
  * the GONOGO/DOUBLEREAD static legs: the T-422 driver's own six-address table
    and round indices (3, 4), exactly as its main() runs them.

How: import-only over the PINNED T-422 driver (scripts/patches/t422_session_driver.py,
SHA 453f54a3..., verified at start) and its payload (build/payloads/t422_read_code.bin,
79f8e71d..., the go/no-go pair pinned by the owner's fresh go 2026-12-14). The pinned
files are never modified; every camera byte flows through the imported, validated
run_one_round path (image write + readback, warm-up, gadget pop, restore+verify,
seed, payload arm, capture, restore+verify, 30 s ceiling, fail-closed on any
refusal/abort). This script adds NO camera-facing operation of its own; its only
additions are the R0 table content (desc-checked fail-closed by the driver's own
make_table), the host compare, and logging.

Not run here: the sweep (the pinned T-424 driver --run runs it between the two
legs; the drivers are NOT interchangeable). Rfinal (hit context) is conditional on
full hit PAs being available; the pinned sweep driver logs the exact count but
not the full PAs, so Rfinal is skipped-with-reason on a hit and empty on no-hit
(the exact-PA/context capture is the swap session's own in-session re-verification
per the card's E1 operative wording; the PA is per-boot-volatile).

    .venv/bin/python3 -I scripts/patches/t426_session_compose.py --self-test
    .venv/bin/python3 -I scripts/patches/t426_session_compose.py --r0 \
        --go OWNER-GO-T422-KEYSWAP-READ --attestation "<day-of attestation>"
    .venv/bin/python3 -I scripts/patches/t426_session_compose.py --gonogo \
        --go OWNER-GO-T422-KEYSWAP-READ --attestation "<day-of attestation>"

Fail-closed: wrong/missing go or attestation, any pinned-hash mismatch, any
refused table construction, any aborted or refused round, any compare mismatch
-> nonzero exit; the round machinery restores+verifies the hook on every path;
nothing is retried in the sitting.
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DRV_PATH = os.path.join(HERE, "t422_session_driver.py")
DRV_SHA = "453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f"
PAYLOAD_SHA = "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2"
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
L1MAP_PATH = os.path.join(REPO, "research", "captures", "l1-map-complete.json")

# The R0 window-slot enumeration (the critic's F2b): the L1 table base is
# 0x3F004000 (TTBR0 0x3F00404A); the Linux window's section slots 0x780..0x7FB
# live at base + 4*idx. 124 descriptors, 496 B, split into two <=352 B rounds.
L1_BASE = 0x3F004000
WIN_LO, WIN_HI = 0x780, 0x7FB  # inclusive section indices; 0x7FB-0x780+1 = 124
R0_ROUNDS = [
    (L1_BASE + 4 * WIN_LO, 352),          # slots 0x780..0x7D7 (88 words)
    (L1_BASE + 4 * WIN_LO + 352, 144),    # slots 0x7D8..0x7FB (36 words)
]

def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T426COMPOSE REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True)
    return rc

def _load_driver():
    b = open(DRV_PATH, "rb").read()
    if _sha(b) != DRV_SHA:
        raise RuntimeError(f"pinned T-422 driver hash mismatch: got {_sha(b)}")
    spec = importlib.util.spec_from_file_location("t422_driver_mod", DRV_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def r0_entries(drv):
    """The two R0 round tables: one entry each, desc-checked via the driver's own desc_for."""
    return [[(base, length, drv.desc_for(base))] for base, length in R0_ROUNDS]

def compare_r0(drv, captures):
    """The hard gate: every live window descriptor must equal the held map.
    Returns (ok, detail): detail is [] on PASS, a list of mismatches or a
    single error string on FAIL."""
    words = []
    for cap in captures:
        if len(cap) % 4:
            return False, f"capture length {len(cap)} not word-multiple"
        words.extend(struct.unpack(f"<{len(cap)//4}I", cap))
    if len(words) != WIN_HI - WIN_LO + 1:
        return False, f"capture size {len(words)} words != {WIN_HI-WIN_LO+1} window descriptors"
    bad = []
    for i, live in enumerate(words):
        idx = WIN_LO + i
        held = int(drv._L1MAP[hex(idx)])
        if live != held:
            bad.append((hex(idx), f"0x{live:08X}", f"held 0x{held:08X}"))
    return (len(bad) == 0), bad

def verify_pins(drv):
    """Fail-closed pinned-artifact verification (the go's per-phase pins)."""
    man = json.loads(open(os.path.join(PAYLOAD_DIR, "t422_manifest.json")).read())
    code = open(os.path.join(PAYLOAD_DIR, "t422_read_code.bin"), "rb").read()
    if _sha(code) != man["code_sha"]:
        raise RuntimeError("t422 payload SHA mismatch vs its manifest")
    if _sha(code) != PAYLOAD_SHA:
        raise RuntimeError(f"t422 payload SHA != the go's pin {PAYLOAD_SHA[:16]}...")
    if _sha(open(drv.TOOL, "rb").read()) != drv.TOOL_SHA:
        raise RuntimeError("tool SHA mismatch (the T-422 driver's own pin)")
    return code, man

def open_link(drv):
    mod = drv._load_module()
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    io = mod._ZpLinkIO(link)
    return mod, link, io

def _session_open(drv, what):
    """reconnect -> .brn guard -> JPG handle. Returns (mod, link, io, guarded_at, chosen, err)."""
    mod, link, io = open_link(drv)
    guarded_at = [None]
    link.reconnect(f"the T-426 composed sitting: open a session ({what})")
    guarded_at[0] = io.generation()
    if not drv.guard(mod, io):
        return mod, link, io, guarded_at, None, "the .brn guard refused; nothing written"
    chosen = drv.jpg_handle(mod, io)
    if chosen is None:
        return mod, link, io, guarded_at, None, "no JPG handle"
    return mod, link, io, guarded_at, chosen, None

def leg_r0(drv, attestation):
    print("R0 GATE leg (the critic's F2b): 124 live window descriptors vs held map")
    print(f"attestation: {attestation}")
    print(f"held map: {L1MAP_PATH} sha={_sha(open(L1MAP_PATH,'rb').read())}")
    print(f"pinned driver: {DRV_PATH} sha={DRV_SHA}")
    try:
        code, man = verify_pins(drv)
    except RuntimeError as e:
        return _fail(str(e), 2)
    table_va = int(man["table_va"], 16)
    mod, link, io, guarded_at, chosen, err = _session_open(drv, "R0 gate")
    try:
        if err:
            return _fail(err, 1)
        captures = []
        for ri, entries in enumerate(r0_entries(drv), 1):
            rec, data, ab = drv.run_one_round(link, io, mod, guarded_at, code,
                                              table_va, entries, chosen, ri)
            print(f"R0-{ri} RECORD: {json.dumps(rec)}")
            if ab:
                return _fail(f"R0 round {ri} aborted/refused (see log); hook restored; no retry", 1)
            if data is None:
                return _fail(f"R0 round {ri}: no capture", 1)
            captures.append(bytes(data))
            print(f"R0-{ri} CAPTURE {len(data)}B sha={_sha(bytes(data))}")
        ok, detail = compare_r0(drv, captures)
        words = []
        for cap in captures:
            words.extend(struct.unpack(f"<{len(cap)//4}I", cap))
        print("R0 LIVE L1 WINDOW: " + " ".join(f"{WIN_LO+i}:{w:08X}" for i, w in enumerate(words)))
        if ok:
            print("R0 GATE: PASS — 124/124 live window descriptors == held map; the sweep may start")
            return 0
        print("R0 GATE: FAIL — live L1 != held map; NO SWEEP (outcome FAULT per the card)")
        for idx, live, held in detail:
            print(f"  slot {idx}: live {live} != {held}")
        return 1
    finally:
        try: link.close()
        except Exception: pass

def leg_gonogo(drv, attestation):
    print("GONOGO/DOUBLEREAD legs (the T-422 driver's own static legs, round indices 3 and 4)")
    print(f"attestation: {attestation}")
    print(f"pinned driver: {DRV_PATH} sha={DRV_SHA}")
    try:
        code, man = verify_pins(drv)
    except RuntimeError as e:
        return _fail(str(e), 2)
    table_va = int(man["table_va"], 16)
    mod, link, io, guarded_at, chosen, err = _session_open(drv, "GONOGO/DOUBLEREAD")
    try:
        if err:
            return _fail(err, 1)
        entries = [(b, l, drv.desc_for(b)) for b, l in drv.GONOGO]
        for ri, phase in [(3, "GONOGO"), (4, "DOUBLEREAD")]:
            rec, data, ab = drv.run_one_round(link, io, mod, guarded_at, code,
                                              table_va, entries, chosen, ri)
            print(f"{phase} RECORD: {json.dumps(rec)}")
            if data is not None:
                print(f"{phase} DATA ({len(data)}B): {bytes(data).hex()}")
            if ab:
                return _fail(f"{phase} aborted/refused (see log); hook restored; no retry", 1)
        print("GONOGO+DOUBLEREAD COMPLETE: the six-address leg + the stability repeat; hook restored every round")
        return 0
    finally:
        try: link.close()
        except Exception: pass

# ---- offline self-test (biting mutants; no camera) ----
def self_test() -> int:
    total = [0]; fails = [0]
    def chk(name, ok):
        total[0] += 1
        print(("PASS " if ok else "FAIL ") + name)
        if not ok: fails[0] += 1
    drv = _load_driver()
    chk("pinned T-422 driver hash", _sha(open(DRV_PATH, "rb").read()) == DRV_SHA)
    man = json.loads(open(os.path.join(PAYLOAD_DIR, "t422_manifest.json")).read())
    code = open(os.path.join(PAYLOAD_DIR, "t422_read_code.bin"), "rb").read()
    chk("payload SHA == manifest == the go's pin",
        _sha(code) == man["code_sha"] == PAYLOAD_SHA)
    chk("tool SHA (the driver's own pin)", _sha(open(drv.TOOL, "rb").read()) == drv.TOOL_SHA)
    chk("124 window slots present in the held map",
        all(hex(i) in drv._L1MAP for i in range(WIN_LO, WIN_HI + 1)))
    # the R0 tiling arithmetic: exactly the 124 slots, no gap, no overlap
    idx0 = (R0_ROUNDS[0][0] - L1_BASE) // 4
    idx1 = (R0_ROUNDS[1][0] - L1_BASE) // 4
    n0, n1 = R0_ROUNDS[0][1] // 4, R0_ROUNDS[1][1] // 4
    chk("R0 rounds tile slots 0x780..0x7FB exactly (88+36, contiguous)",
        idx0 == WIN_LO and idx1 == WIN_LO + n0 and n0 + n1 == 124
        and R0_ROUNDS[1][0] + R0_ROUNDS[1][1] == L1_BASE + 4 * (WIN_HI + 1))
    # both R0 tables build through the driver's own make_table (desc-checked, caps)
    ents = r0_entries(drv)
    t1, tot1 = drv.make_table(ents[0]); t2, tot2 = drv.make_table(ents[1])
    chk("R0 tables build via the driver's make_table (352 B + 144 B)",
        tot1 == 352 and tot2 == 144 and len(ents[0]) == 1 and len(ents[1]) == 1)
    chk("R0 entry descriptor == the held 0x3f0 slot (the L1-table region)",
        ents[0][0][2] == int(drv._L1MAP[hex(0x3f0)]))
    # the compare: exact held words -> PASS
    held_words = [int(drv._L1MAP[hex(WIN_LO + i)]) for i in range(124)]
    ok, detail = compare_r0(drv, [struct.pack("<88I", *held_words[:88]),
                                  struct.pack("<36I", *held_words[88:])])
    chk("compare: exact held words -> PASS (empty detail)", ok is True and detail == [])
    # MUTANT 1: one live word corrupted -> FAIL with the slot named (the gate bites)
    mut = list(held_words); mut[0x7A5 - WIN_LO] ^= 0x40
    ok2, detail2 = compare_r0(drv, [struct.pack("<88I", *mut[:88]),
                                    struct.pack("<36I", *mut[88:])])
    chk("MUTANT one-slot corruption -> FAIL, slot 0x7a5 named",
        ok2 is False and any(d[0] == hex(0x7a5) for d in detail2))
    # MUTANT 2: wrong-size capture -> refused
    ok3, _d = compare_r0(drv, [struct.pack("<8I", *held_words[:8])])
    chk("MUTANT wrong-size capture -> FAIL", ok3 is False)
    # the GONOGO table: the driver's own six, 21 B, <= 7 entries
    gent = [(b, l, drv.desc_for(b)) for b, l in drv.GONOGO]
    _tg, totg = drv.make_table(gent)
    chk("GONOGO table builds: 6 entries, 21 B total", len(gent) == 6 and totg == 21)
    # the offline round sim through the REAL run_one_round (the T-422 driver's
    # own simulate fake pattern; no camera)
    mod = drv._load_module()
    class FakeLink:
        def __init__(self, capture_words, expected_total):
            self.mem = {}; self.gen = 0; self.triggers = 0
            self.capture = list(capture_words); self.expected_total = expected_total
        def read16(self, off):
            if off == drv.BUF_OFF + 0x20 and self.triggers >= 3:
                return drv.OK, [0, drv.COUNTER_SEED + 1, 1, self.expected_total, 0]
            if off in self.mem: return drv.OK, [0] + list(self.mem[off])
            if drv.BUF_OFF + 0x40 <= off < drv.BUF_OFF + 0x40 + 4 * len(self.capture):
                i = (off - (drv.BUF_OFF + 0x40)) // 4
                return drv.OK, [0] + self.capture[i:i+4]
            return drv.OK, [0, drv.ZP_WORKER, 0, 0, 0x40E4F3F8]
        def write16(self, off, words):
            self.mem[off] = list(words); return drv.OK, None
    class FakeIO:
        def __init__(self, link): self.link = link
        def generation(self): return self.link.gen
        def read16(self, off):
            if off in self.link.mem: return drv.OK, list(self.link.mem[off])
            return drv.OK, [drv.ZP_WORKER, 0, 0, 0x40E4F3F8]
        def write16(self, off, words):
            self.link.mem[off] = list(words); return drv.OK, None
        def cmd_data(self, op, params):
            if op == 0x1007: return drv.OK, None, b"\x00" * 12
            if op == 0x1008: self.link.triggers += 1; return drv.OK, None, b""
            return drv.OK, None, b""
    table_va = int(man["table_va"], 16)
    cap88 = held_words[:88]
    link = FakeLink(cap88, 352); io = FakeIO(link)
    rec, data, ab = drv.run_one_round(link, io, mod, [io.generation()], code,
                                      table_va, ents[0], 0x3801, 1)
    chk("R0 round sim (REAL run_one_round): captured 352 B, status 1, count 352, restore PASS",
        ab is False and rec["status"] == 1 and rec["count"] == 352
        and bytes(data) == struct.pack("<88I", *cap88) and rec["hook_restore"] == "PASS")
    ok4, _d4 = compare_r0(drv, [bytes(data), struct.pack("<36I", *held_words[88:])])
    chk("R0 round sim: the composed capture passes the hard gate", ok4 is True)
    # GONOGO round sim: 21 B capture, count 21
    gonogo_words = [0x00000000, 0x00000001, 0x00006040, 0x00000308, 0x00006040, 0, 0, 0]
    link2 = FakeLink(gonogo_words, 21); io2 = FakeIO(link2)
    rec2, data2, ab2 = drv.run_one_round(link2, io2, mod, [io2.generation()], code,
                                         table_va, gent, 0x3801, 3)
    chk("GONOGO round sim: captured 21 B, status 1, count 21, restore PASS",
        ab2 is False and rec2["status"] == 1 and rec2["count"] == 21
        and bytes(data2) == struct.pack("<8I", *gonogo_words)[:21]
        and rec2["hook_restore"] == "PASS")
    print(f"self-test: {total[0]-fails[0]}/{total[0]} pass")
    return 0 if fails[0] == 0 else 1

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--r0", action="store_true")
    ap.add_argument("--gonogo", action="store_true")
    ap.add_argument("--go", default="")
    ap.add_argument("--attestation", default="")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not args.r0 and not args.gonogo:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.r0 and args.gonogo:
        return _fail("invoke one leg per process: the pinned sweep driver runs BETWEEN them", 2)
    if args.go != "OWNER-GO-T422-KEYSWAP-READ":
        return _fail("--go does not match the pinned go string; nothing sent", 2)
    if not args.attestation:
        return _fail("--attestation (day-of card-state attestation) required; nothing sent", 2)
    try:
        drv = _load_driver()
    except RuntimeError as e:
        return _fail(str(e), 2)
    if args.r0:
        return leg_r0(drv, args.attestation)
    return leg_gonogo(drv, args.attestation)

if __name__ == "__main__":
    sys.exit(main())
