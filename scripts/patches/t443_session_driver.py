#!/usr/bin/env python3
"""T-443 Tier-1 session driver — Option 1 (T-437 live-entry slice +
verify route, lr-clean), as amended by the co-defect fixes.

Order: R0 (host-side L1 window pins; CP15 pins have no proven vehicle
and are not read — the re-scope is stated, never silent) -> SCAN
(own-boot, full-PA+pattern-class via T-424 sweep + R-final harvest +
classify_hits) -> REVERIFY (advisory re-reads, never authorizes) ->
GONOGO (six-address, LAST among new-address reads, T-420 §2.4) ->
SWAP per copy: pre-arm (stock + slot, fail-closed) then two
self-contained slice rounds ([0,336) from PLACE, then [336,451)
from OUT spare — each invocation remaps, writes its slice,
PoC-cleans, restores the descriptor with the real-ISB maintenance
sequence and verifies it, so NO round ends with the section
remapped) followed by one READ-ONLY verify round (full 451 B
memcmp + record check, zero MCR), per copy (R40-S1, R40-S2,
R40-VERIFY, R60-S1, R60-S2, R60-VERIFY) -> after every swap round a
read-only live-slot invariant re-reads the live slot and requires
== stock -> REREAD (post-swap host memcmp + complete-PEM) ->
DOUBLEREAD (final stability double-read).

Sitting 1 ends after the swaps + re-read; the menu verify (the
owner's OK/CANCEL/power-off sequence, design §4.6) is the OWNER's
step, not a driver round. Each swap round rewrites the 32B REQ
header (HDR gap) + the split PEM (336 B PLACE + 115 B OUT spare) +
the counter seed before arming (the exact-length transport; never
the 496B blob).

Co-defect fixes carried (T-442 + the owner's requirements):
  * ONE TableConstructionRefused class (delegated's; no fork) and
    every descriptor lookup inside a handler (incl. the
    `l1_word_for` call) — a refusal returns PREARM_REFUSE / False,
    never an unhandled crash;
  * the immediate READ_RESTORE break in leg_reverify / leg_reread /
    leg_doubleread (no bytes after a failed hook restore);
  * the run_round timing fix (t1 AFTER warm_pop + the status read
    — the real end wall) and no double restore_and_verify on the
    payload-phase failure paths;
  * the pre-link _spki_ok(owner_pem) check (rc 6 before the link).

Fail-closed: SESSION_APPROVED=False; --run requires the pinned go
string + day-of attestation; .brn guard pre-flight + C-3 re-guard
per round via the proven tooling (tools/h12/sidc-payload.py,
read-only import, NEVER edited); per-round 30s ceiling (breach ->
abort, hook restored); 4-word write16 contract enforced by wr();
writer-safe spans enforced; the sentinel discipline (ANOMALY, never
zeros); ANY wedge = wedge protocol (record round + phase, no
re-run that night); payload SHA pins verified in leg_swap in
addition to the wrapper pre-flight.

  python3 scripts/patches/t443_session_driver.py --self-test
  python3 scripts/patches/t443_session_driver.py --dry-run
  python3 scripts/patches/t443_session_driver.py --simulate
  python3 scripts/patches/t443_session_driver.py --run --go OWNER-GO-T443-DRYRUN \
      --attestation <sha-or-path>   # wired but NEVER invoked here (Tier 3)
"""
from __future__ import annotations
import argparse, hashlib, os, struct, sys, time
import t437_session_driver as D437

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T443-DRYRUN"
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE; COUNTER_SEED = 0x5A5A0000; OK = 0x2001
SENTINEL = 0xA5C3C3A5
CEILING_S = 30.0
LINUX_LO = 0x78000000; LINUX_HI = 0x7FC00000
CHUNK = 0x200000
NCHUNKS = (LINUX_HI - LINUX_LO) // CHUNK  # 62
HDR_VA = 0x40E4EAC8; HDR_OFF = HDR_VA - REC_BASE
HDR_LEN = 496
CODE_VA = 0x40E4EF10
SWEEP_CODE_SHA = "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f"
READ_CODE_SHA_FULL = "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2"
READ_TABLE_VA = 0x40E4F050
GONOGO = [(0x40E48C2C, 4), (0x40E48C30, 4), (0x40E48D20, 4), (0x40E48D58, 1), (0x5FC04000, 4), (0x5FC041B0, 4)]
PHASES = ["R0", "SCAN", "REVERIFY", "GONOGO", "SWAP_R40_S1", "SWAP_R40_S2",
          "SWAP_R40_VERIFY", "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY",
          "REREAD", "DOUBLEREAD"]
SWAP_LEGS = ["SWAP_R40_S1", "SWAP_R40_S2", "SWAP_R40_VERIFY",
             "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY"]
PLACE_VA = 0x40E4E900
OUT_SPARE_VA = 0x40E4EB40
SLICES = [(0, 336, PLACE_VA), (336, 115, OUT_SPARE_VA)]
KERNEL_SPAN = (0x78000000, 0x78400000)
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused, asserted)"),
               (OUT_OFF, OUT_OFF + 0x1B8, "output + sweep B64/DER patterns"),
               (INST_OFF, INST_OFF + 512, "code"),
               (HDR_OFF, HDR_OFF + HDR_LEN, "REQ+PEM (the whole OBJ0 middle)"),
               (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
REQ_MAGIC = 0x53573433
STOCK_PEM_REL = os.path.join("firmware", "extracted", "2.00", "linux-rootfs.unpacked", "etc", ".bpub.pem")
STOCK_PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
SLICE_SHA = "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629"
VERIFY_SHA = "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada"


def _sha(b): return hashlib.sha256(b).hexdigest()


def _load_module():
    return D437._load_module()


_L1MAP = D437._L1MAP

# The single refusal class (T-442 §2): delegated, never re-defined.
TableConstructionRefused = D437.TableConstructionRefused


def desc_for(va):
    return D437.desc_for(va)


def l1_word_for(pa):
    return D437.l1_word_for(pa)


def check_pa_window(pa):
    return D437.check_pa_window(pa)


def make_req_pem(pa, pem):
    return D437.make_req_pem(pa, pem)


def make_req_slice(pa, pem, off, length, src_va):
    return D437.make_req_slice(pa, pem, off, length, src_va)


def slice_source_va(off):
    return D437.slice_source_va(off)


def make_req_verify(pa, pem):
    return D437.make_req_verify(pa, pem)


def wr_data_exact(link, off, data):
    return D437.wr_data_exact(link, off, data)


def wr_blocks(link, off, data):
    return D437.wr_blocks(link, off, data)


def rd(link, off):
    return D437.rd(link, off)


def wr(link, off, words):
    return D437.wr(link, off, words)


def guard(mod, io, print_fn=print):
    return mod.brn_guard(io, print_fn)


def restore_and_verify(mod, io, print_fn=print):
    return D437.restore_and_verify(mod, io, print_fn)


def arm(mod, link, io, guarded_at, target, expect0):
    return D437.arm(mod, link, io, guarded_at, target, expect0)


def warm_pop(io, chosen):
    return D437.warm_pop(io, chosen)


def breach(d, ceil=CEILING_S):
    return d > ceil


STATUS_OFF = 0x24


def run_round(link, io, mod, guarded_at, chosen, code_image, pa, pem,
              print_fn=print, req_override=None):
    """One composed round (the T-422/T-437 shape, with the Rev-2
    fixes): guard -> write (code exact + REQ 32B only + split PEM)
    with readback -> warm-up pop -> arm(MERGED_GADGET) -> pop ->
    restore+verify -> REWRITE the OUT-window material (T-424
    discipline) -> counter seed -> arm(CODE_VA) -> pop -> capture
    -> restore-and-verify (finally). Timing fix: the end wall
    `t1` is taken AFTER the warm_pop + the status read (the real
    end wall); no explicit restore_and_verify on the payload-phase
    failure paths (the finally already performs it)."""
    t0 = time.time()
    rec = None
    try:
        if not guard(mod, io, print_fn):
            return {"status": "GUARD_FAIL"}, None
        req, pem1, pem2 = make_req_pem(pa, pem)
        if req_override is not None:
            if len(req_override) != 32:
                return {"status": "REQ_FAIL"}, None
            req = req_override
        if not wr_data_exact(link, INST_OFF, code_image):
            return {"status": "WRITE_FAIL"}, None
        if not wr_data_exact(link, HDR_OFF, req):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, PLACE_OFF, pem1):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, OUT_OFF + 0x40, pem2 + b"\0" * (116 - len(pem2))):
            return {"status": "REQ_FAIL"}, None
        if not warm_pop(io, chosen):
            return {"status": "WARM_FAIL"}, None
        if not arm(mod, link, io, guarded_at, MERGED_GADGET, ZP_WORKER):
            restore_and_verify(mod, io, print_fn); return {"status": "GADGET_FAIL"}, None
        if not warm_pop(io, chosen):
            restore_and_verify(mod, io, print_fn); return {"status": "GADGET_FAIL"}, None
        if not restore_and_verify(mod, io, print_fn):
            return {"status": "GADGET_FAIL"}, None
        if not wr_data_exact(link, HDR_OFF, req):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, PLACE_OFF, pem1):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, OUT_OFF + 0x40, pem2 + b"\0" * (116 - len(pem2))):
            return {"status": "REQ_FAIL"}, None
        first = rd(link, HDR_OFF)
        if first is None or struct.unpack("<4I", req[:16])[0] != first[0]:
            return {"status": "REQ_FAIL"}, None
        seed_block = struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)
        if not wr_blocks(link, OUT_OFF + 0x20, seed_block):
            return {"status": "REQ_FAIL"}, None
        cap = None
        if not arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER):
            return {"status": "ARM_FAIL"}, None
        if not warm_pop(io, chosen):
            return {"status": "POP_FAIL"}, None
        # Payload verdict: OUT+0x24 == word[1] of the block at +0x20
        # (OUT_OFF+0x24; the +0x20 block carries counter at word[0]).
        status_words = rd(link, OUT_OFF + 0x20)
        # The real end wall: after the armed pop AND the capture.
        t1 = time.time()
        payload_status = status_words[1] if status_words is not None else None
        rec = {"start": t0, "end": t1, "duration": t1 - t0, "status": "OK",
               "count": 1, "sentinel": SENTINEL, "hook_restore": "FAIL",
               "restore_ok": False}
        rec["payload_status"] = payload_status
        rec["counter"] = status_words[0] if status_words is not None else None
        if payload_status != 1 or (status_words is not None
                                   and status_words[0] == COUNTER_SEED):
            rec["status"] = "PAYLOAD_REFUSED"
        if breach(t1 - t0):
            print_fn(f"CEILING BREACH {t1 - t0:.1f}s > {CEILING_S}s -> ABORT (hook restored+verified, no retry)")
            return {"status": "CEILING"}, None
        return rec, cap
    finally:
        ok = restore_and_verify(mod, io, print_fn)
        if rec is not None:
            rec["hook_restore"] = "PASS" if ok else "FAIL"
            rec["restore_ok"] = ok
        if not ok:
            print_fn("HOOK RESTORE FAILED on round exit (fail-closed)")


def load_stock_pem():
    return D437.load_stock_pem()


def load_read_code():
    return D437.load_read_code()


def _read_round(mod, io, link, guarded_at, chosen, entries, print_fn=print):
    return D437._read_round(mod, io, link, guarded_at, chosen, entries, print_fn)


def pre_arm(mod, io, link, guarded_at, chosen, pa, pem_stock, print_fn=print):
    """Driver-side pre-arm (design §4.4 item 2, implemented for real):
    read the L1 slot word + the 451B span via the proven read vehicle
    and fail-closed unless the slot word is the held stock descriptor
    AND the span is byte-exact the stock PEM. (T-437 shape; the
    TableConstructionRefused escape is fixed by the single class.)"""
    try:
        idx = (pa >> 20) & 0xFFF
        slot_va = 0x3F004000 + 4 * idx
        rounds = [
            [(slot_va, 4, desc_for(slot_va)), (pa, 348, desc_for(pa))],
            [(pa + 348, 103, desc_for(pa + 348))],
        ]
    except TableConstructionRefused as e:
        print_fn(f"T443 PRE-ARM REFUSED: descriptor mapping refused: {e}")
        return {"status": "PREARM_REFUSE", "checks": {"table": False}}
    captured = []
    for entries in rounds:
        st, data, ok = _read_round(mod, io, link, guarded_at, chosen, entries, print_fn)
        if st != "READ_OK" or not ok:
            return {"status": "PREARM_REFUSE",
                    "checks": {"slot_vs_held": False, "span_vs_stock": False,
                               "span_len": False, "read": st, "restore": ok}}
        captured.append(data)
    try:
        slot_got = struct.unpack("<I", captured[0][:4])[0]
        span_got = captured[0][4:] + captured[1]
        # The stock-word lookup lives INSIDE the guarded block (the
        # T-442 correction): a pattern-mismatch PA refuses here
        # rather than escaping as an unhandled exception.
        checks = {
            "slot_vs_held": slot_got == l1_word_for(pa),
            "span_vs_stock": span_got == pem_stock,
            "span_len": len(span_got) == 451,
        }
    except TableConstructionRefused as e:
        print_fn(f"T443 PRE-ARM REFUSED: descriptor mapping refused: {e}")
        return {"status": "PREARM_REFUSE", "checks": {"table": False}}
    ok = all(checks.values())
    print_fn(f"pre-arm {pa:#x}: {checks} -> {'PASS' if ok else 'REFUSE'}")
    return {"status": "PREARM_PASS" if ok else "PREARM_REFUSE", "checks": checks}


def live_slot_invariant(mod, io, link, guarded_at, chosen, pa, print_fn=print):
    """Per-round read-only invariant: read the LIVE slot word via a
    read-only vehicle round and require == the held stock word.
    Returns True iff the entry is untouched. (The held-word lookup
    is INSIDE the guarded block — the T-442 correction.)"""
    try:
        idx = (pa >> 20) & 0xFFF
        slot_va = 0x3F004000 + 4 * idx
        stock = l1_word_for(pa)
        st, data, ok = _read_round(mod, io, link, guarded_at, chosen,
                                   [(slot_va, 4, desc_for(slot_va))], print_fn)
    except TableConstructionRefused:
        return False
    if st != "READ_OK" or not ok or data is None or len(data) == 0:
        return False
    got = struct.unpack("<I", data[:4])[0]
    return got == stock


def leg_swap(mod, io, link, guarded_at, chosen, pas, owner_pem, stock_pem, print_fn=print):
    """SWAP (Option 1, the T-437 S6a shape lr-clean): per copy,
    pre-arm (stock + slot, fail-closed) then two self-contained
    slice rounds — [0,336) from PLACE, then [336,451) from OUT
    spare — then one read-only verify round (full memcmp + record
    check), with a read-only live-slot invariant after every round.
    Ordered R40-S1, R40-S2, R40-VERIFY, R60-S1, R60-S2, R60-VERIFY.
    ANY non-1 payload verdict (slice E1/F1, verify E1/F0), any
    payload-hash mismatch, any failed hook restore, or any
    live-slot invariant failure aborts the copy — a refusal is
    never reported OK. NO round ends with the section remapped."""
    recs = []
    for pa, name in ((pas[0], "R40"), (pas[1], "R60")):
        pre = pre_arm(mod, io, link, guarded_at, chosen, pa, stock_pem, print_fn)
        if pre.get("status") != "PREARM_PASS":
            print_fn(f"PRE-ARM {name} FAILED: {pre} (no swap round armed)")
            return {"status": "SWAP_PREARM_FAIL", "recs": recs}
        rounds = []
        for idx, (off, length, src) in enumerate(SLICES, start=1):
            req = make_req_slice(pa, owner_pem, off, length, src)
            rounds.append((f"S{idx}", SLICE_SHA, req))
        rounds.append(("VERIFY", VERIFY_SHA, make_req_verify(pa, owner_pem)))
        for phase, want_sha, req in rounds:
            code_name = "t443_slice.bin" if want_sha == SLICE_SHA else "t443_verify.bin"
            code_image = open(os.path.join(PAYLOAD_DIR, code_name), "rb").read()
            if _sha(code_image) != want_sha:
                print_fn(f"SWAP {name}-{phase} FAILED: payload sha drift "
                         f"({code_name}) — fail-closed, nothing sent")
                return {"status": "SWAP_SHA_FAIL", "recs": recs}
            rec, _ = run_round(link, io, mod, guarded_at, chosen, code_image,
                               pa, owner_pem, print_fn, req_override=req)
            recs.append((name, phase, rec))
            if rec.get("status") != "OK":
                print_fn(f"SWAP {name}-{phase} FAILED (payload verdict "
                         f"{rec.get('payload_status')!r}): {rec}")
                return {"status": "SWAP_REFUSED", "recs": recs}
            if rec.get("hook_restore") != "PASS":
                print_fn(f"SWAP {name}-{phase} FAILED: hook restore not verified")
                return {"status": "SWAP_RESTORE_FAIL", "recs": recs}
            if not live_slot_invariant(mod, io, link, guarded_at, chosen, pa, print_fn):
                print_fn(f"SWAP {name}-{phase} FAILED: live slot invariant violated")
                return {"status": "SWAP_LIVE_SLOT_FAIL", "recs": recs}
    return {"status": "SWAP_OK", "recs": recs}


def leg_r0(mod, io, link, guarded_at, chosen, print_fn=print):
    return D437.leg_r0(mod, io, link, guarded_at, chosen, print_fn)


def leg_scan(mod, io, link, guarded_at, chosen, print_fn=print):
    return D437.leg_scan(mod, io, link, guarded_at, chosen, print_fn)


def _read_span(mod, io, link, guarded_at, chosen, pa, print_fn=print):
    """Read the 451 B span at PA in two vehicle rounds. READ_RESTORE
    (a round read fine but its hook restore failed) is an immediate
    abort signal — NOT bytes to present, faithful to leg_r0's
    stop-immediately discipline (the Rev-2 fix)."""
    try:
        st1, d1, ok1 = _read_round(mod, io, link, guarded_at, chosen, [(pa, 348, desc_for(pa))], print_fn)
        if st1 != "READ_OK":
            return st1, None
        if not ok1:
            return "READ_RESTORE", None
        st2, d2, ok2 = _read_round(mod, io, link, guarded_at, chosen,
                                   [(pa + 348, 103, desc_for(pa + 348))], print_fn)
        if st2 != "READ_OK":
            return st2, None
        if not ok2:
            return "READ_RESTORE", None
        return "READ_OK", d1 + d2
    except TableConstructionRefused:
        return "READ_REFUSE", None


def leg_reverify(mod, io, link, guarded_at, chosen, pas, stock_pem, print_fn=print):
    """REVERIFY (advisory byte comparison; the restore failure is
    NOT advisory: immediate abort, no further camera traffic after
    a failed hook restore)."""
    detail = {}
    for pa in pas:
        st, data = _read_span(mod, io, link, guarded_at, chosen, pa, print_fn)
        if st == "READ_RESTORE":
            print_fn("REVERIFY FAULT: hook restore failed (fail-closed, immediate stop)")
            return {"status": "REVERIFY_FAULT", "detail": detail}
        detail[hex(pa)] = (st == "READ_OK" and data == stock_pem)
    advisory = all(detail.values())
    print_fn(f"REVERIFY (advisory): {detail} -> {'PASS' if advisory else 'WARN (advisory, never authorizes)'}")
    return {"status": "REVERIFY_ADVISORY_PASS" if advisory else "REVERIFY_WARN",
            "detail": detail}


def leg_gonogo(mod, io, link, guarded_at, chosen, pas, print_fn=print):
    return D437.leg_gonogo(mod, io, link, guarded_at, chosen, pas, print_fn)


def _spki_ok(pem):
    return D437._spki_ok(pem)


def leg_reread(mod, io, link, guarded_at, chosen, pas, owner_pem, print_fn=print):
    """REREAD: read both spans, require byte-exact owner PEM + parse;
    a failed hook restore aborts IMMEDIATELY (no further traffic)."""
    detail = {}
    for pa in pas:
        st, data = _read_span(mod, io, link, guarded_at, chosen, pa, print_fn)
        if st == "READ_RESTORE":
            print_fn("REREAD FAILED: hook restore failed (fail-closed, immediate stop)")
            return {"status": "REREAD_FAIL", "detail": detail}
        detail[hex(pa)] = (st == "READ_OK" and data == owner_pem and _spki_ok(data))
    ok = all(detail.values())
    print_fn(f"REREAD: {detail} -> {'PASS' if ok else 'FAIL (abort the verify step)'}")
    return {"status": "REREAD_PASS" if ok else "REREAD_FAIL", "detail": detail}


def leg_doubleread(mod, io, link, guarded_at, chosen, pas, owner_pem, reread, print_fn=print):
    """DOUBLEREAD: second read of each span must equal the REREAD
    result; a failed hook restore aborts IMMEDIATELY."""
    detail = {}
    for pa in pas:
        st, data = _read_span(mod, io, link, guarded_at, chosen, pa, print_fn)
        if st == "READ_RESTORE":
            print_fn("DOUBLEREAD FAILED: hook restore failed (fail-closed, immediate stop)")
            return {"status": "DOUBLEREAD_FAIL", "detail": detail}
        detail[hex(pa)] = (st == "READ_OK" and data == owner_pem
                           and _spki_ok(data))
    ok = all(detail.values()) and reread.get("status") == "REREAD_PASS"
    print_fn(f"DOUBLEREAD: {detail} -> {'PASS' if ok else 'FAIL'}")
    return {"status": "DOUBLEREAD_PASS" if ok else "DOUBLEREAD_FAIL",
            "detail": detail}


def classify_hits(hits, context=None):
    return D437.classify_hits(hits, context)


def simulate():
    """Offline round harness with contract fakes (never touches hardware)."""
    ok = 0
    fails = 0

    def chk(name, cond):
        nonlocal ok, fails
        print(f"{'PASS' if cond else 'FAIL'} {name}")
        ok += bool(cond)
        fails += (not cond)

    chk("fail-closed", SESSION_APPROVED is False)
    chk("go string pinned", GO_REQUIRED == "OWNER-GO-T443-DRYRUN")
    chk("62 chunks", NCHUNKS == 62)
    chk("self-contained legs pinned",
        SWAP_LEGS == ["SWAP_R40_S1", "SWAP_R40_S2", "SWAP_R40_VERIFY",
                      "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY"])
    chk("slice arithmetic 336+115=451", SLICES == [(0, 336, PLACE_VA), (336, 115, OUT_SPARE_VA)]
        and sum(n for _, n, _ in SLICES) == 451)
    chk("payload SHA pins", SLICE_SHA == "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629"
        and VERIFY_SHA == "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada")
    # The single-class invariant (T-442 §2): the class used by the
    # handlers is the Delegated one; no fork exists.
    chk("single TableConstructionRefused class (no fork)",
        TableConstructionRefused is D437.TableConstructionRefused)
    # Refusal test: a refusal-forcing PA must produce PREARM_REFUSE /
    # the False invariant, never an unhandled escape.
    pre = pre_arm(None, None, None, None, None, 0x00000000, b"S" * 451, print)
    chk("pre_arm catches a refusal (PREARM_REFUSE, no escape)",
        pre.get("status") == "PREARM_REFUSE")
    inv = live_slot_invariant(None, None, None, None, None, 0x00000000, print)
    chk("live_slot_invariant catches a refusal (False)", inv is False)
    # _spki_ok pre-swap gate present and functional.
    chk("_spki_ok rejects a garbage 451B payload", _spki_ok(b"X" * 451) is False)
    chk("_spki_ok accepts only parse-valid SPKI", _spki_ok(b"-----BEGIN PUBLIC KEY-----\n") is False)
    # slice REQ refusal set (the driver-side compensation inventory).
    pem = b"A" * 451
    for label, fn in [
        ("cross-boundary", lambda: make_req_slice(0x7CE00000, pem, 300, 100, PLACE_VA)),
        ("zero-len", lambda: make_req_slice(0x7CE00000, pem, 0, 0, PLACE_VA)),
        ("off+len>451", lambda: make_req_slice(0x7CE00000, pem, 336, 116, OUT_SPARE_VA)),
        ("wrong-src", lambda: make_req_slice(0x7CE00000, pem, 0, 336, OUT_SPARE_VA)),
        ("kernel-PA", lambda: make_req_slice(0x78000000, pem, 0, 336, PLACE_VA)),
        ("straddle-PA", lambda: make_req_slice(0x7CEFFF00, pem, 0, 336, PLACE_VA)),
        ("out-window-PA", lambda: make_req_slice(0x40E4EF10, pem, 0, 336, PLACE_VA)),
    ]:
        try:
            fn()
            chk(f"slice REQ refuses {label}", False)
        except ValueError:
            chk(f"slice REQ refuses {label}", True)
    chk("L1 word R40", l1_word_for(0x7CE00000) == 0x7CE1D406)
    print(f"simulate: {ok} pass, {fails} fail")
    return 0 if fails == 0 else 1


def self_test():
    rc = simulate()
    for fn in ("t443_slice.bin", "t443_verify.bin", "t422_read_code.bin", "t424_sweep_code.bin"):
        p = os.path.join(PAYLOAD_DIR, fn)
        if os.path.isfile(p):
            print(f"{fn} present sha={_sha(open(p, 'rb').read())}")
    return rc


def dry_run():
    print("dry-run: SESSION_APPROVED=False; no link opened; no bytes sent.")
    print(f"phases: {PHASES}")
    print(f"go required: {GO_REQUIRED}")
    return 0


def real_run(mod, io, link, owner_pem, print_fn=print):
    """The live run path (Tier-3 only): R0 -> SCAN -> REVERIFY
    -> GONOGO -> SWAP (pre-arm + 2 self-contained slice rounds +
    1 read-only verify round per copy, per-round live-slot
    invariant) -> REREAD (immediate restore break) -> DOUBLEREAD.
    The owner key is pre-link checked (_spki_ok + length; the
    wrapper ALSO pins owner_pub.pem by SHA — the two discriminate
    different fault classes: key drift vs parse validity).
    Return codes: 0 OK; 1 no JPG handle; 5 swap refused; 6
    stock/owner/pre-arm refusal (incl. _spki_ok); 7 scan abort; 8
    NO-GO; 9 re/double-read fail; 10 R0. Never invoked in this
    build cycle."""
    stock_pem = load_stock_pem()
    if stock_pem is None:
        print_fn("REFUSED: stock PEM unpinnable (missing/hash-mismatch, fail-closed)")
        return 6
    if len(owner_pem) != 451 or not _spki_ok(owner_pem):
        print_fn("REFUSED: owner PEM is not a complete 451B/294B SPKI PEM "
                 "(pre-link _spki_ok gate, fail-closed)")
        return 6
    guarded_at = [io.generation()]
    chosen = D437.jpg_handle(mod, io)
    if chosen is None:
        print_fn("REFUSED: no JPG handle found (fail-closed)")
        return 1
    print_fn("leg R0")
    r0 = leg_r0(mod, io, link, guarded_at, chosen, print_fn)
    if r0["status"] != "R0_PASS":
        print_fn(f"R0 FAILED: {r0['status']}")
        return 10
    print_fn("leg SCAN")
    scan = leg_scan(mod, io, link, guarded_at, chosen, print_fn)
    if scan["status"] != "SCAN_OK":
        print_fn(f"SCAN FAILED: {scan['status']}")
        return 7
    pas = (scan["r40"], scan["r60"])
    print_fn("leg REVERIFY (advisory)")
    rv = leg_reverify(mod, io, link, guarded_at, chosen, pas, stock_pem, print_fn)
    if rv["status"] == "REVERIFY_FAULT":
        print_fn("REVERIFY FAILED: hook restore failed")
        return 9
    print_fn("leg GONOGO")
    g = leg_gonogo(mod, io, link, guarded_at, chosen, pas, print_fn)
    if g["status"] != "GONOGO_GO":
        print_fn(f"GONOGO FAILED: {g['status']}")
        return 8
    print_fn("leg SWAP (Option 1, lr-clean)")
    swap = leg_swap(mod, io, link, guarded_at, chosen, pas, owner_pem, stock_pem, print_fn)
    if swap["status"] == "SWAP_PREARM_FAIL":
        return 6
    if swap["status"] != "SWAP_OK":
        return 5
    print_fn("leg REREAD")
    rr = leg_reread(mod, io, link, guarded_at, chosen, pas, owner_pem, print_fn)
    if rr["status"] != "REREAD_PASS":
        print_fn(f"REREAD FAILED: {rr['status']}")
        return 9
    print_fn("leg DOUBLEREAD")
    dr = leg_doubleread(mod, io, link, guarded_at, chosen, pas, owner_pem, rr, print_fn)
    if dr["status"] != "DOUBLEREAD_PASS":
        print_fn(f"DOUBLEREAD FAILED: {dr['status']}")
        return 9
    print_fn(f"session complete: swap legs + re-read + double-read verified "
             f"({len(swap['recs'])} swap rounds, all payload_status=1, "
             f"all hook restores PASS)")
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) >= 2 and argv[1] == "--dry-run":
        return dry_run()
    if len(argv) >= 2 and argv[1] == "--simulate":
        return simulate()
    if len(argv) >= 2 and argv[1] == "--run":
        if SESSION_APPROVED is False:
            print("T443 REFUSED: SESSION_APPROVED is False (fail-closed). "
                  "The Tier-3 go is issued by the lead; this binary never sets it.")
            return 70
        print("T443 --run reached with SESSION_APPROVED=True (unexpected in Tier 1).")
        return 71
    print("usage: t443_session_driver.py {--self-test|--dry-run|--simulate|--run}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
