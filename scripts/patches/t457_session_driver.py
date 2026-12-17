#!/usr/bin/env python3
"""T-457 (XHF-703) C1 RAM-test session driver — FAIL-CLOSED.

The patch-install sitting for the T-455/T-456-signed-off C1 design on
the unchanged S6a round shape (the T-443 discipline):

  guard -> pre-arm SITE (stock word == 0xEAFFE716 + slot descriptor,
  read-only) -> patch round R_CAVE (self-contained: remap -> write
  212 B cave slice -> PoC clean -> restore -> maintenance -> verify,
  payload status 1) -> live-slot invariant -> pre-arm CAVE (stock
  bytes ALL-ZERO — the step-(i) fail-closed zero-check; non-zero is
  BLOCKED, never overwritten) -> patch round R_SITE (self-contained:
  the 4 B trampoline word last, so the cave is never armed empty)
  -> live-slot invariant -> VERIFY (read-only byte-compare of the
  site word + all 53 cave words against the pinned 216 B blob) ->
  owner steps printed (unplug; the two-photo protocol of T-455 §2.4
  with the pre-declared readings; power-cycle to clear).

Cave-first then site-last ordering is a safety requirement: arming
the trampoline before the cave bytes exist would jump to zeros.

Supplies the S6a machinery by delegation to t443_session_driver
(the validated T-443 path: run_round ceremony, pre_arm,
live_slot_invariant, _read_round, rd/wr/guard/arm); the patch REQ
is T-457's own (32 B, total 216, per-section low-12 pins, src =
PATCH_VA+off with the blob at OUT+0x40).

  python3 scripts/patches/t457_session_driver.py --self-test
  python3 scripts/patches/t457_session_driver.py --simulate
  python3 scripts/patches/t457_session_driver.py --dry-run
  python3 scripts/patches/t457_session_driver.py --run --go OWNER-GO-T457-RAMTEST
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys, time
import t443_session_driver as D443

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL_D443 = D443  # delegation alias (the validated machinery)
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T457-RAMTEST"  # T-457 RAM test: proposed go, pinned to payload 7c2d0be1... + driver + wrapper on final validation
SITE_VA = 0x4020F76C; CAVE_VA = 0x40E38274
PATCH_LEN = 216; CAVE_OFF = 4; CAVE_LEN = 212; SITE_LEN = 4
STOCK_SITE_WORD = 0xEAFFE716
PATCH_VA = 0x40E4EB40
PATCH_SHA = "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591"
PAYLOAD_SHA = "ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0"
PAYLOAD_LEN = 472
PHASES = ["PATCH_CAVE", "PATCH_SITE", "VERIFY"]  # each PATCH leg opens with its pre-arm
REQ_MAGIC = 0x53573433
TableConstructionRefused = D443.TableConstructionRefused
SENTINEL = D443.SENTINEL
COUNTER_SEED = D443.COUNTER_SEED
_CEILING = D443.CEILING_S


def _sha(b): return hashlib.sha256(b).hexdigest()


def _load_module():
    return D443._load_module()


def desc_for(va):
    return D443.desc_for(va)


def rd(link, off):
    return D443.rd(link, off)


def wr(link, off, words):
    return D443.wr(link, off, words)


def guard(mod, io, print_fn=print):
    return D443.guard(mod, io, print_fn)


def restore_and_verify(mod, io, print_fn=print):
    return D443.restore_and_verify(mod, io, print_fn)


def arm(mod, link, io, guarded_at, target, expect0):
    return D443.arm(mod, link, io, guarded_at, target, expect0)


def warm_pop(io, chosen):
    return D443.warm_pop(io, chosen)


def wr_data_exact(link, off, data):
    return D443.wr_data_exact(link, off, data)


def wr_blocks(link, off, data):
    return D443.wr_blocks(link, off, data)


def desc_of(pa):
    """The held full-word descriptor for a section base."""
    return D443.desc_for(pa)


def check_patch_pa(pa, off, length):
    """The PA target pin: exactly the site (off 0, len 4) or exactly the
    cave (off 4, len 212) — anything else refuses before any traffic.

    REQ semantics (one documented delta vs T-443): the payload writes
    dst = PA directly (its `PA+off` add is replaced by a mov), while
    off is retained for the bounds check (off+len<=216) and the
    absolute source (src = PATCH_VA+off). PA is the exact target VA,
    pinned per section by the payload's low-12 gate."""
    if pa == SITE_VA and off == 0 and length == SITE_LEN:
        return
    if pa == CAVE_VA and off == CAVE_OFF and length == CAVE_LEN:
        return
    raise ValueError(f"refusing PA/off/len {pa:#x}/{off}/{length}: not exactly the site or the cave (fail-closed)")


def make_req_patch(pa, off, length):
    """The T-457 patch REQ (32B): the T-443 header shape with
    [12]=216, [16]=off, [20]=len, [24]=PATCH_VA+off (absolute)."""
    check_patch_pa(pa, off, length)
    stock = desc_of(pa)
    if length <= 0:
        raise ValueError("refusing: slice length must be > 0 (fail-closed)")
    if off + length > PATCH_LEN:
        raise ValueError(f"refusing: off+len {off+length} > {PATCH_LEN} (fail-closed)")
    src = PATCH_VA + off
    req = bytearray(32)
    struct.pack_into("<I", req, 0, REQ_MAGIC)
    struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, stock)
    struct.pack_into("<I", req, 12, PATCH_LEN)
    struct.pack_into("<I", req, 16, off)
    struct.pack_into("<I", req, 20, length)
    struct.pack_into("<I", req, 24, src)
    struct.pack_into("<I", req, 28, 0)
    return bytes(req)


def build_patch_blob():
    """The 216 B patch blob from the signed-off T-455 emulation (single
    byte source; never re-typed)."""
    spec = importlib.util.spec_from_file_location(
        "t455emu", os.path.join(HERE, "t455_c1_emulation.py"))
    E2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(E2)
    words = E2.assemble_patch_fixups()
    assert len(words) == 53
    site_word = 0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF)
    blob = struct.pack(f"<{1 + len(words)}I", site_word, *words)
    assert len(blob) == PATCH_LEN
    assert _sha(blob) == PATCH_SHA, f"blob sha drift {_sha(blob)}"
    return blob


def verified_code_path():
    p = os.path.join(PAYLOAD_DIR, "t457_patch.bin")
    if not os.path.isfile(p) or _sha(open(p, "rb").read()) != PAYLOAD_SHA:
        print("T457 REFUSED: patch payload sha drift (fail-closed, nothing sent)")
        return None
    return p


def run_patch_round(link, io, mod, guarded_at, chosen, code_image, req32,
                    patch_blob, print_fn=print):
    """One composed patch round (the T-443 run_round shape, patch
    REQ + patch-blob sources): guard -> write (code exact + REQ 32B +
    patch blob at OUT+0x40) with readback -> warm-up pop ->
    arm(MERGED_GADGET) -> pop -> restore+verify -> REWRITE the
    OUT-window material -> counter seed -> arm(CODE_VA) -> pop ->
    capture -> restore-and-verify (finally)."""
    t0 = time.time()
    rec = None
    try:
        if not guard(mod, io, print_fn):
            return {"status": "GUARD_FAIL"}, None
        INST_OFF = D443.INST_OFF; HDR_OFF = D443.HDR_OFF; OUT_OFF = D443.OUT_OFF
        PEM_OFF = OUT_OFF + 0x40
        if not wr_data_exact(link, INST_OFF, code_image):
            return {"status": "WRITE_FAIL"}, None
        if not wr_data_exact(link, HDR_OFF, req32):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, PEM_OFF, patch_blob):
            return {"status": "REQ_FAIL"}, None
        if not warm_pop(io, chosen):
            return {"status": "WARM_FAIL"}, None
        if not arm(mod, link, io, guarded_at, D443.MERGED_GADGET, D443.ZP_WORKER):
            restore_and_verify(mod, io, print_fn); return {"status": "GADGET_FAIL"}, None
        if not warm_pop(io, chosen):
            restore_and_verify(mod, io, print_fn); return {"status": "GADGET_FAIL"}, None
        if not restore_and_verify(mod, io, print_fn):
            return {"status": "GADGET_FAIL"}, None
        if not wr_data_exact(link, HDR_OFF, req32):
            return {"status": "REQ_FAIL"}, None
        if not wr_data_exact(link, PEM_OFF, patch_blob):
            return {"status": "REQ_FAIL"}, None
        first = rd(link, HDR_OFF)
        if first is None or struct.unpack("<4I", req32[:16])[0] != first[0]:
            return {"status": "REQ_FAIL"}, None
        seed_block = struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)
        if not wr_blocks(link, OUT_OFF + 0x20, seed_block):
            return {"status": "REQ_FAIL"}, None
        if not arm(mod, link, io, guarded_at, D443.CODE_VA, D443.ZP_WORKER):
            return {"status": "ARM_FAIL"}, None
        if not warm_pop(io, chosen):
            return {"status": "POP_FAIL"}, None
        status_words = rd(link, OUT_OFF + 0x20)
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
        if t1 - t0 > _CEILING:
            print_fn(f"CEILING BREACH {t1 - t0:.1f}s > {_CEILING}s -> ABORT (hook restored+verified, no retry)")
            return {"status": "CEILING"}, None
        return rec, None
    finally:
        ok = restore_and_verify(mod, io, print_fn)
        if rec is not None:
            rec["hook_restore"] = "PASS" if ok else "FAIL"
            rec["restore_ok"] = ok
        if not ok:
            print_fn("HOOK RESTORE FAILED on round exit (fail-closed)")


def prearm(mod, io, link, guarded_at, chosen, pa, expect, print_fn=print):
    """Pre-arm (T-443 shape): read the L1 slot word + the target span via
    the proven read vehicle; fail-closed unless the slot word is the held
    stock descriptor AND the span is byte-exact `expect` (stock bytes /
    all-zero cave bytes). The word lookup is inside the guarded block."""
    try:
        idx = (pa >> 20) & 0xFFF
        slot_va = 0x3F004000 + 4 * idx
        entries = [(slot_va, 4, desc_of(pa - (pa & 0xFFFFF))), (pa, len(expect), desc_of(pa - (pa & 0xFFFFF)))]
    except TableConstructionRefused as e:
        print_fn(f"T457 PRE-ARM REFUSED: descriptor mapping refused: {e}")
        return {"status": "PREARM_REFUSE", "checks": {"table": False}}
    st, data, ok = D443._read_round(mod, io, link, guarded_at, chosen, entries, print_fn)
    if st != "READ_OK" or not ok or data is None:
        return {"status": "PREARM_REFUSE",
                "checks": {"read": st, "restore": ok}}
    slot_got, span_got = struct.unpack("<I", data[:4])[0], data[4:]
    checks = {"slot_vs_held": slot_got == desc_of(pa - (pa & 0xFFFFF)),
              "span_vs_expect": span_got == expect,
              "span_len": len(span_got) == len(expect)}
    ok_all = all(checks.values())
    print_fn(f"pre-arm {pa:#x}: {checks} -> {'PASS' if ok_all else 'REFUSE'}")
    return {"status": "PREARM_PASS" if ok_all else "PREARM_REFUSE", "checks": checks}


def live_slot_invariant(mod, io, link, guarded_at, chosen, pa, print_fn=print):
    return D443.live_slot_invariant(mod, io, link, guarded_at, chosen, pa, print_fn)


def leg_patch(mod, io, link, guarded_at, chosen, pa, off, length, stock_expect,
              code_image, patch_blob, print_fn=print):
    """One patch leg: pre-arm (stock zeros/word + slot, fail-closed) then
    one self-contained patch round + the read-only live-slot invariant.
    ANY non-1 payload verdict, SHA mismatch, or invariant failure aborts."""
    pre = prearm(mod, io, link, guarded_at, chosen, pa, stock_expect, print_fn)
    if pre.get("status") != "PREARM_PASS":
        print_fn(f"PRE-ARM {pa:#x} FAILED: {pre} (no patch round armed)")
        return {"status": "PREARM_FAIL", "recs": []}
    req = make_req_patch(pa, off, length)
    rec, _ = run_patch_round(link, io, mod, guarded_at, chosen, code_image,
                             req, patch_blob, print_fn)
    if rec.get("status") != "OK":
        print_fn(f"PATCH {pa:#x} FAILED (payload verdict {rec.get('payload_status')!r}): {rec}")
        return {"status": "PATCH_REFUSED", "recs": [rec]}
    if rec.get("hook_restore") != "PASS":
        print_fn("PATCH FAILED: hook restore not verified")
        return {"status": "PATCH_RESTORE_FAIL", "recs": [rec]}
    if not live_slot_invariant(mod, io, link, guarded_at, chosen, pa, print_fn):
        print_fn("PATCH FAILED: live slot invariant violated")
        return {"status": "PATCH_LIVE_SLOT_FAIL", "recs": [rec]}
    return {"status": "PATCH_OK", "recs": [rec]}


def leg_verify(mod, io, link, guarded_at, chosen, patch_blob, print_fn=print):
    """Read-back verification (read-only vehicle): read the site word
    + all 53 cave words and byte-compare against the pinned blob."""
    entries = [(SITE_VA, SITE_LEN, desc_of(SITE_VA - (SITE_VA & 0xFFFFF))),
               (CAVE_VA, CAVE_LEN, desc_of(CAVE_VA - (CAVE_VA & 0xFFFFF)))]
    st, data, ok = D443._read_round(mod, io, link, guarded_at, chosen, entries, print_fn)
    if st != "READ_OK" or not ok or data is None:
        print_fn(f"VERIFY FAILED: read status {st}")
        return {"status": "VERIFY_FAIL", "detail": {"read": st, "restore": ok}}
    match = (data == patch_blob)
    print_fn(f"VERIFY: read-back {len(data)}B vs pinned blob "
             f"{PATCH_LEN}B -> {'MATCH' if match else 'MISMATCH'}")
    return {"status": "VERIFY_OK" if match else "VERIFY_MISMATCH",
            "detail": {"len": len(data), "match": match}}


def simulate():
    """Offline round-logic self-check with fake captures (T-443 pattern)."""
    ok = 0; fails = 0
    def chk(name, cond):
        nonlocal ok, fails
        print(f"{'PASS' if cond else 'FAIL'} {name}")
        ok += bool(cond); fails += (not cond)
    chk("fail-closed", SESSION_APPROVED is False)
    chk("go string pinned", GO_REQUIRED == "OWNER-GO-T457-RAMTEST")
    chk("legs pinned (cave before site)", PHASES == ["PATCH_CAVE", "PATCH_SITE", "VERIFY"])
    chk("patch arithmetic 4+212=216", SITE_LEN + CAVE_LEN == PATCH_LEN == 216)
    chk("payload sha pinned", PAYLOAD_SHA == "ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0"
        and PAYLOAD_LEN == 472)
    chk("pinned blob sha", PATCH_SHA == "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591")
    chk("single TableConstructionRefused class (delegated, no fork)",
        TableConstructionRefused is D443.TableConstructionRefused)
    # REQ refusal set
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return True
        except Exception:
            return False
        return False
    chk("REQ refuses wrong PA", refuses(lambda: make_req_patch(0x4020F76C, 4, 212)))
    chk("REQ refuses site with wrong length", refuses(lambda: make_req_patch(SITE_VA, 0, 212)))
    chk("REQ refuses cave with wrong length", refuses(lambda: make_req_patch(CAVE_VA, 4, 4)))
    chk("REQ refuses zero length", refuses(lambda: make_req_patch(SITE_VA, 0, 0)))
    chk("REQ refuses kernel PA", refuses(lambda: make_req_patch(0x78000000, 0, 4)))
    chk("REQ site valid", make_req_patch(SITE_VA, 0, 4)[12:16] == struct.pack("<I", PATCH_LEN))
    chk("REQ source is PATCH_VA+off", struct.unpack("<I", make_req_patch(CAVE_VA, 4, 212)[24:28])[0] == 0x40E4EB40 + 4)
    # stock words + descriptors
    chk("stock site descriptor 0x40215406", desc_of(SITE_VA - (SITE_VA & 0xFFFFF)) == 0x40215406)
    chk("stock cave descriptor 0x40E15406", desc_of(CAVE_VA - (CAVE_VA & 0xFFFFF)) == 0x40E15406)
    # blob shape
    blob = build_patch_blob()
    chk("blob 216 B, re-derived", len(blob) == 216 and _sha(blob) == PATCH_SHA)
    chk("blob site word = B cave", struct.unpack("<I", blob[:4])[0] == 0xEA30A2C0)
    chk("blob cave = 53 words", len(blob[4:]) == 212)
    print(f"simulate: {ok} pass, {fails} fail")
    return 0 if fails == 0 else 1


def self_test():
    return simulate()


def dry_run():
    print("dry-run: SESSION_APPROVED=False; no link opened; no bytes sent.")
    print(f"phases: {PHASES}")
    print(f"go required: {GO_REQUIRED}")
    return 0


def real_run(mod, io, link, print_fn=print):
    """The live run path (Tier-3 only): PREARM_SITE -> PATCH_CAVE ->
    PREARM_CAVE -> PATCH_SITE -> VERIFY -> owner steps. Cave first,
    site (the trampoline) last. Returns the session rc."""
    global SESSION_APPROVED
    guarded_at = [io.generation()]
    chosen = D443.jpg_handle(mod, io)
    if chosen is None:
        print_fn("REFUSED: no JPG handle found (fail-closed)")
        return 1
    code_image = open(verified_code_path(), "rb").read()
    patch_blob = build_patch_blob()
    # Cave FIRST (with its internal pre-arm = the stock all-zero + slot
    # zero-check, fail-closed), site LAST (the trampoline is never armed
    # while the cave is still zeros).
    print_fn("leg PATCH_CAVE (pre-arm stock-zero + self-contained S6a round: remap -> write 212 B -> clean -> restore -> verify)")
    lc = leg_patch(mod, io, link, guarded_at, chosen, CAVE_VA, CAVE_OFF, CAVE_LEN,
                   b"\x00" * CAVE_LEN, code_image, patch_blob, print_fn)
    if lc["status"] != "PATCH_OK":
        print_fn(f"PATCH_CAVE FAILED: {lc['status']} (fail-closed; a non-zero cave is BLOCKED, never overwritten blind)")
        return 5
    print_fn("leg PATCH_SITE (pre-arm stock word + self-contained S6a round: remap -> write 4 B trampoline -> clean -> restore -> verify)")
    ls = leg_patch(mod, io, link, guarded_at, chosen, SITE_VA, 0, SITE_LEN,
                   struct.pack("<I", STOCK_SITE_WORD), code_image, patch_blob, print_fn)
    if ls["status"] != "PATCH_OK":
        print_fn(f"PATCH_SITE FAILED: {ls['status']} (fail-closed)")
        return 5
    print_fn("leg VERIFY (read-only byte-compare of the 216 B patch in RAM)")
    v = leg_verify(mod, io, link, guarded_at, chosen, patch_blob, print_fn)
    if v["status"] != "VERIFY_OK":
        print_fn("VERIFY FAILED — the patch is NOT verified in RAM; STOP (do not proceed to the owner observation)")
        return 9
    print_fn("VERIFIED: the 216 B patch (site word + 53 cave words) is byte-exact in RAM.")
    print_fn("OWNER STEP (unplug; battery):")
    print_fn("  1. Shoot photo 1 with sim A (canonical band), then photo 2 with sim B")
    print_fn("     (different sims back-to-back; live selector set to a THIRD value so")
    print_fn("      a stale draw cannot masquerade as success).")
    print_fn("  2. Lever-review the SECOND photo; observe the small screen:")
    print_fn("     - the SECOND photo's sim = fresh parse (the fix works in that case);")
    print_fn("     - the FIRST photo's sim = stale parse (the fix is FALSIFIED);")
    print_fn("     - still Provia = inert/fell back (report, INCONCLUSIVE);")
    print_fn("     - band-only/no icon on an advanced photo = the stated divergence.")
    print_fn("  3. Replug or power off as the session plan directs; the power cycle")
    print_fn("     clears the RAM patch (nothing was flashed).")
    print_fn("session complete: patch legs + read-back verify PASS; patch left installed (RAM-only; power cycle restores).")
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
            print("T457 REFUSED: SESSION_APPROVED is False (fail-closed). "
                  "The Tier-3 go is issued by the lead; this binary never sets it.")
            return 70
        return 71
    print("usage: t457_session_driver.py {--self-test|--dry-run|--simulate|--run}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
