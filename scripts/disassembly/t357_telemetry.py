#!/usr/bin/env python3
"""T-357 (XHF-591): telemetry polling driver - FAIL-CLOSED, artifacts only.

Round A (identical-word mechanism test): stage-2-shaped install whose patch
word for sink #0 is its OWN original word (no branch); polls report+liveness.
Round B (stage-2 telemetry replay, UNCHANGED d9dab854 artifacts): polls
count/records/code-hashes until wedge or duration.

    python3 -I scripts/disassembly/t357_telemetry.py --self-test
    python3 -I scripts/disassembly/t357_telemetry.py --dry-run --round a
    python3 -I scripts/disassembly/t357_telemetry.py --run --round a --go OWNER-GO-T357A --interval 2 --duration 300

Poll log is written to research/captures/t357-<round>-poll-<ts>.log and
FLUSHED (+fsync) after EVERY poll so it survives a wedge.
Exit: 0 = 5+ min clear / classified; 1 = gate failed; 2 = refused; 3 = wedge/INCONCLUSIVE.
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
CAP_DIR = os.path.join(REPO, "research", "captures")
SESSION_APPROVED = False
# T-359 keepalive (the owner's 2026-12-07 direction): ONE standard PTP op per poll.
# Chosen: 0x1007 GetObjectHandles (the guard's own enumeration shape, all formats) --
# the PTP-standard object-listing query (a read-only enumeration, no side effects),
# answered in every guard run across the live history (S1-S73); the obvious candidate
# 0x1001 GetDeviceInfo is EXCLUDED: on this camera's dialect it is SILENT and DROPS the
# connection (runbook ~line 269).  Detection pre-declared: the keepalive is working iff
# the round's polls stay clean past ~300 s since the last NON-keepalive standard op --
# in practice, a clean 7+ minute run; a hang landing ~300 s after a standard op means
# the keepalive is NOT resetting the idle timer.
KEEPALIVE_OP = 0x1007
KEEPALIVE_PARAMS = [0x00010001, 0, 0]

GO_STRINGS = {"a": "OWNER-GO-T357A", "b": "OWNER-GO-T357B",
              "baseline": "OWNER-GO-T359", "ak": "OWNER-GO-T357AK",
              "aw": "OWNER-GO-T357AW"}
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE
SENTINEL = 0xA5C3C3A5; MAGIC = 0x474F4C53; CAP = 12; REC_LEN = 24; HDR_LEN = 16
COUNTER_SEED = 0x5A5A0000; OK = 0x2001; SINK0_WORD = 0xE92D4070
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline"), (OUT_OFF, OUT_OFF + 304, "buffer"),
               (INST_OFF, INST_OFF + 432, "install (max, block-rounded 2026-12-07: the tail RMW block fits"), (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T357 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True); return rc
def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
def decode_record(words):
    if len(words) != 6: return None
    if all(w == SENTINEL for w in words): return None
    # D1 fix (T-358, XHF-592): the install counter aliases rec0 W0 at BUF+16 --
    # pre-fire it reads [SEED+1, SENT...] and must decode as UNWRITTEN, not a hit.
    # Keep the SEED+2 guard too (the older T-350-era accounting form).
    if words[0] in (COUNTER_SEED + 1, COUNTER_SEED + 2) and all(w == SENTINEL for w in words[1:]):
        return None
    return {"seq": words[0] & 0xFF, "sink_id": (words[0] >> 8) & 0xFF, "time_lo": words[1],
            "time_hi": words[2], "lr": words[3], "arg": words[4],
            "plus6": words[5] & 0xFFFF, "plus5e": (words[5] >> 16) & 0xFFFF}
def classify_poll(round_, hdr_words, records_words, code_hashes_ok):
    """Return classification string for one poll snapshot (pure, self-tested)."""
    if hdr_words is None: return "WEDGE (read failed)"
    count = hdr_words[1]
    hits = [d for d in (decode_record(r) for r in records_words) if d is not None]
    if round_ == "a":
        return "LIVE" if hdr_words[0] == MAGIC else "DEGRADED"
    if not code_hashes_ok: return "WINDOW-REUSE?"
    if hits: return "HITS"
    return "LIVE"
def self_test() -> int:
    fails = [0, 0]
    def chk(name, ok):
        # fails[1] counts the total checks (added 2026-12-07: the summary was hardcoded /10)
        print(("PASS " if ok else "FAIL ") + name)
        if not ok: fails[0] += 1
        fails[1] += 1
    chk("tool hash", _sha(open(TOOL, "rb").read()) == TOOL_SHA)
    chk("go strings", GO_STRINGS == {"a": "OWNER-GO-T357A", "b": "OWNER-GO-T357B",
                                     "baseline": "OWNER-GO-T359", "ak": "OWNER-GO-T357AK",
                                     "aw": "OWNER-GO-T357AW"})
    # T-359 keepalive (the owner's direction): the keepalive op must be a PROVEN standard
    # op on THIS camera's dialect. 0x1001 GetDeviceInfo is EXCLUDED (the runbook: it is
    # SILENT and drops the connection on this dialect); 0x1007 GetObjectHandles is the
    # guard's own enumeration (answered in every session across S1-S73, no side effects).
    chk("keepalive op is 0x1007 (the guard's own enumeration, not the dialect-dropping 0x1001)",
        KEEPALIVE_OP == 0x1007 and KEEPALIVE_PARAMS == [0x00010001, 0, 0])
    chk("offsets above no-write zone", all(o >= RECORD_HI for o in (PLACE_OFF, OUT_OFF, INST_OFF, ZP_HOOK_OFF, BUF_OFF)))
    chk("spans within window", all(lo >= RECORD_HI and hi <= 0x10000 for lo, hi, _ in WRITE_SPANS))
    # T-358-era gap fix (2026-12-07, the third image-length abort): every round's
    # install image must fit the block writer's span arithmetic OFFLINE, before any go.
    import os as _os
    for name, inst_off in (("t357_install_357a.bin", INST_OFF), ("t354_install_stage2.bin", INST_OFF)):
        p = _os.path.join(REPO, "build", "payloads", name)
        if not _os.path.exists(p):
            chk(f"{name} present for the length check", False); continue
        L = len(open(p, "rb").read())
        blk_end = inst_off + 16 * ((L + 15) // 16)
        hi = next(h for lo, h, _ in WRITE_SPANS if lo == INST_OFF)
        chk(f"{name} length {L} fits the block-rounded span (end {blk_end:#x} <= hi {hi:#x})", blk_end <= hi)
    chk("BUF_OFF + count offset = 0x40E4EB04 VA", BUF_VA + 4 == 0x40E4EB04)
    d = decode_record(list(struct.unpack("<6I", struct.pack("<6I", 0 | (0 << 8), 0x11111111, 0x22222222, 0x40412345, 0xA1, 0x02008000))))
    chk("record decode", d is not None and d["lr"] == 0x40412345)
    # H4 partial signature: W0 written, W1/W2 sentinel -> still decodes as a hit (not unwritten)
    partial = [0 | (0 << 8), SENTINEL, SENTINEL, SENTINEL, SENTINEL, SENTINEL]
    chk("H4 partial decodes as hit", decode_record(partial) is not None)
    chk("flush discipline: classify LIVE", classify_poll("b", [MAGIC, 0, CAP, 1], [[SENTINEL]*6]*CAP, True) == "LIVE")
    chk("classify HITS", classify_poll("b", [MAGIC, 1, CAP, 1], [list(struct.unpack("<6I", struct.pack("<6I", 0, 1, 0, 0x40412345, 0xA1, 0))) ] + [[SENTINEL]*6]*11, True) == "HITS")
    chk("classify wedge on read fail", classify_poll("b", None, [], True) == "WEDGE (read failed)")
    print(f"self-test: {fails[1] - fails[0]}/{fails[1]} pass")
    return 0 if fails[0] == 0 else 1
def dry_run(round_) -> int:
    if round_ == "baseline":
        print(f"DRY round baseline (go {GO_STRINGS['baseline']}): connect+guard -> ONE 0x1008 on a JPG handle (NO install, NO writes, NO code) -> poll 0x1027 reads every --interval s for >=420s")
        print("  baseline polls: the header/liveness block (BUF) only -- the idle-timer hypothesis test; a hang at ~5min attributes round A to the boundary")
        return 0
    if round_ == "aw":
        print(f"DRY round aw (go {GO_STRINGS['aw']}): the identical-word install (the a-class pins) -> verification -> HOST SILENCE (no polls, no keepalive) -> the owner watches the ~7-minute boundary")
        return 0
    print(f"DRY round {round_} (go {GO_STRINGS[round_]}): install -> poll every --interval s for --duration s:")
    print("  round a/ak polls: report rec0 W0 (BUF+16) + header/liveness block (BUF)" + (" + the 0x1007 keepalive per poll" if round_ == "ak" else ""))
    print("  round b polls: header (count BUF+4) + 12 records + placement/install code hashes")
    print("  each poll timestamped + flushed to disk; timeout/device-leave = wedge stop + classify")
    return 0
def main() -> int:
    global SESSION_APPROVED
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true"); ap.add_argument("--go", default="")
    ap.add_argument("--round", default="")
    ap.add_argument("--keepalive", action="store_true",
                    help="each poll first sends ONE standard PTP 0x1007 GetObjectHandles "
                         "(the guard's own enumeration shape) - the idle-timer keepalive per "
                         "the owner's 2026-12-07 direction; detection pre-declared: clean "
                         "polls past ~300s since the last non-keepalive standard op")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--duration", type=float, default=300.0)
    ap.add_argument("--self-test", action="store_true"); ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.self_test: return self_test()
    if args.dry_run:
        if args.round not in GO_STRINGS: return _fail("--dry-run needs --round a|b|ak|baseline", 2)
        return dry_run(args.round)
    if not args.run:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.round not in GO_STRINGS: return _fail("--round must be a|b|ak|baseline", 2)
    if args.go != GO_STRINGS[args.round]: return _fail(f"--go does not match round {args.round}'s go string; nothing sent", 2)
    if args.interval < 1.0 or args.duration < 60: return _fail("--interval >=1s and --duration >=60s required (>=5 min for a full round)", 2)
    # baseline needs NO artifacts (the owner's T-359: no install, no code)
    if args.round != "baseline":
        # artifact pins (round-specific install image)
        man354 = json.loads(open(os.path.join(REPO, "build", "payloads", "t354_manifest.json")).read())
        man357 = json.loads(open(os.path.join(REPO, "build", "payloads", "t357_manifest.json")).read())
        arts = {}
        for name, sha, size in [("t354_trampoline_placement.bin", man354["placement_sha"], man354["placement_len"]),
                                ("t354_buffer_prestate.bin", man354["output_sha"], man354["output_len"])]:
            p = os.path.join(REPO, "build", "payloads", name)
            try: b = open(p, "rb").read()
            except Exception as exc: return _fail(f"cannot read {p}: {exc}", 2)
            if len(b) != size or _sha(b) != sha: return _fail(f"{name} pin mismatch", 2)
            arts[name] = b
        # T-358-delta2 fix (the validator's catch @ 52a9f61): 'ak' is the ROUND-A REPEAT
        # and must pin the IDENTICAL-WORD build (0008fb05...), not the stage-2 branch build.
        _is_a = args.round in ("a", "ak", "aw")
        inst_name = "t357_install_357a.bin" if _is_a else "t354_install_stage2.bin"
        inst_sha = man357["install357a_sha"] if _is_a else man354["stages"]["2"]["sha"]
        inst_len = man357["install357a_len"] if _is_a else man354["stages"]["2"]["len"]
        try: inst_b = open(os.path.join(REPO, "build", "payloads", inst_name), "rb").read()
        except Exception as exc: return _fail(f"cannot read {inst_name}: {exc}", 2)
        if len(inst_b) != inst_len or _sha(inst_b) != inst_sha: return _fail(f"{inst_name} pin mismatch", 2)
        arts[inst_name] = inst_b
    mod = _load_module()
    if _sha(open(TOOL, "rb").read()) != TOOL_SHA: return _fail("tool hash mismatch; nothing sent", 2)
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    SESSION_APPROVED = True
    ZP_OFF = mod.ZP_HOOK_OFF; io = mod._ZpLinkIO(link)
    def rd(off):
        code, params = link.read16(off)
        if code != OK or params is None or len(params) < 5: return None
        return [int(w) & 0xFFFFFFFF for w in params[1:5]]
    def wr(off, words):
        if off < RECORD_HI or off + 4*len(words) > 0x10000: raise RuntimeError(f"refusing write off {off:#x}")
        if not any(lo <= off and off + 4*len(words) <= hi for lo, hi, _ in WRITE_SPANS):
            raise RuntimeError(f"refusing write off {off:#x} outside cited spans")
        code, _ = link.write16(off, list(words)); return code == OK
    def wr_blocks(off, data):
        # 2026-12-07 round-A fix: the tail partial block is a READ-MODIFY-WRITE
        # (the validated T-354 session-driver form @ d889d8d, position-preserving):
        # the image's tail bytes land at the block's start; the block's bytes at
        # [rem,16) keep their own values; the readback verifies the merged block.
        nfull = len(data)//16
        for i in range(nfull):
            words = list(struct.unpack("<4I", data[16*i:16*i+16]))
            if not wr(off+16*i, words) or rd(off+16*i) != words: return False
        rem = len(data) % 16
        if rem:
            tail = off + 16*nfull
            cur = rd(tail)
            if cur is None: return False
            cur_bytes = b"".join(int(w).to_bytes(4, "little") for w in cur)
            merged = data[16*nfull:] + cur_bytes[rem:16]
            words = list(struct.unpack("<4I", merged))
            if not wr(tail, words) or rd(tail) != words: return False
        return True
    def read_blocks(off, nbytes):
        out = b""
        for i in range(nbytes//16):
            blk = rd(off+16*i)
            if blk is None: return None
            out += struct.pack("<4I", *blk)
        return out
    guarded_at = [None]
    def guard(): return mod.brn_guard(io, print)
    def arm(target, expect0):
        if guarded_at[0] is not None and io.generation() != guarded_at[0]:
            if expect0 != ZP_WORKER:
                print("BRN GUARD: reconnect with slot armed -> restoring"); mod._zp_restore(io, print); return False
            if not guard(): print("BRN GUARD: refused after reconnect"); return False
            guarded_at[0] = io.generation()
        blk = rd(ZP_OFF)
        if blk is None: return False
        if io.generation() != guarded_at[0]: print("BRN GUARD: reconnect during arm read"); return False
        if blk[0] != expect0 or blk[1] != 0 or blk[2] != 0: print(f"slot baseline unexpected {[hex(w) for w in blk]}"); return False
        words = [target, blk[1], blk[2], blk[3]]
        if not wr(ZP_OFF, words) or rd(ZP_OFF) != words: print(f"ARM {target:#x} FAIL"); return False
        if io.generation() != guarded_at[0]:
            print("BRN GUARD: reconnect during arm write -> restore + stop"); mod._zp_restore(io, print); return False
        print(f"ARM 0x124A <- {target:#010x}: PASS"); return True
    def jpg_handle():
        code, _p, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0]); handles = []
        if code == OK: handles, _how = mod._go_parse_handles(data)
        if not handles:
            code, _p, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
            if code != OK: return None
            handles, _how = mod._go_parse_handles(data)
        for cand in sorted(handles):
            code, _p, odata = io.cmd_data(0x1008, [cand])
            if code == OK and len(odata) >= 6 and struct.unpack("<H", odata[4:6])[0] == ZP_JPG: return cand
        return None
    def restore_and_verify():
        ok, back = mod._zp_restore(io, print)
        print("RESTORE+VERIFY: " + ("PASS" if ok else "FAIL")); return ok
    log_path = os.path.join(CAP_DIR, f"t357-{args.round}-poll-{time.strftime('%Y%m%d-%H%M%S')}.log")
    try:
        link.reconnect(f"the T-357{args.round.upper()} telemetry round: open a session")
        guarded_at[0] = io.generation()
        if not guard(): return _fail("the .brn guard refused; nothing written", 1)
        if args.round == "baseline":
            # T-359 baseline (the owner's): no install, no code -- the same 0x1008 the
            # install trigger uses, then pure 0x1027 polls; the idle-timer hypothesis test.
            chosen = jpg_handle()
            if chosen is None: return _fail("no JPG handle", 3)
            code, _p, _d = io.cmd_data(0x1008, [chosen])
            if code != OK: return _fail(f"baseline 0x1008 -> {code:#06x}", 3)
            print(f"BASELINE: one 0x1008 on handle {chosen:#x} answered {code:#06x}; NO install, NO writes, NO code")
        else:
            if not wr_blocks(PLACE_OFF, arts["t354_trampoline_placement.bin"]): return _fail("placement write failed", 3)
            if not wr_blocks(OUT_OFF, arts["t354_buffer_prestate.bin"]): return _fail("buffer write failed", 3)
            print("WROTE trampoline+buffer + readback PASS")
            chosen = jpg_handle()
            if chosen is None: return _fail("no JPG handle", 3)
            code, _p, _d = io.cmd_data(0x1008, [chosen])
            if code != OK: return _fail(f"warm-up -> {code:#06x}", 3)
            if not arm(MERGED_GADGET, ZP_WORKER): return _fail("gadget arm failed", 1)
            code, _p, _d = io.cmd_data(0x1008, [chosen])
            if code != OK: restore_and_verify(); return _fail(f"gadget trigger -> {code:#06x}", 3)
            if not restore_and_verify(): return _fail("gadget restore failed", 1)
            if not wr_blocks(INST_OFF, arts[inst_name]): return _fail("install write failed", 3)
            print(f"WROTE {inst_name} + readback PASS")
            blk = rd(BUF_OFF + 16)
            if blk is None: return _fail("counter read failed", 3)
            seeded = [COUNTER_SEED] + blk[1:]
            if not wr(BUF_OFF + 16, seeded) or rd(BUF_OFF + 16) != seeded: return _fail("seed failed", 3)
            if not arm(0x40E4EF10, ZP_WORKER): return _fail("install arm failed", 1)
            code, _p, _d = io.cmd_data(0x1008, [chosen])
            if code != OK: restore_and_verify(); return _fail(f"install trigger -> {code:#06x}", 3)
            slot = rd(ZP_OFF); status_blk = rd(BUF_OFF); counter_blk = rd(BUF_OFF + 16)
            if slot is None or status_blk is None or counter_blk is None:
                restore_and_verify(); return _fail("post-install readback failed (INCONCLUSIVE)", 3)
            print(f"INSTALL: status={status_blk[3]:#x} counter={counter_blk[0]:#010x} hook={[hex(w) for w in slot]}")
            print("SINK VERIFICATION: sink words are OUTSIDE the 0x1027 window; the payload's verify loop + status is the verification.")
            if status_blk[3] != 1:
                print(f"OUTCOME: install {'REFUSED' if status_blk[3]==0xE0 else 'INCONCLUSIVE'}; restoring and stopping.")
                restore_and_verify(); return 1
            if counter_blk[0] != COUNTER_SEED + 1:
                # self-restoring payload: exactly one invocation expected (T-354 accounting note)
                print(f"NOTE: counter {counter_blk[0]:#010x} (self-restoring payload => one invocation expected)")
            if slot[0] != ZP_WORKER or slot[1] != 0 or slot[2] != 0:
                print("OUTCOME: hook not restored; restoring and stopping."); restore_and_verify(); return 1
            print("VERIFY: hook restored PASS")
        if args.round == "aw":
            # T-359 option (a) (the owner's routing after the clean baseline): the
            # identical-word install is done; the host goes SILENT -- no polls, no
            # keepalive, nothing sent; the OWNER watches the boundary.
            print("=" * 68)
            print("OPTION (a): THE HOST IS SILENT FROM NOW. No polls. No keepalive. The cable")
            print("stays attached; the camera sits in USB mode with the identical-word state.")
            print("WATCH the camera for ~7 MINUTES:")
            print("  (a) it idles/sleeps normally, the power switch responds afterward ->")
            print("      the installed state is benign without our traffic; round A was the")
            print("      TRAFFIC-over-installed-state interaction (the ak round is next).")
            print("  (b) it WEDGES (the switch unresponsive; pull the battery) -> the installed")
            print("      state ALONE hangs the boundary: the mechanism is indicted far harder.")
            print("Report what you see. Everything is RAM-only; the battery pull recovers.")
            print("=" * 68)
            return 0
        # --- polling engine ---
        print(f"POLL: every {args.interval}s for {args.duration}s; log {log_path} (flush per poll)")
        logf = open(log_path, "a", buffering=1)
        def plog(msg):
            line = f"[{time.strftime('%H:%M:%S')}] {msg}"
            print(line, flush=True); logf.write(line + "\n"); logf.flush(); os.fsync(logf.fileno())
        plog(f"T357{args.round.upper()} poll start interval={args.interval} duration={args.duration}")
        if args.round in ("a", "ak", "aw"):
            rep = rd(BUF_OFF + 16)
            plog(f"report rec0 W0 = {rep[0]:#010x} (expect {SINK0_WORD:#010x})" if rep else "report read FAILED")
            if rep is None or rep[0] != SINK0_WORD:
                plog("OUTCOME: report mismatch - INCONCLUSIVE"); logf.close(); return 3
        t0 = time.monotonic(); wedged = False; polls = 0
        code_place_sha = man354["placement_sha"] if args.round != "baseline" else None
        code_inst_sha = _sha(arts[inst_name]) if args.round != "baseline" else None
        while time.monotonic() - t0 < args.duration:
            polls += 1
            try:
                if args.keepalive:
                    # T-359 keepalive: ONE standard PTP op per poll -- the guard's own
                    # enumeration shape; its reply code is logged (0x2001 = answered).
                    kcode, _kp, _kd = io.cmd_data(KEEPALIVE_OP, list(KEEPALIVE_PARAMS))
                    if kcode != OK: raise RuntimeError(f"keepalive 0x1007 -> {kcode:#06x}")
                hdr = rd(BUF_OFF)
                if hdr is None: raise RuntimeError("header read failed")
                if args.round == "baseline":
                    plog(f"poll {polls}: hdr={[f'{w:#010x}' for w in hdr]} LIVE" + (" [keepalive on]" if args.keepalive else ""))
                elif args.round in ("a", "ak"):
                    rep = rd(BUF_OFF + 16)
                    if rep is None: raise RuntimeError("report read failed")
                    plog(f"poll {polls}: report={rep[0]:#010x} hdr_count={hdr[1]} status={hdr[3]:#x} LIVE")
                else:
                    raw = read_blocks(BUF_OFF, HDR_LEN + CAP*REC_LEN)
                    if raw is None: raise RuntimeError("buffer read failed")
                    hw = list(struct.unpack("<4I", raw[:HDR_LEN]))
                    recs = [list(struct.unpack("<6I", raw[HDR_LEN+24*i:HDR_LEN+24*i+24])) for i in range(CAP)]
                    hits = [d for d in (decode_record(r) for r in recs) if d is not None]
                    place_raw = read_blocks(PLACE_OFF, 336)
                    inst_raw = read_blocks(INST_OFF, len(arts[inst_name]))
                    cok = (place_raw is not None and _sha(place_raw) == code_place_sha and inst_raw is not None and _sha(inst_raw) == code_inst_sha)
                    cls = classify_poll("b", hw, recs, cok)
                    plog(f"poll {polls}: count={hw[1]} hits={len(hits)} code_ok={cok} class={cls} " +
                         (" ".join(f"rec{d['seq']}:sink{d['sink_id']}:LR{d['lr']:#x}" for d in hits)))
                    if not cok: plog("WINDOW-REUSE signature (code hash mismatch)")
            except Exception as exc:
                plog(f"WEDGE DETECTED at poll {polls}: {type(exc).__name__}: {exc}")
                wedged = True; break
            time.sleep(args.interval)
        logf.close()
        if wedged:
            print("OUTCOME: WEDGE (read timeout / device left USB) - log preserved at " + log_path)
            if args.round == "baseline":
                print("BASELINE WEDGE => the idle/sleep path hangs under our session: round A is attributed to the BOUNDARY (the idle-timer hypothesis supported).")
            elif args.round in ("a", "ak"):
                print("Round A wedge => patching/publish MECHANISM at fault (no branch executed)" +
                      (" -- WITH the keepalive running, which exonerates the idle-timer boundary." if args.keepalive else ""))
            else:
                print("Round B wedge => classify by last poll: count>0 partial = post-log fault; count=0 code-intact = pre-log fault; code changed = window reuse.")
            return 3
        if args.round == "baseline":
            print(f"BASELINE CLEAN: {polls} polls, no wedge in {args.duration}s -- the idle/sleep path does NOT hang under our session alone; round A's event involved the INSTALLED STATE's interaction with the boundary (the lead's option (a) next per the owner's routing).")
        elif args.round in ("a", "ak"):
            print(f"OUTCOME: {polls} polls, no wedge in {args.duration}s" +
                  (" WITH the keepalive -- the mechanism is CLEARED; prepare B and B' (both with the keepalive), validated, for the owner's choice." if args.keepalive else " -- mechanism cleared (round A)."))
        else:
            print(f"OUTCOME: {polls} polls, no wedge in {args.duration}s - no reproduction (round B).")
        print(f"Log: {log_path}")
        print("REMINDER: power-cycle to clear. Nothing stays armed (hook restored).")
        return 0
    finally:
        SESSION_APPROVED = False
        try: link.close()
        except Exception: pass

if __name__ == "__main__":
    sys.exit(main())
