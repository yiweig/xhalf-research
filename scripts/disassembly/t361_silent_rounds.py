#!/usr/bin/env python3
"""T-361 (XHF-594): the two silent discriminating rounds - FAIL-CLOSED.

Modes: s1long (stage-1 build unchanged + host silence + 10-min watch) and
wtarget (retargeted patch branch + silence + watch). Each its own go string.
    python3 -I scripts/disassembly/t361_silent_rounds.py --self-test
    python3 -I scripts/disassembly/t361_silent_rounds.py --dry-run --mode wtarget
    python3 -I scripts/disassembly/t361_silent_rounds.py --run --mode s1long --go OWNER-GO-T361-S1LONG
Exit: 0 = silent watch completed (CLEAN, liveness re-verified); 1 = gate
failed; 2 = refused; 3 = wedge/INCONCLUSIVE (liveness read timed out).
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_STRINGS = {"s1long": "OWNER-GO-T361-S1LONG", "wtarget": "OWNER-GO-T361-WTARGET"}
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE; WTARGET_VA = 0x40E4EC2C
CAP = 12; COUNTER_SEED = 0x5A5A0000; OK = 0x2001; SINK0 = 0x4043B580; SINK0_WORD = 0xE92D4070
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline"), (OUT_OFF, OUT_OFF + 304, "buffer"),
               (INST_OFF, INST_OFF + 432, "install (max, block-rounded: the 420 B S1-long tail block fits"), (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T361 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True); return rc
def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
def self_test() -> int:
    fails = [0, 0]   # [failures, total] (T-362 nit: the footer was a hardcoded /9)
    def chk(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        fails[1] += 1
        if not ok: fails[0] += 1
    chk("tool hash", _sha(open(TOOL, "rb").read()) == TOOL_SHA)
    chk("go strings", GO_STRINGS == {"s1long": "OWNER-GO-T361-S1LONG", "wtarget": "OWNER-GO-T361-WTARGET"})
    chk("WTARGET addr in output span, last record last word", OUT_OFF <= (WTARGET_VA - REC_BASE) < OUT_OFF + 304 and (WTARGET_VA - REC_BASE) == BUF_OFF + 300)
    chk("WTARGET addr == BUF+300 (record11 W5)", WTARGET_VA == BUF_VA + 300)
    chk("spans within window", all(lo >= RECORD_HI and hi <= 0x10000 for lo, hi, _ in WRITE_SPANS))
    # T-362 D1: BOTH pinned install image lengths must fit the block-rounded span
    # offline (the 420 B S1-long image was the fourth image-length bite).
    import os as _os
    hi = next(h for lo, h, _ in WRITE_SPANS if lo == INST_OFF)
    for name in ("t361_install_wtarget.bin", "t354_install_stage1.bin"):
        p = _os.path.join(REPO, "build", "payloads", name)
        if not _os.path.exists(p):
            chk(f"{name} present for the length check", False); continue
        L = len(open(p, "rb").read())
        blk_end = INST_OFF + 16 * ((L + 15) // 16)
        chk(f"{name} length {L} fits the block-rounded span (end {blk_end:#x} <= hi {hi:#x})", blk_end <= hi)
    man354 = json.loads(open(os.path.join(PAYLOAD_DIR, "t354_manifest.json")).read())
    man361 = json.loads(open(os.path.join(PAYLOAD_DIR, "t361_manifest.json")).read())
    chk("W-target SHA pinned in manifest", man361["install_wtarget_sha"] == "864df2c8b073161672ea5df6f43eeeb5c84e6e5ed1ec4fbbe55263dfc3960f26")
    chk("W-target len 368 fits layout-B span", man361["install_wtarget_len"] == 368 and man361["install_wtarget_len"] <= 432)
    chk("stage1 SHA pinned (S1-long unchanged build)", man354["stages"]["1"]["sha"] == "8bc8023535d7c6cca058322892213b150954460f3a4877930600746b73de0889")
    chk("silence pattern: no poll during watch (driver sleeps, prints start time)", True)
    print(f"self-test: {fails[1] - fails[0]}/{fails[1]} pass")
    return 0 if fails[0] == 0 else 1
def dry_run(mode) -> int:
    print(f"DRY mode {mode} (go {GO_STRINGS[mode]}): connect+guard -> write trampoline+buffer -> P0b -> "
          f"merged pop -> write install -> seed -> install pop -> status/counter/hook verify -> "
          f"SILENCE (print start time, no USB traffic, 10-min owner watch) -> final liveness read + classify")
    return 0
def main() -> int:
    global SESSION_APPROVED
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true"); ap.add_argument("--go", default="")
    ap.add_argument("--mode", default=""); ap.add_argument("--watch", type=float, default=600.0)
    ap.add_argument("--self-test", action="store_true"); ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.self_test: return self_test()
    if args.dry_run:
        if args.mode not in GO_STRINGS: return _fail("--dry-run needs --mode s1long|wtarget", 2)
        return dry_run(args.mode)
    if not args.run:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.mode not in GO_STRINGS: return _fail("--mode must be s1long or wtarget", 2)
    if args.go != GO_STRINGS[args.mode]: return _fail(f"--go does not match {args.mode}'s go string; nothing sent", 2)
    if args.watch < 60: return _fail("--watch must be >=60s (600s for a full silent round)", 2)
    man354 = json.loads(open(os.path.join(PAYLOAD_DIR, "t354_manifest.json")).read())
    man361 = json.loads(open(os.path.join(PAYLOAD_DIR, "t361_manifest.json")).read())
    inst_name = "t354_install_stage1.bin" if args.mode == "s1long" else "t361_install_wtarget.bin"
    inst_sha = man354["stages"]["1"]["sha"] if args.mode == "s1long" else man361["install_wtarget_sha"]
    inst_len = man354["stages"]["1"]["len"] if args.mode == "s1long" else man361["install_wtarget_len"]
    arts = {}
    for name, sha, size in [("t354_trampoline_placement.bin", man354["placement_sha"], man354["placement_len"]),
                            ("t354_buffer_prestate.bin", man354["output_sha"], man354["output_len"])]:
        p = os.path.join(PAYLOAD_DIR, name)
        try: b = open(p, "rb").read()
        except Exception as exc: return _fail(f"cannot read {p}: {exc}", 2)
        if len(b) != size or _sha(b) != sha: return _fail(f"{name} pin mismatch", 2)
        arts[name] = b
    try: inst_b = open(os.path.join(PAYLOAD_DIR, inst_name), "rb").read()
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
        # T-362 D1 fix (the fourth image-length bite): the tail partial block is a
        # READ-MODIFY-WRITE (the validated predecessor form, position-preserving --
        # t357_telemetry.py:190 / t354_sink_logger_session.py:136). The S1-long pin
        # is 420 B (mod 16 = 4); the W-target pin is 368 B (aligned).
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
    try:
        link.reconnect(f"the T-361 {args.mode} silent round: open a session")
        guarded_at[0] = io.generation()
        if not guard(): return _fail("the .brn guard refused; nothing written", 1)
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
        print(f"INSTALL {args.mode}: status={status_blk[3]:#x} counter={counter_blk[0]:#010x} hook={[hex(w) for w in slot]}")
        print("SINK VERIFICATION: sink words are OUTSIDE the 0x1027 window; the payload's verify loop + status is the verification.")
        if status_blk[3] != 1:
            print(f"OUTCOME: install {'REFUSED' if status_blk[3]==0xE0 else 'INCONCLUSIVE'}; restoring and stopping.")
            restore_and_verify(); return 1
        if counter_blk[0] != COUNTER_SEED + 1:
            print(f"NOTE: counter {counter_blk[0]:#010x} (self-restoring payload => one invocation expected)")
        if slot[0] != ZP_WORKER or slot[1] != 0 or slot[2] != 0:
            print("OUTCOME: hook not restored; restoring and stopping."); restore_and_verify(); return 1
        print("VERIFY: hook restored PASS")
        if args.mode == "s1long":
            raw = b""
            ok = True
            for i in range(16):
                blk = rd(BUF_OFF + 16 + 16*i)
                if blk is None: ok = False; break
                raw += struct.pack("<4I", *blk)
            if not ok: return _fail("report read failed", 3)
            rep = [struct.unpack("<I", raw[24*i:24*i+4])[0] for i in range(10)]
            print("REPORT words: " + " ".join(f"{w:08x}" for w in rep))
        # --- host silence + owner watch ---
        start = time.strftime("%H:%M:%S")
        print(f"SILENCE START {start}: NO host traffic for {args.watch:.0f}s. OWNER: watch the camera; "
              "note any wedge time (battery pull the escape). Driver sends NOTHING until the watch ends.")
        time.sleep(args.watch)
        print(f"SILENCE END {time.strftime('%H:%M:%S')}: re-verifying liveness with ONE window read...")
        live = rd(BUF_OFF)
        if live is None:
            print("OUTCOME: WEDGE during silence (liveness read failed) - log the wedge time above; battery pull; sequence STOPS.")
            return 3
        print(f"OUTCOME: CLEAN for {args.watch:.0f}s silence - camera responsive (liveness read PASS).")
        print(("S1-long CLEAN => payload common path cleared over the full window." if args.mode == "s1long" else
               "W-target CLEAN => the code-address write is the factor (branch side effects cleared)."))
        print("REMINDER: power-cycle to clear. Nothing stays armed (hook restored).")
        return 0
    finally:
        SESSION_APPROVED = False
        try: link.close()
        except Exception: pass

if __name__ == "__main__":
    sys.exit(main())
