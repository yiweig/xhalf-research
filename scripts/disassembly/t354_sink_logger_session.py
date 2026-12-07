#!/usr/bin/env python3
"""T-354 (XHF-588): the staged sink-logger session driver - FAIL-CLOSED.

Implements the T-354 three-stage live plan (one go per stage):
  Stage 1 verify-only: reads the 10 sinks, reports the words, patches NOTHING.
  Stage 2: installs ONE cold sink (#0 0x4043B580); reply + responsiveness probe.
  Stage 3: full cold set (10 sinks) + the unplug arc + buffer readback.

    python3 -I scripts/disassembly/t354_sink_logger_session.py --self-test
    python3 -I scripts/disassembly/t354_sink_logger_session.py --dry-run --stage 1
    python3 -I scripts/disassembly/t354_sink_logger_session.py --run --stage 1 --go OWNER-GO-T354-STAGE1

Exit codes: 0 = stage completed/classified; 1 = gate failed (restore attempted);
2 = refused (no/wrong go, bad args, pin mismatch); 3 = INCONCLUSIVE.
A wedge at any stage stops the sequence (no stage N+1 without its own go).
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
MANIFEST_PATH = os.path.join(PAYLOAD_DIR, "t354_manifest.json")
SESSION_APPROVED = False
GO_STRINGS = {1: "OWNER-GO-T354-STAGE1", 2: "OWNER-GO-T354-STAGE2", 3: "OWNER-GO-T354-STAGE3"}
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE
SENTINEL = 0xA5C3C3A5; MAGIC = 0x474F4C53; CAP = 12; REC_LEN = 24; HDR_LEN = 16
COUNTER_SEED = 0x5A5A0000; OK = 0x2001
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline"), (OUT_OFF, OUT_OFF + 304, "buffer"),
               (INST_OFF, INST_OFF + 432, "install (max stage, block-rounded 2026-12-07 per the T-355 delta: the tail RMW block ends at +432)"), (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
EXPECT = {
    "t354_trampoline_placement.bin": ("69d9ea0e89fd1286165618efba71c6c7da524c8c62436fded2ed961608db2c97", 336),
    "t354_buffer_prestate.bin": ("ae7e034499480a259f8c7857a8814956936a7db32a3a8c4af22a8d187001affa", 304),
}
SINKS = [(0,0x4043B580),(1,0x40508FB0),(2,0x405621D4),(3,0x404341C4),(4,0x404336D0),
         (5,0x40433E98),(6,0x40433EE4),(7,0x4043BA24),(8,0x402294D4),(9,0x404323A4)]
FIRST_WORDS = {0:0xE92D4070,1:0xE92D4030,2:0xE92D40F8,3:0xE24DD010,4:0xE92D4070,
               5:0xE92D4010,6:0xE92D401F,7:0xE24DD010,8:0xE92D4070,9:0xE92D4010}

def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T354 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True); return rc
def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
def _load_artifacts(stage):
    out = {}
    try: man = json.loads(open(MANIFEST_PATH).read())
    except Exception as exc:
        print(f"artifact pins: cannot read manifest: {exc}"); return None
    if man.get("placement_sha") != EXPECT["t354_trampoline_placement.bin"][0]:
        print("artifact pins: placement_sha mismatch"); return None
    if man.get("output_sha") != EXPECT["t354_buffer_prestate.bin"][0]:
        print("artifact pins: buffer sha mismatch"); return None
    st = man["stages"][str(stage)]
    for name, (sha, size) in [("t354_trampoline_placement.bin", EXPECT["t354_trampoline_placement.bin"]),
                              ("t354_buffer_prestate.bin", EXPECT["t354_buffer_prestate.bin"]),
                              (f"t354_install_stage{stage}.bin", (st["sha"], st["len"]))]:
        p = os.path.join(PAYLOAD_DIR, name)
        try: b = open(p, "rb").read()
        except Exception as exc:
            print(f"artifact pins: cannot read {p}: {exc}"); return None
        if len(b) != size or _sha(b) != sha:
            print(f"artifact pins: {name} mismatch"); return None
        out[name] = b
    if int(man["buf_va"], 16) != BUF_VA or int(man["cap"]) != CAP:
        print("artifact pins: buf_va/cap mismatch"); return None
    return out
def decode_record(words):
    if len(words) != 6: return None
    if all(w == SENTINEL for w in words): return None
    if words[0] == COUNTER_SEED + 2 and all(w == SENTINEL for w in words[1:]): return None
    return {"seq": words[0] & 0xFF, "sink_id": (words[0] >> 8) & 0xFF, "time_lo": words[1],
            "time_hi": words[2], "lr": words[3], "arg": words[4],
            "plus6": words[5] & 0xFFFF, "plus5e": (words[5] >> 16) & 0xFFFF}
def self_test() -> int:
    fails = [0]
    def chk(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        if not ok: fails[0] += 1
    chk("tool hash", _sha(open(TOOL, "rb").read()) == TOOL_SHA)
    chk("offsets above no-write zone", all(o >= RECORD_HI for o in (PLACE_OFF, OUT_OFF, INST_OFF, ZP_HOOK_OFF, BUF_OFF)))
    chk("write spans within window", all(lo >= RECORD_HI and hi <= 0x10000 for lo, hi, _ in WRITE_SPANS))
    chk("go strings per stage", GO_STRINGS == {1: "OWNER-GO-T354-STAGE1", 2: "OWNER-GO-T354-STAGE2", 3: "OWNER-GO-T354-STAGE3"})
    chk("pins stage1", _load_artifacts(1) is not None)
    chk("pins stage2", _load_artifacts(2) is not None)
    chk("pins stage3", _load_artifacts(3) is not None)
    d = decode_record(list(struct.unpack("<6I", struct.pack("<6I", 3 | (8 << 8), 0x11111111, 0x22222222, 0x40412345, 0xA1, 0x02008000))))
    chk("record decode", d is not None and d["seq"] == 3 and d["sink_id"] == 8 and d["plus6"] == 0x8000)
    chk("sentinel unwritten", decode_record([SENTINEL]*6) is None)
    print(f"self-test: {9 - fails[0]}/9 pass")
    return 0 if fails[0] == 0 else 1
def dry_run(stage) -> int:
    print(f"DRY stage {stage} (go {GO_STRINGS[stage]}): connect+guard -> write trampoline+buffer -> "
          f"P0b -> merged pop -> write stage{stage} install + seed -> install pop -> "
          f"status/counter/hook verify -> " + ("report readback" if stage == 1 else "probe 0x1008" if stage == 2 else "header checkpoint -> arc -> buffer readback"))
    print("dry-run: no USB touched")
    return 0
def main() -> int:
    global SESSION_APPROVED
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", action="store_true"); ap.add_argument("--go", default="")
    ap.add_argument("--stage", type=int, default=0); ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.self_test: return self_test()
    if args.dry_run:
        if args.stage not in GO_STRINGS: return _fail("--dry-run needs --stage 1|2|3", 2)
        return dry_run(args.stage)
    if not args.run:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.stage not in GO_STRINGS: return _fail("--stage must be 1, 2 or 3", 2)
    if args.go != GO_STRINGS[args.stage]:
        return _fail(f"--go does not match stage {args.stage}'s go string ({GO_STRINGS[args.stage]}); nothing sent", 2)
    arts = _load_artifacts(args.stage)
    if arts is None: return _fail("artifact pin mismatch; nothing sent", 2)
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
        if off < RECORD_HI or off + 4*len(words) > 0x10000: raise RuntimeError(f"refusing write off {off:#x} outside window rules")
        if not any(lo <= off and off + 4*len(words) <= hi for lo, hi, _ in WRITE_SPANS):
            raise RuntimeError(f"refusing write off {off:#x} outside cited spans")
        code, _ = link.write16(off, list(words)); return code == OK
    def wr_blocks(off, data):
        # 2026-12-07 stage-1 live fix (the driver's own fail-closed refusal caught the
        # 420/376 B staged images not being 16-byte multiples): the tail partial block is
        # now written read-modify-write -- the block's bytes beyond the image length are
        # READ first and written back UNCHANGED, so the validated image bytes land
        # byte-exact and the span's trailing bytes are preserved.
        nfull = len(data)//16
        for i in range(nfull):
            words = list(struct.unpack("<4I", data[16*i:16*i+16]))
            if not wr(off+16*i, words) or rd(off+16*i) != words: return False
        rem = len(data) % 16
        if rem:
            tail = off + 16*nfull
            cur = rd(tail)
            if cur is None: return False
            # T-355 delta fix 2: POSITION-PRESERVING merge -- the block's bytes at
            # [rem,16) keep their own values (cur_bytes[rem:]), not shifted leading bytes.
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
                print("BRN GUARD: reconnect with slot armed -> restoring and stopping"); mod._zp_restore(io, print); return False
            if not guard(): print("BRN GUARD: refused after reconnect"); return False
            guarded_at[0] = io.generation()
        blk = rd(ZP_OFF)
        if blk is None: return False
        if io.generation() != guarded_at[0]: print("BRN GUARD: reconnect during arm read -> refuse"); return False
        if blk[0] != expect0 or blk[1] != 0 or blk[2] != 0:
            print(f"slot baseline unexpected: {[hex(w) for w in blk]}"); return False
        words = [target, blk[1], blk[2], blk[3]]
        if not wr(ZP_OFF, words) or rd(ZP_OFF) != words: print(f"ARM {target:#x}: readback FAIL"); return False
        if io.generation() != guarded_at[0]:
            print("BRN GUARD: reconnect during arm write -> restore + stop"); mod._zp_restore(io, print); return False
        print(f"ARM 0x124A <- {target:#010x}: PASS (dword3 {blk[3]:#010x})"); return True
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
        link.reconnect(f"the T-354 stage {args.stage} sink-logger round: open a session")
        guarded_at[0] = io.generation()
        if not guard(): return _fail("the .brn guard refused; nothing written", 1)
        if not wr_blocks(PLACE_OFF, arts["t354_trampoline_placement.bin"]): return _fail("placement write/readback failed", 3)
        print(f"WROTE trampoline {len(arts['t354_trampoline_placement.bin'])}B + readback PASS")
        if not wr_blocks(OUT_OFF, arts["t354_buffer_prestate.bin"]): return _fail("buffer write/readback failed", 3)
        print("WROTE buffer prestate + readback PASS")
        chosen = jpg_handle()
        if chosen is None: return _fail("no JPG handle; trigger unavailable", 3)
        code, _p, _d = io.cmd_data(0x1008, [chosen])
        if code != OK: return _fail(f"warm-up 0x1008 -> {code:#06x}", 3)
        if not arm(MERGED_GADGET, ZP_WORKER): return _fail("merged-gadget arm failed", 1)
        code, _p, _d = io.cmd_data(0x1008, [chosen])
        if code != OK: restore_and_verify(); return _fail(f"gadget trigger -> {code:#06x}", 3)
        if not restore_and_verify(): return _fail("merged-gadget restore failed", 1)
        print("PUBLISH: merged gadget fired")
        if not wr_blocks(INST_OFF, arts[f"t354_install_stage{args.stage}.bin"]): return _fail("install write/readback failed", 3)
        print(f"WROTE stage{args.stage} install + readback PASS")
        blk = rd(BUF_OFF + 16)
        if blk is None: return _fail("counter block read failed", 3)
        seeded = [COUNTER_SEED] + blk[1:]
        if not wr(BUF_OFF + 16, seeded) or rd(BUF_OFF + 16) != seeded: return _fail("counter seed failed", 3)
        print(f"SEEDED counter {COUNTER_SEED:#010x} + readback PASS")
        if not arm(0x40E4EF10, ZP_WORKER): return _fail("install arm failed", 1)
        code, _p, _d = io.cmd_data(0x1008, [chosen])
        if code != OK: restore_and_verify(); return _fail(f"install trigger -> {code:#06x}", 3)
        slot = rd(ZP_OFF); status_blk = rd(BUF_OFF); counter_blk = rd(BUF_OFF + 16)
        if slot is None or status_blk is None or counter_blk is None:
            restore_and_verify(); return _fail("post-install readback failed (INCONCLUSIVE)", 3)
        status = status_blk[3]; counter = counter_blk[0]
        print(f"INSTALL stage{args.stage}: status={status:#x} counter={counter:#010x} hook={[hex(w) for w in slot]}")
        print("SINK VERIFICATION: sink words (0x4043xxxx etc.) are OUTSIDE the 0x1027 window; the host cannot read them. Verification is the payload's verify loop + status.")
        if status != 1:
            print(f"OUTCOME: stage{args.stage} install {'REFUSED' if status==0xE0 else 'INCONCLUSIVE'} (status {status:#x}); restoring and stopping.")
            restore_and_verify(); return 1
        # 2026-12-07 stage-1 live fix (runbook S71): the stage-1 REPORT legitimately lands
        # its first word on the old counter slot (the report occupies the 10 records' W0),
        # so the seed+2 expectation applies ONLY to stages 2/3 (no report overwrite there).
        if args.stage != 1 and counter != COUNTER_SEED + 2:
            print(f"OUTCOME: INCONCLUSIVE - counter {counter:#010x} != seed+2"); restore_and_verify(); return 3
        if slot[0] != ZP_WORKER or slot[1] != 0 or slot[2] != 0:
            print("OUTCOME: hook not restored by payload"); restore_and_verify(); return 1
        print("VERIFY: hook restored by payload PASS")
        if args.stage == 1:
            raw = read_blocks(BUF_OFF, HDR_LEN + 10*REC_LEN)
            if raw is None: return _fail("report read failed", 3)
            rep = [struct.unpack("<I", raw[HDR_LEN+24*i:HDR_LEN+24*i+4])[0] for i in range(10)]
            exp = [FIRST_WORDS[i] for i in range(10)]
            print("REPORT read words: " + " ".join(f"{w:08x}" for w in rep))
            if rep != exp:
                print("OUTCOME: stage1 report MISMATCH (verify loop or read fault) - INCONCLUSIVE"); return 3
            print("OUTCOME stage1: verify-only PASS - all 10 sink words match stock, NOTHING patched.")
            print("REMINDER: power-cycle to clear (trampolines resident but unreferenced). Stop here.")
            return 0
        if args.stage == 2:
            code, _p, _d = io.cmd_data(0x1008, [chosen])
            if code != OK:
                print("OUTCOME stage2: responsiveness probe 0x1008 FAILED - camera not responsive"); return 3
            print("OUTCOME stage2: one cold sink installed, reply arrived, probe 0x1008 PASS (responsive).")
            print("REMINDER: power-cycle to clear. Stop here; stage 3 needs its own go.")
            return 0
        hdr = read_blocks(BUF_OFF, HDR_LEN)
        if hdr is None or struct.unpack("<4I", hdr) != (MAGIC, 0, CAP, 1):
            print("OUTCOME: header checkpoint unexpected; restoring and stopping."); restore_and_verify(); return 3
        print("CHECKPOINT: header SLOG count=0 cap=12 status=1 PASS")
        input("UNPLUG NOW: shoot once (Classic Negative, wait ~10s) + one lever review (wait ~10s); RE-PLUG; then press Enter here... ")
        link.reconnect("the replug after the owner's arc (a fresh session)")
        if not guard(): return _fail("the post-replug .brn guard refused", 1)
        raw = read_blocks(BUF_OFF, HDR_LEN + CAP * REC_LEN)
        if raw is None: return _fail("post-arc buffer read failed (INCONCLUSIVE)", 3)
        hdr_w = struct.unpack("<4I", raw[:HDR_LEN])
        print(f"BUFFER header: magic={hdr_w[0]:#010x} count={hdr_w[1]} cap={hdr_w[2]} status={hdr_w[3]:#x}")
        hits = []
        for i in range(CAP):
            words = list(struct.unpack("<6I", raw[HDR_LEN+24*i:HDR_LEN+24*i+24]))
            d = decode_record(words)
            if d is None: print(f"  rec {i}: unwritten (sentinel)")
            else:
                hits.append(d)
                print(f"  rec {i}: seq={d['seq']} sink={d['sink_id']} time={d['time_hi']:#x}:{d['time_lo']:08x} LR={d['lr']:#010x} arg={d['arg']:#010x} +6={d['plus6']:#06x} +0x5E={d['plus5e']:#06x}")
        if not hits:
            print("OUTCOME: nothing logged - install fault or INCONCLUSIVE, never evidence."); return 3
        print("OUTCOME: hits logged - caller LR(s) name the call site(s); lever-vs-control per plan.")
        print("REMINDER: power-cycle to clear the trampolines. Nothing stays armed.")
        return 0
    finally:
        SESSION_APPROVED = False
        try: link.close()
        except Exception: pass

if __name__ == "__main__":
    sys.exit(main())
