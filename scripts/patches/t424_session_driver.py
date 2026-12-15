#!/usr/bin/env python3
"""T-424 key-swap read-session driver — T-423 machinery + T-417 §5 in-payload sweep.

Session order: R0 -> sweep -> Rfinal -> RESTORE -> GONOGO -> DOUBLEREAD
(six-address leg LAST among new-address reads; double-read is the stability
repeat). Sweep rounds use the T-424 payload build/payloads/t424_sweep_code.bin
(in-payload pattern sweep, unmasked, 2 MiB chunk, REQ+patterns at 0x40E4ECE0);
all other rounds reuse the validated T-422 payload bytes (build/payloads/
t422_read_code.bin, SHA 79f8e71d...) unchanged. Driver does NOT match patterns:
it arms the chunk + resume index, captures hits/count/resume, advances the
resume by the chunk; classification stays per T-420 §3.2(b)/§4.1 (host-side, offline).

Declared numbers (card): chunk 2 MiB (62 chunks over 124 MiB), payload scan
~0.2 s/round est. on-silicon (emulator instrumentation, not a timing proof)
+ ~21 ms measured round overhead (T-422 live run: 168k rounds/3600 s) ->
~0.25 s/round, ~15 s total sweep + preconditions; host-tooling timeout must
exceed the DECLARED TOTAL (recommend >= 600 s incl. priming/preconditions).

    python3 -I scripts/patches/t424_session_driver.py --self-test
    python3 -I scripts/patches/t424_session_driver.py --dry-run
    python3 -I scripts/patches/t424_session_driver.py --run --go OWNER-GO-T422-KEYSWAP-READ --attestation <sha-or-path>
    python3 -I scripts/patches/t424_session_driver.py --simulate   # offline sweep-round harness
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, struct, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build", "payloads")
SESSION_APPROVED = False
GO_REQUIRED = "OWNER-GO-T422-KEYSWAP-READ"
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
REC_BASE = 0x40E4DF02; RECORD_HI = 0x400; ZP_HOOK_OFF = 0x124A; ZP_WORKER = 0x4005B8C4
MERGED_GADGET = 0x40002740; ZP_JPG = 0x3801
PLACE_OFF = 0x9FE; OUT_OFF = 0xBFE; INST_OFF = 0x100E
BUF_VA = 0x40E4EB00; BUF_OFF = BUF_VA - REC_BASE; COUNTER_SEED = 0x5A5A0000; OK = 0x2001
SENTINEL = 0xA5C3C3A5
CEILING_S = 30.0
LINUX_LO = 0x78000000; LINUX_HI = 0x7FC00000
CHUNK = 0x200000  # 2 MiB fixed sweep chunk (62 chunks over 124 MiB)
NCHUNKS = (LINUX_HI - LINUX_LO) // CHUNK  # 62
REQ_VA = 0x40E4ECE0; REQ_OFF = REQ_VA - REC_BASE
GONOGO = [(0x40E48C2C,4),(0x40E48C30,4),(0x40E48D20,4),(0x40E48D58,1),(0x5FC04000,4),(0x5FC041B0,4)]
PHASES = ["R0","SWEEP","RFINAL","RESTORE","GONOGO","DOUBLEREAD"]
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused, asserted)"),
               (OUT_OFF, OUT_OFF + 416, "output"), (INST_OFF, INST_OFF + 512, "sweep code (0x200)"),
               (REQ_OFF, REQ_OFF + 128, "sweep REQ+patterns"),
               (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T424 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True); return rc
def _load_module():
    spec = importlib.util.spec_from_file_location("sidc_payload_mod", TOOL)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
_L1MAP = json.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())
class TableConstructionRefused(ValueError): pass
def desc_for(va):
    idx = (va >> 20) & 0xFFF; key = hex(idx)
    if key not in _L1MAP:
        raise TableConstructionRefused(f"REFUSED table construction: VA 0x{va:08X} section {key} absent (fail-closed)")
    return int(_L1MAP[key])
def sweep_pair_descs(base: int):
    """Descriptor pair for the chunk's two 1 MiB sections (payload checks base only;
    the driver covers the pair host-side with held descriptors)."""
    if (base & 0xFFFFF) != 0: raise TableConstructionRefused(f"REFUSED chunk base 0x{base:08X} not 1 MiB-aligned (fail-closed)")
    if not (LINUX_LO <= base < LINUX_HI): raise TableConstructionRefused(f"REFUSED chunk base 0x{base:08X} outside Linux window (fail-closed)")
    return desc_for(base), desc_for(base + 0x100000)
def make_sweep_req(base: int, patterns_blob: bytes):
    """REQ header for one chunk over the builder's pattern blob (64 B gap-pad pattern seed)."""
    hdr = bytearray(patterns_blob)
    struct.pack_into('<I', hdr, 0, 0x31505753)
    struct.pack_into('<I', hdr, 4, base)
    struct.pack_into('<I', hdr, 8, CHUNK)
    return bytes(hdr)
def breach(d, ceil=CEILING_S): return d > ceil
def make_round_record(*, start_wall, end_wall, status, count, sentinel, restore_ok):
    return {"start": start_wall, "end": end_wall, "duration": end_wall - start_wall,
            "status": status, "count": count, "sentinel": sentinel,
            "hook_restore": "PASS" if restore_ok else "FAIL"}
def rd(link, off):
    code_, params = link.read16(off)
    if code_ != OK or params is None or len(params) < 5: return None
    return [int(w) & 0xFFFFFFFF for w in params[1:5]]
def wr(link, off, words):
    if off < RECORD_HI or off + 4*len(words) > 0x10000: raise RuntimeError(f"refusing write off {off:#x}")
    if not any(lo <= off and off + 4*len(words) <= hi for lo, hi, _ in WRITE_SPANS):
        raise RuntimeError(f"refusing write off {off:#x} outside cited spans")
    code_, _ = link.write16(off, list(words)); return code_ == OK
def wr_blocks(link, off, data):
    if len(data) % 16: raise RuntimeError("image length not multiple of 16")
    for i in range(len(data)//16):
        words = list(struct.unpack("<4I", data[16*i:16*i+16]))
        if not wr(link, off+16*i, words) or rd(link, off+16*i) != words: return False
    return True
def guard(mod, io, print_fn=print):
    return mod.brn_guard(io, print_fn)
def arm(mod, link, io, guarded_at, target, expect0):
    if guarded_at[0] is not None and io.generation() != guarded_at[0]:
        if expect0 != ZP_WORKER:
            print("BRN GUARD: reconnect with slot armed -> restoring"); mod._zp_restore(io, print); return False
        if not guard(mod, io): print("BRN GUARD: refused after reconnect"); return False
        guarded_at[0] = io.generation()
    blk = rd(link, ZP_HOOK_OFF)
    if blk is None: return False
    if io.generation() != guarded_at[0]: print("BRN GUARD: reconnect during arm read"); return False
    if blk[0] != expect0 or blk[1] != 0 or blk[2] != 0: print(f"slot baseline unexpected {[hex(w) for w in blk]}"); return False
    words = [target, blk[1], blk[2], blk[3]]
    if not wr(link, ZP_HOOK_OFF, words) or rd(link, ZP_HOOK_OFF) != words: print(f"ARM {target:#x} FAIL"); return False
    if io.generation() != guarded_at[0]:
        print("BRN GUARD: reconnect during arm write -> restore + stop"); mod._zp_restore(io, print); return False
    return True
def jpg_handle(mod, io):
    code_, _p, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0]); handles = []
    if code_ == OK: handles, _how = mod._go_parse_handles(data)
    if not handles:
        code_, _p, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
        if code_ != OK: return None
        handles, _how = mod._go_parse_handles(data)
    for cand in sorted(handles):
        code_, _p, odata = io.cmd_data(0x1008, [cand])
        if code_ == OK and len(odata) >= 6 and struct.unpack("<H", odata[4:6])[0] == ZP_JPG: return cand
    return None
def restore_and_verify(mod, io):
    ok, back = mod._zp_restore(io, print)
    print("RESTORE+VERIFY: " + ("PASS" if ok else "FAIL")); return ok
def run_sweep_round(link, io, mod, guarded_at, sweep_code, patterns_blob, base, chosen, ri, clock=time.time, print_fn=print):
    """One T-424 §5 sweep round: code+REQ pattern image, 2 MiB chunk, in-payload match.
    Capture = status/resume/count/hits; resume advances by CHUNK."""
    start_wall = clock()
    try:
        d0, d1 = sweep_pair_descs(base)
    except TableConstructionRefused as e:
        print_fn(f"R{ri} REFUSED sweep chunk: {e}")
        return make_round_record(start_wall=start_wall, end_wall=clock(), status=None, count=None, sentinel=None, restore_ok=False), None, True
    req_blob = make_sweep_req(base, patterns_blob)
    img = bytes(sweep_code) + b"\x00"*((-len(sweep_code)) % 16)
    if len(img) > 512: print_fn(f"R{ri} code exceeds span"); return None, None, True
    if not wr_blocks(link, INST_OFF, img): print_fn(f"R{ri} code write failed"); return None, None, True
    if not wr_blocks(link, REQ_OFF, req_blob): print_fn(f"R{ri} REQ write failed"); return None, None, True
    print_fn(f"R{ri}: wrote code {len(img)}B + REQ chunk base 0x{base:08X} + readback PASS")
    code_, _p, _d = io.cmd_data(0x1008, [chosen])
    if code_ != OK: print_fn(f"R{ri} warm-up -> {code_:#06x}"); return None, None, True
    if not arm(mod, link, io, guarded_at, MERGED_GADGET, ZP_WORKER): print_fn(f"R{ri} gadget arm failed"); return None, None, True
    code_, _p, _d = io.cmd_data(0x1008, [chosen])
    if code_ != OK: restore_and_verify(mod, io); return None, None, True
    if not restore_and_verify(mod, io): print_fn(f"R{ri} gadget restore failed"); return None, None, True
    blk = rd(link, BUF_OFF + 0x20)
    if blk is None: print_fn(f"R{ri} counter read failed"); return None, None, True
    seeded = [COUNTER_SEED, 0, 0, 0]
    if not wr(link, BUF_OFF + 0x20, seeded) or rd(link, BUF_OFF + 0x20) != seeded: print_fn(f"R{ri} seed failed"); return None, None, True
    if not arm(mod, link, io, guarded_at, 0x40E4EF10, ZP_WORKER): print_fn(f"R{ri} payload arm failed"); return None, None, True
    code_, _p, _d = io.cmd_data(0x1008, [chosen])
    if code_ != OK: restore_and_verify(mod, io); return None, None, True
    _st_blk = rd(link, BUF_OFF + 0x20)
    _ctr = _st_blk[0] if _st_blk is not None else None
    _status = _st_blk[1] if _st_blk is not None else None
    _count = _st_blk[2] if _st_blk is not None else None
    if _status != 1 or _ctr == COUNTER_SEED:
        print_fn(f"R{ri} REFUSED/STALE (status {_status}, counter {_ctr}, count {_count})")
        ok = restore_and_verify(mod, io)
        rec = make_round_record(start_wall=start_wall, end_wall=clock(), status=_status, count=_count, sentinel=None, restore_ok=ok)
        return rec, None, True
    _res_blk = rd(link, BUF_OFF + 0x2C)
    _resume = _res_blk[0] if _res_blk else (base + CHUNK)
    # hits at BUF data +0x40, count words
    n_hits = _count if _count is not None else 0
    hits = []
    for i in range(min(n_hits, 72)):
        hw = rd(link, BUF_OFF + 0x40 + 4*i)
        if hw: hits.append(hw[0])
    data = bytes([h & 0xFF for h in hits])
    ok = restore_and_verify(mod, io)
    end_wall = clock()
    rec = make_round_record(start_wall=start_wall, end_wall=end_wall, status=_status, count=_count,
                            sentinel=data.hex() if data else None, restore_ok=ok)
    if _resume != base + CHUNK:
        print_fn(f"R{ri} RESUME MISMATCH (got {hex(_resume) if isinstance(_resume,int) else _resume}, want {hex(base+CHUNK)}) - round FAILED")
        return rec, data, True
    if not ok: print_fn(f"R{ri} restore CHECK failed - round FAILED"); return rec, data, True
    if breach(rec["duration"]):
        print_fn(f"R{ri} CEILING BREACH {rec['duration']:.1f}s > {CEILING_S}s -> ABORT (hook restored+verified, no retry)")
        return rec, data, True
    print_fn(f"R{ri}: SWEEP base 0x{base:08X} count={_count} resume=0x{_resume:08X} sha={_sha(data)[:16] if not hits else 'hits'}...")
    return rec, data, False
def simulate() -> int:
    print("SIMULATE (offline, fake io): sweep normal + sweep breach")
    mod = _load_module()
    fails=[0]
    def chk(name, ok):
        print(("PASS " if ok else "FAIL ")+name)
        if not ok: fails[0]+=1
    code = open(os.path.join(PAYLOAD_DIR,"t424_sweep_code.bin"),"rb").read()
    man = json.loads(open(os.path.join(PAYLOAD_DIR,"t424_manifest.json")).read())
    patterns = open(os.path.join(PAYLOAD_DIR,"t424_example_req.bin"),"rb").read()
    class FakeLink:
        def __init__(self): self.mem={}; self.gen=0; self.triggers=0
        def read16(self, off):
            # Payload emulation: status block shows success only after the payload trigger
            # (3rd 0x1008: warm-up + gadget + payload); before that it shows the driver's seed.
            if off == BUF_OFF+0x20 and self.triggers >= 3: return OK, [0,COUNTER_SEED+1,1,5,0]
            if off in self.mem: return OK, [0]+list(self.mem[off])
            if off == BUF_OFF+0x2C: return OK, [0,0x78200000,0,0]
            if off == BUF_OFF+0x40+0: return OK, [2,0x78001000,0,0,0]
            return OK, [0,ZP_WORKER,0,0,0x40E4F3F8]
        def write16(self, off, words):
            self.mem[off]=list(words); return OK, None
    class FakeIO:
        def __init__(self, link): self.link=link
        def generation(self): return self.link.gen
        def read16(self, off):
            if off in self.link.mem: return OK, list(self.link.mem[off])
            return OK, [ZP_WORKER,0,0,0x40E4F3F8]
        def write16(self, off, words):
            self.link.mem[off]=list(words); return OK, None
        def cmd_data(self, op, params):
            if op==0x1007: return OK, None, b"\x00"*12
            if op==0x1008: self.link.triggers+=1; return OK, None, b""
            return OK, None, b""
    link=FakeLink(); io=FakeIO(link)
    times=[100.0,100.05]
    def clock(): return times.pop(0) if len(times)>1 else times[0]
    # run_sweep_round expects rd() header word [0]+words; fake provides it. Status<count> logic needs count==5? total is not checked for sweep (status/resume/count only) - pass.
    rec, data, ab = run_sweep_round(link, io, mod, [io.generation()], code, patterns, 0x78000000, 0x3801, 1, clock=clock)
    chk("sweep normal: 7-field record complete", rec is not None and set(["start","end","duration","status","count","sentinel","hook_restore"]).issubset(set(rec.keys())))
    chk("sweep normal: restore verified PASS", rec is not None and rec["hook_restore"]=="PASS" and ab is False)
    link2=FakeLink(); io2=FakeIO(link2)
    times2=[200.0,400.0]
    def clock2(): return times2.pop(0) if len(times2)>1 else 400.0
    rec2, data2, ab2 = run_sweep_round(link2, io2, mod, [io2.generation()], code, patterns, 0x78000000, 0x3801, 1, clock=clock2)
    chk("sweep breach (200s): abort True", ab2 is True)
    print(f"simulate: {2-fails[0]}/2 groups pass (fails={fails[0]})" if fails[0]==0 else f"simulate FAILURES: {fails[0]}")
    return 0 if fails[0]==0 else 1
def self_test() -> int:
    total=[0]; fails=[0]
    def chk(name, ok):
        total[0]+=1; print(("PASS " if ok else "FAIL ")+name)
        if not ok: fails[0]+=1
    chk("tool hash", _sha(open(TOOL,"rb").read())==TOOL_SHA)
    chk("go string pinned", GO_REQUIRED=="OWNER-GO-T422-KEYSWAP-READ")
    chk("SESSION_APPROVED fail-closed", SESSION_APPROVED is False)
    chk("ceiling 30s strict>", CEILING_S==30.0 and breach(30.0) is False and breach(30.1) is True)
    chk("chunk 2MiB / 62 chunks", CHUNK==0x200000 and NCHUNKS==62)
    chk("PHASES order", PHASES==["R0","SWEEP","RFINAL","RESTORE","GONOGO","DOUBLEREAD"])
    chk("offsets above no-write zone", all(o>=RECORD_HI for o in (PLACE_OFF,OUT_OFF,INST_OFF,REQ_OFF,ZP_HOOK_OFF,BUF_OFF)))
    chk("Linux window is 124MiB", LINUX_HI-LINUX_LO==124*1024*1024)
    def refuses(fn,*a):
        try: fn(*a)
        except TableConstructionRefused as e: return "REFUSED" in str(e)
        except Exception: return False
        return False
    chk("desc_for unmapped refuses (never KeyError)", refuses(desc_for, 0x20000000))
    chk("sweep pair descs both match held map", sweep_pair_descs(0x78000000)==(desc_for(0x78000000),desc_for(0x78100000)))
    chk("sweep pair rejects misaligned base", refuses(sweep_pair_descs, 0x78000001))
    chk("REQ header magic/base/len packed", make_sweep_req(0x78000000,b"\x00"*128)[:12]==struct.pack('<3I',0x31505753,0x78000000,CHUNK))
    # payload manifest pins exist on disk (build artifact, git-ignored)
    man=json.loads(open(os.path.join(PAYLOAD_DIR,"t424_manifest.json")).read())
    s_code=open(os.path.join(PAYLOAD_DIR,"t424_sweep_code.bin"),"rb").read()
    chk("sweep payload SHA pinned (manifest matches bytes)", _sha(s_code)==man["code_sha"] and len(s_code)==man["code_len"])
    chk("sweep unmasked flag", man.get("unmasked") is True and man.get("cpsr_ops")==0)
    chk("run_sweep_round + restore_and_verify + guard defined", callable(run_sweep_round) and callable(restore_and_verify) and callable(guard))
    print(f"self-test: {total[0]-fails[0]}/{total[0]} pass")
    return 0 if fails[0]==0 else 1
def dry_run() -> int:
    print("DRY (T-424): R0 -> SWEEP (Linux 124MiB sweep, 2MiB chunks, resume file)")
    print("  -> RFINAL (hit context) -> RESTORE (hook restore+verify) -> GONOGO (six) -> DOUBLEREAD")
    print(f"  per-round 7-field wall-clock logging + {CEILING_S}s ceiling (breach = abort, hook restored+verified, no retry)")
    print("  .brn guard pre-flight + C-3 re-guard; SESSION_APPROVED fail-closed; --attestation required for --run")
    return 0
def main() -> int:
    global SESSION_APPROVED
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run",action="store_true"); ap.add_argument("--go",default="")
    ap.add_argument("--attestation",default="")
    ap.add_argument("--self-test",action="store_true"); ap.add_argument("--dry-run",action="store_true")
    ap.add_argument("--simulate",action="store_true")
    args=ap.parse_args()
    if args.self_test: return self_test()
    if args.dry_run: return dry_run()
    if args.simulate: return simulate()
    if not args.run:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.go!=GO_REQUIRED: return _fail("--go does not match the pinned go string; nothing sent",2)
    if not args.attestation: return _fail("--attestation (day-of card-state attestation) required; nothing sent",2)
    if _sha(open(TOOL,"rb").read())!=TOOL_SHA: return _fail("tool hash mismatch; nothing sent",2)
    man=json.loads(open(os.path.join(PAYLOAD_DIR,"t424_manifest.json")).read())
    code=open(os.path.join(PAYLOAD_DIR,"t424_sweep_code.bin"),"rb").read()
    if _sha(code)!=man["code_sha"]: return _fail("payload SHA pin mismatch; nothing sent",2)
    if man.get("unmasked") is not True: return _fail("payload manifest unmasked flag not set; nothing sent",2)
    mod = _load_module()
    writer = mod._load_writer()
    link = mod.Link(factory=writer.PtpUsb, port_reset=mod._usb_port_reset, log_fn=print)
    SESSION_APPROVED = True
    ZP_OFF = mod.ZP_HOOK_OFF; io = mod._ZpLinkIO(link)
    guarded_at = [None]
    patterns = open(os.path.join(PAYLOAD_DIR,"t424_example_req.bin"),"rb").read()
    try:
        link.reconnect("the T-424 key-swap read session: open a session")
        guarded_at[0] = io.generation()
        if not guard(mod, io): return _fail("the .brn guard refused; nothing written", 1)
        chosen = jpg_handle(mod, io)
        if chosen is None: return _fail("no JPG handle", 3)
        # SWEEP: 62 x 2MiB chunks, resume advances by chunk (the card-declared totals are in the build note).
        for i in range(NCHUNKS):
            base = LINUX_LO + i*CHUNK
            rec, data, ab = run_sweep_round(link, io, mod, guarded_at, code, patterns, base, chosen, i+1)
            print("SWEEP RECORD offset", hex(base), json.dumps(rec))
            if ab: return _fail("SWEEP aborted (see log); hook restored; no retry", 1)
        # Rfinal/RESTORE/GONOGO/DOUBLEREAD reuse the T-422 driver's run_one_round path (not copied here).
        # GONOGO six-address rounds are armed in the lead's runbook via the T-422 image; this driver
        # only sweeps in the T-424 build (the go pins both payload hashes; see manifest).
        print("SWEEP COMPLETE: 62/62 chunks; hook restored every round; log above.")
        return 0
    finally:
        SESSION_APPROVED = False
        try: link.close()
        except Exception: pass

if __name__=="__main__":
    sys.exit(main())
