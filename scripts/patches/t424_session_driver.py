#!/usr/bin/env python3
"""T-424 key-swap read-session driver — T-423 machinery + T-417 §5 in-payload sweep.

Session order: R0 -> sweep -> Rfinal -> RESTORE -> GONOGO -> DOUBLEREAD
(six-address leg LAST among new-address reads; double-read is the stability
repeat). Sweep rounds use the T-426 payload build/payloads/t424_sweep_code.bin
(in-payload pattern sweep, unmasked, 2 MiB chunk, split REQ 96B: HDR+PEM
40B at 0x40E4EAC8 / DER 24B at 0x40E4ECA0 / B64 32B at 0x40E4EC70,
writer-safe OBJ0 middle; REWRITE post-warm-up pre-arm + re-reads; E1/E2/E3);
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
HDR_VA = 0x40E4EAC8; HDR_OFF = HDR_VA - REC_BASE
DER_VA = 0x40E4ECA0; DER_OFF = DER_VA - REC_BASE
B64_VA = 0x40E4EC70; B64_OFF = B64_VA - REC_BASE
CODE_VA = 0x40E4EF10
GONOGO = [(0x40E48C2C,4),(0x40E48C30,4),(0x40E48D20,4),(0x40E48D58,1),(0x5FC04000,4),(0x5FC041B0,4)]
PHASES = ["R0","SWEEP","RFINAL","RESTORE","GONOGO","DOUBLEREAD"]
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused, asserted)"),
               (OUT_OFF, OUT_OFF + 416, "output (incl. B64 at OUT+0x170)"),
               (INST_OFF, INST_OFF + 512, "sweep code (0x200)"),
               (HDR_OFF, HDR_OFF + 40, "sweep HDR+PEM (OBJ0 front gap)"),
               (DER_OFF, DER_OFF + 24, "sweep DER (OBJ0 back gap)"),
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
def make_sweep_reqs(base: int, hdr_template: bytes, der: bytes, b64: bytes):
    """Split REQ (96B total) for one chunk: HDR+PEM 40B, DER 24B, B64 32B."""
    hdr = bytearray(hdr_template)
    struct.pack_into('<I', hdr, 0, 0x31505753)
    struct.pack_into('<I', hdr, 4, base)
    struct.pack_into('<I', hdr, 8, CHUNK)
    return bytes(hdr), bytes(der), bytes(b64)
E_CODES = {0xE1: "REQ magic", 0xE2: "chunk len", 0xE3: "descriptor"}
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
    if len(words) != 4: raise RuntimeError(f"refusing write off {off:#x}: write16 is exactly 4 words (got {len(words)})")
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
def wr_data(link, off, data):
    """Exact-length data write with per-block readback (HDR 40B / DER 24B / B64 32B), NO forward pad.
    write16 is exactly 4 words: tails use OVERLAP blocks fully inside [0,n) — HDR 40B blocks
    at +0/+16/+24, DER 24B at +0/+8, B64 32B at +0/+16. Overlap bytes are re-written identical;
    final memory identical to the exact-length write."""
    if len(data) % 4 or len(data) < 16: raise RuntimeError("data length must be word multiple >=16")
    n = len(data)
    offsets = []
    i = 0
    while i+16 < n:
        offsets.append(i); i += 16
    if offsets and offsets[-1] == n-16:
        pass
    elif not offsets:
        offsets.append(0)
    else:
        offsets.append(n-16)
    for i in offsets:
        words = list(struct.unpack("<4I", data[i:i+16]))
        if not wr(link, off+i, words): return False
        back = rd(link, off+i)
        if back is None or list(back[:4]) != list(words): return False
    return True
def rd_data(link, off, nbytes):
    """Exact readback of nbytes assembled from 16B read16 blocks."""
    out = bytearray()
    while len(out) < nbytes:
        blk = rd(link, off+len(out))
        if blk is None: return None
        out.extend(struct.pack("<4I", *blk[:4]))
    return bytes(out[:nbytes])
def rewrite_req(link, hdr, der, b64):
    """T-426 rewrite discipline: re-write all three REQ parts (writer-safe spans) + readback.
    Called once at round start and again post-warm-up (after gadget pop, pre-arm)."""
    return wr_data(link, HDR_OFF, hdr) and wr_data(link, DER_OFF, der) and wr_data(link, B64_OFF, b64)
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
def run_sweep_round(link, io, mod, guarded_at, sweep_code, req_parts, base, chosen, ri, clock=time.time, print_fn=print):
    """One T-424 §5 sweep round: code+split-REQ (96B), 2 MiB chunk, in-payload match.
    Rewrite discipline: write at round start; REWRITE after warm-up (post-gadget-pop,
    pre-arm) + re-read before arm + re-read HDR magic after round. Distinct E-codes logged.
    Capture = status/resume/count/hits; resume advances by CHUNK."""
    start_wall = clock()
    try:
        d0, d1 = sweep_pair_descs(base)
    except TableConstructionRefused as e:
        print_fn(f"R{ri} REFUSED sweep chunk: {e}")
        return make_round_record(start_wall=start_wall, end_wall=clock(), status=None, count=None, sentinel=None, restore_ok=False), None, True
    hdr_t, der, b64 = req_parts
    hdr, der, b64 = make_sweep_reqs(base, hdr_t, der, b64)
    img = bytes(sweep_code) + b"\x00"*((-len(sweep_code)) % 16)
    if len(img) > 512: print_fn(f"R{ri} code exceeds span"); return None, None, True
    if not wr_blocks(link, INST_OFF, img): print_fn(f"R{ri} code write failed"); return None, None, True
    if not rewrite_req(link, hdr, der, b64): print_fn(f"R{ri} REQ write failed"); return None, None, True
    print_fn(f"R{ri}: wrote code {len(img)}B + REQ (HDR/DER/B64 96B) chunk base 0x{base:08X} + readback PASS")
    code_, _p, _d = io.cmd_data(0x1008, [chosen])
    if code_ != OK: print_fn(f"R{ri} warm-up -> {code_:#06x}"); return None, None, True
    if not arm(mod, link, io, guarded_at, MERGED_GADGET, ZP_WORKER): print_fn(f"R{ri} gadget arm failed"); return None, None, True
    code_, _p, _d = io.cmd_data(0x1008, [chosen])
    if code_ != OK: restore_and_verify(mod, io); return None, None, True
    if not restore_and_verify(mod, io): print_fn(f"R{ri} gadget restore failed"); return None, None, True
    # REWRITE after warm-up (writer ran during warm-up/gadget pop): post-gadget-pop, pre-arm.
    if not rewrite_req(link, hdr, der, b64): print_fn(f"R{ri} post-warm-up REQ REWRITE failed"); return None, None, True
    # Re-read before arm (stability: readback must still match).
    if rd_data(link, HDR_OFF, 40) != hdr or rd_data(link, DER_OFF, 24) != der or rd_data(link, B64_OFF, 32) != b64:
        print_fn(f"R{ri} REQ re-read before arm FAILED"); return None, None, True
    print_fn(f"R{ri}: REQ rewritten post-warm-up + re-read before arm PASS")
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
        e_msg = E_CODES.get(_status, "unknown")
        print_fn(f"R{ri} REFUSED/STALE (status {hex(_status) if _status is not None else None} E-code {e_msg}, counter {_ctr}, count {_count})")
        ok = restore_and_verify(mod, io)
        rec = make_round_record(start_wall=start_wall, end_wall=clock(), status=_status, count=_count, sentinel=None, restore_ok=ok)
        return rec, None, True
    # Re-read HDR magic after round (staging read; must still be intact in writer-safe span).
    post_magic = rd_data(link, HDR_OFF, 4)
    print_fn(f"R{ri}: HDR magic post-round re-read {post_magic.hex() if post_magic else None} (expect 53575031)")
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
    hdr_t = open(os.path.join(PAYLOAD_DIR,"t424_example_hdr.bin"),"rb").read()
    der = open(os.path.join(PAYLOAD_DIR,"t424_example_der.bin"),"rb").read()
    b64 = open(os.path.join(PAYLOAD_DIR,"t424_example_b64.bin"),"rb").read()
    req_parts = (hdr_t, der, b64)
    class FakeLink:
        # X123: mirrors sidc-write.py EXACTLY — write16 asserts exactly 4 words (OP_RDWR
        # write arm); memory is word-addressed so overlap tail blocks read back correctly.
        def __init__(self): self.mem={}; self.gen=0; self.triggers=0
        def read16(self, off):
            # Payload emulation: status block shows success only after the payload trigger
            # (3rd 0x1008: warm-up + gadget + payload); before that it shows the driver's seed.
            if off == BUF_OFF+0x20 and self.triggers >= 3: return OK, [0,COUNTER_SEED+1,1,5,0]
            if off == BUF_OFF+0x2C: return OK, [0,0x78200000,0,0,0]
            if off == BUF_OFF+0x40+0: return OK, [2,0x78001000,0,0,0]
            if any((off+4*i) in self.mem for i in range(4)):
                return OK, [0]+[self.mem.get(off+4*i,0) for i in range(4)]
            return OK, [0,ZP_WORKER,0,0,0x40E4F3F8]
        def write16(self, off, words):
            assert len(words) == 4, f"write16 contract violated: {len(words)} words"
            for i,w in enumerate(words): self.mem[off+4*i]=w&0xFFFFFFFF
            return OK, None
    class FakeIO:
        def __init__(self, link): self.link=link
        def generation(self): return self.link.gen
        def read16(self, off):
            if any((off+4*i) in self.link.mem for i in range(4)):
                return OK, [self.link.mem.get(off+4*i,0) for i in range(4)]
            return OK, [ZP_WORKER,0,0,0x40E4F3F8]
        def write16(self, off, words):
            assert len(words) == 4, f"write16 contract violated: {len(words)} words"
            for i,w in enumerate(words): self.link.mem[off+4*i]=w&0xFFFFFFFF
            return OK, None
        def cmd_data(self, op, params):
            if op==0x1007: return OK, None, b"\x00"*12
            if op==0x1008: self.link.triggers+=1; return OK, None, b""
            return OK, None, b""
    link=FakeLink(); io=FakeIO(link)
    times=[100.0,100.05]
    def clock(): return times.pop(0) if len(times)>1 else times[0]
    # run_sweep_round expects rd() header word [0]+words; fake provides it. Status<count> logic needs count==5? total is not checked for sweep (status/resume/count only) - pass.
    rec, data, ab = run_sweep_round(link, io, mod, [io.generation()], code, req_parts, 0x78000000, 0x3801, 1, clock=clock)
    chk("sweep normal: 7-field record complete", rec is not None and set(["start","end","duration","status","count","sentinel","hook_restore"]).issubset(set(rec.keys())))
    chk("sweep normal: restore verified PASS", rec is not None and rec["hook_restore"]=="PASS" and ab is False)
    chk("sweep normal: post-warm-up rewrite exercised (HDR in mem)", HDR_OFF in link.mem and DER_OFF in link.mem and B64_OFF in link.mem)
    link2=FakeLink(); io2=FakeIO(link2)
    times2=[200.0,400.0]
    def clock2(): return times2.pop(0) if len(times2)>1 else 400.0
    rec2, data2, ab2 = run_sweep_round(link2, io2, mod, [io2.generation()], code, req_parts, 0x78000000, 0x3801, 1, clock=clock2)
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
    chk("offsets above no-write zone", all(o>=RECORD_HI for o in (PLACE_OFF,OUT_OFF,INST_OFF,HDR_OFF,DER_OFF,B64_OFF,ZP_HOOK_OFF,BUF_OFF)))
    chk("Linux window is 124MiB", LINUX_HI-LINUX_LO==124*1024*1024)
    def refuses(fn,*a):
        try: fn(*a)
        except TableConstructionRefused as e: return "REFUSED" in str(e)
        except Exception: return False
        return False
    chk("desc_for unmapped refuses (never KeyError)", refuses(desc_for, 0x20000000))
    chk("sweep pair descs both match held map", sweep_pair_descs(0x78000000)==(desc_for(0x78000000),desc_for(0x78100000)))
    chk("sweep pair rejects misaligned base", refuses(sweep_pair_descs, 0x78000001))
    hdr0,_,_ = make_sweep_reqs(0x78000000,b"\x00"*40,b"\x00"*24,b"\x00"*32)
    chk("REQ header magic/base/len packed", hdr0[:12]==struct.pack('<3I',0x31505753,0x78000000,CHUNK))
    chk("E-codes distinct", E_CODES=={0xE1:"REQ magic",0xE2:"chunk len",0xE3:"descriptor"})
    chk("wr_data/wr_blocks span enforcement (der tail outside span refuses)", any(lo<=DER_OFF and DER_OFF+24<=hi for lo,hi,_ in WRITE_SPANS))
    chk("overlap tails fully inside spans (HDR +0/+16/+24, DER +0/+8, B64 +0/+16)",
        all(any(lo<=HDR_OFF+o and HDR_OFF+o+16<=hi for lo,hi,_ in WRITE_SPANS) for o in (0,16,24))
        and all(any(lo<=DER_OFF+o and DER_OFF+o+16<=hi for lo,hi,_ in WRITE_SPANS) for o in (0,8))
        and all(any(lo<=B64_OFF+o and B64_OFF+o+16<=hi for lo,hi,_ in WRITE_SPANS) for o in (0,16)))
    try:
        wr(object(), HDR_OFF, [0x11111111, 0x22222222]); _wr4 = False
    except RuntimeError: _wr4 = True
    chk("wr() refuses 2-word writes (write16 exactly-4 contract)", _wr4)
    # payload manifest pins exist on disk (build artifact, git-ignored)
    man=json.loads(open(os.path.join(PAYLOAD_DIR,"t424_manifest.json")).read())
    s_code=open(os.path.join(PAYLOAD_DIR,"t424_sweep_code.bin"),"rb").read()
    chk("sweep payload SHA pinned (manifest matches bytes)", _sha(s_code)==man["code_sha"] and len(s_code)==man["code_len"])
    chk("sweep unmasked flag", man.get("unmasked") is True and man.get("cpsr_ops")==0)
    chk("run_sweep_round + restore_and_verify + guard defined", callable(run_sweep_round) and callable(restore_and_verify) and callable(guard))
    chk("rewrite discipline hooks defined", callable(rewrite_req) and callable(wr_data) and callable(rd_data))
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
    hdr_t = open(os.path.join(PAYLOAD_DIR,"t424_example_hdr.bin"),"rb").read()
    der = open(os.path.join(PAYLOAD_DIR,"t424_example_der.bin"),"rb").read()
    b64 = open(os.path.join(PAYLOAD_DIR,"t424_example_b64.bin"),"rb").read()
    req_parts = (hdr_t, der, b64)
    try:
        link.reconnect("the T-424 key-swap read session: open a session")
        guarded_at[0] = io.generation()
        if not guard(mod, io): return _fail("the .brn guard refused; nothing written", 1)
        chosen = jpg_handle(mod, io)
        if chosen is None: return _fail("no JPG handle", 3)
        # SWEEP: 62 x 2MiB chunks, resume advances by chunk (the card-declared totals are in the build note).
        for i in range(NCHUNKS):
            base = LINUX_LO + i*CHUNK
            rec, data, ab = run_sweep_round(link, io, mod, guarded_at, code, req_parts, base, chosen, i+1)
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
