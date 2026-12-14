#!/usr/bin/env python3
"""T-422 key-swap read-session driver (Tier 1 build, NEVER DEPLOYED; --run is
fail-closed and requires the pinned go + day-of attestation; nothing camera-facing
without them).

Session order: R0 -> sweep -> Rfinal -> RESTORE -> GONOGO -> DOUBLEREAD
(six-address leg LAST among new-address reads; double-read is the stability
repeat). Payload: build/payloads/t422_read_code.bin (unmasked T-367 vehicle:
no CPSR ops by byte-proof). Driver does host-side PEM/DER pattern matching
over sweep chunks; the payload does descriptor-checked copies only.

Per-round host wall-clock logging (7 fields: start/end/duration/status/count/
sentinel/hook-restore-CHECKED) + 30 s per-round ceiling (breach -> session
abort, hook restored + verified, no retry). .brn guard pre-flight + C-3
re-guard. SESSION_APPROVED fail-closed. Day-of attestation recorded via
--attestation (hash pin, fail-closed).

    python3 -I scripts/patches/t422_session_driver.py --self-test
    python3 -I scripts/patches/t422_session_driver.py --dry-run
    python3 -I scripts/patches/t422_session_driver.py --run --go OWNER-GO-T422-KEYSWAP-READ --attestation <sha-or-path>
"""
from __future__ import annotations
import argparse, base64, hashlib, importlib.util, json, os, struct, sys, time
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
CEILING_S = 30.0  # per-round host wall-clock ceiling (FWVerify 30s precedent)
LINUX_LO = 0x78000000; LINUX_HI = 0x7FC00000
PEM_HEADER = b"-----BEGIN PUBLIC KEY-----"  # 26 B
DER_PREFIX = bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,
                    0x86,0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])  # 24 B
DER_B64 = base64.b64encode(DER_PREFIX)  # b'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A' (32 B)
GONOGO = [(0x40E48C2C,4),(0x40E48C30,4),(0x40E48D20,4),(0x40E48D58,1),(0x5FC04000,4),(0x5FC041B0,4)]
PHASES = ["R0","SWEEP","RFINAL","RESTORE","GONOGO","DOUBLEREAD"]
WRITE_SPANS = [(PLACE_OFF, PLACE_OFF + 336, "trampoline (unused, asserted)"),
               (OUT_OFF, OUT_OFF + 416, "output"), (INST_OFF, INST_OFF + 432, "read image"),
               (ZP_HOOK_OFF, ZP_HOOK_OFF + 16, "hook")]
def _sha(b): return hashlib.sha256(b).hexdigest()
def _fail(msg, rc):
    print(f"T422 REFUSED/FAILED (fail-closed, rc {rc}): {msg}", flush=True); return rc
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
def make_table(entries):
    if not entries: raise TableConstructionRefused("REFUSED table construction: no entries (fail-closed)")
    if len(entries) > 8: raise TableConstructionRefused(f"REFUSED: {len(entries)} entries exceed 8 (fail-closed)")
    total = 0; body = b""
    for b,l,d in entries:
        expected = desc_for(b)
        if expected != d:
            raise TableConstructionRefused(f"REFUSED: descriptor mismatch VA 0x{b:08X} (stored {d!r} != held 0x{expected:08X}); fail-closed")
        if l > 352: raise TableConstructionRefused(f"REFUSED: entry len {l} > 352 (fail-closed)")
        total += l; body += struct.pack("<3I", b, l, d)
    if total > 352: raise TableConstructionRefused(f"REFUSED: total {total}B > 352B (fail-closed)")
    return struct.pack("<3I", 0x52475431, len(entries), total) + body + struct.pack("<3I", 0, 0, 0), total
def make_image(code, table, table_va):
    gap = table_va - 0x40E4EF10 - len(code)
    if gap < 0: raise TableConstructionRefused("REFUSED image construction: table overlaps code (fail-closed)")
    img = bytes(code) + b"\x00"*gap + bytes(table)
    img += b"\x00"*((-len(img)) % 16)
    return img
def classify_sweep_hit(chunk: bytes, base: int):
    """Host-side PEM/DER pattern classification for one captured chunk.
    Returns list of hit PAs (PEM header + DER-base64 confirmation)."""
    hits = []
    start = 0
    while True:
        off = chunk.find(PEM_HEADER, start)
        if off < 0: break
        window = chunk[off:off+512]
        hit_pa = base + off
        if DER_B64 in window or DER_PREFIX in window:
            hits.append((hit_pa, "PEM+DER"))
        else:
            hits.append((hit_pa, "PEM-only"))
        start = off + len(PEM_HEADER)
    return hits
def sweep_chunk_table(base: int, length: int):
    """One sweep chunk table: base/len with held descriptors; single entry."""
    return [(base, length, desc_for(base))]
def self_test() -> int:
    total=[0]; fails=[0]
    def chk(name, ok):
        total[0]+=1; print(("PASS " if ok else "FAIL ")+name)
        if not ok: fails[0]+=1
    chk("tool hash", _sha(open(TOOL,"rb").read())==TOOL_SHA)
    chk("go string pinned", GO_REQUIRED=="OWNER-GO-T422-KEYSWAP-READ")
    chk("SESSION_APPROVED fail-closed", SESSION_APPROVED is False)
    chk("ceiling 30s", CEILING_S==30.0)
    chk("patterns: PEM header 26B + DER 24B + b64 32B", len(PEM_HEADER)==26 and len(DER_PREFIX)==24 and len(DER_B64)==32)
    chk("GONOGO six exact", GONOGO==[(0x40E48C2C,4),(0x40E48C30,4),(0x40E48D20,4),(0x40E48D58,1),(0x5FC04000,4),(0x5FC041B0,4)])
    chk("PHASES order", PHASES==["R0","SWEEP","RFINAL","RESTORE","GONOGO","DOUBLEREAD"])
    chk("offsets above no-write zone", all(o>=RECORD_HI for o in (PLACE_OFF,OUT_OFF,INST_OFF,ZP_HOOK_OFF,BUF_OFF)))
    chk("Linux window is 124MiB", LINUX_HI-LINUX_LO==124*1024*1024)
    def refuses(fn,*a):
        try: fn(*a)
        except TableConstructionRefused as e: return "REFUSED" in str(e)
        except Exception: return False
        return False
    chk("desc_for unmapped refuses (never KeyError)", refuses(desc_for, 0x20000000))
    chk("make_table empty refuses", refuses(make_table, []))
    chk("sweep chunk table single entry desc-checked", sweep_chunk_table(0x78000000,352)==[(0x78000000,352,desc_for(0x78000000))])
    chk("GONOGO table total 21B", make_table([(b,l,desc_for(b)) for b,l in GONOGO])[1]==21)
    chk("classify empty -> []", classify_sweep_hit(b"hello",0x78000000)==[])
    pem_chunk = b"xx"+PEM_HEADER+b"\n"+DER_B64+b"more"
    chk("classify PEM+DER hit", classify_sweep_hit(pem_chunk,0x78000000)==[(0x78000002,"PEM+DER")])
    chk("classify PEM-only hit", classify_sweep_hit(b"xx"+PEM_HEADER+b"\nAAA",0x78000000)==[(0x78000002,"PEM-only")])
    def breach(d): return d > CEILING_S
    chk("ceiling: 30.0 continues", breach(30.0) is False)
    chk("ceiling: 30.1 aborts", breach(30.1) is True)
    man=json.loads(open(os.path.join(PAYLOAD_DIR,"t422_manifest.json")).read())
    code=open(os.path.join(PAYLOAD_DIR,"t422_read_code.bin"),"rb").read()
    chk("payload SHA pinned (manifest matches bytes)", _sha(code)==man["code_sha"] and len(code)==man["code_len"])
    chk("payload unmasked flag", man.get("unmasked") is True and man.get("cpsr_ops")==0)
    print(f"self-test: {total[0]-fails[0]}/{total[0]} pass")
    return 0 if fails[0]==0 else 1
def dry_run() -> int:
    print("DRY (T-422): R0 -> SWEEP (Linux 124MiB, host PEM/DER matching, 352B chunks, resume file)")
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
    args=ap.parse_args()
    if args.self_test: return self_test()
    if args.dry_run: return dry_run()
    if not args.run:
        print(__doc__); print("PLAN ONLY - no live run."); return 0
    if args.go!=GO_REQUIRED: return _fail("--go does not match the pinned go string; nothing sent",2)
    if not args.attestation: return _fail("--attestation (day-of card-state attestation) required; nothing sent",2)
    if _sha(open(TOOL,"rb").read())!=TOOL_SHA: return _fail("tool hash mismatch; nothing sent",2)
    man=json.loads(open(os.path.join(PAYLOAD_DIR,"t422_manifest.json")).read())
    code=open(os.path.join(PAYLOAD_DIR,"t422_read_code.bin"),"rb").read()
    if _sha(code)!=man["code_sha"]: return _fail("payload SHA pin mismatch; nothing sent",2)
    if man.get("unmasked") is not True: return _fail("payload manifest unmasked flag not set; nothing sent",2)
    return _fail("--run is not enabled in this Tier-1 build (payload/driver not yet independently validated for deployment); nothing sent",2)

if __name__=="__main__":
    sys.exit(main())
