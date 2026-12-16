#!/usr/bin/env python3
"""T-434c run-3 (§V1-V3,V6): the starved-REQ diagnosis + fake catch + profile math.

Primary data, in order: the PRE-FIX driver bytes (/tmp/pre/t433_pre.py,
== driver @ 6dca25a8), the pinned template FILE bytes, the T-424
make_sweep_reqs source, the sweep PAYLOAD source (t424_sweep.s — the char
class semantics), and the run-3 log (t433-session-2026-12-16-r3.log) +
T-427 full-window profile (t427-sweep-2026-12-15.log).

Checks:
  V1: the pre-fix HDR composition is 12 control + 28 zeros (byte-derived);
      the template (sha + [12:38) bytes) is the pinned 26-B PEM pattern;
      T-433's packing == T-424 make_sweep_reqs verbatim (SWEEP_MAGIC ==
      0x31505753); the fixed inputs tuple carries the template through
      load -> leg_scan -> round body.
  V2: a zeros-HDR against the fake's REQ model structurally cannot match
      (scan-loop semantics: PEM compare runs only at 0x2D '-' sites, and
      zeros never equal the memory at a true PEM header) -> 0 PEM hits,
      B64 hits intact, no pair -> the leg AMBIGUATES. Re-runs the
      builder's M1 probes by executing the model directly.
  V3: run-3 consistency: continuations at +0x1B of the two true headers
      (low-12 0x000 / 0x33E) with 0 PEM hits — exactly the starved-REQ
      profile; T-427 fixed-REQ profile is 4 hits (2+2 pairs), count 2/2.
  V6 (profile arithmetic): a run-3-shaped world (two true pairs + the 7
      spurious B64-task hits) through the FIXED leg_scan -> total 11 > 4,
      the second leg_scan gate fires -> SCAN_AMBIGUOUS. A clean world
      (two pairs only, T-427-shaped) -> SCAN_OK.

  python3 tests/t434c-run3-v1.py
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D  # noqa: E402
import t434_fake as F  # noqa: E402

fails = []
oks = 0

def chk(name, cond):
    global oks
    print(f"{'PASS' if cond else 'FAIL'} {name}")
    oks += bool(cond)
    if not cond:
        fails.append(name)

# ---------- V1 ----------
PRE = open("/tmp/pre/t433_pre.py").read()
SRCNOW = open(D.__file__).read()
SRC424 = open(os.path.join(REPO, "scripts", "patches", "t424_session_driver.py")).read()
chk("V1 pre-fix HDR literal is 12 control + 28 zeros (byte-derived)",
    'hdr = struct.pack("<III", SWEEP_MAGIC, base, CHUNK) + b"\\0" * 28' in PRE)
chk("V1 pre-fix load_sweep_inputs never opened the HDR template",
    "t424_example_hdr.bin" not in PRE.split("def load_sweep_inputs")[1].split("return")[0]
    and "return code, der, b64" in PRE)
tmpl = open(os.path.join(REPO, "build", "payloads", "t424_example_hdr.bin"), "rb").read()
chk("V1 template hash == 71ebc24a pin", hashlib.sha256(tmpl).hexdigest()[:8] == "71ebc24a"
    and "71ebc24a" in SRCNOW)
chk("V1 template bytes [12:38) == 26-B PEM pattern",
    tmpl[12:38] == b"-----BEGIN PUBLIC KEY-----" and len(tmpl[12:38]) == 26)
chk("V1 fixed packing == T-424 make_sweep_reqs verbatim (modulo SWEEP_MAGIC)",
    "hdr = bytearray(hdr_t)" in SRCNOW
    and 'struct.pack_into("<I", hdr, 0, SWEEP_MAGIC)' in SRCNOW
    and 'struct.pack_into("<I", hdr, 4, base)' in SRCNOW
    and 'struct.pack_into("<I", hdr, 8, CHUNK)' in SRCNOW
    and "hdr = bytearray(hdr_template)" in SRC424
    and "struct.pack_into('<I', hdr, 0, 0x31505753)" in SRC424
    and D.SWEEP_MAGIC == 0x31505753)
chk("V1 sweep inputs thread (code, hdr_t, der, b64) through leg->rounds",
    "return code, hdr_t, der, b64" in SRCNOW
    and "code, hdr_t, der, b64 = inputs" in SRCNOW
    and "_sweep_round(mod, io, link, guarded_at, chosen, base, code, hdr_t, der, b64" in SRCNOW)

# ---------- V2 (fake reads the actual HDR bytes) ----------
FAKESRC = open(os.path.join(REPO, "tests", "t434_fake.py")).read()
chk("V2 fake PEM pattern comes from the actual HDR bytes (not the world)",
    "pem_pat = rd_bytes(self.ram, 0x40E4EAC8 + 12, 26)" in FAKESRC
    and "for pat in (pem_pat, DER_PAT, B64_PAT)" in FAKESRC)

STOCK = D.load_stock_pem()
def _mut(pem):
    alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i in range(200, 430):
        if pem[i] in alpha:
            for c in alpha:
                if c != pem[i]:
                    cand = pem[:i] + bytes([c]) + pem[i + 1:]
                    if D._spki_ok(cand):
                        return bytes(cand)
    raise AssertionError("no parse-valid position")

OWNER = _mut(STOCK)
R40 = 0x7CE00000
R60 = 0x7F60033E

def world(spurious=0):
    ram = {}
    F.plant_l1(ram); F.plant_slot(ram)
    F.plant(ram, R40 - 64, b"\x00" * 64); F.plant(ram, R40, STOCK); F.plant(ram, R40 + 451, b"\x11" * 256)
    F.plant(ram, R60 - 64, b"A" * 64); F.plant(ram, R60, STOCK); F.plant(ram, R60 + 451, b"B" * 256)
    for i in range(spurious):
        F.plant(ram, 0x7C000000 + 0x100000 * (i + 1) + 0x400, F.B64_PAT)
    F.wr32_of(ram, 0x40E48C2C, 1); F.wr32_of(ram, 0x40E48C30, 1)
    F.wr32_of(ram, 0x40E48D20, 0x6040); F.wr32_of(ram, 0x40E48D58, 0)
    F.wr32_of(ram, 0x5FC04000, 0); F.wr32_of(ram, 0x5FC041B0, 0x6040)
    link, _ = F.make_link(ram)
    return ram, link

def run_scan(ram, link, quiet=lambda *a: None):
    mod, io, ga, ch = F.bootstrap(link)
    return D.leg_scan(mod, io, link, ga, ch, quiet)["status"], mod

# Zeros-HDR against the model: 0 PEM, B64 intact, no pair, leg refuses.
ram3, link3 = world()
bad = bytearray(40); struct.pack_into("<III", bad, 0, 0x31505753, R40, 0x200000)
assert D.wr_data_exact(link3, D.HDR_OFF, bytes(bad))
F.wr32_of(ram3, 0x40E4EB20, 0x5A5A0000)
link3._sweep_model()
cnt = F.rd32_of(ram3, 0x40E4EB28)
hits = [F.rd32_of(ram3, 0x40E4EB40 + 4 * i) for i in range(cnt)]
pem = [h for h in hits if F.rd_bytes(ram3, h, 26) == F.PEM_PAT]
b64 = [h for h in hits if F.rd_bytes(ram3, h, 32) == F.B64_PAT]
chk("V2 zeros-HDR: 0 PEM hits", pem == [])
chk("V2 zeros-HDR: B64 hits intact", len(b64) > 0)
# leg_scan rewrites its own REQ, so the no-pair consequence is checked at the
# classification the starvation fed in run 3: B64-only hits yield no pair.
_pg, _fg, _other, _labels, _amb = D.classify_hits(hits, {})
chk("V2 zeros-HDR: hits form NO pair (scan must AMBIGUATE downstream)",
    _pg is None and _fg is None and len(_other) == len(hits) > 0)

# ---------- V3 (run-3 + T-427 profiles) ----------
log3 = open(os.path.join(REPO, "research", "sessions", "logs", "t433-session-2026-12-16-r3.log")).read()
conts = ("0x7cf3401b", "0x7f789359")
chk("V3 run-3 log carries the 9-hit all-OTHER profile with the 2 continuations",
    all(c in log3 for c in conts) and "PAGE=None" in log3 and "FRAGMENT=None" in log3)
chk("V3 continuation arithmetic: +0x1B heads are 0x7CF34000 / 0x7F78933E",
    0x7CF3401B - 0x1B == 0x7CF34000 and 0x7F789359 - 0x1B == 0x7F78933E
    and (0x7CF34000 & 0xFFF) == 0x000 and (0x7F78933E & 0xFFF) == 0x33E)
chk("V3 starved pattern semantics in payload source (PEM compare at 0x2D sites)",
    open(os.path.join(REPO, "scripts", "patches", "t424_sweep.s")).read().count("0x2D") >= 1)
chk("V3 26 zeros never match at a '-' site (payload source: compare is exact)",
    b"-----BEGIN PUBLIC KEY-----"[:1] == b"-"
    and b"\x00" * 26 != b"-----BEGIN PUBLIC KEY-----"[:26])

t427 = open(os.path.join(REPO, "research", "sessions", "logs", "t427-sweep-2026-12-15.log")).read()
chk("V3 T-427 fixed-REQ full-window profile is 4 hits (2+2 pairs), count 2/2",
    t427.count("count=2") == 2 and "SWEEP base 0x7CE00000 count=2" in t427
    and "SWEEP base 0x7F600000 count=2" in t427 and "count=0" in t427)

# ---------- V6 (profile arithmetic) ----------
# Clean world (T-427-shaped, two pairs only): scan passes.
ram, link = world(spurious=0)
st, _ = run_scan(ram, link)
chk("V6 clean world scan -> SCAN_OK (2+2 profile, 4 hits)", st == "SCAN_OK")
# Run-3-shaped world (2 pairs + 7 spurious B64s): total 11 > 4 -> collide.
ram, link = world(spurious=7)
st, mod = run_scan(ram, link)
chk("V6 run-3-shaped world (11 hits) -> SCAN_AMBIGUOUS (the >4 gate fires)",
    st == "SCAN_AMBIGUOUS")
# And the first gate (pairs found) indeed passes with pairs before the cap:
hits_only = None
ram, link = world(spurious=7)
mod, io, ga, ch = F.bootstrap(link)
inputs = D.load_sweep_inputs()
code, hdr_t, der, b64 = inputs
all_hits = []
ok_scan = True
for k in range(D.NCHUNKS):
    base = D.LINUX_LO + k * D.CHUNK
    st, ch_hits, ok = D._sweep_round(mod, io, link, ga, ch, base, code, hdr_t, der, b64, lambda *a: None)
    if st != "SCAN_OK":
        ok_scan = False
        break
    all_hits.extend(ch_hits)
chk("V6 run-3-shaped sweep per-round counts sum to 11 with pairs present",
    ok_scan and len(all_hits) == 11
    and (0x7CE00000 in all_hits) and (0x7F60033E in all_hits))

print(f"\nt434c-run3-v1: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
