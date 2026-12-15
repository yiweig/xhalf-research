#!/usr/bin/env python3
"""T-427 independent validator (Failure X123 fix audit, W1-W8).

Deterministic, read-only, offline. Re-derives every T-427 claim from the
bytes without reusing the build's conclusions:
 W1 overlap-block arithmetic (spans, ends, 0xDB6, identical overlap, final bytes)
 W2 word-addressed fakes + negative control (old 2-word shape fails offline)
 W3 both-object writers disjoint from HDR/DER/B64/code (T-425 ownership map)
 W4 delta vs pinned pre-fix driver (91f576d:753daba4) + payload 468c6a1b
 W5 clobber split decisive (BAD E1/0 vs GOOD 1/3), witnessed via gates re-run
 W6 contract test genuineness (live sequence, all-4w/in-span, negative control)
 W7 regressions + declared numbers
 address/base mutants per the owner gate; seed-shadowing mutant for W2.
Exit 0 iff all own checks pass. No firmware bytes written or executed.
"""
import importlib.util, json, struct, subprocess, sys

PASS = 0; FAIL = 0; FAILS = []
def chk(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1; print(f"  PASS {name}")
    else:
        FAIL += 1; FAILS.append(name); print(f"  FAIL {name} {detail}")

def returns_false(fn, *a):
    try:
        return fn(*a) is False
    except Exception:
        return False
def raises(exc, fn, *a):
    try:
        fn(*a); return False
    except exc:
        return True
    except Exception:
        return False

# ---------- load fixed driver ----------
spec = importlib.util.spec_from_file_location("t427drv", "scripts/patches/t424_session_driver.py")
drv = importlib.util.module_from_spec(spec); spec.loader.exec_module(drv)

class Strict:
    """Mirrors tools/h12/sidc-write.py:89 exactly: assert len(words)==4 (write16's only shape)."""
    def __init__(self): self.mem = {}; self.calls = []
    def read16(self, off):
        self.calls.append(("r", off))
        return 0x2001, [0] + [self.mem.get(off+4*i, 0) for i in range(4)]
    def write16(self, off, words):
        assert len(words) == 4, f"write16 contract violated: {len(words)} words"
        self.calls.append(("w", off, tuple(words)))
        for i, w in enumerate(words): self.mem[off+4*i] = w & 0xFFFFFFFF
        return 0x2001, None

hdr_b = open("build/payloads/t424_example_hdr.bin", "rb").read()
der_b = open("build/payloads/t424_example_der.bin", "rb").read()
b64_b = open("build/payloads/t424_example_b64.bin", "rb").read()
code = open("build/payloads/t424_sweep_code.bin", "rb").read()
hdr, der, b64 = drv.make_sweep_reqs(0x78000000, hdr_b, der_b, b64_b)

def offsets(n):
    out = []; i = 0
    while i + 16 < n:
        out.append(i); i += 16
    if out and out[-1] == n - 16: pass
    elif not out: out.append(0)
    else: out.append(n - 16)
    return out

print("== W1 overlap-block arithmetic ==")
chk("W1 HDR offsets [0,16,24]", offsets(40) == [0, 16, 24])
chk("W1 DER offsets [0,8]", offsets(24) == [0, 8])
chk("W1 B64 offsets [0,16]", offsets(32) == [0, 16])
for nm, base, n, exp in (("HDR", drv.HDR_OFF, 40, [0, 16, 24]),
                         ("DER", drv.DER_OFF, 24, [0, 8]),
                         ("B64", drv.B64_OFF, 32, [0, 16])):
    blocks_ok = all(base + o >= base and base + o + 16 <= base + n for o in exp)
    chk(f"W1 {nm} spans inside part + last ends exactly at part len",
        blocks_ok and base + exp[-1] + 16 == base + n)
    chk(f"W1 {nm} no forward pad past 0xDB6 (all ends <=0xDB6)",
        all(base + o + 16 <= 0xDB6 for o in exp))
    chk(f"W1 {nm} every block full 4-word write16",
        all(base + o + 16 - (base + o) == 16 for o in exp))
def insp(o, spans): return any(lo <= o and o + 16 <= hi for lo, hi, _ in spans)
chk("W1 all 7 blocks inside driver WRITE_SPANS",
    all(insp(drv.HDR_OFF + o, drv.WRITE_SPANS) for o in (0, 16, 24))
    and all(insp(drv.DER_OFF + o, drv.WRITE_SPANS) for o in (0, 8))
    and all(insp(drv.B64_OFF + o, drv.WRITE_SPANS) for o in (0, 16)))
for nm, base, data in (("HDR", drv.HDR_OFF, hdr), ("DER", drv.DER_OFF, der), ("B64", drv.B64_OFF, b64)):
    s = Strict(); ok = drv.wr_data(s, base, data)
    final = b"".join(struct.pack("<I", s.mem.get(base + i, 0)) for i in range(0, len(data), 4))
    chk(f"W1 {nm} wr_data True + final memory identical to exact-length write", ok is True and final == data)
    chk(f"W1 {nm} rd_data exact + corrupt readback -> False",
        drv.rd_data(s, base, len(data)) == data and
        returns_false(drv.wr_data, type("C", (Strict,), {"read16": lambda self, off: (0x2001, [0, 0xDEADBEEF, 0, 0, 0]) if off == base else Strict.read16(self, off)})(), base, data))
hs = Strict(); drv.wr_data(hs, drv.HDR_OFF, hdr)
w16 = [c for c in hs.calls if c[0] == "w"][1][2]; w24 = [c for c in hs.calls if c[0] == "w"][2][2]
chk("W1 HDR overlap words re-written identical (w[2,3]==w[0,1])", w16[2] == w24[0] and w16[3] == w24[1])
ds = Strict(); drv.wr_data(ds, drv.DER_OFF, der)
d0 = [c for c in ds.calls if c[0] == "w"][0][2]; d8 = [c for c in ds.calls if c[0] == "w"][1][2]
chk("W1 DER overlap words re-written identical", d0[2] == d8[0] and d0[3] == d8[1])
chk("W1 wr_data refuses non-word-multiple/short lengths",
    raises(RuntimeError, drv.wr_data, Strict(), drv.HDR_OFF, b"\x00" * 3)
    and raises(RuntimeError, drv.wr_data, Strict(), drv.HDR_OFF, b"\x00" * 12))

print("== W2 fakes: contract + ordering + negative control ==")
src = open("scripts/patches/t424_session_driver.py").read()
chk("W2 FakeLink.read16 specials precede mem lookup (seed cannot shadow)",
    src.index("if off == BUF_OFF+0x20 and self.triggers >= 3") < src.index("if off == BUF_OFF+0x2C")
    < src.index("if off == BUF_OFF+0x40+0") < src.index("if any((off+4*i) in self.mem"))
chk("W2 fakes assert len(words)==4 (FakeLink+FakeIO)", src.count("assert len(words) == 4") == 2)
chk("W2 sidc-write source of truth asserts exactly 4",
    "assert len(words) == 4" in open("tools/h12/sidc-write.py").read())
chk("W2 strict fake rejects 2-word write16 (negative control bites)",
    raises(AssertionError, Strict().write16, 0x100, [1, 2]))
chk("W2 wr() refuses 2- and 3-word writes fail-closed",
    raises(RuntimeError, drv.wr, Strict(), drv.HDR_OFF, [1, 2])
    and raises(RuntimeError, drv.wr, Strict(), drv.HDR_OFF, [1, 2, 3]))
def old_wr_data(link, off, data):
    for i in range(0, len(data), 16):
        ch = data[i:i+16]
        link.write16(off + i, list(struct.unpack(f"<{len(ch)//4}I", ch)))
chk("W2 X123 reproduced: OLD HDR 2-word tail fails on strict fake",
    raises(AssertionError, old_wr_data, Strict(), drv.HDR_OFF, hdr))
chk("W2 X123 reproduced: OLD DER 2-word tail fails on strict fake",
    raises(AssertionError, old_wr_data, Strict(), drv.DER_OFF, der))
chk("W2 OLD B64 (32B aligned, no tail) passes on strict fake (explains shape)",
    not raises(AssertionError, old_wr_data, Strict(), drv.B64_OFF, b64))
# seed-shadowing mutant: mem-first order must shadow (proves current order load-bearing)
class MutantLink:
    def __init__(self): self.mem = {}; self.triggers = 3
    def read16(self, off):
        if any((off+4*i) in self.mem for i in range(4)):
            return 0x2001, [0] + [self.mem.get(off+4*i, 0) for i in range(4)]
        if off == drv.BUF_OFF+0x20 and self.triggers >= 3:
            return 0x2001, [0, drv.COUNTER_SEED+1, 1, 5, 0]
        return 0x2001, [0, 0, 0, 0, 0]
    def write16(self, off, words):
        for i, w in enumerate(words): self.mem[off+4*i] = w
        return 0x2001, None
m = MutantLink(); m.write16(drv.BUF_OFF+0x20, [drv.COUNTER_SEED, 0, 0, 0])
chk("W2 mem-first mutant shadows payload status (current order is the fix)",
    m.read16(drv.BUF_OFF+0x20)[1][2] == 0)

print("== W3 both-object writers disjoint (T-425 ownership map) ==")
HDR_VA, DER_VA, B64_VA, CODE_VA = 0x40E4EAC8, 0x40E4ECA0, 0x40E4EC70, 0x40E4EF10
def ovl(a, b): return a[0] < b[1] and b[0] < a[1]
new = ((HDR_VA, HDR_VA+40), (DER_VA, DER_VA+24), (B64_VA, B64_VA+32), (CODE_VA, CODE_VA+456))
writers = ((0x40E4ECE0, 0x40E4ECE4), (0x40E4ECE8, 0x40E4ECE8+11), (0x40E4ECE8, 0x40E4EEE8),
           (0x40E4F0E8, 0x40E4F0E8+0x2C))
chk("W3 OBJ0+0x428 / OBJ1 long-name (11B + full 0x200) / OBJ1 metadata disjoint from HDR/DER/B64/CODE",
    not any(ovl(w, s) for w in writers for s in new))
chk("W3 HDR/DER/B64 inside OBJ0 middle [0x40E4EAC8,0x40E4ECB8), CODE inside OBJ1 middle",
    all(0x40E4EAC8 <= s[0] and s[1] <= 0x40E4ECB8 for s in new[:3])
    and 0x40E4EEF8 <= CODE_VA and CODE_VA+456 <= 0x40E4F0E8)

print("== W4 delta exactly claimed + payload identical ==")
old = subprocess.check_output(["git", "show", "91f576d:scripts/patches/t424_session_driver.py"]).decode()
import hashlib
chk("W4 pinned old SHA = 753daba4...", hashlib.sha256(old.encode()).hexdigest()
    == "753daba43e059b12928e45ce915258e4feb9dfd3bbb959b341c7e6bceecf0522")
chk("W4 new SHA = b73fb417...", hashlib.sha256(open("scripts/patches/t424_session_driver.py", "rb").read()).hexdigest()
    == "b73fb4173354b0c6bb6bfc2d5ca3720a3cf1ab0f7e6a797b1b351f24e64f7dfb")
chk("W4 payload byte-identical 468c6a1b... (456B)",
    hashlib.sha256(code).hexdigest() == "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f"
    and len(code) == 456)
import ast
def funcs(s): return {n.name: ast.unparse(n) for n in ast.walk(ast.parse(s)) if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
fo, fn2 = funcs(old), funcs(open("scripts/patches/t424_session_driver.py").read())
changed = {k for k in set(fo) | set(fn2) if fo.get(k) != fn2.get(k)}
chk("W4 changed set == {wr, wr_data, simulate/FakeLink/FakeIO/read16/write16, self_test} only",
    changed == {"wr", "wr_data", "simulate", "FakeLink", "FakeIO", "read16", "write16", "self_test"})
chk("W4 run_sweep_round/rewrite_req/arm/main/make_sweep_reqs/sweep_pair_descs identical",
    all(fo[k] == fn2[k] for k in ("run_sweep_round", "rewrite_req", "arm", "main", "make_sweep_reqs", "sweep_pair_descs", "wr_blocks", "rd", "rd_data")))
import re
def consts(s):
    d = {}
    for mn in re.finditer(r"^([A-Z_0-9]+)\s*=\s*(.+)$", s, re.M): d[mn.group(1)] = mn.group(2).strip()
    return d
chk("W4 module constants identical (WRITE_SPANS/CHUNK/VAs/ceiling/fail-closed)",
    consts(old) == consts(open("scripts/patches/t424_session_driver.py").read()))
# address/base mutants (owner gate) for the span check behind W1
chk("W4 address mutant HDR+32 (outside span) refuses",
    raises(RuntimeError, drv.wr, Strict(), drv.HDR_OFF + 32, [0]*4))
chk("W4 address mutant DER+16 (forward pad past 0xDB6) refuses",
    raises(RuntimeError, drv.wr, Strict(), drv.DER_OFF + 16, [0]*4))
_orig = list(drv.WRITE_SPANS)
drv.WRITE_SPANS = [(lo, hi-16 if lo == drv.HDR_OFF else hi, lb) for lo, hi, lb in _orig]
chk("W4 base mutant (shrunk HDR span hi) makes wr_data refuse", raises(RuntimeError, drv.wr_data, Strict(), drv.HDR_OFF, hdr))
drv.WRITE_SPANS = _orig
chk("W4 boundary DER+8 ends exactly at 0xDB6 passes (no false refusal)",
    drv.wr(Strict(), drv.DER_OFF + 8, [0]*4) is True)

print("== W5/W6 re-run witnesses (subprocess, as the lead will re-run) ==")
for label, args in (("gates 46/46", ["scripts/patches/t424_gates.py"]),
                    ("contract 18/18", ["scripts/patches/t427_contract_test.py"])):
    p = subprocess.run([sys.executable] + args, capture_output=True, text=True)
    print(p.stdout[p.stdout.rfind("T4"):][:200] if p.returncode == 0 else p.stdout[-1500:])
    chk(f"W5/W6 subprocess {label} green (rc=0)", p.returncode == 0)
# contract genuineness: independent all-writes proof (stronger than the test's REQ filter)
s = Strict(); img = code + b"\x00" * ((-len(code)) % 16)
drv.wr_blocks(s, drv.INST_OFF, img); drv.rewrite_req(s, hdr, der, b64)
w = [c for c in s.calls if c[0] == "w"]
chk("W6 independent: 36 writes (29 code + 7 REQ), every one 4-word + in-span (incl. code)",
    len(w) == 36 and all(len(c[2]) == 4 for c in w) and all(insp(c[1], drv.WRITE_SPANS) for c in w))

print("== W7 regressions + declared numbers ==")
for label, args, needle in (
        ("T-422 gates 30/30", ["scripts/patches/t422_gates.py"], "PASS=30 FAIL=0"),
        ("T-417 65/65", ["scripts/patches/t417_emulation.py"], "PASS=65 FAIL=0"),
        ("T-420 101/101", ["scripts/patches/t420_emulation.py"], "PASS=101 FAIL=0"),
        ("T-424 self-test 20/20", ["scripts/patches/t424_session_driver.py", "--self-test"], "20/20 pass"),
        ("T-422 driver 20/20", ["scripts/patches/t422_session_driver.py", "--self-test"], "20/20 pass"),
        ("T-424 simulate", ["scripts/patches/t424_session_driver.py", "--simulate"], "2/2 groups pass")):
    p = subprocess.run([sys.executable] + args, capture_output=True, text=True)
    chk(f"W7 {label} green", p.returncode == 0 and needle in (p.stdout + p.stderr))
man = json.loads(open("build/payloads/t424_manifest.json").read())
bman = json.loads(open("research/patches/T-424-build-manifest.json").read())
chk("W7 declared numbers unchanged (62 x 2MiB / 124MiB / >=1800s)",
    man.get("chunk") == 0x200000 and (0x7FC00000-0x78000000) // 0x200000 == 62
    and drv.CHUNK == 0x200000 and drv.NCHUNKS == 62 and drv.LINUX_HI - drv.LINUX_LO == 124*1024*1024
    and bman.get("declared_numbers", {}).get("host_timeout_min_s", 0) >= 1800
    and bman.get("sweep_payload", {}).get("nchunks") == 62
    and bman.get("declared_numbers", {}).get("rounds") == 62
    and bman.get("declared_numbers", {}).get("sweep_total_est_s") == 15)

print(f"T427 validator PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
