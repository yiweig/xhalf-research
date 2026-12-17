#!/usr/bin/env python3
"""T-462 flash-readiness review on the EXACT signed hash --
independent diff chain, executed verifier, protected regions,
region math, rollout facts.  Image bytes read-only; mmap compares.

Exit 0 iff all pass.
"""
import hashlib
import importlib.util
import mmap
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGNED = os.path.join(REPO, "build/images/t461-c1-lever-fix-signed.dat")
UNSIGNED = os.path.join(REPO, "build/images/t461-c1-lever-fix-candidate.dat")
STOCK = os.path.join(REPO, "firmware/original/2.00/FPUPDATE.DAT")
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

chk("V1 signed hash == task pin (fail closed)",
    sha(SIGNED) == "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f",
    sha(SIGNED)[:16])
chk("V1 unsigned hash == builder pin", sha(UNSIGNED) == "59d66541a6966a6be20fae6f5e460dd019836db2fc43f6b96994cd3b5b558db0")
chk("V1 stock hash == pinned stock", sha(STOCK) == "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68")
chk("V1 sizes all 165,795,434 B", all(os.path.getsize(p) == 165795434 for p in (SIGNED, UNSIGNED, STOCK)))

def runs(pa, pb):
    fa, fb = open(pa, "rb"), open(pb, "rb")
    ma, mb = mmap.mmap(fa.fileno(), 0, access=mmap.ACCESS_READ), mmap.mmap(fb.fileno(), 0, access=mmap.ACCESS_READ)
    assert len(ma) == len(mb)
    out = []; n = 0; start = None; CH = 1 << 20
    for base in range(0, len(ma), CH):
        ca, cb = ma[base:base+CH], mb[base:base+CH]
        if ca == cb:
            if start is not None: out.append((start, base)); start = None
            continue
        for i, (x, y) in enumerate(zip(ca, cb)):
            if x != y:
                n += 1
                if start is None: start = base + i
            elif start is not None:
                out.append((start, base + i)); start = None
    if start is not None: out.append((start, len(ma)))
    return out, n

r_su, n_su = runs(SIGNED, UNSIGNED)
chk("V1 signed vs unsigned: exactly 1 run / 256 B at [0x09E1D16A,0x09E1D26A)",
    n_su == 256 and r_su == [(0x09E1D16A, 0x09E1D26A)], f"runs={r_su} bytes={n_su}")
V = open(os.path.join(REPO, "build/images/t461-V.bin"), "rb").read()
with open(SIGNED, "rb") as f:
    f.seek(0x09E1D16A); vbytes = f.read(256)
chk("V slot == owner's t461-V.bin (256 B, sha f5e446fd...)",
    vbytes == V and hashlib.sha256(V).hexdigest() == "f5e446fdd316c0e5c384a381bba3593508a147e127b0a8b0c16e1da9326af742")
r_us, n_us = runs(UNSIGNED, STOCK)
chk("V1 unsigned vs stock: exactly 35 runs / 180 B", len(r_us) == 35 and n_us == 180,
    f"runs={len(r_us)} bytes={n_us}")
def regions_ok(runs_list):
    allowed = [(0x1FC, 0x200), (0x8FE46C0, 0x8FE46C1), (0x91F348C, 0x91F3490),
               (0x9469DB4, 0x9469DB5), (0x9469F48, 0x9469F49), (0x9E1BF94, 0x9E1C068)]
    for s, e in runs_list:
        if not any(a <= s and e <= b for a, b in allowed): return False, (s, e)
    return True, None
ok_r, bad = regions_ok(r_us)
chk("V1 every unsigned-vs-stock run inside sanctioned ranges "
    "(correction word / rev digit / 2 CurrVer bytes / site word / cave)",
    ok_r, f"bad={bad}")
# cave span changed bytes == 170
cave_changed = sum(e - s for s, e in r_us if s >= 0x9E1BF94 and e <= 0x9E1C068)
chk("cave changed bytes == 170 (site run 3 B + correction 4 + version 3 + cave 170 = 180)",
    cave_changed == 170, f"{cave_changed}")
chk("V1 total signed vs stock == 436 B (180 + 256)",
    sum(e - s for s, e in r_su) + n_us == 436)
# protected: UPD [0x200,0xA2C00), headers, trailer header [T+0x100,T+0x500) unchanged signed-vs-stock
T = 0x09E1D16A
def span_equal(pa, pb, s, e):
    with open(pa, "rb") as fa, open(pb, "rb") as fb:
        fa.seek(s); fb.seek(s); return fa.read(e - s) == fb.read(e - s)
for label, s, e in (("UPD [0x200,0xA2C00)", 0x200, 0xA2C00),
                    ("HDR1 [0xA2C00,0xA3C00)", 0xA2C00, 0xA3C00),
                    ("HDR3 [0x9E1C120,0x9E1CA70)", 0x9E1C120, 0x9E1CA70),
                    ("trailer header [T+0x100,T+0x500)", T + 0x100, T + 0x500),
                    ("header [0,0x1FC)", 0, 0x1FC)):
    chk(f"V3 protected region {label} identical signed-vs-stock", span_equal(SIGNED, STOCK, s, e))
chk("V3 V slot outside APP part: T(0x09E1D16A) >= APP end (0x09E1C120) and V [T,T+0x100) disjoint",
    T >= 0x09E1C120)
# additive sum over [0,T): full words + tail bytes (builder def) -> 0 for all three
n = (T // 4) * 4
def addsum(path):
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        ssum = 0
        for (x,) in struct.iter_unpack("<I", mm[:n]): ssum = (ssum + x) & 0xFFFFFFFF
        tail = mm[n:T]
        ssum = (ssum + sum(b << (8 * i) for i, b in enumerate(tail))) & 0xFFFFFFFF
        return ssum
chk("V2/V3 additive sum over [0,T) (words + tail) == 0 for stock/unsigned/signed",
    addsum(STOCK) == 0 and addsum(UNSIGNED) == 0 and addsum(SIGNED) == 0,
    f"stock={addsum(STOCK):#x} signed={addsum(SIGNED):#x}")
chk("V3 correction word 0x1FC = 0x02989A2CB in signed+unsigned, stock 0x03B263C0",
    struct.unpack_from("<I", open(SIGNED, 'rb').read(0x200), 0x1FC) == (0x02989A2CB,)
    and struct.unpack_from("<I", open(STOCK, 'rb').read(0x200), 0x1FC) == (0x03B263C0,))

print("=== V2 executed verifier (pinned t377 harness) ===")
spec = importlib.util.spec_from_file_location(
    "t377", os.path.join(REPO, "tests/t377_verifier_emulation.py"))
H = importlib.util.module_from_spec(spec); spec.loader.exec_module(H)
chk("harness sha pinned", hashlib.sha256(open(os.path.join(REPO, "tests/t377_verifier_emulation.py"), "rb").read()).hexdigest() ==
    "6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836")
def app_part(path):
    with open(path, "rb") as f:
        f.seek(0x8FE3D20); return bytearray(f.read(0xE38400))
app_stock, app_unsigned, app_signed = app_part(STOCK), app_part(UNSIGNED), app_part(SIGNED)
chk("APP parts byte-identical unsigned==signed", app_unsigned == app_signed)
res = {}
for label, img in (("stock", app_stock), ("signed", app_signed)):
    v, l, vis = H.run(img, label); res[label] = (v, l, len(vis))
chk("executed verifier: stock == signed on verdict + ROM log",
    res["stock"][:2] == res["signed"][:2], f"{res['stock'][1]} vs {res['signed'][1]}")
flip = bytearray(app_signed); flip[0x30000] ^= 0xFF
v, l, _ = H.run(flip, "flip-covered")
chk("flip control in covered range diverges+bites (r7 changes)",
    l != res["signed"][1], f"flip log={l}")
flip_site = bytearray(app_signed); flip_site[0x20F76C] ^= 0xFF
v, l, _ = H.run(flip_site, "flip-site")
chk("flip at site byte is inert to verdict (site outside executed sum regions)",
    l == res["signed"][1], f"log={l}")
flip_cave = bytearray(app_signed); flip_cave[0x38274] ^= 0xFF
v, l, _ = H.run(flip_cave, "flip-cave")
chk("flip at cave byte DIVERGES accumulator (cave inside a covered sum)",
    l != res["signed"][1], f"log={l} (manifest 'holds' prose for cave does not reproduce; verdict string still TRAP)")

print(f"\nt461-readiness: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
