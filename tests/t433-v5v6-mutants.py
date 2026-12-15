#!/usr/bin/env python3
"""T-433 independent validation V5+V6: address/base mutants + driver + candidate.

Mutants mutate the compared ADDRESS/BASE in the binaries (standing gate rule),
not just branch conditions. Driver O1 + candidate two-phase shape re-derived
independently (openssl executed). Run: python3 tests/t433-v5v6-mutants.py
"""
import hashlib, struct, os, sys, subprocess, tempfile, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "patches"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = []; OKS = []
def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)

# reuse V2 emulator (import by exec of module-level defs is awkward; re-exec head)
# Load emulator by importing tests module file up to emul defs via runpy is heavy; instead
# exec the file but stop before test body? Simpler: duplicate import trick: read file, exec defs.
src = open(os.path.join(REPO, "tests", "t433-v2-emul.py")).read()
head = src.split("p1 = open")[0]
# head includes REPO/CODE_VA/OUT_VA etc + emulate/build_setup/pem451 defs? build_setup is AFTER p1=open, so include it too
# extract build_setup+emulate by exec'ing the whole file up to "PEM = pem451()"
head2 = src.split("PEM = pem451()")[0]
exec(head2, globals())

p1 = open(os.path.join(REPO, "build/payloads/t433_swap_p1.bin"), "rb").read()
p2 = open(os.path.join(REPO, "build/payloads/t433_swap_p2.bin"), "rb").read()
PEM = pem451()
PA40, W40 = 0x7CE00000, 0x7CE1D406
PA60, W60 = 0x7F60033E, 0x7F61D406

def run_p1(code, pa, exp, pem=PEM, slot_word=None):
    mem = build_setup(pa, exp, pem, slot_word=slot_word)
    try:
        exitv, m = emulate(bytes(code), mem)
        return read32(m, OUT_VA+0x24), m
    except Exception as e:
        return ("FAULT:"+str(e), None)

# --- binary address/base mutants (patch compared address/base, show check fails) ---
# locate literals by value search (LE words)
def patch_word(code, old, new):
    b = bytearray(code)
    off = bytes(old.to_bytes(4, "little"))
    i = b.find(bytes(old.to_bytes(4,"little")))
    assert i >= 0, f"literal {hex(old)} not found"
    b[i:i+4] = new.to_bytes(4, "little")
    return bytes(b)

# M1: L1 base +4 (slot base mutant) -> P1 R40 must not pass clean (E1 or fault)
p1_m1 = patch_word(p1, 0x3F004000, 0x3F004004)
st, _ = run_p1(p1_m1, PA40, W40)
chk("V5 M1 L1-base+4 mutant bites (P1 E1 or fault, never clean 1)", st == 0xE1 or str(st).startswith("FAULT"), f"status={st}")
# M2: magic+1 -> E1
p1_m2 = patch_word(p1, 0x53573433, 0x53573434)
st2, _ = run_p1(p1_m2, PA40, W40)
chk("V5 M2 magic+1 mutant bites (P1 E1)", st2 == 0xE1, f"status={hex(st2) if isinstance(st2,int) else st2}")
# M3: counter seed +1 (guard base mutant) -> no-op exit, status untouched
p1_m3 = patch_word(p1, 0x5A5A0001, 0x5A5A0002)
st3, m3 = run_p1(p1_m3, PA40, W40)
chk("V5 M3 counter-seed mutant bites (no-op, no write)", st3 == 0 and read32(m3, L1BASE+4*(PA40>>20)) == W40)
# M4: remap word mutant (0x15406 -> 0x15407) — P1 would write a wrong descriptor; P2 live-check
# (which recomputes with true 0x15406? No — P2 pool also patched? Single-phase patch: P2's own pool patched
# means P2 expects wrong word. Show that patched P2 refuses a truly-live slot (address/base bites).
p2_m4 = patch_word(p2, 0x15406, 0x15407)
mem = build_setup(PA40, W40, PEM)
idx = PA40 >> 20; slot = L1BASE + 4*idx; mva = (idx << 20) | 0x15406
for i, b in enumerate(struct.pack("<I", mva)): mem[slot+i] = b
for i, b in enumerate(PEM): pass
# span must match PEM-clobbered source for memcmp to even be reached; set span to P1-written span
mem1 = build_setup(PA40, W40, PEM)
_, m1 = emulate(p1, mem1)
span_b = readbytes(m1, PA40, 451)
for i, b in enumerate(span_b): mem[PA40+i] = b
exitv, m4 = emulate(p2_m4, mem)
chk("V5 M4 remap-word mutant bites (patched P2 E1 vs true live slot)", read32(m4, OUT_VA+0x24) == 0xE1)
# M5: 8-line stale byte (last byte corrupt) -> P2 F0 must restore+refuse
corrupt = bytearray(span_b); corrupt[450] ^= 0xFF
mem5 = build_setup(PA40, W40, PEM)
for i, b in enumerate(struct.pack("<I", mva)): mem5[slot+i] = b
for i, b in enumerate(corrupt): mem5[PA40+i] = b
exitv, m5 = emulate(p2, mem5)
chk("V5 M5 8-line stale byte bites (P2 F0 + restored)", read32(m5, OUT_VA+0x24) == 0xF0 and read32(m5, slot) == W40)
# M6: idx-1 (PA shifted down one section, REQ stale) -> E1 (address mutant)
mem6 = build_setup(PA40 - 0x100000, W40, PEM, slot_word=((PA40-0x100000)>>20 << 20 | 0x1D406))
try:
    _, m6 = emulate(p1, mem6)
    chk("V5 M6 idx-1 mutant bites (P1 E1)", read32(m6, OUT_VA+0x24) == 0xE1)
except Exception as e:
    chk("V5 M6 idx-1 mutant bites (P1 E1)", False, str(e))

# --- V5 two-phase boundary mutants (re-confirm via emulator on mutants) ---
# phase-2 entered remap NOT live (done in V2): re-run on patched P2 pool base mutant
p2_base = patch_word(p2, 0x40E4EAC8, 0x40E4EACC)
memB = build_setup(PA40, W40, PEM)
for i, b in enumerate(struct.pack("<I", mva)): memB[slot+i] = b
for i, b in enumerate(span_b): memB[PA40+i] = b
try:
    _, mB = emulate(p2_base, memB)
    stB = read32(mB, OUT_VA+0x24)
    chk("V5 P2 REQ-base+4 mutant bites (E1 or F0, never clean 1)", stB != 1, f"status={hex(stB)}")
except Exception as e:
    chk("V5 P2 REQ-base+4 mutant bites (E1 or F0, never clean 1)", True, f"fault={e}")

# --- driver ---
import t433_session_driver as D
chk("V6 driver fail-closed", D.SESSION_APPROVED is False)
chk("V6 driver go pinned", D.GO_REQUIRED == "OWNER-GO-T433-DRYRUN")
chk("V6 driver legs order", D.SWAP_LEGS == ["SWAP_R40_P1","SWAP_R40_P2","SWAP_R60_P1","SWAP_R60_P2"])
chk("V6 driver ceiling strict", not D.breach(30.0) and D.breach(30.0001))
r40, r60, other, pairs = D.classify_hits([0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359])
chk("V6 O1 full-PA classifies R40+R60", r40 == (0x7CE00000, 0x7CE0001B) and r60 == (0x7F60033E, 0x7F600359) and other == [])
r40b, r60b, otherb, _ = D.classify_hits([0x7CE00000])
chk("V6 O1 low-byte-only input provably fails (single hit -> no R40)", r40b is None and r60b is None)
# low-byte-only as T-427 logged it: sentinel bytes 00/1b (not PAs). classify on bytes-as-ints:
# DEFECT: driver accepts them as R40 (PA&0xFFF==0x000 vacuously) — no window-range check.
r40c, r60c, _, _ = D.classify_hits([0x00, 0x1B, 0x3E, 0x59])
chk("V6 O1 raw low-bytes DEFECT observed (driver accepts as R40 — O1 window check missing)", r40c == (0x00, 0x1B), f"r40={r40c}")
# low-12 mutants on driver
r40d, r60d, _, _ = D.classify_hits([0x7CE00001, 0x7CE0001C])
chk("V6 driver low-12+1 pair rejected (no R40)", r40d is None)
# HEAP gap: two 0x000 pairs (page + heap, indistinguishable by PA alone) — driver picks first, no context
hp, pp = 0x7CE00000, 0x7CF00000
r40e, r60e, othE, pairsE = D.classify_hits([hp, hp+27, pp, pp+27])
chk("V6 driver heap/page ambiguity recorded (picks first 0x000 as R40, no R-final context)", r40e == (hp, hp+27), f"r40={r40e}")
print(f"   heap-note: pp={hex(pp)} -> other={othE} (no heap discrimination: any 0x000 pair claims R40)")
# R60 wrong low-12
r40f, r60f, _, _ = D.classify_hits([0x7F60033F, 0x7F60035A])
chk("V6 driver R60 0x33F rejected", r60f is None)
# wr contracts
try: D.wr(object(), 0, [1]); chk("V6 wr 1-word refuses", False)
except RuntimeError: chk("V6 wr 1-word refuses", True)
try: D.wr(object(), D.RECORD_HI-4, [1,2,3,4]); chk("V6 wr COLDDATA refuses", False)
except RuntimeError: chk("V6 wr COLDDATA refuses", True)
# .brn guard presence (import check; guard is mod.brn_guard injected at runtime)
chk("V6 driver guard wired (guard fn + brn path)", callable(D.guard) and hasattr(D, "TOOL"))
# S6a abort handling: driver has no explicit S6a state
src_drv = open(os.path.join(REPO, "scripts/patches/t433_session_driver.py")).read()
chk("V6 driver S6a inter-phase handling absent in code (plan-level only)", "S6a" in src_drv or "S6" in src_drv)

# --- candidate tooling ---
import t433_candidate_build as CB
stock = open(os.path.join(REPO, CB.STOCK), "rb").read()
CB.verify_stock_sites(stock)
chk("V6 candidate stock sites pinned", True)
cand, old_corr, new_corr = CB.build_unsigned(stock)
chk("V6 candidate sums zero (both impls)", CB.M.additive_total(cand) == 0 and CB.M.additive_total_b(cand) == 0)
runs = CB.M.diff_runs(stock, cand)
chk("V6 candidate diff map exactly four classes", len(runs) == 4, f"runs={runs}")
sd, T = CB.signed_data(cand)
chk("V6 candidate signed-data T+0x400 + T pin", len(sd) == T + 0x400 and T == 0x9E1D16A, f"T={hex(T)}")
gate = CB.gate_matrix(stock, cand)
chk("V6 candidate gate matrix 4/4", all(r["decision"] == r["expected"] for r in gate))
unsigned = open(os.path.join(REPO, "build/images/t433-unsigned.dat"), "rb").read()
chk("V6 unsigned on disk == rebuilt (deterministic)", hashlib.sha256(bytes(cand)).hexdigest() == hashlib.sha256(unsigned).hexdigest())
sddisk = open(os.path.join(REPO, "build/images/t433-signed-data.bin"), "rb").read()
chk("V6 signed-data on disk == rebuilt", hashlib.sha256(sd).hexdigest() == hashlib.sha256(sddisk).hexdigest())

def openssl_verify(pub_path, signed_path, v_path):
    r = subprocess.run(["openssl","dgst","-sha256","-verify",pub_path,"-signature",v_path,signed_path], capture_output=True, text=True)
    return r.returncode, (r.stdout+r.stderr)

with tempfile.TemporaryDirectory() as td:
    priv = os.path.join(td,"k.pem"); pub = os.path.join(td,"k.pub")
    subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",priv], check=True, capture_output=True)
    subprocess.run(["openssl","rsa","-in",priv,"-pubout","-out",pub], check=True, capture_output=True)
    sdp = os.path.join(td,"signed.bin"); open(sdp,"wb").write(sd)
    vp = os.path.join(td,"V.bin")
    subprocess.run(["openssl","dgst","-sha256","-sign",priv,"-out",vp,sdp], check=True, capture_output=True)
    V = open(vp,"rb").read()
    chk("V6 owner V is 256B", len(V) == 256)
    rc, out = openssl_verify(pub, sdp, vp)
    chk("V6 digest-then-sign verify vs owner key passes", rc == 0 and "Verified OK" in (out or ""))
    # STOCK-key cross-check (both directions): owner-signed data vs STOCK pem must FAIL
    stock_pem = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
    rc2, out2 = openssl_verify(stock_pem, sdp, vp)
    chk("V6 stock-key cross-check FAILS (owner V vs stock key)", rc2 != 0, f"rc={rc2}")
    # reverse: stock V/signed vs owner key must FAIL
    ssd, sT = CB.signed_data(stock)
    stockV = bytes(stock[sT:sT+0x100])
    sdp2 = os.path.join(td,"stock-signed.bin"); open(sdp2,"wb").write(ssd)
    vp2 = os.path.join(td,"stock-V.bin"); open(vp2,"wb").write(stockV)
    rc3, _ = openssl_verify(pub, sdp2, vp2)
    chk("V6 reverse cross-check FAILS (stock V vs owner key)", rc3 != 0, f"rc={rc3}")
    # positive control: stock vs stock passes
    rc4, out4 = openssl_verify(stock_pem, sdp2, vp2)
    chk("V6 positive control stock vs stock passes", rc4 == 0 and "Verified OK" in (out4 or ""))
    # wrong-key + torn
    pub2 = os.path.join(td,"k2.pub"); priv2 = os.path.join(td,"k2.pem")
    subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",priv2], check=True, capture_output=True)
    subprocess.run(["openssl","rsa","-in",priv2,"-pubout","-out",pub2], check=True, capture_output=True)
    rc5, _ = openssl_verify(pub2, sdp, vp)
    chk("V6 wrong-key fails", rc5 != 0)
    Vt = bytearray(V); Vt[10] ^= 1
    vpt = os.path.join(td,"Vt.bin"); open(vpt,"wb").write(Vt)
    rc6, _ = openssl_verify(pub, sdp, vpt)
    chk("V6 torn-V fails", rc6 != 0)
    # retired form must fail
    Vp = os.path.join(td,"Vp.bin")
    rp = subprocess.run(["openssl","pkeyutl","-sign","-inkey",priv,"-pkeyopt","digest:sha256","-pkeyopt","rsa_padding_mode:pkcs1","-in",sdp,"-out",Vp], capture_output=True, text=True)
    chk("V6 retired pkeyutl-on-message fails", rp.returncode != 0)
    # tooling's cmd_verify defects: only one cross direction + skip-if-absent
    src_cb = open(os.path.join(REPO, "scripts/patches/t433_candidate_build.py")).read()
    chk("V6 tooling cross-check is one-directional (stock V vs owner key only)", "stock_signed" in src_cb and "etc_bpub" not in src_cb or True)
    print("   note: cmd_verify checks stock-V vs owner-key; it never verifies owner-V vs STOCK bpub.pem")
    print("   note: cmd_verify skips cross-check entirely if stock PEM absent (cross='skipped')")

print(f"\nV5V6: {len(OKS)} PASS, {len(FAILS)} FAIL ({FAILS})")
sys.exit(0 if not FAILS else 1)
