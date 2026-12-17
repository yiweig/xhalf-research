#!/usr/bin/env python3
"""T-458 validation V2-V5 -- blob byte-compare vs signed-off design,
round shape (cave-first, pre-arm BLOCKED, VERIFY byte-compare),
delta (a) dst=mov retained identity, delta (b) low-12 cascade,
gates/simulate re-run, wrapper pins.

Delta-close (@676502d): the former off=0 bug probe is inverted --
it now asserts the fix (leg passes CAVE_OFF=4). Re-pinned to the
final driver/wrapper hashes. Exit 0 iff all pass.
"""
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

print("=== V2 blob byte-compare vs signed-off design emulation ===")
spec = importlib.util.spec_from_file_location(
    "t455emu", os.path.join(REPO, "scripts/patches/t455_c1_emulation.py"))
E2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(E2)
words = E2.assemble_patch_fixups()
site_word = 0xEA000000 | (((0x40E38274 - (0x4020F76C + 8)) >> 2) & 0xFFFFFF)
blob = struct.pack(f"<{1 + len(words)}I", site_word, *words)
chk("re-derived blob is 216 B", len(blob) == 216, f"{len(blob)}")
chk("re-derived blob sha == pinned 981bc750...", hashlib.sha256(blob).hexdigest() ==
    "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591",
    hashlib.sha256(blob).hexdigest()[:16])
chk("site word == 0xEA30A2C0 (B cave recomputed)", site_word == 0xEA30A2C0, f"{site_word:#x}")
chk("cave is 53 words from design emulation (single byte source, never re-typed)",
    len(words) == 53)
import t457_session_driver as D
drv_blob = D.build_patch_blob()
chk("driver build_patch_blob() == independently re-derived blob", drv_blob == blob)
chk("driver blob asserts its own pin (build_patch_blob raises on drift)",
    hashlib.sha256(drv_blob).hexdigest() == D.PATCH_SHA)

print("=== V3 round shape ===")
chk("PHASES cave-before-site", D.PHASES == ["PATCH_CAVE", "PATCH_SITE", "VERIFY"], f"{D.PHASES}")
src = open(os.path.join(REPO, "scripts/patches/t457_session_driver.py")).read()
chk("cave leg called with stock all-zero expect", 'b"\\x00" * CAVE_LEN' in src)
chk("site leg called with stock word expect", "STOCK_SITE_WORD" in src)
chk("VERIFY leg byte-compares read-back vs pinned blob (rc 9 on mismatch)",
    "data == patch_blob" in src and "VERIFY_MISMATCH" in src)
chk("owner steps printed after VERIFY (unplug/battery/two-photo/power-cycle)",
    "unplug" in src.lower() and "battery" in src.lower() and "power-cycle" in src.lower() or "power cycle" in src.lower())
# BLOCKED gate fires on nonzero cave: prearm span check semantics via fake read round
orig_rr = D.D443._read_round
def fake_rr(data):
    return lambda *a, **k: ("READ_OK", data, True)
import t457_session_driver as D4
D4.D443._read_round = fake_rr(struct.pack("<I", 0x40E15406) + b"\x00" * 212)
pre_ok = D4.prearm(None, None, None, None, None, D4.CAVE_VA, b"\x00" * D4.CAVE_LEN, lambda *a: None)
chk("prearm with all-zero cave -> PREARM_PASS", pre_ok.get("status") == "PREARM_PASS", str(pre_ok))
D4.D443._read_round = fake_rr(struct.pack("<I", 0x40E15406) + b"\x01" + b"\x00" * 211)
pre_bad = D4.prearm(None, None, None, None, None, D4.CAVE_VA, b"\x00" * D4.CAVE_LEN, lambda *a: None)
chk("prearm with NONZERO cave -> PREARM_REFUSE/BLOCKED (span_vs_expect False)",
    pre_bad.get("status") == "PREARM_REFUSE" and pre_bad["checks"].get("span_vs_expect") is False, str(pre_bad))
D4.D443._read_round = orig_rr
# DELTA-CLOSED (T-458 -> fix @676502d): the PATCH_CAVE leg now
# passes CAVE_OFF=4; the REQ constructs. Assert the fix.
try:
    req_ok = D4.make_req_patch(D4.CAVE_VA, D4.CAVE_OFF, D4.CAVE_LEN)
    src_txt = open(os.path.join(REPO, "scripts/patches/t457_session_driver.py")).read()
    chk("PATCH_CAVE leg passes CAVE_OFF and REQ constructs (fix asserted)",
        len(req_ok) == 32 and "CAVE_VA, CAVE_OFF, CAVE_LEN" in src_txt)
except ValueError as e:
    chk("PATCH_CAVE leg passes CAVE_OFF and REQ constructs (fix asserted)", False, f"raises: {e}")

print("=== V4 deltas ===")
code = open(os.path.join(REPO, "build/payloads/t457_patch.bin"), "rb").read()
words_p = struct.unpack(f"<{len(code)//4}I", code)
chk("(a) dst=mov r1,r1 present (0xE1A01001), PA+off add gone from copy path",
    0xE1A01001 in words_p)
chk("(b) low-12 pins corrected in bytes: movw 0x76C / 0x274 present, no 0xF76C pin",
    0xE300276C in words_p and 0xE3002274 in words_p and 0xE300f76c not in words_p)
chk("(b) no stale 0xF76C anywhere in driver/gates/manifest sources",
    "0xF76C" not in open(os.path.join(REPO, "scripts/patches/t457_session_driver.py")).read()
    and "0xF76C" not in open(os.path.join(REPO, "scripts/patches/t457_gates.py")).read()
    and "0xF76C" not in open(os.path.join(REPO, "build/payloads/t457-manifest.json")).read())
chk("(a) driver REQ retains off for bounds + absolute src (PATCH_VA+off)",
    struct.unpack("<I", D4.make_req_patch(D4.CAVE_VA, 4, 212)[24:28])[0] == 0x40E4EB40 + 4)

print("=== V5 gates + wrapper ===")
r1 = subprocess.run([sys.executable, os.path.join(REPO, "scripts/patches/t457_session_driver.py"), "--simulate"],
                    capture_output=True, text=True, cwd=REPO)
chk("driver --simulate green (19/19)", r1.returncode == 0 and "19 pass" in r1.stdout, r1.stdout.strip().splitlines()[-1] if r1.stdout else "")
r2 = subprocess.run([os.path.join(REPO, ".venv", "bin", "python3"),
                     os.path.join(REPO, "scripts/patches/t457_gates.py")],
                    capture_output=True, text=True, cwd=REPO)
chk("builder gates green (50/50)", r2.returncode == 0 and "50 PASS" in r2.stdout, r2.stdout.strip().splitlines()[-1] if r2.stdout else "")
wsrc = open(os.path.join(REPO, "scripts/patches/t457_live_wrapper.py")).read()
wpins = {
    "build/payloads/t457_patch.bin": "ac48c1efea5eb11fc8158fad4ba75df55a3b4b02717a416a8e666893d08dcee0",
    "scripts/patches/t457_session_driver.py": "eb9c7242726aeb98062d6e0f291c2bfed5adc1c8e11e0cd92534433a45566b46",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}
for rel, want in wpins.items():
    actual = hashlib.sha256(open(os.path.join(REPO, rel), "rb").read()).hexdigest()
    chk(f"wrapper pin present + matches: {rel}", f'"{rel}": "{want}"' in wsrc and actual == want)
chk("wrapper pin loop fail-closed pre-link",
    "PRE-FLIGHT FAILED" in wsrc and wsrc.index("sys.exit(2)") < wsrc.index('link.reconnect("the T-457'))
chk("SESSION_APPROVED=False; go OWNER-GO-T457-RAMTEST",
    "\nSESSION_APPROVED = False" in open(os.path.join(REPO, "scripts/patches/t457_session_driver.py")).read()
    and D4.GO_REQUIRED == "OWNER-GO-T457-RAMTEST")
man = json.load(open(os.path.join(REPO, "build/payloads/t457-manifest.json")))
chk("manifest pins == files (payload/blob/go)",
    man["payload"]["sha256"] == wpins["build/payloads/t457_patch.bin"]
    and man["patch_blob"]["sha256"] == "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591"
    and man["drives"]["go_required"] == "OWNER-GO-T457-RAMTEST")

print(f"\nt457-round: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
