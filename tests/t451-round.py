#!/usr/bin/env python3
"""T-452 validation V1-V5 -- round structure, D-1 delta, grading
rows vs T-450 §3, refusals + sentinel, wrapper pins.

Own probes: grade() driven with fake captures per spec row;
dependent_block/desc_for refusal cases re-run; payload sentinel
census re-derived.  The O-2 check asserts the SPEC behaviour
(layer 0x13 + L-1 markers -> INCONCLUSIVE) and is expected to
FAIL on the current driver (that failure is the finding).

Exit 0 iff all pass (one intentional FAIL on O-2).
"""
import hashlib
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

import t451_session_driver as D
import t437_session_driver  # noqa (lineage presence)

print("=== V1 round structure ===")
specs = D.round_specs()
chk("5 rounds R1..R5 in order", [n for n, _ in specs] == ["R1", "R2", "R3", "R4", "R5"])
r1, r2 = D.static_rounds()
chk("R1 exact: (0x413B5B94,4) (0x40D7BCF4,4) (0x40D65424,4)",
    r1 == [(0x413B5B94, 4, D.desc_for(0x413B5B94)), (0x40D7BCF4, 4, D.desc_for(0x40D7BCF4)),
           (0x40D65424, 4, D.desc_for(0x40D65424))], f"{r1}")
chk("R1 descriptors held-map values (0x41315406/0x40D15406/0x40D15406)",
    D.desc_for(0x413B5B94) == 0x41315406 and D.desc_for(0x40D7BCF4) == 0x40D15406
    and D.desc_for(0x40D65424) == 0x40D15406)
chk("R2 exact: (0x40E0F514, 0x10, 0x40E15406)",
    r2 == [(0x40E0F514, 0x10, 0x40E15406)], f"{r2}")
chk("R3/R4/R5 placeholders None (dependent, built post-capture)",
    specs[2][1] is None and specs[3][1] is None and specs[4][1] is None)
chk("dependent lengths node 0x2C / PB 0x60 / P24 0xA0",
    D.NODE_LEN == 0x2C and D.PB_LEN == 0x60 and D.P24_LEN == 0xA0)
chk("dependent sources: R3 word_at(R1,0), R4 word_at(R2,8), R5 word_at(R1,8)",
    "word_at(caps.get(\"R1\"), 0" in open(os.path.join(REPO, "scripts/patches/t451_session_driver.py")).read()
    and "word_at(caps.get(\"R2\"), PB_PTR_OFF" in open(os.path.join(REPO, "scripts/patches/t451_session_driver.py")).read()
    and "word_at(caps.get(\"R1\"), P24_PTR_OFF" in open(os.path.join(REPO, "scripts/patches/t451_session_driver.py")).read())
src = open(os.path.join(REPO, "scripts/patches/t451_session_driver.py")).read()
chk("gate-0: R3 refusal -> skip + INCONCLUSIVE recorded, loop continues to R4/R5",
    'gate0_skipped = True' in src and 'continue' in src.split("gate0_skipped = True")[1][:400])
chk("R4/R5 refusal -> restore + rc 3 INCONCLUSIVE (fatal)",
    src.count('R4 REFUSED (INCONCLUSIVE, fail-closed)') == 1
    and src.count('R5 REFUSED (INCONCLUSIVE, fail-closed)') == 1)
chk("post pre-traffic refusal without baseline (load_baseline before link)",
    src.index('load_baseline(args.baseline)') < src.index('link = mod.Link') if 'link = mod.Link' in src
    else src.index('load_baseline(args.baseline)') < src.index('reconnect('))
chk("SESSION_APPROVED=False in source; go string pinned",
    "\nSESSION_APPROVED = False" in src and D.GO_REQUIRED == "OWNER-GO-T451-H12RESOLVE")

print("=== V2 D-1 delta vs validated lineage ===")
old = subprocess.run(["git", "show", "c27ab7d:scripts/disassembly/t367_read_driver.py"],
                     capture_output=True, text=True, cwd=REPO).stdout
def func_block(s, name):
    lines = s.splitlines()
    for i, l in enumerate(lines):
        if l.startswith(f"def {name}("):
            out = [l]
            for l2 in lines[i+1:]:
                if l2.startswith("def ") or l2.startswith("class "): break
                out.append(l2)
            return "\n".join(out)
    return None
for fn in ("desc_for", "make_table", "make_image"):
    chk(f"{fn} byte-identical to lineage", func_block(old, fn) == func_block(src, fn))
chk("arm-failure returns now restore_and_verify (gadget + payload)",
    "restore_and_verify(); return _fail(f\"{name} gadget arm failed\"" in src
    and "restore_and_verify(); return _fail(f\"{name} payload arm failed\"" in src
    and "if not arm(MERGED_GADGET, ZP_WORKER): return _fail" not in src)
chk("word_at semantics == parse_slot_word (LE word, short refuses)",
    D.word_at(struct.pack("<III", 10, 20, 30), 8, "x") == 30)
try:
    D.word_at(b"\x01\x02", 0, "x"); chk("word_at short refuses", False)
except D.TableConstructionRefused: chk("word_at short refuses", True)
chk("dependent_block semantics == dependent_entry refusal classes",
    D.dependent_block(0x40E10000, 0x60, "PB") == (0x40E10000, 0x60, D.desc_for(0x40E10000)))

print("=== V3 grading rows vs T-450 §3 ===")
def mk_p24(d, b, a):
    blk = bytearray(0xA0); blk[0x9D] = d; blk[0x9B] = b; blk[0x9A] = a; return bytes(blk)
def mk_pb(fam, bf):
    blk = bytearray(0x60); blk[6] = fam & 0xFF; blk[7] = (fam >> 8) & 0xFF
    blk[0x5E] = bf & 0xFF; blk[0x5F] = (bf >> 8) & 0xFF; return bytes(blk)

v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
chk("L-1 fresh -> L2 (strong, no PROVISIONAL)", v == "L2" and not any("PROVISIONAL" in x for x in ln), f"{v}")
v, ln = D.grade({"R5": mk_p24(1, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
chk("L-1 stale -> L2 PROVISIONAL", v == "L2" and any("PROVISIONAL" in x for x in ln))
v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0, 0)})
chk("L-2 (PB parse not evidenced) -> L2 PROVISIONAL", v == "L2" and any("L-2" in x and "PROVISIONAL" in x for x in ln), f"{v}")
v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(0, 1, 0), "R4": mk_pb(0, 0)})
chk("S-1 -> SNAP2", v == "SNAP2", f"{v}")
v, ln = D.grade({}, {"R5": mk_p24(1, 1, 0), "R4": mk_pb(0x8000, 0x200)})
chk("X-1 both markers -> INCONCLUSIVE", v == "INCONCLUSIVE" and any("X-1" in x for x in ln))
v, ln = D.grade({}, {"R5": mk_p24(0, 1, 1), "R4": mk_pb(0, 0)})
chk("S-2 (9a!=0) -> INCONCLUSIVE", v == "INCONCLUSIVE" and any("S-2" in x for x in ln))
v, ln = D.grade({}, {"R5": mk_p24(0, 0, 0), "R4": mk_pb(0, 0)})
chk("N-0 neither -> INCONCLUSIVE", v == "INCONCLUSIVE" and any("N-0" in x for x in ln))
v, ln = D.grade({}, {"R5": mk_p24(1, 2, 0), "R4": mk_pb(0x8000, 0x200)})
chk("D-0 other combo (9b=2) -> INCONCLUSIVE by default", v == "INCONCLUSIVE" and any("D-0" in x for x in ln))
v, ln = D.grade({}, {"R4": mk_pb(0x8000, 0x200)}, gate0_note="INCONCLUSIVE (node round SKIPPED)")
chk("G-0 missing post P24 -> INCONCLUSIVE + gate-0 note carried",
    v == "INCONCLUSIVE" and any("G-0" in x for x in ln) and any("GATE-0" in x for x in ln))
for cb, row in [(0x4022AAFC, "C-1"), (0x40208CB0, "C-1"), (0x405621D4, "C-2"),
                (0x4059F110, "C-3"), (0x4047B580, "C-4"), (0x404A04F8, "C-5"), (0, "C-6")]:
    chk(f"callback row {row} for {cb:#x}", D.callback_row(cb)[0] == row)
# O-2 falsifier: layer 0x13 + L-1 markers must be INCONCLUSIVE per spec §3.3
r1o2 = struct.pack("<III", 0, 0x13, 0)
v, ln = D.grade({"R5": mk_p24(0, 0, 0)},
                {"R1": r1o2, "R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
chk("O-2: layer 0x13 + L-1 markers -> INCONCLUSIVE (spec falsifier; expected FAIL = dropped row)",
    v == "INCONCLUSIVE", f"driver verdict={v} (spec requires INCONCLUSIVE)")

print("=== V4 refusals + sentinel ===")
def refuses(fn, *args):
    try: fn(*args)
    except D.TableConstructionRefused as e:
        return "REFUSED" in str(e) and "fail-closed" in str(e) and "before any camera traffic" in str(e)
    except Exception: return False
    return False
cases = [
    ("desc NULL", D.desc_for, (0,)), ("desc unmapped", D.desc_for, (0x20000000,)),
    ("table NULL entry", D.make_table, ([(0, 4, 0)],)),
    ("table >3 entries", D.make_table, ([(0x413B5B94, 4, 0x41315406)] * 4,)),
    ("table >352 B", D.make_table, ([(0x413B5B94, 353, 0x41315406)],)),
    ("table desc mismatch", D.make_table, ([(0x413B5B94, 4, 0)],)),
    ("dependent NULL", D.dependent_block, (0, 0x2C, "node")),
    ("dependent non-int", D.dependent_block, ("x", 0x60, "PB")),
    ("dependent misaligned", D.dependent_block, (0x40E10001, 0xA0, "P24")),
    ("dependent absent-section", D.dependent_block, (0x20000004, 0x2C, "node")),
    ("dependent past-2^32", D.dependent_block, (0xFFFFFFFC, 0x2C, "node")),
    ("dependent crossing", D.dependent_block, (0x40EFFFA4, 0x60, "PB")),
    ("word_at short", D.word_at, (b"\x01\x02", 8, "P24")),
]
for name, fn, args in cases:
    chk(f"refusal: {name}", refuses(fn, *args))
chk("static desc_for gates pass for all static targets",
    all(D.desc_for(va) for va in (0x413B5B94, 0x40D7BCF4, 0x40D65424, 0x40E0F514)))
# sentinel: unchanged payload census (own decode; full proof in tests/t380-lr-sentinel.py)
code = open(os.path.join(REPO, "build/payloads/t367_read_code.bin"), "rb").read()
chk("payload unchanged f0f7174b... 344B", hashlib.sha256(code).hexdigest().startswith("f0f7174b") and len(code) == 344)
t380 = subprocess.run([sys.executable, os.path.join(REPO, "tests/t380-lr-sentinel.py")],
                      capture_output=True, text=True, cwd=REPO)
chk("own sentinel suite re-run green on final payload bytes (17/17)", t380.returncode == 0,
    t380.stdout.strip().splitlines()[-1] if t380.stdout else "")

print("=== V5 wrapper pins ===")
wsrc = open(os.path.join(REPO, "scripts/patches/t451_live_wrapper.py")).read()
wpins = {
    "build/payloads/t367_read_code.bin": "f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849",
    "build/payloads/t367_manifest.json": "b83c8c662317545945a35a646a91a727491047d18abdf254f203fadf7fd81622",
    "scripts/patches/t451_session_driver.py": "bbb423c1bd2b9048317c85273dbc63c6a938abe33331b3769bc46db7cd15252b",
    "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
}
for rel, want in wpins.items():
    actual = hashlib.sha256(open(os.path.join(REPO, rel), "rb").read()).hexdigest()
    chk(f"wrapper pin present + matches: {rel}", f'"{rel}": "{want}"' in wsrc and actual == want)
chk("wrapper pin loop fail-closed pre-link",
    "PRE-FLIGHT FAILED" in wsrc and wsrc.index("sys.exit(2)") < wsrc.index('link.reconnect("the T-451'))
chk("wrapper sitting gate pre-link (baseline|post)", 'SITTING not in ("baseline", "post")' in wsrc)
man = __import__("json").load(open(os.path.join(REPO, "scripts/patches/t451_manifest.json")))
chk("manifest pins == wrapper pins + driver/wrapper hashes",
    man["driver"]["sha256"] == wpins["scripts/patches/t451_session_driver.py"]
    and man["wrapper"]["sha256"] == "1cd01264e7ed5d8f6afc73fa449ec6d2361f9c4999a62ce2507587e5b911ccc8"
    and man["go_string"] == "OWNER-GO-T451-H12RESOLVE" and man["session_approved"] is False)

print(f"\nt451-round: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
