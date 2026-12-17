#!/usr/bin/env python3
"""T-451 (XHF-697) gates suite — Tier 1, offline, exit non-zero on any failure.

  python3 scripts/patches/t451_gates.py

Covers (T-443-pattern discipline):
  G-PAYLOAD  the UNCHANGED payload pins (SHA/len/manifest/table_va);
  G-SENT     the lr-sentinel re-affirmation (T-446 V1 pattern): capstone
             decode of [0,0x134), zero lr operands in reachable code, the
             tail site + pool (ldr pc @+0x130, pool 0x4005B8C4 @+0x154),
             zero MCR, the clobber mutant caught, the frozen t440_alias
             control biting (lr writes), the frozen t433_swap_p1 control
             biting (ICIALLUIS census);
  G-DRIVER   the T-450 round specs + descriptors + dependent arithmetic;
  G-REFUSE   the T-450 §4 refusal set (12 cases: never KeyError, always the
             single TableConstructionRefused with the refusal sentence);
  G-GRADE    the §3 grading rows incl. deltas + callback/layer rows;
  G-PIN      the wrapper pin set == live hashes (executes-before-link check);
  G-SIM      the driver's simulate() + --self-test rc.
"""
import hashlib, json, os, re, struct, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PASS = 0; FAIL = 0; FAILURES = []
def chk(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"PASS {name} {detail}")
    else:
        FAIL += 1; FAILURES.append(name); print(f"FAIL {name} {detail}")

def _sha(b): return hashlib.sha256(b).hexdigest()

PAYLOAD = os.path.join(REPO, "build", "payloads", "t367_read_code.bin")
CODE = open(PAYLOAD, "rb").read()
CODE_SHA = "f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849"
md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True
LR_RE = re.compile(r"\blr\b")

def lr_operands(blob, lo=0, hi=0x134):
    """Count instructions with an lr operand in [lo,hi) (T-446 V1 census)."""
    n = 0
    for i in md.disasm(blob[lo:hi], 0x40E4EF10 + lo):
        if LR_RE.search(i.op_str or ""):
            n += 1
    return n

def mcr_count(blob):
    return sum(1 for i in md.disasm(blob, 0x40E4EF10) if i.mnemonic == "mcr")

def main():
    import t451_session_driver as D

    # ---------- G-PAYLOAD ----------
    chk("payload SHA pinned (unchanged)", _sha(CODE) == CODE_SHA, _sha(CODE)[:16])
    chk("payload length 344 B", len(CODE) == 344, str(len(CODE)))
    man = json.load(open(os.path.join(REPO, "build", "payloads", "t367_manifest.json")))
    chk("manifest agrees (code_sha/len)", man["code_sha"] == CODE_SHA and man["code_len"] == 344)
    chk("table_va 0x40E4F068 (code end)", man["table_va"] == "0x40e4f068" and int(man["table_va"], 16) == 0x40E4EF10 + 344)

    # ---------- G-SENT (T-446 V1 re-affirmation) ----------
    words = [struct.unpack_from("<I", CODE, off)[0] for off in range(0, 0x134, 4)]
    chk("code range decodes to 77 A32 words", len(words) == 77, str(len(words)))
    decoded = list(md.disasm(CODE[:0x134], 0x40E4EF10))
    chk("capstone decodes every code word (77/77)", len(decoded) == 77, str(len(decoded)))
    chk("zero lr operands in reachable code [0,+0x134)", lr_operands(CODE) == 0, str(lr_operands(CODE)))
    tail = list(md.disasm(CODE[0x130:0x134], 0x40E4EF10 + 0x130))[0]
    chk("tail site @+0x130 is ldr pc", tail.mnemonic == "ldr" and tail.op_str.startswith("pc"), f"{tail.mnemonic} {tail.op_str}")
    chk("tail pool @+0x154 == 0x4005B8C4", struct.unpack_from("<I", CODE, 0x154)[0] == 0x4005B8C4)
    chk("zero MCR in payload (ICIALLUIS class trivially green)", mcr_count(CODE) == 0)
    # clobber mutant: copy-loop ldrb r2,[r1],#1 -> ldrb lr,[r1],#1
    idx = words.index(0xE4D12001) if 0xE4D12001 in words else -1
    chk("copy-loop ldrb word present (0xE4D12001)", idx >= 0, hex(idx) if idx >= 0 else "absent")
    mutant = bytearray(CODE); struct.pack_into("<I", mutant, idx * 4, 0xE4D1E001)
    chk("clobber mutant caught (lr census trips)", lr_operands(bytes(mutant)) > 0)
    # frozen controls bite
    alias = open(os.path.join(REPO, "build", "payloads", "t440_alias.bin"), "rb").read()
    chk("frozen t440_alias SHA (retired defective)", _sha(alias) == "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249", _sha(alias)[:16])
    chk("frozen t440_alias bites (lr writes present)", lr_operands(alias) > 0, str(lr_operands(alias)))
    p1 = open(os.path.join(REPO, "build", "payloads", "t433_swap_p1.bin"), "rb").read()
    chk("frozen t433_swap_p1 SHA (retired defective)", _sha(p1) == "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed", _sha(p1)[:16])
    chk("frozen t433_swap_p1 bites (MCR/ICIALLUIS census trips)", mcr_count(p1) > 0, str(mcr_count(p1)))

    # ---------- G-DRIVER ----------
    specs = D.round_specs()
    chk("5 logical rounds R1..R5", [n for n, _ in specs] == ["R1", "R2", "R3", "R4", "R5"])
    r1, r2 = D.static_rounds()
    chk("R1 entries exact", r1 == [(0x413B5B94, 4, 0x41315406), (0x40D7BCF4, 4, 0x40D15406), (0x40D65424, 4, 0x40D15406)])
    chk("R2 entry exact", r2 == [(0x40E0F514, 0x10, 0x40E15406)])
    chk("dependent lengths 0x2C/0x60/0xA0", (D.NODE_LEN, D.PB_LEN, D.P24_LEN) == (0x2C, 0x60, 0xA0))
    chk("dependents are placeholders", specs[2][1] is None and specs[3][1] is None and specs[4][1] is None)
    # image geometry per round
    TABLE_VA = int(man["table_va"], 16)
    t1, _ = D.make_table(r1); i1 = D.make_image(CODE, t1, TABLE_VA)
    t2, _ = D.make_table(r2); i2 = D.make_image(CODE, t2, TABLE_VA)
    chk("R1 image 416 B", len(i1) == 416, str(len(i1)))
    chk("R2 image 384 B", len(i2) == 384, str(len(i2)))
    td, _ = D.make_table([D.dependent_block(0x40E65D88, 0xA0, "P24")]); idp = D.make_image(CODE, td, TABLE_VA)
    chk("dependent image 384 B (P24 0xA0)", len(idp) == 384)

    # ---------- G-REFUSE (T-450 §4, 12-case set) ----------
    def refuses(fn, *args):
        try:
            fn(*args)
        except D.TableConstructionRefused as e:
            m = str(e)
            return "REFUSED" in m and "fail-closed" in m and "before any camera traffic" in m
        except Exception:
            return False
        return False
    cases = [
        ("desc NULL", D.desc_for, (0,)),
        ("desc unmapped", D.desc_for, (0x20000000,)),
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
        ("word_at short", D.word_at, (b"\x01", 0, "R1")),
        ("image overlap", D.make_image, (CODE, t2, 0x40E4EF50)),
    ]
    for name, fn, args in cases:
        chk(f"refusal: {name}", refuses(fn, *args))

    # ---------- G-GRADE (§3 rows + deltas + callback/layer) ----------
    def mk_p24(d, b, a):
        blk = bytearray(0xA0); blk[0x9D] = d; blk[0x9B] = b; blk[0x9A] = a; return bytes(blk)
    def mk_pb(fam, bf):
        blk = bytearray(0x60); blk[6] = fam & 0xFF; blk[7] = (fam >> 8) & 0xFF
        blk[0x5E] = bf & 0xFF; blk[0x5F] = (bf >> 8) & 0xFF; return bytes(blk)
    v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade L-1 fresh -> L2", v == "L2" and any("ROW L-1" in x for x in ln))
    v, ln = D.grade({"R5": mk_p24(1, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade L-1 stale -> L2 PROVISIONAL (staleness falsifier carried)", v == "L2" and any("PROVISIONAL" in x for x in ln))
    v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(0, 1, 0), "R4": mk_pb(0, 0)})
    chk("grade S-1 -> SNAP2 (+ PROVISIONAL-on-message-identity qualifier)", v == "SNAP2" and any("PROVISIONAL on message identity" in x for x in ln))
    r1o2 = struct.pack("<III", 0, 0x13, 0)
    v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R1": r1o2, "R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade O-2 conflict (layer 0x13 + L-1) -> INCONCLUSIVE", v == "INCONCLUSIVE" and any("O-2" in x for x in ln))
    v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R1": struct.pack("<III", 0, 0x14, 0), "R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade O-1 (layer 0x14) -> L2, row printed", v == "L2" and any("O-1" in x for x in ln))
    v, ln = D.grade({"R5": mk_p24(0, 0, 0)}, {"R1": struct.pack("<III", 0, 0x99, 0), "R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade O-3 (other layer) -> L2, row printed", v == "L2" and any("O-3" in x for x in ln))
    v, _ = D.grade({}, {"R5": mk_p24(1, 1, 0), "R4": mk_pb(0x8000, 0x200)})
    chk("grade X-1 conflict -> INCONCLUSIVE", v == "INCONCLUSIVE")
    v, _ = D.grade({}, {"R5": mk_p24(0, 0, 0), "R4": mk_pb(0, 0)})
    chk("grade N-0 neither -> INCONCLUSIVE", v == "INCONCLUSIVE")
    v, _ = D.grade({}, {"R5": mk_p24(0, 1, 1), "R4": mk_pb(0, 0)})
    chk("grade S-2 -> INCONCLUSIVE", v == "INCONCLUSIVE")
    v, ln = D.grade({}, {"R4": mk_pb(0x8000, 0x200)}, gate0_note="INCONCLUSIVE (node round SKIPPED)")
    chk("grade G-0 missing P24 -> INCONCLUSIVE + gate note", v == "INCONCLUSIVE" and any("GATE-0" in x for x in ln))
    chk("grade delta lines carry both sides",
        D.grade({"R5": mk_p24(0, 0, 0)}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0x8000, 0x200)})[1][0].startswith("DELTA P24 +0x9D"))
    chk("grade L-2 (no PB parse) -> L2 PROVISIONAL",
        D.grade({}, {"R5": mk_p24(1, 0, 0), "R4": mk_pb(0, 0)})[0] == "L2")
    chk("pb_parse_evidence pairs/early/unmatched",
        D.pb_parse_evidence(mk_pb(0x8000, 0xB00)) and D.pb_parse_evidence(mk_pb(0x310, 0x120))
        and not D.pb_parse_evidence(mk_pb(0x8000, 0x9999)) and not D.pb_parse_evidence(mk_pb(0, 0)))
    chk("callback rows C-1..C-6",
        D.callback_row(0x40208CB0)[0] == "C-1" and D.callback_row(0x405621D4)[0] == "C-2"
        and D.callback_row(0x405A5454)[0] == "C-3" and D.callback_row(0x4047B580)[0] == "C-4"
        and D.callback_row(0x401F03A4)[0] == "C-5" and D.callback_row(0x40E65D88)[0] == "C-6")

    # ---------- G-PIN (wrapper pre-flight consistency, offline) ----------
    pins = {
        "build/payloads/t367_read_code.bin": CODE_SHA,
        "build/payloads/t367_manifest.json": "b83c8c662317545945a35a646a91a727491047d18abdf254f203fadf7fd81622",
        "scripts/patches/t451_session_driver.py": "bbb423c1bd2b9048317c85273dbc63c6a938abe33331b3769bc46db7cd15252b",
        "tools/h12/sidc-payload.py": "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
        "owner_pub.pem": "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
    }
    for p, want in pins.items():
        chk(f"pin matches live file: {p}", _sha(open(os.path.join(REPO, p), "rb").read()) == want)
    wrapper_src = open(os.path.join(REPO, "scripts", "patches", "t451_live_wrapper.py")).read()
    chk("wrapper pins dict == gating pins (no drift)", all(want in wrapper_src for want in pins.values()))
    drv_sha_txt = None
    m = re.search(r'"scripts/patches/t451_session_driver\.py": "([0-9a-f]{64})"', wrapper_src)
    chk("wrapper driver pin value present", m is not None)
    if m:
        chk("wrapper driver pin == driver file SHA",
            m.group(1) == _sha(open(os.path.join(REPO, "scripts", "patches", "t451_session_driver.py"), "rb").read()))

    # ---------- G-SIM ----------
    drv = os.path.join(REPO, "scripts", "patches", "t451_session_driver.py")
    r = subprocess.run([sys.executable, drv, "--self-test"], capture_output=True, text=True)
    chk("driver --self-test rc 0", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr[:120])
    r = subprocess.run([sys.executable, drv, "--simulate"], capture_output=True, text=True)
    chk("driver --simulate rc 0", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr[:120])
    r = subprocess.run([sys.executable, drv, "--run", "--sitting", "post"], capture_output=True, text=True)
    chk("driver --run without go refuses rc 2 (fail-closed, nothing sent)", r.returncode == 2)

    print(f"\nT-451 gates: {PASS} PASS, {FAIL} FAIL")
    if FAIL:
        print("FAILURES:", FAILURES)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
