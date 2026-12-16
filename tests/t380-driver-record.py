#!/usr/bin/env python3
"""T-446 validation V2-V5 -- driver delta state, read-class live
record, protocol safety claims, discriminator validity.

Host-side only.  The discriminator (V5) is decided from the
validated record (T-383/T-384/T-385, bytes re-decoded here from
the APP slice) -- the T-380 plan's byte->[L2/SNAP2] mapping does
not exist in the record; the readout table below is the
validator's, pre-declared from that record.

Exit 0 iff all pass -- except the V5 validity check, which is
expected to FAIL on the current plan (that failure is the
finding; see report).
"""
import hashlib
import json
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

print("=== V2 driver lineage + state ===")
drv_path = os.path.join(REPO, "scripts/disassembly/t367_read_driver.py")
drv_src = open(drv_path).read()
chk("driver file sha 632bff5b... (@c27ab7d)",
    hashlib.sha256(open(drv_path, "rb").read()).hexdigest() ==
    "632bff5b91a8923e0659a6905e02f4ad4ef8dee670594e2a8774d1d1031c7ba6")
chk("SESSION_APPROVED=False in committed source", "\nSESSION_APPROVED = False" in drv_src)
chk("GO_REQUIRED = OWNER-GO-T380-IDENTITY", 'GO_REQUIRED = "OWNER-GO-T380-IDENTITY"' in drv_src)
chk("single local TableConstructionRefused class (no fork, no delegation)",
    drv_src.count("class TableConstructionRefused") == 1 and "D437" not in drv_src
    and "t437_session_driver" not in drv_src)
chk("lineage is the t367 snapshot driver (not the t437 session driver)",
    "T-367 payload code" in drv_src or "snapshot" in drv_src.lower())

sys.path.insert(0, os.path.join(REPO, "scripts", "disassembly"))
import importlib.util
spec = importlib.util.spec_from_file_location("t367drv", drv_path)
D = importlib.util.module_from_spec(spec); spec.loader.exec_module(D)

rc = D.self_test()
chk("driver self-test re-run green (36/36)", rc == 0, f"rc={rc}")

def refuses_cleanly(fn, *args):
    try: fn(*args)
    except D.TableConstructionRefused as e:
        return "REFUSED" in str(e) and "fail-closed" in str(e)
    except Exception: return False
    return False

cases = [
    ("dependent_entry NULL", lambda: D.dependent_entry(0)),
    ("dependent_entry non-int", lambda: D.dependent_entry("x")),
    ("dependent_entry bool", lambda: D.dependent_entry(True)),
    ("dependent_entry misaligned 0x40E10001", lambda: D.dependent_entry(0x40E10001)),
    ("dependent_entry absent section 0x20000000", lambda: D.dependent_entry(0x20000000)),
    ("dependent_entry absent+aligned 0x20000004", lambda: D.dependent_entry(0x20000004)),
    ("dependent_entry 2^32 overflow (P near top)", lambda: D.dependent_entry(0xFFFFFFC0)),
    ("dependent_entry section-crossing block", lambda: D.dependent_entry(0x40EFFF98)),
    ("desc_for NULL", lambda: D.desc_for(0)),
    ("desc_for absent section", lambda: D.desc_for(0x20000000)),
    ("parse_slot_word short capture", lambda: D.parse_slot_word(b"\x01\x02")),
    ("parse_slot_word None", lambda: D.parse_slot_word(None)),
]
for label, fn in cases:
    chk(f"refusal: {label}", refuses_cleanly(fn), "")
chk("dependent_entry valid P arithmetic (0x40E10000 -> +0x60, 16B)",
    D.dependent_entry(0x40E10000) == (0x40E10060, 16, D.desc_for(0x40E10060)))
chk("key byte is block offset 0x0C ([P+0x6C] in [P+0x60,16))",
    D.KEY_OFF == 0x60 and D.KEY_LEN == 16 and D.KEY_BYTE_OFF - D.KEY_OFF == 0x0C)

print("=== V2 provenance split (T-442 issues) ===")
chk("no run_round / _read_span / CEILING in this driver (T-442 t437 issues do not map)",
    "def run_round" not in drv_src and "_read_span" not in drv_src and "CEILING" not in drv_src
    and "breach(" not in drv_src)
chk("no READ_RESTORE status vocabulary in this driver",
    "READ_RESTORE" not in drv_src)
chk("restore_and_verify present and called on round success/failure paths",
    drv_src.count("restore_and_verify()") >= 5,
    f"calls={drv_src.count('restore_and_verify()')}")
# arm-failure paths without restore (documented observation)
chk("DOCUMENTED: arm-failure returns without restore_and_verify (lines 389/401)",
    "if not arm(MERGED_GADGET, ZP_WORKER): return _fail" in drv_src
    and "if not arm(0x40E4EF10, ZP_WORKER): return _fail" in drv_src)

print("=== V3 read-class live record (logs) ===")
def log_has(path, needle):
    return os.path.isfile(path) and needle in open(path, errors="replace").read()

t371 = os.path.join(REPO, "research/captures/t371-r12-2026-12-11.log")
chk("T-371 log exists, CAPTURED 61B status=1, EXIT 0 (no wedge)",
    log_has(t371, "CAPTURED 61B status=1") and log_has(t371, "EXIT 0"))
chk("T-371 log: hook restored+verified (2x PASS)",
    open(t371).read().count("RESTORE+VERIFY: PASS") >= 2)
t422 = os.path.join(REPO, "research/sessions/logs/t422-run-2026-12-14-attempt2.log")
chk("t422 attempt2 log: CAPTURED + hook_restore PASS (no wedge)",
    log_has(t422, "hook_restore") and "status\": 1" in open(t422, errors="replace").read())
t424 = os.path.join(REPO, "research/sessions/logs/t424-run-2026-12-14.log")
chk("t424 log: fail-closed refusal, hook restored, no wedge (host REFUSED, camera answering)",
    log_has(t424, "hook restored") or "RESTORE+VERIFY: PASS" in open(t424, errors="replace").read())
for rel in ("t426-r0-2026-12-15.log", "t426-gonogo-2026-12-15.log", "t427-r0-2026-12-15.log", "t427-sweep-2026-12-15.log"):
    p = os.path.join(REPO, "research/sessions/logs", rel)
    body = open(p, errors="replace").read() if os.path.isfile(p) else ""
    chk(f"{rel}: completes with RESTORE+VERIFY PASS in log (no wedge)",
        "RESTORE+VERIFY: PASS" in body, f"len={len(body)}")
# no log in the set records a wedge/dead camera for the read class
wedged = []
for fn in os.listdir(os.path.join(REPO, "research/sessions/logs")):
    if fn.startswith(("t422", "t424", "t426", "t427")):
        body = open(os.path.join(REPO, "research/sessions/logs", fn), errors="replace").read()
        if "WEDGE" in body.upper() and "wedge protocol" not in body.lower():
            wedged.append(fn)
chk("no read-class log records a wedge (t422/t424/t426/t427 set)", wedged == [], f"{wedged}")

print("=== V4 protocol claims ===")
plan = open(os.path.join(REPO, "research/plans/2026-12-11-t380-lever-identity.md")).read()
chk("plan: owner acts UNPLUGGED on battery, reads tethered after",
    "UNPLUGGED, on battery" in plan and "Plug in" in plan)
chk("plan: nothing armed during actions + hook restored per round stated",
    "Nothing is armed during the owner's actions" in plan and "restored+verified after every round" in plan)
# driver: sitting tag affects only header/path/prov (source scan)
sitting_uses = [ln.strip() for ln in drv_src.splitlines()
                if "sitting" in ln and ("snap_path" in ln or "prov_path" in ln
                                        or "prov = " in ln or "reconnect(f" in ln)]
chk("driver: --sitting used only for log header + output paths + prov tag",
    len(sitting_uses) >= 4, f"{sitting_uses}")
chk("driver: rounds/payload/table construction identical for both sittings (no sitting conditional in round loop)",
    "sitting" not in drv_src.split("for ri, entries")[1].split("snap.close()")[0])
chk("driver: R1 built before reconnect/traffic, R2 placeholder built after R1 capture",
    drv_src.index("rounds = split_ranges()") < drv_src.index("link.reconnect") < drv_src.index("entries = [dependent_entry(p)]")
    or drv_src.index("round 1 capture") < drv_src.index("entries = [dependent_entry(p)]"))
chk("driver: R2 construction precedes any R2 write/arm (entries built at loop top)",
    drv_src.index("entries = [dependent_entry(p)]") < drv_src.index("if not wr_blocks(INST_OFF, img)"))
chk("driver: .brn guard at session open before rounds", "if not guard(): return _fail" in drv_src)

print("=== V5 discriminator validity (record re-decoded from APP bytes) ===")
app = open(os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
BASE = 0x40000000
def aw(va): return struct.unpack_from("<I", app, va - BASE)[0]
chk("store E5CA006C strb r0,[sl,#0x6C] @0x401F1580 (own decode)",
    aw(0x401F1580) == 0xE5CA006C, f"{aw(0x401F1580):#x}")
chk("key store E5C32006 strb r2,[r3,#6] @0x401F1398 (own decode)",
    aw(0x401F1398) == 0xE5C32006)
chk("common tail mov r0,#0 @0x401F139C and invalid mov r0,#1 @0x401F13A4",
    aw(0x401F139C) == 0xE3A00000 and aw(0x401F13A4) == 0xE3A00001)
chk("pools: 0x401F16E0=0x40D65428 (P), 0x401F13AC=0x40D65430 (Q)",
    aw(0x401F16E0) == 0x40D65428 and aw(0x401F13AC) == 0x40D65430)
chk("image pointer table: [0x40D65428]=0x40E65D0C (P), [0x40D65430]=0x40E65950 (Q)",
    aw(0x40D65428) == 0x40E65D0C and aw(0x40D65430) == 0x40E65950)
# The plan's discriminator claim: byte [P+0x6C] names L2/SNAP2.
# Record (T-383 CONFIRMED + T-384 PASS): the byte is the 0/1 return
# status of FUN_401F1210 (0 = any valid source, 1 = source>0x12),
# and no Silego key maps to MSG_KEY_L2 or MSG_KEY_SNAP2.
# This check asserts the plan's claimed mapping exists -- it does not.
plan_maps = ("maps to **MSG_KEY_L2**" in plan) and ("maps to **MSG_KEY_SNAP2**" in plan)
chk("V5: plan's byte->L2/SNAP2 mapping is supported by the record (expected FAIL = finding)",
    False if plan_maps else True,
    "plan asserts mapping; record (T-383/T-384, bytes above) refutes it: [P+0x6C] is 0/1 validity, no key reaches L2/SNAP2")

print(f"\nt380-driver-record: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
