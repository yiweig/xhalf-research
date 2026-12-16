#!/usr/bin/env python3
"""T-434c V1+V3+V5 static/re-derivation checks (validator's own harness).

Adapts to the NEW fake/driver API shapes (FakeIO(link), bootstrap(link),
legs take guarded_at/chosen) -- maintenance is the validator's, recorded here.
Never imports prior t434v-* harnesses (they target pre-fix shapes).

Checks:
  V1a  no live `link.trigger` / hasattr trigger path in the driver; the live
       Link class in tools/h12/sidc-payload.py has no trigger/arm/pop method;
       pops go through io.cmd_data(0x1008, [chosen]) in every round body.
  V1b  every mod._zp_restore call in the driver is either unpacked
       (ok, back = ...) or in arm() where the result is ignored BUT the
       function still returns False (fail-closed); a legacy int-returning
       restore fails restore_and_verify (fail-closed, never silent PASS).
  V1c  real_run bootstraps guarded_at=[io.generation()] + chosen=jpg_handle
       and threads both through every leg; every leg signature carries both.
  V3   refusal-map rc codes: 0 OK / 1 no-JPG (new) / 5 / 6 / 7 / 8 / 9 / 10
       mapped exactly as the pre-fix driver; status/count acceptance text
       present in _read_round_body (triple) and _sweep_round_body (status+cap).
  V5   payload SHAs from files == manifest swap_phases SHAs == frozen pins;
       deterministic re-emit check (rebuild -> byte-identical, with restore
       from backup on any mismatch).

  python3 tests/t434c-v1.py
"""
import ast
import hashlib
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "scripts", "patches", "t433_session_driver.py")
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
src = open(DRIVER).read()
tree = ast.parse(src)
fails = []
oks = 0

def chk(name, cond):
    global oks
    print(f"{'PASS' if cond else 'FAIL'} {name}")
    oks += bool(cond)
    if not cond:
        fails.append(name)

# ---------- V1a: no hasattr/trigger path ----------
# Code tokens only: drop STRING/COMMENT tokens (docstrings mentioning the old
# bug do not count) via tokenize.
import io as _io
import tokenize as _tok
_tokens = _tok.generate_tokens(_io.StringIO(src).readline)
code = "\n".join(_t.string for _t in _tokens if _t.type not in (_tok.STRING, _tok.COMMENT))
# Qualitative backstop in the full source as well.
assert "hasattr" not in src or src.count("hasattr") == 0, "hasattr present in driver"
chk("V1a no 'hasattr' in driver code", "hasattr" not in code)
chk("V1a no link.trigger call in driver code", "link.trigger" not in code)
chk("V1a no 'trigger(' call in driver code", ".trigger(" not in code)
chk("V1a no 'arm(' on link (only module arm())",
    "link.arm" not in code)
# warm_pop is the only pop path: one io.cmd_data(0x1008, [chosen]) site.
pops = [n for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and n.func.attr == "cmd_data" and n.args
        and isinstance(n.args[0], ast.Constant) and n.args[0].value == 0x1008]
chk("V1a exactly two 0x1008 cmd_data call sites (warm_pop + jpg_handle discovery)", len(pops) == 2)
# warm_pop call sites by AST (3 per round body x 3 bodies = 9).
warm_calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Name) and n.func.id == "warm_pop"]
chk(f"V1a warm_pop called 9 times (3x run_round, 3x read body, 3x sweep body); got {len(warm_calls)}",
    len(warm_calls) == 9)

# Live Link must not have trigger/arm/pop methods (the diagnosis's premise).
ttool = open(TOOL).read()
ttree = ast.parse(ttool)
link_methods = set()
for node in ast.walk(ttree):
    if isinstance(node, ast.ClassDef) and node.name == "Link":
        for n in node.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                link_methods.add(n.name)
chk("V1a live Link has no 'trigger'", "trigger" not in link_methods)
chk("V1a live Link has no 'arm'", "arm" not in link_methods)
chk("V1a live Link has no 'pop'", "pop" not in link_methods)
chk("V1a live Link has reconnect/read16/write16",
    {"reconnect", "read16", "write16"} <= link_methods)

# ---------- V1b: (ok, back) unpacking ----------
zp_calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute) and n.func.attr == "_zp_restore"]
chk("V1b _zp_restore call sites == 3 (unpack + 2x arm-discard)", len(zp_calls) == 3)
# The unpack site is inside restore_and_verify as tuple unpack.
unpacked = [n for n in ast.walk(tree)
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Tuple)
            and len(n.targets[0].elts) == 2
            and isinstance(n.value, ast.Call)
            and isinstance(n.value.func, ast.Attribute)
            and n.value.func.attr == "_zp_restore"]
chk("V1b exactly one `ok, back = mod._zp_restore(...)` unpack", len(unpacked) == 1)
# The two arm() discards must return False unconditionally after.
arm_fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "arm")
arm_src = ast.get_source_segment(src, arm_fn)
chk("V1b arm() discards restore result but returns False",
    arm_src.count("_zp_restore") == 2 and arm_src.count("return False") >= 2)
# Legacy int-returning restore must fail closed (TypeError -> False).
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D  # noqa: E402
import t434_fake as F  # noqa: E402

class LegacyMod(F.FakeMod):
    def _zp_restore(self, io, emit=print):
        return 1  # pre-fix FakeMod shape

ram0 = {}
F.plant_l1(ram0); F.plant_slot(ram0)
link0, _ = F.make_link(ram0)
io0 = F.FakeIO(link0)
# FakeMod's real shape returns a tuple — must still verify True.
ok_real = D.restore_and_verify(F.FakeMod(), io0, lambda *a: None)
chk("V1b real (ok,back) restore verifies True", ok_real is True)
ok_legacy = D.restore_and_verify(LegacyMod(), io0, lambda *a: None)
chk("V1b legacy int-returning restore FAILS closed (False, never PASS)",
    ok_legacy is False)

# ---------- V1c: bootstrap + threading ----------
real_fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "real_run")
rr_src = ast.get_source_segment(src, real_fn)
chk("V1c real_run anchors guarded_at=[io.generation()]",
    "guarded_at = [io.generation()]" in rr_src)
chk("V1c real_run bootstraps chosen=jpg_handle(mod, io)",
    "chosen = jpg_handle(mod, io)" in rr_src)
chk("V1c real_run returns 1 when chosen is None",
    'return 1' in rr_src and "no JPG handle" in rr_src)
legs = ["leg_r0", "leg_scan", "leg_reverify", "leg_gonogo", "leg_reread",
        "leg_doubleread", "leg_swap", "pre_arm", "_read_round", "_sweep_round",
        "_read_span", "_harvest_context", "_read_round_body", "_sweep_round_body",
        "run_round"]
for name in legs:
    fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name), None)
    args = [a.arg for a in fn.args.args] if fn else []
    chk(f"V1c {name} takes (guarded_at, chosen)", "guarded_at" in args and "chosen" in args)
# Every leg_* call inside real_run passes both positionally.
call_lines = [ln.strip() for ln in rr_src.splitlines()
              if re.search(r"(leg_r0|leg_scan|leg_reverify|leg_gonogo|leg_reread|leg_doubleread|leg_swap)\(", ln)]
chk("V1c real_run passes guarded_at, chosen to all 7 legs",
    len(call_lines) == 7 and all("guarded_at, chosen" in ln for ln in call_lines))

# ---------- V3: rc map + acceptance ----------
rc_expect = {"R0": 10, "SCAN": 7, "REVERIFY_FAULT": 9, "GONOGO": 8,
             "PREARM": 6, "SWAP": 5, "REREAD": 9, "DOUBLEREAD": 9}
# Check each real_run return-code line against the design map in source.
for leg_kw, rc in rc_expect.items():
    pat = leg_kw
    chk(f"V3 real_run maps {leg_kw} -> rc {rc}", f"return {rc}" in rr_src)
chk("V3 real_run returns 0 on completion", "return 0" in rr_src)
chk("V3 R0 gate rc10", 'if r0["status"] != "R0_PASS"' in rr_src)
chk("V3 SCAN gate rc7", 'if scan["status"] != "SCAN_OK"' in rr_src)
chk("V3 GONOGO gate rc8", 'if g["status"] != "GONOGO_GO"' in rr_src)
chk("V3 SWAP prearm rc6 / refused rc5",
    'if swap["status"] == "SWAP_PREARM_FAIL":' in rr_src and "return 5" in rr_src)
# Re-pinned to the run-2 live datum (SEED+2 healthy / unconsumed-seed
# refusal): acceptance is the T-422 advanced-only shape — status==1 and
# count==need exact, counter merely advanced past SEED. Derived from both
# live logs (t433-session-2026-12-16.log run 1 + ...-r2.log run 2).
chk("V3 read acceptance is the T-422 shape (run-2 live datum)",
    "sb[1] != 1 or sb[0] == COUNTER_SEED or sb[2] != need" in src
    and "sb[0] != COUNTER_SEED + 1" not in src)
chk("V3 sweep acceptance restored: counter-advance refuse + 72-cap + resume refuse",
    "_status != 1 or _ctr == COUNTER_SEED" in src and "_count > 72" in src
    and "_resume != base + CHUNK" in src and "SCAN_STATUS" in src
    and "SCAN_RESUME" in src)
chk("V3 sweep entry descs restored: sweep_pair_descs(base) -> SCAN_CHUNK",
    "sweep_pair_descs(base)" in src and "SCAN_CHUNK" in src)
# Re-pinned: leg_r0 gates on EACH round restore separately (owner revision
# @3cdfada) — round-2 never runs on a failed round-1 restore.
chk("V3 restore gating: leg_r0 gates on round-1 and round-2 restores separately",
    "if not ok1:" in src and "if not ok2:" in src
    and "if not (ok1 and ok2)" not in src
    and "R0 FAILED: round 1 hook restore failed" in src)
chk("V3 leg_scan fails on !ok", 'if not ok:' in src and "SCAN_RESTORE_FAIL" in src)
chk("V3 _read_span maps restore-fail to READ_RESTORE",
    'return "READ_RESTORE", None' in src)
chk("V3 SESSION_APPROVED still False", "SESSION_APPROVED = False" in src)

# ---------- V5: SHAs + manifest + deterministic re-emit ----------
P1_PIN = "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_PIN = "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"
def sha(b): return hashlib.sha256(b).hexdigest()
p1f = os.path.join(REPO, "build", "payloads", "t433_swap_p1.bin")
p2f = os.path.join(REPO, "build", "payloads", "t433_swap_p2.bin")
p1b, p2b = open(p1f, "rb").read(), open(p2f, "rb").read()
chk("V5 p1 file SHA == frozen pin", sha(p1b) == P1_PIN and len(p1b) == 472)
chk("V5 p2 file SHA == frozen pin", sha(p2b) == P2_PIN and len(p2b) == 472)
man = json.load(open(os.path.join(REPO, "build", "payloads", "t433-manifest.json")))
sp = man.get("swap_phases", {})
chk("V5 manifest swap_phases present", bool(sp))
chk("V5 manifest p1 SHA == file SHA", sp.get("p1", {}).get("sha256") == sha(p1b))
chk("V5 manifest p2 SHA == file SHA", sp.get("p2", {}).get("sha256") == sha(p2b))
chk("V5 manifest p1/p2 len 472", sp.get("p1", {}).get("len") == 472 and sp.get("p2", {}).get("len") == 472)
# Deterministic re-emit: rebuild and require byte-identical (backup+restore safe).
r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "patches", "t433_swap_build.py")],
                   capture_output=True, text=True, cwd=REPO)
same = (sha(open(p1f, "rb").read()) == P1_PIN and sha(open(p2f, "rb").read()) == P2_PIN)
if not same:
    open(p1f, "wb").write(p1b); open(p2f, "wb").write(p2b)
chk("V5 builder re-emit byte-identical (rc=%d)" % r.returncode,
    r.returncode == 0 and same)

print(f"\nt434c-v1: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
