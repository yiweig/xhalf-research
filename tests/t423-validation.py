#!/usr/bin/env python3
"""T-423 independent validation — validator's own harness (not the driver's --simulate).

Covers R1-R7 on driver 453f54a3... + payload 79f8e71d... by (a) source/call-graph
reading of the executed paths, (b) validator-written fakes exercising the REAL
run_one_round + REAL _zp_restore comparison, (c) subprocess re-runs of
--self-test/--simulate/fail-closed --run variants (correct-go --run NOT executed).
Exit 0 iff all checks pass. Deterministic, offline, no camera.
"""
import hashlib, inspect, importlib.util, json, os, struct, subprocess, sys, time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "scripts/patches/t422_session_driver.py")
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
PAYLOAD_DIR = os.path.join(REPO, "build/payloads")
MANIFEST = os.path.join(REPO, "research/patches/T-422-build-manifest.json")

def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

PASS = [0]; FAIL = [0]
def chk(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))
    PASS[0] += 1 if ok else 0; FAIL[0] += 0 if ok else 1

# ---- hashes / provenance (P1 carry-forward) ----
chk("driver SHA is 453f54a3...", sha(DRIVER) == "453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f")
chk("payload SHA is 79f8e71d... (unchanged)", sha(os.path.join(PAYLOAD_DIR, "t422_read_code.bin"))
    == "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2")
chk("tool SHA pinned", sha(TOOL) == "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3")
man = json.loads(open(MANIFEST).read())
chk("manifest head_commit is the real 44a6f004...", man["design_consumed"]["head_commit"]
    == "44a6f004a31e12e07d9dfc8e5c8c73dd00f571d9")
chk("manifest driver SHA matches new driver", man["driver"]["sha256"] == sha(DRIVER))
chk("manifest deviation note no longer claims 'not writable'",
    "not writable" not in open(MANIFEST).read())

drv = load("t422_drv", DRIVER)
mod = load("sidc_mod", TOOL)  # validator's own load of the real tool module
src = open(DRIVER).read()

# ---- R2/R3 source wiring: timing, restore CHECK, ceiling on the executed path ----
sig_clock = inspect.signature(drv.run_one_round).parameters["clock"].default
chk("R2: run_one_round clock default IS time.time (wired, not imported-unused)",
    sig_clock is time.time)
import re
round_src = inspect.getsource(drv.run_one_round)
chk("R2: clock() called at round start and end", round_src.count("clock()") >= 2,
    f"count={round_src.count('clock()')}")
chk("R2: restore_and_verify called in round (>=4 sites: gadget+payload+fail paths)",
    round_src.count("restore_and_verify(") >= 4, f"count={round_src.count('restore_and_verify(')}")
chk("R2: breach() consulted on the executed round path", "breach(" in round_src)
chk("R3: breach check is AFTER the final restore (breach => hook restored+verified)",
    round_src.index("ok = restore_and_verify(mod, io)") < round_src.index("if breach("))
chk("R2: bad restore fails the round", "restore CHECK failed" in round_src and "return rec, data, True" in round_src)
chk("R4: wr enforces RECORD_HI + spans", "off < RECORD_HI" in inspect.getsource(drv.wr)
    and "WRITE_SPANS" in inspect.getsource(drv.wr))
chk("R4: guard delegates to mod.brn_guard", "mod.brn_guard(io" in inspect.getsource(drv.guard))
chk("R4: arm compares io.generation() (>=3 sites: entry/read/write in arm + re-guard)",
    inspect.getsource(drv.arm).count("io.generation()") >= 3,
    f"count={inspect.getsource(drv.arm).count('io.generation()')}")
chk("R5: make_table capped at 7", "len(entries) > 7" in inspect.getsource(drv.make_table))
chk("R1: wr_blocks does per-block readback compare", "!= words" in inspect.getsource(drv.wr_blocks))
chk("R1: trigger 0x1008 present (>=3: warm-up + gadget + payload)",
    round_src.count("0x1008") >= 3, f"count={round_src.count('0x1008')}")
chk("R1: main loop aborts with no retry on ab", "if ab: return _fail(" in src)
chk("R2: real _zp_restore does read-back equality", "list(back) == words" in inspect.getsource(mod._zp_restore))
chk("R4: real brn_guard enumerates 0x1007/0x1008 fail-closed",
    "0x1007" in inspect.getsource(mod.brn_guard) and "return False" in inspect.getsource(mod.brn_guard))
chk("R1: mod._load_writer / Link / _ZpLinkIO exist in tool",
    hasattr(mod, "_load_writer") and hasattr(mod, "Link") and hasattr(mod, "_ZpLinkIO"))

# ---- own fakes (validator-written; success tied to actual writes, not just trigger count) ----
OK = 0x2001
class VLink:
    def __init__(self):
        self.mem = {}; self.gen = 0; self.triggers = 0
        self.inst_written = False; self.seeded = False; self.writes = []
    def read16(self, off):
        if off == drv.BUF_OFF + 0x20 and self.triggers >= 3 and self.inst_written and self.seeded:
            return OK, [0, drv.COUNTER_SEED + 1, 1, 4, 0]  # payload success block
        if off in self.mem: return OK, [0] + list(self.mem[off])
        if off == drv.BUF_OFF + 0x40: return OK, [0, 0x11, 0x22, 0x33, 0x44]
        return OK, [0, 0x4005B8C4, 0, 0, 0x40E4F3F8]
    def write16(self, off, words):
        self.mem[off] = list(words); self.writes.append(off)
        if off == drv.INST_OFF: self.inst_written = True
        if off == drv.BUF_OFF + 0x20 and list(words)[0] == drv.COUNTER_SEED: self.seeded = True
        return OK, None
class VIO:
    def __init__(self, link): self.link = link
    def generation(self): return self.link.gen
    def read16(self, off):
        if off in self.link.mem: return OK, list(self.link.mem[off])
        return OK, [0x4005B8C4, 0, 0, 0x40E4F3F8]
    def write16(self, off, words):
        self.link.mem[off] = list(words); return OK, None
    def cmd_data(self, op, params):
        if op == 0x1007: return OK, None, b"\x00" * 12
        if op == 0x1008: self.link.triggers += 1; return OK, None, b""
        return OK, None, b""
code = open(os.path.join(PAYLOAD_DIR, "t422_read_code.bin"), "rb").read()
table_va = int(json.loads(open(os.path.join(PAYLOAD_DIR, "t422_manifest.json")).read())["table_va"], 16)
ent = [(0x40E48C2C, 4, drv.desc_for(0x40E48C2C))]
def make_clock(vals):
    it = iter(vals)
    def c():
        try: return next(it)
        except StopIteration: return vals[-1]
    return c
silent = lambda *a, **k: None
def run(clockvals, restore_wrap=None):
    link = VLink(); io = VIO(link)
    real = mod._zp_restore
    if restore_wrap: mod._zp_restore = restore_wrap
    try:
        return drv.run_one_round(link, io, mod, [io.generation()], code, table_va, ent,
                                 0x3801, 1, clock=make_clock(clockvals), print_fn=silent)
    finally: mod._zp_restore = real

# R1/R2 normal round
rec, data, ab = run([500.0, 500.05])
chk("R1/R2: normal round completes, 7 fields, status==1 count==4, restore PASS",
    rec is not None and set(rec) == {"start", "end", "duration", "status", "count", "sentinel", "hook_restore"}
    and rec["status"] == 1 and rec["count"] == 4 and rec["hook_restore"] == "PASS" and ab is False,
    f"rec={rec} ab={ab}")
lnk = VLink(); io0 = VIO(lnk)
drv.run_one_round(lnk, io0, mod, [0], code, table_va, ent, 0x3801, 1, clock=make_clock([1.0, 1.0]), print_fn=silent)
chk("R1: run wrote the read image at INST_OFF + armed the hook slot",
    drv.INST_OFF in lnk.writes and drv.ZP_HOOK_OFF in lnk.writes, f"writes[:5]={lnk.writes[:5]}")
# R3 boundary: exactly 30.0 continues, 30.5 aborts (driver's simulate only showed 50s)
rec30, _, ab30 = run([600.0, 630.0])
chk("R3: duration exactly 30.0 CONTINUES (strict >)", ab30 is False and abs(rec30["duration"] - 30.0) < 1e-9)
rec305, _, ab305 = run([600.0, 630.5])
chk("R3: duration 30.5 ABORTS in the real loop (breach enforced, not predicate-only)",
    ab305 is True and rec305 is not None)
# R2 bad-restore at PAYLOAD stage (driver's --simulate fails at the gadget restore;
# this one exercises the final restore CHECK + 7-field hook_restore=FAIL)
calls = [0]
def fail_second(io_, emit=None):
    calls[0] += 1
    if calls[0] == 1: return mod.__dict__["_zp_restore"](io_, emit) if False else real_restore(io_, emit)
    return False, (0, 0, 0, 0)
real_restore = mod._zp_restore
recb, _, abb = run([700.0, 700.05], restore_wrap=fail_second)
chk("R2: bad PAYLOAD restore FAILS the round (hook_restore=FAIL, aborted)",
    abb is True and recb is not None and recb["hook_restore"] == "FAIL", f"rec={recb}")
# R3 breach round restored BEFORE abort (restore calls == 2)
calls2 = [0]
def counting(io_, emit=None):
    calls2[0] += 1; return real_restore(io_, emit)
recbr, _, abbr = run([800.0, 850.0], restore_wrap=counting)
chk("R3: breach round restored+verified BEFORE abort (2 restore calls, PASS)",
    abbr is True and recbr is not None and recbr["hook_restore"] == "PASS" and calls2[0] == 2,
    f"calls={calls2[0]}")
# R4 C-3 re-guard: generation bump forces a brn_guard call and updates guarded_at
guard_calls = [0]
def counting_guard(io_, emit=None):
    guard_calls[0] += 1; return True
real_guard = mod.brn_guard
mod.brn_guard = counting_guard
try:
    lnk2 = VLink(); io2 = VIO(lnk2); lnk2.gen = 1
    g = [0]  # guarded at gen 0, live gen is 1
    ok = drv.arm(mod, lnk2, io2, g, drv.MERGED_GADGET, 0x4005B8C4)
    chk("R4: C-3 arm after reconnect re-guards (guard called, guarded_at updated, arm proceeds)",
        ok is True and guard_calls[0] == 1 and g[0] == 1, f"ok={ok} calls={guard_calls[0]} g={g}")
    # armed-slot case: reconnect with expect0 != worker restores instead of guarding
    guard_calls[0] = 0
    mod.brn_guard = counting_guard
    lnk3 = VLink(); io3 = VIO(lnk3); lnk3.gen = 5
    g3 = [0]
    ok3 = drv.arm(mod, lnk3, io3, g3, drv.MERGED_GADGET, 0xDEADBEEF)
    chk("R4: C-3 reconnect with slot armed restores & stops (no guard, no arm)",
        ok3 is False and guard_calls[0] == 0, f"ok={ok3} calls={guard_calls[0]}")
finally:
    mod.brn_guard = real_guard
# R4 wr enforcement negatives + positive
def wr_refuses(off, words):
    try: drv.wr(VLink(), off, words); return False
    except RuntimeError: return True
    except Exception: return False
chk("R4: wr refuses RECORD_HI zone (off 0x100)", wr_refuses(0x100, [0]))
chk("R4: wr refuses off-span write (off 0x500)", wr_refuses(0x500, [0]))
chk("R4: wr allows in-span hook write", drv.wr(VLink(), drv.ZP_HOOK_OFF, [0x4005B8C4, 0, 0, 0]) is True)
class BadReadbackLink(VLink):
    def read16(self, off):
        c, p = super().read16(off)
        if off == drv.INST_OFF and p is not None and len(p) >= 5: return c, [p[0], p[1] ^ 1, p[2], p[3], p[4]]
        return c, p
chk("R1: wr_blocks returns False on readback mismatch (verify bites)",
    drv.wr_blocks(BadReadbackLink(), drv.INST_OFF, b"\x01" * 16) is False)
# Address/base mutants (owner F107 gate): wrong EXPECTED BASE in the arm compare must refuse
lnk4 = VLink(); io4 = VIO(lnk4)
chk("R4: address/base mutant — arm with wrong expect0 (0xDEADBEEF) refuses (baseline compare bites)",
    drv.arm(mod, lnk4, io4, [0], drv.MERGED_GADGET, 0xDEADBEEF) is False and drv.ZP_HOOK_OFF not in lnk4.writes)
# Status-compare mutant: payload refuses (status 0xE0) -> round REFUSED/STALE, aborted
class RefuseLink(VLink):
    def read16(self, off):
        if off == drv.BUF_OFF + 0x20 and self.triggers >= 3:
            return OK, [0, drv.COUNTER_SEED + 1, 0xE0, 0, 0]
        return super().read16(off)
lnk5 = RefuseLink(); io5 = VIO(lnk5)
recr, _, abr = drv.run_one_round(lnk5, io5, mod, [0], code, table_va, ent, 0x3801, 1,
                                 clock=make_clock([900.0, 900.05]), print_fn=silent)
chk("R1: status-compare mutant — 0xE0 REFUSED/STALE aborts the round (no silent success)",
    abr is True and recr is not None and recr["status"] == 0xE0)
# R5 table cap boundary
chk("R5: 7 entries accepted by driver", len(drv.make_table(drv.sweep_chunk_table(0x78000000, 7))) > 0)
def refuses8():
    try: drv.make_table([(0x40E48C2C, 4, drv.desc_for(0x40E48C2C))] * 8); return False
    except drv.TableConstructionRefused: return True
chk("R5: 8 entries refused (matches payload bhs >=8)", refuses8())
chk("R5: payload cmp r1,#8 (bhs refuses count>=8) present in code bytes",
    struct.pack("<I", 0xE3510008) in code and struct.pack("<I", 0xE3510E16) in code)
# R6 subprocess: self-test, simulate, fail-closed variants (correct-go --run NOT executed)
PY = sys.executable
def run_cli(*args):
    r = subprocess.run([PY, DRIVER, *args], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)
rc, out = run_cli("--self-test"); chk("R6: --self-test 20/20", rc == 0 and "20/20" in out, out.strip().splitlines()[-1] if out else "")
rc, out = run_cli("--simulate"); chk("R6: --simulate 3/3 groups pass", rc == 0 and "3/3 groups pass" in out)
rc, out = run_cli("--run", "--go", "OWNER-GO-T422-KEYSWAP-READ")
chk("R6: --run correct-go/no-attestation rc2 fail-closed (nothing sent)", rc == 2 and "nothing sent" in out)
rc, out = run_cli("--run", "--go", "WRONG", "--attestation", "x")
chk("R6: --run wrong-go rc2 fail-closed before any link", rc == 2 and "nothing sent" in out)
rc, out = run_cli("--dry-run"); chk("R6: --dry-run rc0", rc == 0)

print(f"\nVALIDATION: {PASS[0]} pass, {FAIL[0]} fail (of {PASS[0]+FAIL[0]})")
sys.exit(0 if FAIL[0] == 0 else 1)
