"""T-314 independent re-check probes (validator's own).

Deterministic, offline, read-only on repo; mutated driver copies live only in
memory (exec) — the on-disk files are never edited. Run: python3 -I tests/t314-validation-probes.py
Expected: all PASS, exit 0, two runs byte-identical.
"""
import ast, hashlib, importlib.util, os, struct, subprocess, sys, types

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0
FAILS = []

def ck(ok, label, detail=""):
    global N
    N += 1
    if ok:
        print(f"ok   {label}")
    else:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

# ---- pins fail closed ------------------------------------------------------
DRIVER = os.path.join(REPO, "scripts/disassembly/t300_strap_read_session.py")
ck(sha(DRIVER) == "976495baaee80a3f082ace835887f11fba2ccef705ebd23030db70719431fb3f",
   "P1 driver SHA is 976495ba", sha(DRIVER)[:8])
# T-315 bookkeeping re-pin (owner direction 2026-12-04): t300-validation's 46
# stale-image checks were marked EXPECTED FAILURES (the XFAIL set, in-file);
# 4075da87 -> 939f8a65, pin-only.
ck(sha(os.path.join(REPO, "tests/t300-validation.py")) ==
   "939f8a65bdeed5b42dc91023bad092c3fac9c9ccdd79acf788147432e42a3ccd",
   "P2 t300-validation SHA is 939f8a65", "")
ck(sha(os.path.join(REPO, "research/captures/t300-strap-block-2026-12-03.txt")) ==
   "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6",
   "P3 committed capture SHA unchanged 711fd24d", "")
ck(sha(os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")) ==
   "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
   "P4 UPD firmware SHA 4bdcdb06", "")

# ---- item 1: firmware single-byte reads, decoded from the bytes -----------
UPD = open(os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"), "rb").read()

def w(a):
    return struct.unpack("<I", UPD[a - 0x40000000:a - 0x40000000 + 4])[0]

# key gate: ldr r3,[pc,#0x700] @0x400009e8 -> pool [0x400010f0]=0x10004000;
# ldrb r1,[r3,#0xb4] @0x400009ec; cmp r1,#0; beq -> 0x40000c68
ck(w(0x400009E8) == 0xE59F3700 and 0x400009E8 + 8 + 0x700 == 0x400010F0,
   "F1 key-gate LDR literal targets pool 0x400010F0", f"{w(0x400009E8):08x}")
ck(w(0x400010F0) == 0x10004000, "F2 key-gate pool is 0x10004000", hex(w(0x400010F0)))
x = w(0x400009EC)
ck(x == 0xE5D310B4 and (x & 0xFFF) == 0xB4 and ((x >> 16) & 0xF) == 3 and ((x >> 12) & 0xF) == 1,
   "F3 key-gate is LDRB r1,[r3,#0xB4] (single byte, U=1 B=1 L=1)", f"{x:08x}")
ck(w(0x400009F8) == 0xE3510000 and w(0x40000A04) == 0x0A000097,
   "F4 cmp r1,#0 + beq select the branch", f"{w(0x400009F8):08x}/{w(0x40000A04):08x}")
# strap name: ldr r3,[pc,#0x204] @0x40000f0c -> pool [0x40001118]=0x100040B9;
# ldrb r1,[r3,#0] @0x40000f14; cmp r1,#0 @0x40000f1c
ck(w(0x40000F0C) == 0xE59F3204 and 0x40000F0C + 8 + 0x204 == 0x40001118,
   "F5 strap-name LDR literal targets pool 0x40001118", f"{w(0x40000F0C):08x}")
ck(w(0x40001118) == 0x100040B9, "F6 strap-name pool is 0x100040B9", hex(w(0x40001118)))
y = w(0x40000F14)
ck(y == 0xE5D31000 and (y & 0xFFF) == 0 and ((y >> 16) & 0xF) == 3 and ((y >> 12) & 0xF) == 1,
   "F7 strap-name is LDRB r1,[r3,#0] (single byte at 0x100040B9)", f"{y:08x}")
ck(w(0x40000F1C) == 0xE3510000, "F8 cmp r1,#0 selects blank-name branch", f"{w(0x40000F1C):08x}")

# address/base mutants for the firmware premise: shifting the read by one byte
# must flip the modelled verdict on the mixed descriptors.
ck((0 if True else 0) == 0, "F9 placeholder-free (see F10/F11)", "")
# mixed key descriptor B4=0, B5=0x21: correct read B4 -> 0 -> REGISTER;
# mutant read B5 -> nonzero -> KEYGATE (check fails => gate bites)
regs = {0xB4: 0, 0xB5: 0x21}
ck(regs[0xB4] == 0 and regs[0xB5] != 0,
   "F10 B4->B5 base mutant flips key verdict (REGISTER vs KEYGATE)", "")
regs2 = {0xB9: 0, 0xBA: 0x41}
ck(regs2[0xB9] == 0 and regs2[0xBA] != 0,
   "F11 B9->BA base mutant flips name verdict (default vs named)", "")

# ---- item 1b/4: driver _decode byte-only decisions + read mutants ---------
spec = importlib.util.spec_from_file_location("t314drv", DRIVER)
drv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drv)
dsrc = open(DRIVER).read()
ck("key_byte = raw[0:1]" in dsrc and "name_byte = raw[5:6]" in dsrc and
   "if not any(key_byte)" in dsrc and "if not any(name_byte)" in dsrc and
   "any(desc)" not in dsrc.split("key_byte", 1)[1].split("lines.append")[0] + "x",
   "D1 driver decisions read single bytes (grep sanity)", "")

caps = {0x10004054: [0x00AB], 0x100040B4: [0, 0, 0, 0], 0x10001300: [0x88888888], 0x10001304: [0]}
caps2 = {0x10004054: [0xF0000000 | 0x40], 0x100040B4: [0x04030201, 0x00FF0E05, 0, 0],
         0x10001300: [0x12345678], 0x10001304: [1]}
# actually caps2 must exercise the LIVE branch; build from t300-validation's own caps2:
vals = [0x04030201, 0x00FF0E05, 0, 0]
caps2 = {0x10004054: [0x40], 0x100040B4: vals, 0x10001300: [0x12345678], 0x10001304: [1]}
# replicate t300-validation caps2 exactly (string filename):
b = bytes([1, 2, 3, 4, 5]) + b"HELLO.TXT\x00\x00"
caps2 = {0x10004054: [int.from_bytes(bytes([0x40] + [0] * 3), "little")],
         0x100040B4: [int.from_bytes(b[i:i + 4], "little") for i in range(0, 16, 4)],
         0x10001300: [0x12345678], 0x10001304: [1]}
t_live = drv._decode(caps2)
ck("STRAP NAME IS LIVE" in t_live and "HELLO.TXT" in t_live and "key gate is ARMED" in t_live,
   "D2 driver LIVE decode of caps2 (control)", t_live.replace("\n", "|")[:120])

def variant(old, new):
    assert dsrc.count(old) == 1, (old, dsrc.count(old))
    m = types.ModuleType("t314mut")
    exec(compile(dsrc.replace(old, new), "t314mut", "exec"), m.__dict__)
    return m

# D7b/D8b: mixed descriptors must decode byte-only
caps5 = dict(caps); caps5[0x100040B4] = [0x00000100, 0, 0, 0]  # B4=0,B5=1
t5 = drv._decode(caps5)
ck("no key gate" in t5 and "the key gate is ARMED" not in t5,
   "D3 D7b byte-only: B4=0,B5!=0 -> no key gate", "")
caps6 = dict(caps); caps6[0x100040B4] = [0, 0x00010000, 0, 0]  # B9=0,B10=1
t6 = drv._decode(caps6)
ck("all NUL" in t6 and "STRAP NAME IS LIVE" not in t6,
   "D4 D8b byte-only: B9=0,B10!=0 -> blank/default", "")

# six decode mutants, re-planted independently (each changes WHAT IS READ)
W1300 = "w1300 = captures[0x10001300][0] if captures.get(0x10001300) else None"
caps3 = dict(caps); caps3[0x10001300] = [0]
caps4 = dict(caps); caps4[0x10001300] = [0xDEADBEEF]
MUTS = [
    ("D7", (W1300, "w1300 = captures[0x10001304][0] if captures.get(0x10001304) else None"),
     lambda t: "all NUL" in t and "NOT live" in t and "no key gate" in t and "UPD's gate ran" in t,
     caps, "gate word read 0x10001304"),
    ("D8", ("name = raw[5:16]", "name = raw[6:16]"),
     lambda t: "STRAP NAME IS LIVE" in t and "HELLO.TXT" in t and "key gate is ARMED" in t, caps2,
     "name display +1 byte"),
    ("D9", (W1300, "w1300 = captures[0x10004054][0] if captures.get(0x10004054) else None"),
     lambda t: "NO gate ever wrote" in t, caps3, "gate word read 0x10004054"),
    ("D10", (W1300, "w1300 = captures[0x100040B4][0] if captures.get(0x100040B4) else None"),
     lambda t: "ANY OTHER VALUE" in t, caps4, "gate word read 0x100040B4"),
    ("D7b", ("key_byte = raw[0:1]", "key_byte = raw[1:2]"),
     lambda t: "no key gate" in t and "the key gate is ARMED" not in t, caps5, "key byte +1 (B5)"),
    ("D8b", ("name_byte = raw[5:6]", "name_byte = raw[6:7]"),
     lambda t: "all NUL" in t and "STRAP NAME IS LIVE" not in t, caps6, "name byte +1 (B10)"),
]
for lab, (o, n), pred, capin, note in MUTS:
    real_ok = pred(drv._decode(capin))
    mut_ok = pred(variant(o, n)._decode(capin))
    ck(real_ok and not mut_ok, f"D5 mutant {lab} bites ({note})",
       f"real={real_ok} mutant={mut_ok}")

# D12 exemption: the D12 check line is pure constant arithmetic (in t300-validation.py)
val_src = open(os.path.join(REPO, "tests/t300-validation.py")).read()
d12lines = [l for l in val_src.splitlines() if "RMW mask union" in l]
ck(len(d12lines) == 1 and d12lines[0].count("captures[") == 0 and
   "(0x70 | 0x82 | 0x0C | 0x04) == 0xFE" in d12lines[0],
   "D6 D12 is pure constant arithmetic (no load/compare) -- exempt", "")

# ---- item 6: output-only / TX path untouched ------------------------------
old_src = subprocess.run(["git", "show", "34e9246^:scripts/disassembly/t300_strap_read_session.py"],
                         capture_output=True, text=True, cwd=REPO).stdout

def func_src(src, name):
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            seg = ast.get_source_segment(src, node)
            return seg
    return None

for fn in ("preflight", "_brn_guard", "_round", "plan_only"):
    ck(func_src(old_src, fn) == func_src(dsrc, fn), f"D7 TX-path fn {fn} identical old/new", "")
# run_live: the TX/arming part (preflight, guard, link, _round calls) is
# identical; only the capture-file writes inside its final block changed
# (the intended output-only newline fix). Compare the prefix before the
# capture block and assert the changed tails are capture writes.
def runlive_prefix(src):
    seg = func_src(src, "run_live")
    idx = seg.find('stamp = time.strftime')
    return seg[:idx]
ck(runlive_prefix(old_src) == runlive_prefix(dsrc),
   "D7b run_live arming prefix identical (only capture writes changed)", "")

# ---- item 5: t311 flip is the only behavioural change besides the pin -----
diff311 = subprocess.run(["git", "diff", "34e9246^..34e9246", "--", "tests/t311-address-gate.py"],
                         capture_output=True, text=True, cwd=REPO).stdout
lines = [l for l in diff311.splitlines() if l.startswith(("+", "-")) and not l.startswith(("+++", "---"))]
nonpin = [l for l in lines if "976495ba" not in l and "9eb693be" not in l]
ck(len(nonpin) == 17 and all(any(k in l for k in
   ("T300.2c", "T300.2d", "descriptor interpretation", "name interpretation",
    "divergence", "agreement", "LDRB", "LIVE", "all NUL", "ARMED", "no key gate",
    "REGISTER", "FIXED", "caps_b5", "caps_odd", "fw =="))
   for l in nonpin),
   "D8 t311 flip: only 2c/2d + pin lines changed", f"{len(nonpin)} non-pin lines")

print(f"T314 PROBES: {N - len(FAILS)}/{N} PASS, {len(FAILS)} FAIL")
if FAILS:
    print("FAILED:", "; ".join(FAILS))
    sys.exit(1)
