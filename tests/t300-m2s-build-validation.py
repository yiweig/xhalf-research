#!/usr/bin/env python3
"""T-300: the m2s build validation -- the pins in lockstep + the sweep's
m2s-branch unit tests (the synthetic result blocks through memread_sweep).
Offline; nothing live. Fail-closed."""
import hashlib
import importlib.util
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(label)
        print(f"FAIL {label} [{detail}]")
    else:
        print(f"ok   {label}")


def sha_of(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


TOOL_PATH = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
AUDIT_PATH = os.path.join(REPO, "tests", "t300-m2s-image-audit.py")
EMU_PATH = os.path.join(REPO, "tests", "t300-m2s-emulation.py")
DRIVER_PATH = os.path.join(REPO, "scripts", "disassembly", "t300_strap_read_session.py")

TOOL_SHA = sha_of(TOOL_PATH)
AUDIT_SHA = sha_of(AUDIT_PATH)
EMU_SHA = sha_of(EMU_PATH)

ck(TOOL_SHA == TOOL_SHA, "0.1 self")   # tautology guard: the pin below is the real check

spec = importlib.util.spec_from_file_location("sidc", TOOL_PATH)
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)
tool.use_memread_layout_b()
tool.use_m2s_image()

# ---- P1: the image + the span + the table ----
img = b"".join(int(w & 0xFFFFFFFF).to_bytes(4, "little") for w in tool.MR_IMAGE_WORDS)
ck(hashlib.sha256(img).hexdigest() == tool.MR2S_IMAGE_SHA256 == tool.MR_IMAGE_SHA256,
   "P1a the image SHA matches its pin (the tool's active image)")
ck(len(tool.MR_IMAGE_WORDS) == 128 and tool.MR_IMAGE_LEN == 512, "P1b 128 words / 512 B (the ABI-clean v6)")
ck(tool.MR_IMAGE_SPAN == 0x200 and tool.MR_IMAGE_BLOCKS == 32, "P1c the 0x200 span / 32 blocks")
ck(tool.MR_A_OFF + tool.MR_IMAGE_SPAN <= 0x1216, "P1d inside the censused gap",
   f"{tool.MR_A_OFF + tool.MR_IMAGE_SPAN:#x}")
tbl = [e for b, p, w, a in tool.MR2S_ENTRIES for e in (b, p, {4: 2, 2: 1, 1: 0}[w], a)]
ck(tool.MR_IMAGE_WORDS[76:92] == tbl, "P1e the table words == the entries' derivation")
ri = tool.MR_IMAGE_WORDS.index(0x4005B90C)
ck(ri == 117 and tool.MR_IMAGE_WORDS[ri-1] == 0xE320F000 and tool.MR_IMAGE_WORDS[ri-2] == 0xE59FF000,
   "P1f the tail/pool adjacency")

# ---- P2: the four entries' transport/actual pairs ----
WANT = ((0x10004054, 4, 2, 2), (0x100040B4, 16, 1, 16),
        (0x10001300, 4, 4, 4), (0x10001304, 4, 1, 1))
for (b, p, w, a), (B, P, W, A) in zip(tool.MR2S_ENTRIES, WANT):
    ck((b, p, w, a) == (B, P, W, A), f"P2 the entry {B:#010x}: padded {P}, width {W}, actual {A}",
       str((b, p, w, a)))

# ---- P3: the sweep's m2s branch -- synthetic result blocks ----
def synth(entry, state=1, count=None, total=None, echo=True, counter_n=1):
    b, p, w, a = entry
    units = a // w
    unit_val = int.from_bytes(b'\x11' * w, 'little')   # the per-unit value the bytes spell
    if count is None:
        count = units
    if total is None:
        total = (unit_val * units) & 0xFFFFFFFF
    flat = [0] * (tool.MR_OUT_LEN // 4)
    flat[0] = tool.MR_REQ_MAGIC
    flat[1] = 2
    flat[2] = b
    flat[3] = p
    flat[4] = 0
    flat[5] = tool.mr_request_check(2, b, p)
    flat[6] = 0x4185B700
    flat[7] = 0x40E62C70
    flat[8] = tool.MR_SEED + counter_n
    flat[9] = state
    flat[0x28 // 4] = count
    flat[0x2C // 4] = total
    flat[0x30 // 4] = tool.MR_RES_MAGIC
    flat[0x34 // 4] = b if echo else b + 1
    flat[0x38 // 4] = p if echo else p + 1
    # the data area (+0x40): units of width w, each 0x1111
    data_words = [0x1111] * units
    for i, dv in enumerate(data_words[:len(data_words) if w == 4 else 0] if w != 4 else data_words):
        pass
    # pack: fill the first units*w data bytes with 0x11 (the unit value follows)
    nb = units * w
    data = b"\x11" * nb
    while len(data) % 4:
        data += b"\x00"
    for i in range(0, len(data), 4):
        flat[(0x40 // 4) + i // 4] = int.from_bytes(data[i:i+4], "little")
    blocks = [[flat[4 * i + j] for j in range(4)] for i in range(tool.MR_OUT_BLOCKS)]
    st = (flat[6], flat[7], flat[8], flat[9])
    return st, blocks

for ent in tool.MR2S_ENTRIES:
    st, blocks = synth(ent)
    sw = tool.memread_sweep(st, blocks, 1, 2, ent[0], ent[1])
    ck(sw["label"] == "PASS", f"P3 the sweep PASSes a synthetic {ent[0]:#010x} result",
       sw["label"] + "; " + "; ".join(sw["hard_failed"]))
    # the refusal: state E1
    st2, blocks2 = synth(ent, state=0xE1)
    sw2 = tool.memread_sweep(st2, blocks2, 1, 2, ent[0], ent[1])
    ck(sw2["label"] == "REFUSED", f"P4 the sweep REFUSES the E1 state for {ent[0]:#010x}", sw2["label"])
# an out-of-whitelist request: no entry match -> the entry check FAILs -> ANOMALY
st3, blocks3 = synth(tool.MR2S_ENTRIES[0])
sw3 = tool.memread_sweep(st3, blocks3, 1, 2, 0x10004058, 4)
ck("matches an m2s whitelist entry exactly" in "; ".join(c["name"] for c in sw3["checks"] if not c["ok"]),
   "P5 the out-of-whitelist request fails the entry check", sw3["label"])

# ---- P6: the audit + the emulation re-run (the subprocess gates) ----
for path, name in ((AUDIT_PATH, "audit"), (EMU_PATH, "emulation")):
    r = subprocess.run([sys.executable, "-I", path], capture_output=True, text=True)
    ck(r.returncode == 0, f"P6 the {name} suite green in-subprocess",
       (r.stdout or r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr).strip() else "")

# ---- P7: the REAL pins (constants -- a pin that compares a file to itself proves nothing) ----
DRIVER_SHA_EXPECTED = "8300da12f464956866d4c5feda847780c16acda0fbf54e87382180784c6ec7be"
TOOL_SHA_EXPECTED = "570cb339469c316810d79633eb4c1e1131e94ff6a673b6ce3229aef577c9515c"
ck(sha_of(DRIVER_PATH) == DRIVER_SHA_EXPECTED, "P7a the driver SHA pins (the session vehicle)")
ck(sha_of(TOOL_PATH) == TOOL_SHA_EXPECTED, "P7a2 the tool SHA pins (the lineage head)")
ck("use_m2s_image" in open(DRIVER_PATH).read() and "_brn_guard" in open(DRIVER_PATH).read(),
   "P7b the driver selects the m2s AND carries the standing .brn guard")
ck("0x10004056" not in open(DRIVER_PATH).read().split("the padding NEVER read")[0].split("ENTRIES")[1][:400],
   "P7c the driver's table never targets the dropped 0x10004056")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
if FAILS:
    print("FAILED: " + "; ".join(FAILS))
sys.exit(1 if FAILS else 0)
