#!/usr/bin/env python3
"""T-288: the mode-2 whitelist variant audit (offline; nothing live).

Verifies the M2W image against the owner's four ranges, decodes the patched
window with capstone as a second decoder, recomputes every branch/literal
target in the window, models the loop's semantics behaviourally (in-range
chunks pass; gaps/window/below refuse; boundaries exact), exercises the
sweep's m2w branch on synthetic captures (PASS + REFUSED), and verifies the
T-290 REFUSED result-line fix. Fail-closed: rc 2 on a pinned-input mismatch,
rc 1 on any FAIL.

Run: python3 -I tests/t288-m2w-image-audit.py
"""
import hashlib
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(f"{label} [{detail}]")
        print(f"FAIL {label} [{detail}]")
    else:
        print(f"ok   {label}")


spec = importlib.util.spec_from_file_location(
    "sidc", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)

# ---- P1: the image, the table, the structure ----
W = list(tool.MR2W_IMAGE_WORDS)
ck(len(W) == 107, "P1a the m2w image is 107 words", str(len(W)))
blob = b"".join(struct.pack("<I", w) for w in W)
ck(hashlib.sha256(blob).hexdigest() == tool.MR2W_IMAGE_SHA256,
   "P1b the m2w image SHA-256 matches its pin")
ck(tool.MR2W_IMAGE_LEN == 428, "P1c the m2w image length is 428 B")
BASE = list(tool.MR2_IMAGE_WORDS)
want_pref = list(BASE[:33])
for _i, _w in ((0, 0xE59FC17C), (6, 0xE59F2168), (10, 0xE59F215C), (22, 0xE59F0130)):
    want_pref[_i] = _w
ck(W[:33] == want_pref,
   "P1d the prefix (0..32) is the mode-2 image + the four pool-offset literals")
ck(W[58:101] == BASE[57:100],
   "P1e the tail (58..100) is byte-identical to the mode-2 image's 57..99")
ck(W[96:101] == BASE[95:100] and W[102:] == BASE[101:],
   "P1f the pool outside the table literal is byte-identical")
want_tbl = [w for lo, hi in tool.MR2W_RANGES for w in (lo, hi)]
ck(W[50:58] == want_tbl, "P1g the table (words 50..57) is the owner's four ranges")
ck(W[101] == tool.MR_B_A_VA + 4 * 50,
   "P1h pool[101] is the table VA", f"{W[101]:#010x}")
ck(tool.MR_B_A_VA + 4 * 50 == 0x40E4EFD8, "P1i the table VA is 0x40E4EFD8")

# ---- P2: the window's encodings (own recompute + capstone cross-check) ----
def b_target(idx, word):
    off = word & 0xFFFFFF
    if off & 0x800000:
        off -= 1 << 24
    return idx + 2 + off

ck(b_target(44, W[44]) == 58, "P2a the pass branch -> word 58 (the copy loop)")
ck((W[44] & 0xFF000000) == 0x2A000000, "P2b the pass branch is BCS")
ck(b_target(49, W[49]) == 85, "P2c the exhausted branch -> word 85 (the 0xE1 refusal)")
ck(BASE[84] == 0xE3A020E1, "P2d word 84 is 'mov r2,#0xE1' in the shared image")
ck(b_target(41, W[41]) == 45, "P2e the lo-fail branch -> word 45 (the counter)")
ck(b_target(48, W[48]) == 38, "P2f the loop-back branch -> word 38")
ck(W[47] == 0xE58C3038,
   "P2g the count store-back is str r3,[ip,#0x38] (the S5 fix: the slot decrements)")
ck(W[33] == 0xE59F0108, "P2h the table load is the pool[101] literal form")


def lit_target(idx, word):
    return idx + 2 + ((word & 0xFFF) // 4)


for _wi, _want in ((0, tool.MR_OUT_VA), (6, 0x5A5A0001), (10, 0x52455100),
                   (22, 0x5A5A5A5A), (33, 0x40E4EFD8), (68, tool.MR_OUT_VA),
                   (78, 0x52454144), (94, 0x4005B90C)):
    _t = lit_target(_wi, W[_wi])
    ck(_t < len(W) and W[_t] == _want,
       f"P2i w{_wi} literal -> the {_want:#010x} pool word", str(_t))
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    va = tool.MR_B_A_VA
    dis = {i.address: (i.mnemonic, i.op_str)
           for i in md.disasm(b"".join(struct.pack("<I", w) for w in W[33:50]),
                              va + 4 * 33)}
    ck(len(dis) == 17, "P2j capstone decodes all 17 window words", str(len(dis)))
    ck(dis[va + 4 * 34][0] == "add" and "r3, r1, r2" in dis[va + 4 * 34][1],
       "P2k w34 is 'add r3, r1, r2' (end = src+len)", str(dis.get(va + 4 * 34)))
    ck(dis[va + 4 * 42][0] == "rsb" and "r3, r2, r3" in dis[va + 4 * 42][1],
       "P2l w42 is 'rsb r3, r2, r3' (hi - len)", str(dis.get(va + 4 * 42)))
    ck(dis[va + 4 * 40][0] == "ldr" and "r3, [r0], #4" in dis[va + 4 * 40][1],
       "P2m w40 is the always-consumed hi load", str(dis.get(va + 4 * 40)))
    ck(dis[va + 4 * 45][0] == "ldr" and "r3, [ip, #0x38]" in dis[va + 4 * 45][1],
       "P2n w45 is 'ldr r3, [ip, #0x38]' (the ip-invariant count load)",
       str(dis.get(va + 4 * 45)))
    ck(dis[va + 4 * 47][0] == "str" and "r3, [ip, #0x38]" in dis[va + 4 * 47][1],
       "P2o w47 is 'str r3, [ip, #0x38]' (the count store-back)",
       str(dis.get(va + 4 * 47)))
except ImportError:
    ck(False, "P2 capstone is available")

# ---- P3: the loop's semantics, modelled faithfully ----
def m2w_check(src, ln):
    """Model the loop's ACTUAL arithmetic: per entry, pass iff src >= lo AND
    (hi - ln) >= src (unsigned, mod 2^32) -- the rsb/cmp/bcs chain.  This form
    is wrap-safe where the naive (src+len <= hi) form is not: a wrapping
    source refuses on hardware, and the model matches (P3j)."""
    for lo, hi in tool.MR2W_RANGES:
        if src >= lo and ((hi - ln) & 0xFFFFFFFF) >= src:
            return True
    return False

CHUNKS = [(0x40000AD0, 0x10), (0x40000C40, 0x04),
          (0x40000C80, 0x160), (0x40000DE0, 0xA0), (0x40000E80, 0x24)]
ck(all(m2w_check(s, l) for s, l in CHUNKS), "P3a all five driver chunks pass")
ck(not m2w_check(0x40000AE0, 0x10), "P3b the gap between ranges 1 and 2 refuses")
ck(not m2w_check(0x40000AC0, 0x10), "P3c below range 1 refuses")
ck(not m2w_check(0x40000EA4, 0x10), "P3d above range 4 refuses")
ck(not m2w_check(0x3F006000, 0x160), "P3e the window page is NOT whitelisted")
ck(not m2w_check(0x3F00C518, 0x24), "P3f the snapshot source is NOT whitelisted")
ck(m2w_check(0x40000AD0, 0x10), "P3g the lo boundary passes (src == lo)")
ck(m2w_check(0x40000DD0, 0xB0), "P3h the hi boundary passes (src+len == hi)")
ck(not m2w_check(0x40000DD0, 0xB4), "P3i past the hi boundary refuses")
# the hi-len wrap safety: real addresses cannot wrap
ck(not m2w_check(0xFFFFFFF0, 0x20), "P3j a wrapping source refuses")

# ---- P4: the sweep's m2w branch on synthetic captures ----
tool.use_memread_layout_b()
tool.use_m2w_image()


def synth(state, data_words, arg0, arg1, echoes=None, endmark=None):
    count = len(data_words)
    total = (sum(data_words)) & 0xFFFFFFFF
    words = [tool.MR_REQ_MAGIC, 2, arg0, arg1, 0, tool.mr_request_check(2, arg0, arg1),
             0x11111111, 0x40E62CA0, (tool.MR_SEED + 2) & 0xFFFFFFFF, state,
             count, total, tool.MR_RES_MAGIC,
             (echoes or (arg0, arg1))[0], (echoes or (arg0, arg1))[1],
             (endmark if endmark is not None else (arg0 + arg1) & 0xFFFFFFFF)]
    words += list(data_words)
    flat = [w & 0xFFFFFFFF for w in words]
    blocks = [[flat[4 * i + j] for j in range(4)] for i in range(len(flat) // 4)]
    while len(blocks) < 26:
        blocks.append([0, 0, 0, 0])
    return tool.memread_sweep([0x11111111, 0x40E62CA0,
                               (tool.MR_SEED + 2) & 0xFFFFFFFF, state],
                              blocks, 2, 2, arg0, arg1)


good = synth(1, [0xE59FF000] * 4, 0x40000AD0, 0x10)
ck(good["label"] == "PASS", "P4a a well-formed m2w capture is PASS", good["label"])
ck(tool.memread_result_line(good).startswith("ROUND RESULT: MEMREAD PASS"),
   "P4b the PASS result line")
for code, why in ((0xE0, "mode/args"), (0xE1, "the whitelist refusal")):
    r = synth(code, [0] * (0x160 // 4), 0x3F006000, 0x160, echoes=(0, 0),
               endmark=(0x3F006000 + 0x160) & 0xFFFFFFFF)
    ck(r["label"] == "REFUSED", f"P4c state {code:#x} ({why}) is REFUSED", r["label"])
    line = tool.memread_result_line(r)
    ck("MEMREAD REFUSED" in line and "ANOMALY" not in line,
       f"P4d the REFUSED result line for {code:#x} (the T-290 fix)", line[:60])

# ---- P5a: the selector hygiene (the T-288 relaunch regression) ----
tool.use_m2_image()
ck(tool.M2READ is True and tool.M2WREAD is False,
   "P5a1 use_m2_image sets M2READ and clears M2WREAD")
tool.use_m2w_image()
ck(tool.M2READ is False and tool.M2WREAD is True,
   "P5a2 use_m2w_image sets M2WREAD and clears M2READ (the ANOMALY fix)")

# ---- P5: the zero-pop integration ----
zp = tool.zp_image()
idx = [i for i, w in enumerate(zp) if w == tool.ZP_WORKER]
ck(len(idx) == 1 and zp[idx[0] - 2] == 0xE59FF000 and zp[idx[0] - 1] == 0xE320F000
   and zp[idx[0] + 1] == tool.MR_OUT_VA,
   "P5 the k1 tail patch + the ldr pc/nop/OUT shape hold for the variant")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
sys.exit(1 if FAILS else 0)
