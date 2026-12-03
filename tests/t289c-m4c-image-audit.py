#!/usr/bin/env python3
"""T-289c: the m4c continuation image audit (offline; nothing live).

Verifies the continuation image against the mode-4 lineage: the constants,
the pinned window (capstone cross-decode), the boundary semantics of the
in-image page check, the sweep's behaviour on synthetic captures, and the
zero-pop tail integration. rc 1 on any FAIL.
"""
import hashlib
import importlib.util
import os
import struct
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


spec = importlib.util.spec_from_file_location(
    "sidc", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)

W = list(tool.MR4C_IMAGE_WORDS)
ck(len(W) == 107, "P1a the m4c image is 107 words", str(len(W)))
blob = b"".join(struct.pack("<I", w) for w in W)
ck(hashlib.sha256(blob).hexdigest() == tool.MR4C_IMAGE_SHA256, "P1b the SHA pin")
ck(tool.MR4C_IMAGE_LEN == 428, "P1c the length is 428 B")

# P2: the pinned window + the crossing adjustments
pins = {18: 0xE3A00801, 19: 0xE2813E16, 21: 0x8A000045, 22: 0xE58C303C,
        61: 0xE59C1008, 63: 0xE59C203C, 64: 0xE1510002, 65: 0x2A000003,
        69: 0xEAFFFFF8, 0: 0xE59FC188, 6: 0xE59F2174, 8: 0x1A000055,
        17: 0x1A000049}
for idx, want in pins.items():
    ck(W[idx] == want, f"P2 pin w{idx}", f"{W[idx]:#010x} vs {want:#010x}")
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    va = tool.MR_B_A_VA
    dis = {i.address: (i.mnemonic, i.op_str)
           for i in md.disasm(b"".join(struct.pack("<I", w) for w in W[18:24]),
                              va + 4 * 18)}
    ck(dis[va + 4 * 18][0] == "mov" and "r0, #0x10000" in dis[va + 4 * 18][1],
       "P2a w18 mov r0,#0x10000", str(dis.get(va + 4 * 18)))
    ck(dis[va + 4 * 19][0] == "add" and "r3, r1, #0x160" in dis[va + 4 * 19][1],
       "P2b w19 the end = start+0x160", str(dis.get(va + 4 * 19)))
    ck(dis[va + 4 * 22][0] == "str" and "r3, [ip, #0x3c]" in dis[va + 4 * 22][1],
       "P2c w22 the end stash", str(dis.get(va + 4 * 22)))
    dis2 = {i.address: (i.mnemonic, i.op_str)
            for i in md.disasm(b"".join(struct.pack("<I", w) for w in W[61:71]),
                               va + 4 * 61)}
    ck(dis2[va + 4 * 61][0] == "ldr" and "r1, [ip, #8]" in dis2[va + 4 * 61][1],
       "P2d w61 the start from the request", str(dis2.get(va + 4 * 61)))
    ck(dis2[va + 4 * 63][0] == "ldr" and "r2, [ip, #0x3c]" in dis2[va + 4 * 63][1],
       "P2e w63 the end reload", str(dis2.get(va + 4 * 63)))
except ImportError:
    ck(False, "P2 capstone available")

# P3: the boundary semantics (the in-image page check: start + 0x160 <= 0x10000)
def m4c_ok(start):
    return start + 0x160 <= 0x10000
ck(m4c_ok(0x160) and m4c_ok(0x2C0) and m4c_ok(0x420),
   "P3a the three continuation rounds pass the bound")
ck(m4c_ok(0xFEA0), "P3b the last full chunk (0xFEA0) passes")
ck(not m4c_ok(0xFEA4), "P3c past the last chunk refuses")
ck(not m4c_ok(0x10000), "P3d the page end refuses")
ck(m4c_ok(0x0), "P3e the original round-1 start still passes (the compat case)")

# P4: the sweep on synthetic captures (the m4c image selected)
tool.use_memread_layout_b()
tool.use_m4c_image()


def synth(state, arg0, arg1, data_words):
    total = (sum(data_words)) & 0xFFFFFFFF
    words = [tool.MR_REQ_MAGIC, 4, arg0, arg1, 0,
             tool.mr_request_check(4, arg0, arg1),
             0x11111111, 0x40E62C70, (tool.MR_SEED + 2) & 0xFFFFFFFF, state,
             len(data_words), total, tool.MR_RES_MAGIC,
             0, 0x6000001F, 0]    # +0x34 RES_OBS_L1 (0), +0x38 RES_CPSR, +0x3C RES_L1_POST
    words += list(data_words)
    flat = [w & 0xFFFFFFFF for w in words]
    blocks = [[flat[4 * i + j] for j in range(4)] for i in range(len(flat) // 4)]
    while len(blocks) < 26:
        blocks.append([0, 0, 0, 0])
    return tool.memread_sweep([0x11111111, 0x40E62C70,
                               (tool.MR_SEED + 2) & 0xFFFFFFFF, state],
                              blocks, 2, 4, arg0, arg1)


good = synth(1, 0x160, 0x160, [0xEA000000] * 88)
ck(good["label"] == "PASS", "P4a a well-formed m4c capture is PASS", good["label"])
ck(tool.memread_result_line(good).startswith("ROUND RESULT: MEMREAD PASS"),
   "P4b the PASS result line")
ref = synth(0xE0, 0xFEA4, 0x160, [0] * 88)
ck(ref["label"] == "REFUSED", "P4c the out-of-bound start is REFUSED", ref["label"])
ck("MEMREAD REFUSED" in tool.memread_result_line(ref), "P4d the REFUSED result line")

# P5: the zero-pop integration
zp = tool.zp_image()
idx = [i for i, w in enumerate(zp) if w == tool.ZP_WORKER]
ck(len(idx) == 1 and zp[idx[0] - 2] == 0xE59FF000 and zp[idx[0] - 1] == 0xE320F000
   and zp[idx[0] + 1] == tool.MR_OUT_VA,
   "P5 the k1 tail patch + the shape hold for the m4c image")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
sys.exit(1 if FAILS else 0)
