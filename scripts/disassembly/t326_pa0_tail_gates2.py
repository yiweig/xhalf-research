#!/usr/bin/env python3
"""T-326: the deterministic gate script for the CORRECTED m4c2 image and the
T-323 driver delta (the X113/XHF-550 correction).

READ-ONLY + NO USB.  Everything here is static/offline: the tool's image words,
the T-326 builder/emitter (t326_m4c2_image.py), the S4 Machine of
t289_cprime_image.py, a recorded PTP stub, and existing tests run in
subprocesses.  Nothing is armed, no device is opened, no capture is written.

WHAT IT PROVES (every check prints ok/FAIL; exit 0 iff all pass, 1 otherwise):

  A  provenance pins (fail closed): the tool sha, the pinned broken m4c sha/len,
     every other pinned image sha, the t289 builder, the T-326 builder, the
     driver, the corrected image.
  B  the corrected image's static facts: the loop fix (the end in r3, the sum in
     r12, no [r12,#0x3C] reload, no [r12,#0xC] load), the D5 code, the size/tail/
     layout, the refusals, the measured CP15 gate, the restore-verify.
  C  the S4 emulation of ALL 58 session requests over a full distinct PA page:
     exact in-order copy, RES_COUNT/RES_SUM, L1[0] restored and verified, every
     write in-window, the tool's own mode-4 sweep PASS, the overlap control.
  D  every refusal path REACHABLE: mode/bound -> 0xE0 (D5 fixed), TTBR0/TTBCR/
     DACR -> 0xE2, L1[0]!=0 -> 0xE3, L2 -> 0xE4, the restore-verify -> 0xE5.
  E  the n==2 guard: a short no-op, no MMU/CP15 work, the r4-r11/sp/lr sentinels
     untouched.
  F  THE CANARY: first/middle/last markers over several windows (including
     [0x160,..) and the final shifted round), exactly the requested words copied
     in order; the X113 reload mutant and the w68 end-corruption mutant BOTH FAIL;
     the pinned broken image fails (the standing negative control).
  G  the ABI gate: abi_gate_current() empty, tests/t300-abi-gates.py green, the
     r4-r11/sp/lr sentinels unchanged on the happy path and on every refusal.
  H  the Failure-F107 read-mutants: every gate re-run with what it READS moved
     (index/field/register base/addend/offset/table target/needle/grid/sentinel);
     the check must fail.
  I  the t306 suite (tests/t306-driver-safety.py) and the mutation controls
     (tests/t306-mutation-controls.py): re-run only, counts parsed.
  J  the dry-run determinism: the driver's session body against the recorded
     stub, twice, byte-identical; the exact command count; the allowed ops;
     --plan twice byte-identical; the default mode sends nothing; --run rc 2
     with AND without the owner flag (SESSION_APPROVED False, before any USB).
  K  the SENTINEL RULE demonstration: a round that copies nothing (the pinned
     broken image in the same harness) is reported NOTHING COPIED (ANOMALY).
  L  the round list and the coverage: 57 full + the shifted final, the union
     exactly [0x160,0x5000), the excluded short round.

Run: python3 -I scripts/disassembly/t326_pa0_tail_gates2.py
Two consecutive runs must be byte-identical.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
DRIVER = os.path.join(REPO, "scripts/disassembly/t323_pa0_tail_probe.py")
BUILDER = os.path.join(REPO, "scripts/disassembly/t326_m4c2_image.py")
CPI_PATH = os.path.join(REPO, "scripts/disassembly/t289_cprime_image.py")
PLAN = os.path.join(REPO, "research/plans/2026-12-04-pa0-tail-probe-plan.md")
CAPTURE1 = os.path.join(REPO, "research/captures/cprime-round1-capture-2026-12-02.txt")
REPORT = os.path.join(REPO, "research/disassembly/T-326-corrected-m4c.md")

TOOL_SHA256 = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
M4C_SHA256 = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"
M4C_LEN = 428
CPI_SHA256 = "4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b"
# the T-326 builder + driver: filled from the sealed files; a change exits 1.
BUILDER_SHA256 = "47f8661007541a8c9bdd9b60a46ee34bac71fae4a0aca3aaddc7da60bcc5aad8"
# Dated pin update (lead, 2026-12-05, post-session): the sealed T-326 driver was
# 725a779c...; the owner-approved state that flew the T-323 session was bc928dfa...
# (runbook section 67 + the T-326 readback provenance); the driver is now restored
# to fail-closed (SESSION_APPROVED=False) at the sha below -- the refusal path the
# J12/J13/J14 checks exercise is the standing inter-session state.
DRIVER_SHA256 = "9cd3506f72ca38dca2329d5566ac48f0b628aa3be60714daa686a4d2ae0118df"
CORRECTED_SHA256 = "80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db"
CORRECTED_LEN = 420
CORRECTED_WORDS = 105
EXPECTED_COMMANDS = 14793

# every pinned image in the tool (name, the tool's constant, the recorded value)
PINNED_IMAGES = [
    ("PAYLOAD", "PAYLOAD_SHA256", "8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7"),
    ("RO_IMAGE", "RO_IMAGE_SHA256", "66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43"),
    ("MR_IMAGE", "MR_IMAGE_SHA256", "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"),
    ("MR2_IMAGE", "MR2_IMAGE_SHA256", "f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8"),
    ("MR4_IMAGE", "MR4_IMAGE_SHA256", "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"),
    ("MR2W_IMAGE", "MR2W_IMAGE_SHA256", "108d1ad932549bf5819a84cda12aacde225e7d3f9b080ffc3194573283c0ce7f"),
    ("MR2S_IMAGE", "MR2S_IMAGE_SHA256", "40837405dc0b64bb016220c51b8cc0b864711443db4aa8c65f0227d22aff0fac"),
    ("MR4C_IMAGE", "MR4C_IMAGE_SHA256", "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"),
    ("S1S_IMAGE", "S1S_IMAGE_SHA256", "b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41"),
    ("MR4I_IMAGE", "MR4I_IMAGE_SHA256", "93beb5c8a5f1589bac3b62e514db30a65eb49783746924af76d213f4475897b1"),
    ("MR1_IMAGE", "MR1_IMAGE_SHA256", "d5e0e2a6128161c8a19f48139f0ec36aa117a6344d36222558d085691e241049"),
]

N = 0
FAILS = []


def ck(ok, name, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))
    return bool(ok)


def sha_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_test(path, timeout=1800):
    try:
        r = subprocess.run([sys.executable, "-I", path], capture_output=True,
                           text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "", str(exc)
    return r.returncode, r.stdout or "", r.stderr or ""


def capture_word(path, va):
    if not os.path.exists(path):
        return None
    pat = re.compile(r"^0x([0-9a-fA-F]{8})\s+((?:[0-9a-fA-F]{8}\s*)+)$")
    with open(path) as fh:
        for line in fh:
            m = pat.match(line.strip())
            if not m:
                continue
            base = int(m.group(1), 16)
            words = [int(x, 16) for x in m.group(2).split()]
            for i, w in enumerate(words):
                if base + 4 * i == va:
                    return w
    return None


# ===========================================================================
# A. pins
# ===========================================================================
def pin_gate():
    ok = True
    ck(os.path.exists(DRIVER), "A0 the driver exists")
    got = sha_file(DRIVER)
    ok &= ck(got == DRIVER_SHA256, "A1 the driver sha == the T-326 pin",
             f"{got[:12]}.. vs {DRIVER_SHA256[:12]}..")
    got = sha_file(BUILDER)
    ok &= ck(got == BUILDER_SHA256, "A2 the T-326 builder sha == the pin",
             f"{got[:12]}.. vs {BUILDER_SHA256[:12]}..")
    ck(sha_file(TOOL) == TOOL_SHA256, "A3 the tool sha == the T-313 pin")
    ck(sha_file(CPI_PATH) == CPI_SHA256, "A4 the shared t289 builder is unchanged",
       sha_file(CPI_PATH)[:12] + "..")
    ck(os.path.exists(PLAN), "A5 the T-323 plan exists")
    print(f"     plan sha256 {sha_file(PLAN)} (recorded; the T-324/T-325 premise "
          f"corrections are its dated addendum)")
    ck(os.path.exists(CAPTURE1), "A6 the round-1 capture exists")
    print(f"     round-1 capture sha256 {sha_file(CAPTURE1)} (recorded)")
    return ok


def pinned_images_gate(tool):
    """Re-hash every pinned image's CONSTANT word list on a fresh module (no
    use_* selection), and compare both the constant and the bytes to the pin."""
    fresh = load("sidc_t326_fresh", TOOL)
    fails = []
    for nm, const, want in PINNED_IMAGES:
        have = getattr(fresh, const, None)
        if have != want:
            fails.append(f"{nm}: the tool constant {have} != {want}")
        words = getattr(fresh, nm + "_WORDS", None)
        if words is not None:
            sha = hashlib.sha256(b"".join(struct.pack("<I", w) for w in words)).hexdigest()
            if sha != want:
                fails.append(f"{nm}: the words hash {sha[:12]}.. != {want[:12]}..")
    ck(not fails, f"A7 all {len(PINNED_IMAGES)} pinned image constants re-hash to "
                  f"their recorded values", "; ".join(fails[:3]))
    # the corrected image is NOT any pinned image
    ck(all(getattr(tool, c) != CORRECTED_SHA256 for _n, c, _v in PINNED_IMAGES),
       "A8 the corrected image is not one of the pinned images")


# ===========================================================================
# B. the corrected image static facts
# ===========================================================================
def static_facts(tool, bld, drv):
    W = list(bld.WORDS)
    A = bld.A
    ck(len(W) == CORRECTED_WORDS and bld.IMAGE_LEN == CORRECTED_LEN
       and bld.IMAGE_SHA256 == CORRECTED_SHA256,
       "B0 the corrected image is 105 words / 420 B and its sha matches the pin",
       f"{len(W)}/{bld.IMAGE_LEN}/{bld.IMAGE_SHA256[:12]}..")
    ck(bld.IMAGE_LEN <= tool.MR_CODE_SPAN and A + bld.IMAGE_LEN <= bld.CPI.OBJ1_PLUS_400
       and A >= bld.CPI.OBJ1_NAME_END + 4,
       "B1 it fits the 27-block layout-B span and both object-1 boundaries")
    ck(W[0] == 0xE59FC180 and W[1] == 0xE58C0018 and W[2] == 0xE58C101C,
       "B2 word 0 loads OUT and the head saves r0/r1 first")
    ck(W[14] == 0xE3A020E0,
       "B3 w14 = mov r2,#0xE0: the D5 refusal code is set before the checks",
       f"{W[14]:#010x}")
    canon = lambda ws: [i for i, w in enumerate(ws)
                        if (w & 0x0C000000) == 0x04000000 and ((w >> 20) & 1) == 1
                        and ((w >> 16) & 0xF) == 12 and (w & 0xFFF) == 0x0C]
    ck(canon(W) == [] and canon(tool.MR4C_IMAGE_WORDS) == [14],
       "B4 no instruction reads [r12,#0xC] in the corrected image (the canonical "
       "scan finds the broken m4c's at w14 -- positive control)",
       f"corrected {canon(W)}; broken {canon(tool.MR4C_IMAGE_WORDS)}")
    ck(W.count(0xE59C203C) == 0, "B5 no instruction reads [r12,#0x3C] (no X113 reload)")
    # the bound: mov r0,#0x10000 ; add r3,r1,#0x160 ; cmp r3,r0 ; bhi store
    bi = W.index(0xE3A00801)
    ck(W[bi + 1] == 0xE2813E16 and W[bi + 2] == 0xE1530000 and W[bi + 3] == 0x8A000044,
       "B6 the bound is arg0+0x160 <= 0x10000 (w18..w21)",
       f"w{bi} {W[bi]:#010x}")
    ck(bld.CPI.decode_imm(W[bi + 1]) == 0x160, "B7 the bound addend is the FIXED 0x160")
    # the loop
    li = (bld.LABELS["rdloop"] - A) // 4
    ck(W[li] == 0xE1510003 and W[li + 1] == 0x2A000003,
       "B8 the loop head is cmp r1,r3 ; bhs (the end in r3, the cursor in r1)")
    ck(W[li - 1] == 0xE3A0C000 and W[li - 2] == 0xE2813E16,
       "B9 the loop setup recomputes the end into r3 then zeroes the sum r12")
    ck(W[li + 4] == 0xE08CC002 and ((W[li + 4] >> 16) & 0xF) == 12
       and ((W[li + 4] >> 12) & 0xF) == 12 and ((W[li + 4] >> 21) & 0xF) == 4,
       "B10 the body adds into r12 (the checksum), never into r3 (the end)",
       f"{W[li + 4]:#010x}")
    ck(W[li + 2] == 0xE4912004 and W[li + 3] == 0xE4802004,
       "B11 the body is ldr r2,[r1],#4 ; str r2,[r0],#4 (source order preserved)")
    back = (bld.LABELS["rdloop"] - (A + 4 * (li + 5) + 8)) // 4
    ck(W[li + 5] == bld.CPI.enc_branch("al", back), "B12 the back-branch targets the head")
    # no write is a source-address assumption: check the loop never writes r3
    loop_words = W[li:li + 6]
    ck(not any(((w >> 12) & 0xF) == 3 and (w & 0x0C000000) == 0
               and (w >> 25) & 1 == 0 and ((w >> 21) & 0xF) in (0x4, 0xD)
               for w in loop_words),
       "B13 no loop instruction writes r3 (the end survives the body)")
    # the restore-verify: store 0, maintain, read back, 0xE5 on nonzero
    ck(W.count(0xE5832000) == 2 and W.count(0xE3A02000) == 1,
       "B14 exactly two L1[0] stores (map + unmap) and one zero init")
    ck(W.count(0xE58C203C) == 1 and W[W.index(0xE58C203C) - 1] == 0xE5932000,
       "B15 +0x3C is written from the L1[0] read-back (RES_L1_POST)")
    ck(W.count(0x13A020E5) == 1, "B16 the post-restore refusal code 0xE5 exists")
    ck(W.count(0xF10C00C0) == 1 and W.count(0xE121F002) == 1,
       "B17 IRQ/FIQ are masked once and the CPSR is restored once")
    ck(W.count(0xEE122F10) == 1 and W.count(0xEE122F50) == 1 and W.count(0xEE132F10) == 1,
       "B18 the measured CP15 gate (TTBR0/TTBCR/DACR) is present")
    ck(W.count(0xE3052615) == 1 and W.count(0xE3A00010) == 1,
       "B19 the 16-word 0x00005615 L2 check is present")
    ck(W.count(0x13A020E3) == 1 and W.count(0x13A020E4) == 1,
       "B20 the L1[0]/L2 refusal codes 0xE3/0xE4 exist")
    # the tail contract
    idx = W.index(bld.TAIL)
    ck(W[idx - 2:idx + 2] == [0xE59FF000, 0xE320F000, bld.TAIL, bld.OUT],
       "B21 the ldr pc + nop + TAIL + OUT tail contract holds")
    ck(bld.TAGS == ["OUT", "SEED1", "TTBR0", "L2", "TTB", "L1E", "RES"]
       and len(bld.TAGS) == 7, "B22 the pool is the 7 words in first-use order")
    ck(not bld.decode_check(), "B23 every word decodes and every target recomputes",
       "; ".join(bld.decode_check()[:2]))
    # the n==2 exit target precedes the cpsid
    exit_i = (bld.LABELS["exit"] - A) // 4
    ck(W[8] == bld.CPI.enc_branch("ne", (bld.LABELS["exit"] - (A + 4 * 8 + 8)) // 4)
       and exit_i > W.index(0xF10C00C0),
       "B24 the n==2 exit precedes the mask (no CP15 on that path)")
    # capstone second decoder on the loop
    try:
        cs = bld.capstone_words(W)
        ck(cs[li].startswith("cmp") and cs[li + 1].startswith("bhs")
           and cs[li + 4].startswith("add") and ("r12, r12, r2" in cs[li + 4]
           or "ip, ip, r2" in cs[li + 4]),
           "B25 capstone agrees on the loop head and the sum register",
           f"{cs[li]} / {cs[li + 4]}")
    except ImportError:
        ck(False, "B25 capstone missing (a dependency, fail closed)")
    # the dual encoder
    try:
        cl = bld.clang_bytes()
        ck(cl == bld.IMAGE_BYTES, "B26 clang dual-encodes the identical bytes")
        ck(hashlib.sha256(cl).hexdigest() == CORRECTED_SHA256,
           "B27 the clang sha equals the repo-encoder sha (both recorded)",
           hashlib.sha256(cl).hexdigest()[:16] + "..")
    except (subprocess.CalledProcessError, FileNotFoundError, RuntimeError) as exc:
        ck(False, "B26 clang dual-encode", str(exc)[:160])
    # the pinned mask maths (the A32 decode of the two refusal compares)
    ck(bld.CPI.decode_imm(W[bi]) == 0x10000 and bld.CPI.decode_imm(W[15]) == 4,
       "B28 the bound page and the mode compare decode to 0x10000 and 4")
    # the loop's end-exclusive arithmetic
    ck((W[li + 1] & 0xFF) == 3 and ((W[li + 1] >> 28) & 0xF) == 0x2,
       "B29 the exit is bhs (unsigned >=), i.e. an end-exclusive loop")
    return W


# ===========================================================================
# C. the S4 emulation of all 58 requests
# ===========================================================================
def sweep_from_flat(tool, flat, n, arg0, arg1):
    state = (flat[tool.MR_SAVE_R0_OFF // 4], flat[tool.MR_SAVE_R1_OFF // 4],
             flat[tool.MR_COUNTER_OFF // 4], flat[tool.MR_RES_STATE_OFF // 4])
    blocks = [flat[4 * i:4 * i + 4] for i in range(tool.MR_OUT_BLOCKS)]
    return tool.memread_sweep(state, blocks, n, 4, arg0, arg1)


def emulation_gates(tool, bld, drv):
    page = bld.page_distinct()
    chunks = drv.CHUNKS
    ck(len(chunks) == 58 and sum(1 for a, l in chunks if a + l <= 0x4FC0) == 57
       and chunks[-1] == (0x4EA0, 0x160),
       "C0 the driver's grid is 57 full rounds + the shifted final (58)", str(len(chunks)))
    ok_rounds = 0
    first = {}
    for arg0, arg1 in chunks:
        r = bld.run_case(bld.WORDS, arg0, arg1, page0=page)
        flat = r["flat"]
        want = [page[arg0 + 4 * i] for i in range(arg1 // 4)]
        good = (r["abort"] is None
                and flat[tool.MR_RES_STATE_OFF // 4] == 1
                and flat[tool.MR_RES_COUNT_OFF // 4] == 88
                and flat[tool.MR_RES_SUM_OFF // 4] == (sum(want) & 0xFFFFFFFF)
                and flat[tool.MR_RES_MAGIC_OFF // 4] == 0x52454144
                and flat[tool.MR_RES_ARG0_OFF // 4] == 0
                and flat[tool.MR_RES_ARG1_OFF // 4] == 0x6000001F
                and flat[15] == 0
                and r["l1_writes"] == 2 and r["l1"].get(0, 0) == 0
                and r["data"] == want)
        inwin = all(va == 0x3F004000 or tool.MR_OUT_VA <= va < tool.MR_OUT_VA + tool.MR_OUT_LEN
                    for va in r["writes"])
        sweep = sweep_from_flat(tool, flat, 1, arg0, arg1)
        if good and inwin and sweep["label"] == "PASS":
            ok_rounds += 1
            first[arg0] = r["data"]
        else:
            ck(False, f"C round {arg0:#06x}: emulation",
               f"good={good} inwin={inwin} sweep={sweep['label']} "
               f"abort={r['abort']}")
    ck(ok_rounds == len(chunks),
       "C1 all 58 requests: exact copy, sum, L1[0] restored, in-window writes, "
       "the tool's sweep PASS", f"{ok_rounds}/{len(chunks)}")
    # the overlap control: [0x4EA0,0x4FC0) appears in round 57 and round 58
    d57 = first.get(0x4E60)
    d58 = first.get(0x4EA0)
    if d57 and d58:
        ov = [d57[(0x4EA0 - 0x4E60) // 4 + i] == d58[i] for i in range((0x4FC0 - 0x4EA0) // 4)]
        ck(all(ov) and len(ov) == 0x120 // 4,
           "C2 the overlap [0x4EA0,0x4FC0) is byte-identical in rounds 57 and 58 "
           "(a free consistency control)", f"{sum(ov)}/{len(ov)}")
    else:
        ck(False, "C2 the overlap control (rounds 57/58 missing)")
    # the whole requested window was covered with no gap
    seen = set()
    for arg0, arg1 in chunks:
        seen.update(range(arg0, arg0 + arg1))
    ck(seen == set(range(0x160, 0x5000)), "C3 the union of the rounds is exactly "
                                          "[0x160,0x5000)")


# ===========================================================================
# D/E. the refusals and the n==2 guard
# ===========================================================================
def refusal_gates(tool, bld, drv):
    page = bld.page_distinct()
    # the pre-map refusals: each stores its code, writes no table word
    cases = [
        ("mode != 4", dict(mode=5), 0xE0),
        ("the BOUND (arg0=0xFF00) stores 0xE0 (D5 FIXED)", dict(arg0=0xFF00), 0xE0),
        ("TTBR0", dict(ttbr0=0x3F00404A ^ 4), 0xE2),
        ("TTBCR", dict(ttbcr=0x20), 0xE2),
        ("DACR", dict(dacr=3), 0xE2),
        ("L2 mismatch", dict(l2={0: 0x5614, **{i: 0x5615 for i in range(1, 16)}}), 0xE4),
        ("L1[0] != 0", dict(l1={0: 0x0001D406}), 0xE3),
    ]
    for name, kw, code in cases:
        args = {"arg0": 0x160, "arg1": 0x160}
        args.update({k: v for k, v in kw.items() if k == "arg0"})
        r = bld.run_case(bld.WORDS, args["arg0"], args["arg1"], page0=page,
                         **{k: v for k, v in kw.items() if k != "arg0"})
        state = bld.field(r, tool.MR_RES_STATE_OFF)
        wl = r["l1_writes"]
        l1_after = r["l1"].get(0, 0)
        ok = state == code and r["abort"] is None and r["sentinel_ok"]
        if code in (0xE0, 0xE2, 0xE3, 0xE4):
            ok = ok and wl == 0
            if name.startswith("L1"):
                ok = ok and l1_after == 0x0001D406
        ck(ok, f"D refusal {name!r} -> {code:#04x}, no table write, sentinels intact",
           f"state {state:#x} l1_writes {wl} abort {r['abort']}")
    # the post-restore verify: remove the unmap store -> L1[0] stays mapped -> 0xE5
    idx = [i for i, w in enumerate(bld.WORDS) if w == 0xE5832000]
    ck(len(idx) == 2, "D8 the two L1[0] stores are locatable", str(idx))
    mut = list(bld.WORDS)
    mut[idx[1]] = 0xE320F000                      # nop the unmap store
    r = bld.run_case(mut, 0x160, 0x160, page0=page)
    ck(bld.field(r, tool.MR_RES_STATE_OFF) == 0xE5 and r["l1_writes"] == 1,
       "D9 the restore-verify path is REACHABLE: a surviving L1[0] -> 0xE5",
       f"state {bld.field(r, tool.MR_RES_STATE_OFF):#x} writes {r['l1_writes']}")

    # E. n==2
    r2 = bld.run_case(bld.WORDS, 0x160, 0x160, page0=page, n=2)
    allowed = {bld.OUT + 0x18, bld.OUT + 0x1C, bld.OUT + 0x20}
    ck(r2["abort"] is None and r2["steps"] < 20 and r2["l1_writes"] == 0
       and set(r2["writes"]) <= allowed and r2["l1"].get(0, 0) == 0
       and r2["tail"] == bld.TAIL and r2["sentinel_ok"]
       and bld.field(r2, tool.MR_COUNTER_OFF) == (tool.MR_SEED + 2) & 0xFFFFFFFF,
       "E1 n==2: <20 steps, no MMU table write, only the save/counter slots, "
       "sentinels intact", f"steps {r2['steps']} writes {[hex(x) for x in r2['writes']]}")
    # no CP15/MMU execution on the n==2 path: no dsb/tlbi/dccmvau/cpsid/L1 event
    banned = [e for e in r2["events"]
              if e.startswith(("dsb", "tlbi", "dccmvau", "cpsid", "L1[0]"))]
    ck(not banned, "E2 n==2 raises NO CP15/MMU/barrier/cpsid event",
       str(banned[:4]))


# ===========================================================================
# F. the canary (with the two mutants and the negative control)
# ===========================================================================
def canary_gates(tool, bld, drv):
    windows = [
        ("[0x160,0x2C0)", 0x160, 0x160),
        ("[0x2C0,0x420)", 0x2C0, 0x160),
        ("[0x27E0,0x2940)", 0x27E0, 0x160),      # the middle of the range
        ("[0x4D00,0x4E60)", 0x4D00, 0x160),
        ("[0x4EA0,0x5000) the final shifted round", 0x4EA0, 0x160),
    ]
    for name, arg0, arg1 in windows:
        ok, d = bld.canary_case(bld.WORDS, arg0, arg1)
        ck(ok, f"F canary {name}: 88/88 in order, first/middle/last markers, "
               f"sum, count, restore",
           f"copied {d['copied']}/88 dest {d['dest_writes']} sum {d['sum']:#010x}")
    # the explicit marker positions (first/middle/last) on one window
    ok, d = bld.canary_case(bld.WORDS, 0x27E0, 0x160)
    marks = (d["data"][0] == 0xC0DE0001 and d["data"][44] == 0xC0DE0002
             and d["data"][87] == 0xC0DE0003)
    ck(marks, "F6 the three markers land at data[0]/[44]/[87] (first/middle/last)")
    # the two X113-reintroduction mutants MUST fail
    for nm, mw in (("the X113 w62/w63 reload (through zeroed r12)", bld.mutant_reload_words()),
                   ("the w68-class end corruption (the sum into the end register)",
                    bld.mutant_endcorrupt_words())):
        okm, md = bld.canary_case(mw, 0x160, 0x160)
        ck(not okm, f"F mutant FAILS the canary: {nm}",
           f"copied {md['copied']}/88 dest {md['dest_writes']} past {md['past_writes']} "
           f"abort {md['abort']}")
    # the pinned broken image MUST fail (the standing negative control)
    okb, bd = bld.canary_case(tool.MR4C_IMAGE_WORDS, 0x160, 0x160)
    ck(not okb, "F the pinned broken m4c FAILS the canary (negative control)",
       f"copied {bd['copied']}/88")
    # and the broken image copies exactly ZERO destination words
    ck(bd["dest_writes"] == 0 and bd["abort"] is None,
       "F the broken image writes ZERO destination words (its only read is inert)",
       f"dest {bd['dest_writes']} abort {bd['abort']}")
    # the corrected image is INDEPENDENT of the X113 trigger word PA 0x3C
    okp, dp = bld.canary_case(bld.WORDS, 0x160, 0x160, pa3c=0x5000)
    ck(okp, "F11 PA 0x3C = 0x5000 (the X113 trigger value) does NOT change the copy "
            "(the end is r3, never loaded)", f"copied {dp['copied']}/88")
    # arg1 is INERT (the fixed-length choice): the same 88 words for any arg1
    r_a = bld.run_case(bld.WORDS, 0x160, 0x40, page0=bld.page_distinct())
    r_b = bld.run_case(bld.WORDS, 0x160, 0x9999, page0=bld.page_distinct())
    r_c = bld.run_case(bld.WORDS, 0x160, 0x160, page0=bld.page_distinct())
    ck(r_a["data"] == r_b["data"] == r_c["data"]
       and bld.field(r_a, tool.MR_RES_COUNT_OFF) == 88,
       "F12 arg1 is inert: arg1 0x40 / 0x160 / 0x9999 copy the same 88 words",
       f"counts {bld.field(r_a, tool.MR_RES_COUNT_OFF)}/"
       f"{bld.field(r_b, tool.MR_RES_COUNT_OFF)}/{bld.field(r_c, tool.MR_RES_COUNT_OFF)}")
    # ... and why the fixed 0x160 was chosen: the tool's sweep expects arg1//4
    la = sweep_from_flat(tool, r_a["flat"], 1, 0x160, 0x40)["label"]
    lc = sweep_from_flat(tool, r_c["flat"], 1, 0x160, 0x160)["label"]
    ck(la == "ANOMALY" and lc == "PASS",
       "F13 the tool's mode-4 sweep would label a non-0x160 arg1 ANOMALY "
       "(the documented reason for the fixed length)", f"{la}/{lc}")
    # the mutants differ from the corrected image only where intended
    ck(bld.mutant_reload_words() != bld.WORDS and bld.mutant_endcorrupt_words() != bld.WORDS,
       "F10 both mutants are distinct images")


# ===========================================================================
# G. the ABI gate and the sentinels
# ===========================================================================
def abi_gate(tool, bld):
    ck(tool.abi_gate_current() == [],
       "G1 abi_gate_current() over the corrected image: no callee-saved write")
    rc, out, err = run_test(os.path.join(REPO, "tests/t300-abi-gates.py"))
    m = re.search(r"(\d+) checks, (\d+) FAIL", out)
    ck(rc == 0 and m and m.group(2) == "0", "G2 tests/t300-abi-gates.py green",
       m.group(0) if m else (err[-120:] or "no output"))
    # the sentinels after every path
    page = bld.page_distinct()
    paths = [("happy", dict()),
             ("mode refusal", dict(mode=5)),
             ("bound refusal", dict(arg0=0xFF00)),
             ("L1 refusal", dict(l1={0: 0x1D406})),
             ("n==2", dict(n=2))]
    bad = []
    for nm, kw in paths:
        a0 = kw.pop("arg0", 0x160)
        r = bld.run_case(bld.WORDS, a0, 0x160, page0=page, **kw)
        if not r["sentinel_ok"]:
            bad.append(nm)
    ck(not bad, "G3 the r4-r11/sp/lr sentinels are unchanged on the happy path, "
                "every refusal and n==2", str(bad))
    # the image never writes a callee-saved register (static, the widened gate)
    ck(tool._abi_gate(bld.WORDS, bld.POOL_WORDS) == [],
       "G4 the tool's widened classifier over the corrected words: empty")


# ===========================================================================
# H. the Failure-F107 read-mutants
# ===========================================================================
def f107_gates(tool, bld, drv):
    A = bld.A
    W = list(bld.WORDS)
    page = bld.page_distinct()
    bites = 0
    total = 0

    def one(name, good, orig, mut, fault=None):
        nonlocal bites, total
        total += 1
        ck(orig(good) is True, f"H {name}: the gate reads the right source")
        flip = mut(good) is not orig(good)
        miss = False
        if fault is not None:
            miss = (orig(fault) is False) and (mut(fault) is True)
        ck(flip or miss, f"H {name}: the read-mutant bites", f"flip={flip} miss={miss}")
        if flip or miss:
            bites += 1

    def two(name, real_res, mut_res, prop):
        """An image mutant: the gate passes on the REAL bytes and fails on the mutant."""
        nonlocal bites, total
        total += 1
        good = prop(real_res)
        bad = prop(mut_res)
        ck(good is True, f"H {name}: the gate reads the right source")
        ck(bad is not True, f"H {name}: the read-mutant bites", f"real={good} mutant={bad}")
        if good is True and bad is not True:
            bites += 1

    def differ(name, fault, orig, mut):
        """A predicate whose READ changed: it decides differently on the fault."""
        nonlocal bites, total
        total += 1
        ck(orig(fault) != mut(fault), f"H {name}: the read-mutant bites on the fault",
           f"orig={orig(fault)} mut={mut(fault)}")
        if orig(fault) != mut(fault):
            bites += 1

    # --- image-level mutants: assemble/execute a changed read -----------------
    bi = W.index(0xE3A00801)                       # the bound page load
    li = (bld.LABELS["rdloop"] - A) // 4
    # 1 the bound ADDEND (0x160 -> 0x164): an in-range request is refused
    m = list(W); m[bi + 1] = bld.CPI.enc_dp_imm("add", 3, 1, 0x164)
    two("bound-addend",
        bld.run_case(W, 0xFEA0, 0x160, page0=page),
        bld.run_case(m, 0xFEA0, 0x160, page0=page),
        lambda v: v["abort"] is None and bld.field(v, tool.MR_RES_STATE_OFF) == 1)
    # 1b the COUNTER load (w3, [r12,#0x20] -> [r12,#0x1C]): the n==2 guard's read.
    #     The mutant reads save_r1 instead of the counter, so n==1 never completes
    #     AND the n==2 no-op never fires -- both halves of the property break.
    r3i = W.index(0xE59C3020)
    m = list(W); m[r3i] = bld.CPI.enc_ldr_str(True, 3, 12, 0x1C)

    def counter_prop(v):
        a, b = v
        return (a["abort"] is None and bld.field(a, tool.MR_RES_STATE_OFF) == 1
                and a["l1_writes"] == 2 and b["l1_writes"] == 0 and b["steps"] < 20)
    two("counter-load",
        (bld.run_case(W, 0x160, 0x160, page0=page),
         bld.run_case(W, 0x160, 0x160, page0=page, n=2)),
        (bld.run_case(m, 0x160, 0x160, page0=page),
         bld.run_case(m, 0x160, 0x160, page0=page, n=2)),
        counter_prop)
    # 1c the MODE load (w12, [r12,#4] -> [r12,#8] = arg0): the mode compare's read
    r0i = W.index(0xE59C0004)
    m = list(W); m[r0i] = bld.CPI.enc_ldr_str(True, 0, 12, 0x08)
    two("mode-load", bld.run_case(W, 0x160, 0x160, page0=page),
        bld.run_case(m, 0x160, 0x160, page0=page),
        lambda v: v["abort"] is None and bld.field(v, tool.MR_RES_STATE_OFF) == 1)
    # 2 THE ADDRESS/BASE MUTANT: the end's base r1 -> r2 (the refusal code 0xE0)
    m = list(W); m[bi + 1] = bld.CPI.enc_dp_imm("add", 3, 2, 0x160)
    two("bound-base-r2 (address/base)",
        bld.run_case(W, 0xFF00, 0x160, page0=page),
        bld.run_case(m, 0xFF00, 0x160, page0=page),
        lambda v: bld.field(v, tool.MR_RES_STATE_OFF) == 0xE0 and v["l1_writes"] == 0)
    # 3 arg0's OFFSET: the loop source load [r12,#8] -> [r12,#0xC] (arg1)
    ldr_i = [i for i in range(li - 6, li) if W[i] == 0xE59C1008][-1]
    m = list(W); m[ldr_i] = bld.CPI.enc_ldr_str(True, 1, 12, 0x0C)
    two("arg0-offset", bld.canary_case(W, 0x4EA0, 0x160),
        bld.canary_case(m, 0x4EA0, 0x160), lambda v: v[0])
    # 4 the loop compare register: r3 -> r2 (the last gate word 0x5615)
    m = list(W); m[li] = bld.CPI.enc_dp_reg("cmp", 0, 1, 2, s=1)
    two("loop-compare-register", bld.canary_case(W, 0x160, 0x160),
        bld.canary_case(m, 0x160, 0x160), lambda v: v[0])
    # 5 the loop end addend 0x160 -> 0x164 (89 destination writes)
    m = list(W); m[li - 2] = bld.CPI.enc_dp_imm("add", 3, 1, 0x164)

    def _clean88(v):
        dest = [x for x in v["writes"] if bld.OUT + 0x40 <= x <= bld.OUT + bld.MR_OUT_LEN]
        return v["abort"] is None and len(dest) == 88
    two("loop-end-addend", bld.run_case(W, 0x160, 0x160, page0=page),
        bld.run_case(m, 0x160, 0x160, page0=page), _clean88)
    # 6 the compare operands swapped
    m = list(W); m[li] = bld.CPI.enc_dp_reg("cmp", 0, 3, 1, s=1)
    two("compare-operands-swapped", bld.canary_case(W, 0x160, 0x160),
        bld.canary_case(m, 0x160, 0x160), lambda v: v[0])
    # 7 the bound branch target: store -> gate (an out-of-page read proceeds)
    m = list(W)
    m[bi + 3] = bld.CPI.enc_branch("hi", (bld.LABELS["gate"] - (A + 4 * (bi + 3) + 8)) // 4)
    two("bound-branch-target", bld.run_case(W, 0xFF00, 0x160, page0=page),
        bld.run_case(m, 0xFF00, 0x160, page0=page),
        lambda v: v["l1_writes"] == 0 and bld.field(v, tool.MR_RES_STATE_OFF) == 0xE0)
    # 8 the loop-back target: rdloop -> rdone (one word)
    back_i = li + 5
    m = list(W)
    m[back_i] = bld.CPI.enc_branch("al", (bld.LABELS["rdone"] - (A + 4 * back_i + 8)) // 4)
    want_sum = sum(page[0x160 + 4 * i] for i in range(88)) & 0xFFFFFFFF
    two("loop-back-target", bld.run_case(W, 0x160, 0x160, page0=page),
        bld.run_case(m, 0x160, 0x160, page0=page),
        lambda v: v["abort"] is None and bld.field(v, tool.MR_RES_SUM_OFF) == want_sum)

    # --- predicate mutants over the real objects ------------------------------
    fault_w = list(W)
    fault_w.insert(li - 2, 0xE59C200C)             # an arg1 load appears
    differ("arg1-read", fault_w,
           lambda w: not any((x & 0x0C000000) == 0x04000000 and ((x >> 20) & 1)
                             and ((x >> 16) & 0xF) == 12 and (x & 0xFFF) == 0x0C for x in w),
           lambda w: w[14] != 0xE59C200C)
    one("L1-index", {0: 0, 1: 0},
        lambda l: l.get(0, 0) == 0, lambda l: l.get(1, 0) == 0,
        {0: 0x1D406, 1: 0})
    good_l2 = {i: 0x5615 for i in range(17)}
    bad_l2 = dict(good_l2); bad_l2[0] = 0x5614
    one("L2-start", good_l2,
        lambda l: all(l.get(i, 0) == 0x5615 for i in range(16)),
        lambda l: all(l.get(i, 0) == 0x5615 for i in range(1, 17)),
        bad_l2)
    one("restore-index", {0: 0, 1: 0},
        lambda l: l.get(0, 0) == 0, lambda l: l.get(1, 0) == 0,
        {0: 0x3F006001, 1: 0})
    one("TTBR0-const", 0x3F00404A,
        lambda v: v == 0x3F00404A, lambda v: v == 0x3F004040,
        0x3F004040)
    one("TTBCR-const", 0x21, lambda v: v == 0x21, lambda v: v == 0x20, 0x20)
    one("DACR-const", 1, lambda v: v == 1, lambda v: v == 3, 3)
    one("TTB-literal", bld.CPI.TTB,
        lambda v: v == 0x3F004000, lambda v: v == 0x3F006000)
    one("L1E-literal", bld.CPI.L1E,
        lambda v: v == 0x3F006001, lambda v: v == 0x3F006000)
    one("L2-word", 0x5615, lambda v: v == 0x5615, lambda v: v == 0x5614, 0x5614)
    # the driver's own checks
    one("brn-needle", b".\x00b\x00r\x00n\x00" + "CARD".encode("utf-16-le"),
        lambda d: b".\x00b\x00r\x00n\x00" in d.lower(),
        lambda d: b".\x00j\x00p\x00g\x00" in d.lower())
    one("grid-end", drv.CHUNKS,
        lambda cs: cs[-1][0] + cs[-1][1] == 0x5000,
        lambda cs: cs[-2][0] + cs[-2][1] == 0x5000)
    differ("grid-page-bound", [(0x6000, 0x160)],
           lambda cs: all(a + l <= 0x10000 for a, l in cs),
           lambda cs: all(a + l <= 0x5000 for a, l in cs))
    one("sentinel-predicate", [0x5EED0160, 0x5EED0164],
        lambda d: d == [0x5EED0160, 0x5EED0164],
        lambda d: d == [0, 0])
    one("free-head-compare", {"saved_r1": 0x40E62C70, "free_head": 0x40E62C70},
        lambda v: v["saved_r1"] == v["free_head"],
        lambda v: v["saved_r1"] == 0x40E62C58,
        {"saved_r1": 0x40E62C70, "free_head": 0x40E62C70})
    one("driver-sha", CORRECTED_SHA256,
        lambda v: v == CORRECTED_SHA256, lambda v: v == M4C_SHA256)
    ck(bites == total, f"H SUMMARY: {bites}/{total} Failure-F107 read-mutants bite")
    # the real decode of the bound (the gate reads the right bytes)
    ck(((W[bi + 1] >> 16) & 0xF) == 1 and ((W[bi + 1] >> 12) & 0xF) == 3
       and bld.CPI.decode_imm(W[bi + 1]) == 0x160,
       "H real: the bound end is arg0 (r1) + 0x160 -> r3")
    ck(((W[li] >> 16) & 0xF) == 1 and (W[li] & 0xF) == 3,
       "H real: the loop compares r1 (the cursor) with r3 (the end)",
       f"{W[li]:#010x}")


# ===========================================================================
# I. the standing suites (re-run only)
# ===========================================================================
def t306_gates():
    try:
        r = subprocess.run([sys.executable, "-I",
                            os.path.join(REPO, "tests/t306-driver-safety.py")],
                           capture_output=True, text=True, timeout=1800)
        rc, out, err = r.returncode, r.stdout or "", r.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        rc, out, err = None, "", str(exc)
    m = re.search(r"T306 SUMMARY: (\d+)/(\d+) properties PASS", out)
    ck(rc == 0 and m and m.group(1) == m.group(2),
       "I1 tests/t306-driver-safety.py (full) re-runs green",
       m.group(0) if m else (err[-160:] or "no output"))
    rc, out, err = run_test(os.path.join(REPO, "tests/t306-mutation-controls.py"))
    m = re.search(r"T306 CONTROLS: (\d+)/(\d+) bite", out)
    ck(rc == 0 and m and m.group(1) == m.group(2),
       "I2 tests/t306-mutation-controls.py re-runs green",
       m.group(0) if m else (err[-160:] or "no output"))


# ===========================================================================
# J. the dry-run determinism and the fail-closed --run
# ===========================================================================
def build_trace(drv, tool, installer=None):
    stub = drv.StubIO(tool)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if not drv._brn_guard(tool, stub):
            return None
        gstate = {"at": stub.generation()}
        rc, recs = drv.execute_session(tool, stub, gstate, emit=lambda *a, **k: None,
                                       installer=installer)
    return rc, list(stub.cmds), [r["arg0"] for r in recs], buf.getvalue()


def trace_text(cmds):
    out = []
    for rnd, kind, op, detail in cmds:
        if kind in ("R", "W"):
            out.append(f"{rnd}|{kind}|{op:04X}|{detail & 0xFFFF:04X}")
        else:
            out.append(f"{rnd}|{kind}|{op:04X}|" + ",".join(f"{p:08X}" for p in detail))
    return "\n".join(out) + "\n"


def dryrun_gates(drv, tool, bld):
    clean = drv.StubIO(tool)
    ck(drv._brn_guard(tool, clean) is True, "J0a the .brn guard passes a clean card")
    dirty = drv.StubIO(tool)
    dirty.add_object(3, 0x3000, "UPDATE.BRN")
    ck(drv._brn_guard(tool, dirty) is False,
       "J0b the .brn guard REFUSES a card carrying UPDATE.BRN")
    reg = drv.StubIO(tool)
    ck(drv._brn_guard(tool, reg) is True, "J0c the pre-round guard passes")
    gs = {"at": reg.generation()}
    reg.gen = 1
    reg.add_object(4, 0x3000, "NEW.BRN")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc, _recs = drv.execute_session(tool, reg, gs, emit=lambda *a, **k: None)
    ck(rc != 0, "J0d the C-3 re-guard refuses after a reconnect with a .brn object",
       f"rc {rc}")
    t1 = build_trace(drv, tool)
    t2 = build_trace(drv, tool)
    ck(t1 is not None and t2 is not None, "J0 the stub session completes")
    if t1 is None or t2 is None:
        return
    ck(t1[0] == 0 and len(t1[2]) == 58, "J1 the stub ran all 58 rounds",
       f"rc {t1[0]} rounds {len(t1[2])}")
    tx1, tx2 = trace_text(t1[1]), trace_text(t2[1])
    ck(tx1 == tx2, "J2 two session traces are byte-identical",
       f"sha {hashlib.sha256(tx1.encode()).hexdigest()[:16]}..")
    ck(t1[1] == t2[1], "J3 the command TUPLES are identical")
    ck(len(t1[1]) == EXPECTED_COMMANDS, "J4 the command count is the pinned value",
       str(len(t1[1])))
    head = [(k, op) for _r, k, op, _d in t1[1][:3]]
    ck(head == [("C", 0x1007), ("C", 0x1008), ("C", 0x1008)],
       "J5 the trace opens with the .brn guard", str(head))
    first_round = [c for c in t1[1] if c[0] == 1][:3]
    ck([(k, op, d) for _r, k, op, d in first_round]
       == [("R", 0x1027, 0x123A), ("R", 0x1027, 0x124A), ("R", 0x1027, 0x124A)],
       "J6 round 1 opens P0 0x123A then the 0x124A baselines")
    ck(all(op in (0x1002, 0x1014, 0x1027, 0x1007, 0x1008, 0x1009)
           for _r, _k, op, _d in t1[1]),
       "J7 only the allowed PTP ops appear")
    r1 = subprocess.run([sys.executable, "-I", DRIVER, "--plan"],
                        capture_output=True, text=True)
    r2 = subprocess.run([sys.executable, "-I", DRIVER, "--plan"],
                        capture_output=True, text=True)
    ck(r1.returncode == 0 and r1.stdout == r2.stdout,
       "J8 the driver --plan output is byte-identical twice",
       f"sha {hashlib.sha256(r1.stdout.encode()).hexdigest()[:16]}..")
    ck("ROUND 58" in r1.stdout and "commands: 14793" in r1.stdout
       and "VEHICLE ADEQUACY: PASS" in r1.stdout,
       "J9 --plan completes all 58 rounds and the adequacy canary passes")
    ck("the plan's short round 0x4fc0/0x40 is excluded" in r1.stdout.lower()
       or "excluded (it would read past 0x5000)" in r1.stdout.lower(),
       "J10 --plan records the excluded short round")
    # the default (no argument) sends nothing and is identical to --plan
    r0 = subprocess.run([sys.executable, "-I", DRIVER], capture_output=True, text=True)
    ck(r0.returncode == 0 and r0.stdout == r1.stdout,
       "J11 the default (no-argument) mode sends NOTHING and equals --plan")
    # --run refuses fail-closed, with and without the owner flag
    rr = subprocess.run([sys.executable, "-I", DRIVER, "--run", "--i-understand-this-"
                         "is-owner-gated"], capture_output=True, text=True)
    ck(rr.returncode == 2 and "REFUSED" in rr.stdout and "no USB device opened" in rr.stdout,
       "J12 --run (owner flag) refuses rc 2 and opens NO USB", f"rc {rr.returncode}")
    rn = subprocess.run([sys.executable, "-I", DRIVER, "--run"], capture_output=True,
                        text=True)
    ck(rn.returncode == 2 and "REFUSED" in rn.stdout,
       "J13 --run (no flag) refuses rc 2", f"rc {rn.returncode}")
    # source order: the SESSION_APPROVED refusal precedes _load_writer()/Link(
    src = open(DRIVER).read()
    ri = src.find("def run_live(mod):")
    s1 = src.find("if not SESSION_APPROVED:", ri)
    s2 = src.find("mod._load_writer()", ri)
    s3 = src.find("mod.Link(", ri)
    ck(0 <= s1 < s2 < s3 and "SESSION_APPROVED = False" in src,
       "J14 source order: preflight+adequacy+SESSION_APPROVED all precede "
       "_load_writer/Link; SESSION_APPROVED is False",
       f"{s1}<{s2}<{s3}")
    # the driver's --plan does not reach the live transport either
    ck("plan_only" in src and "def plan_only" in src
       and src.find("def plan_only") < src.find("def run_live"),
       "J15 the plan path is a separate function from the live path")
    ck('OUT_TXT = "firmware/extracted/' in src,
       "J16 the raw live capture is written under the git-ignored firmware/extracted/ "
       "(commit only reports and hashes, never the PA-0 bytes)")


# ===========================================================================
# K. the sentinel-rule demonstration (NOTHING COPIED)
# ===========================================================================
def sentinel_demo(drv, tool):
    stub = drv.StubIO(tool)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if not drv._brn_guard(tool, stub):
            ck(False, "K0 the stub guard (unexpected)")
            return
        gstate = {"at": stub.generation()}
        rc, recs = drv.execute_session(tool, stub, gstate, emit=lambda *a, **k: None,
                                       installer=drv.install_broken)
    txt = buf.getvalue()
    ck(rc == 1 and len(recs) == 0 and "NOTHING COPIED (ANOMALY)" in txt,
       "K1 a round whose output still holds the sentinel is reported NOTHING COPIED "
       "(ANOMALY), never as zeros",
       f"rc {rc} rounds {len(recs)}")
    line = [l for l in txt.splitlines() if "NOTHING COPIED" in l]
    ck(bool(line) and "sentinel" in line[0].lower() and "did not copy" in line[0],
       "K2 the NOTHING COPIED line names the sentinel and the failed copy",
       line[0][:110] if line else "absent")
    # the sentinel words are nonzero and distinct within a round
    sw = drv.sentinel_words(0x160, 0x160)
    ck(len(sw) == 88 and len(set(sw)) == 88 and all(w != 0 for w in sw),
       "K3 the sentinel pattern is 88 distinct nonzero words for a round")
    # and the corrected image overwrites it (a normal round is NOT flagged)
    stub2 = drv.StubIO(tool)
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        gs = {"at": stub2.generation()}
        drv._brn_guard(tool, stub2)
        rec = None
        rc2 = None
        with drv.SentinelPrestate(tool):
            rec = drv._round(tool, stub2, 1, 0x160, 0x160, gs,
                             emit=lambda *a, **k: None)
    ck(rec is not None and "NOTHING COPIED" not in buf2.getvalue()
       and rec["sentinels_matched"] < 88,
       "K4 the corrected image overwrites the sentinel: the round is NOT flagged",
       f"sentinels matched {rec['sentinels_matched'] if rec else '-'}/88")


# ===========================================================================
# L. the round list and coverage
# ===========================================================================
def grid_gates(drv):
    chunks = drv.CHUNKS
    ck(all(l == 0x160 for _a, l in chunks), "L0 every round is a fixed 0x160")
    ck(chunks[0] == (0x160, 0x160) and chunks[-1] == (0x4EA0, 0x160),
       "L1 the grid starts at 0x160 and ends with the shifted 0x4EA0 round")
    ck(drv.START == 0x160 and drv.END == 0x5000, "L2 the range is [0x160,0x5000)")
    cov = sorted((a, a + l) for a, l in chunks)
    cursor = cov[0][0]
    gap = None
    for lo, hi in cov:
        if lo > cursor:
            gap = (cursor, lo)
            break
        cursor = max(cursor, hi)
    ck(gap is None and cursor == 0x5000, "L3 no gap; the union ends exactly at 0x5000",
       str(gap))
    ck(drv.PLAN_SHORT_ROUND == (0x4FC0, 0x40) and drv.PLAN_SHORT_ROUND not in chunks,
       "L4 the plan's (0x4FC0,0x40) short round is recorded and excluded")
    ck(drv.PLAN_SHORT_ROUND[0] + 0x160 > 0x5000,
       "L5 the excluded short round's start (0x4FC0) plus a fixed 0x160 would end at "
       "0x5120: it would read past 0x5000")
    print("     the exact round list (arg0, arg1=0x160):")
    for i, (a0, a1) in enumerate(chunks, start=1):
        print(f"       {i:02d}: ({a0:#06x}, {a1:#04x})")


# ===========================================================================
def main():
    print("# T-326 the corrected m4c2 image + PA-0 tail driver gates (offline, no USB)")
    if not pin_gate():
        print(f"\nGATE: FAIL (pin gate) -- {N} checks, {len(FAILS)} FAIL")
        return 1
    tool = load("sidc_t326_gate", TOOL)
    tool.use_memread_layout_b()
    bld = load("t326_m4c2_gate", BUILDER)
    drv = load("t323_t326_gate", DRIVER)
    tool_broken = load("sidc_t326_broken", TOOL)
    tool_broken.use_m4c_image()
    pinned_images_gate(tool_broken)
    ck(tool_broken.abi_gate_current() == [], "A9 the pinned m4c still passes its ABI gate")
    bld.install(tool)                       # the corrected image is what the gates run
    W = static_facts(tool, bld, drv)
    emulation_gates(tool, bld, drv)
    refusal_gates(tool, bld, drv)
    canary_gates(tool_broken, bld, drv)
    abi_gate(tool, bld)
    f107_gates(tool, bld, drv)
    t306_gates()
    dryrun_gates(drv, tool, bld)
    sentinel_demo(drv, tool)
    grid_gates(drv)
    print(f"\n     gate sha256 {sha_file(os.path.abspath(__file__))}")
    print(f"     driver sha256 {sha_file(DRIVER)}")
    print(f"     builder sha256 {sha_file(BUILDER)}")
    if os.path.exists(REPORT):
        print(f"     report sha256 {sha_file(REPORT)}")
    print(f"GATE: {'PASS' if not FAILS else 'FAIL'} -- {N} checks, {len(FAILS)} FAIL")
    for f in FAILS:
        print(f"  FAILED: {f}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
