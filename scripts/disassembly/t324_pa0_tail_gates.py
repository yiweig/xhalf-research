#!/usr/bin/env python3
"""T-324: the deterministic gate script for the T-323 PA-0 tail driver delta.

READ-ONLY + NO USB.  Everything here is static/offline: the tool's image words,
the t289_cprime_image S4 Machine, a recorded PTP stub, and existing tests run in
subprocesses.  Nothing is armed, no device is opened, no capture is written.

WHAT IT PROVES (every check prints ok/FAIL; exit 0 iff all pass, 1 otherwise):

  A  provenance pins: the tool sha, the m4c image sha/length, the driver sha
     (fail closed), the plan file sha (recorded), the round-1 capture.
  B  the short-round static resolution, word by word: the bound is a FIXED
     0x160 (w18..w21), arg1 is loaded once (w14) and never consulted, and the
     copy end is loaded from [r12,#0x3C] AFTER r12 is zeroed (w62/w63).
  C  the S4 emulation of ALL 50 session requests: no abort, state/count/magic/
     CPSR/L1_post fields, L1[0] restored and verified per round, the write set
     in-window, the tool's own sweep label.
  D  the refusals: L1[0]!=0 (0xE3), the L2 table mismatch (0xE4), TTBR0 (0xE2),
     mode (0xE0); the bound refusal stores arg1 (the documented defect).
  E  the n==2 guard: 12 steps, no MMU/CP15 work, no writes.
  F  the short-round proof: 0x4FC0/0x40 is accepted by the bound, ignored as a
     length, and copies 0 words; 0xFF00/0x160 is refused; the canary is never
     copied; the end really is PA 0x3C (a nonzero VA 0x3C reads from there).
  G  THE VEHICLE ADEQUACY BLOCKER: the pinned image cannot copy a requested
     region -> this check is RED and the script exits 1 (the T-324 stop).
  H  the ABI gate: abi_gate_current(), tests/t300-abi-gates.py,
     tests/t289c-m4c-image-audit.py.
  I  the t306 suite (tests/t306-driver-safety.py --quick) and the mutation
     controls (tests/t306-mutation-controls.py): counts parsed, nothing edited.
  J  the dry-run determinism: the driver's session body against the recorded
     stub, twice, byte-identical; the full command list, in order.
  K  the Failure-F107 read-mutants: each gate re-run with the READ moved to a
     different index/field/address; the check must fail.

The pins are HARD: a missing/mismatched pin exits 1 before any analysis.
"""
import hashlib
import importlib.util
import os
import re
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
DRIVER = os.path.join(REPO, "scripts/disassembly/t323_pa0_tail_probe.py")
PLAN = os.path.join(REPO, "research/plans/2026-12-04-pa0-tail-probe-plan.md")
CAPTURE1 = os.path.join(REPO, "research/captures/cprime-round1-capture-2026-12-02.txt")
REPORT = os.path.join(REPO, "research/disassembly/T-324-pa0-tail-driver-delta.md")

TOOL_SHA256 = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
M4C_SHA256 = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"
M4C_LEN = 428
M4C_WORDS = 107
# filled from the sealed driver: the gate refuses to run against any other bytes
DRIVER_SHA256 = "03eeeb382e10d8c85a3a93d283c25ec0eae309d23d3035600ce178bd88fe5553"

N = 0
FAILS = []


def ck(ok, name, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))


def sha_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_test(path, timeout=900):
    try:
        r = subprocess.run([sys.executable, "-I", path], capture_output=True,
                           text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "", str(exc)
    return r.returncode, r.stdout or "", r.stderr or ""


# ---------------------------------------------------------------------------
# Load + hard pins
# ---------------------------------------------------------------------------
def load_all():
    tool = load("sidc_t324", TOOL)
    tool.use_memread_layout_b()
    tool.use_m4c_image()
    drv = load("t323_t324", DRIVER)
    return tool, drv


def pin_gate():
    if not os.path.exists(DRIVER):
        ck(False, "A0 the driver exists", DRIVER)
        return False
    got = sha_file(DRIVER)
    ck(got == DRIVER_SHA256, "A1 the driver sha == the gate pin",
       f"{got[:12]}.. vs {DRIVER_SHA256[:12]}..")
    ck(sha_file(TOOL) == TOOL_SHA256, "A2 the tool sha == the T-313 pin")
    ck(os.path.exists(PLAN), "A3 the T-323 plan exists", PLAN)
    if os.path.exists(PLAN):
        print(f"     plan sha256 {sha_file(PLAN)} (recorded)")
    return got == DRIVER_SHA256 and sha_file(TOOL) == TOOL_SHA256


# ---------------------------------------------------------------------------
# B. the short-round static resolution
# ---------------------------------------------------------------------------
def decode_imm(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def regs_written(w):
    """A tiny capstone-backed written-register set for one word."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    from capstone.arm import ARM_OP_REG
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    outs = set()
    for ins in md.disasm(struct.pack("<I", w), 0):
        if ins.id == 0:
            continue
        try:
            _regs_access = ins.regs_access()
        except Exception:
            _regs_access = ((), ())
        for r in _regs_access[1]:
            outs.add(ins.reg_name(r))
    return outs


def reads_offset(w, off, rn=12):
    """True iff w is `ldr Rt,[r12,#off]` (the immediate form)."""
    return ((w & 0x0F7F0000) == 0x051C0000            # cond bits ignored; I=0,P=1,U=1,L=1
            and ((w >> 16) & 0xF) == rn and (w & 0xFFF) == off)


def branch_target(w, va):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + 4 * off) & 0xFFFFFFFF


def static_facts(tool, drv):
    W = list(tool.MR4C_IMAGE_WORDS)
    A = tool.MR_B_A_VA
    ck(len(W) == M4C_WORDS and tool.MR_IMAGE_LEN == M4C_LEN,
       "B0 the m4c image is 107 words / 428 B")
    blob = b"".join(struct.pack("<I", w) for w in W)
    ck(hashlib.sha256(blob).hexdigest() == M4C_SHA256, "B1 the m4c sha")
    ck(W[18] == 0xE3A00801 and decode_imm(W[18]) == 0x10000,
       "B2 w18 = mov r0,#0x10000 (the page bound)", f"{W[18]:#010x}")
    ck(W[19] == 0xE2813E16 and ((W[19] >> 21) & 0xF) == 4
       and ((W[19] >> 16) & 0xF) == 1 and decode_imm(W[19]) == 0x160,
       "B3 w19 = add r3,r1,#0x160 (the FIXED end)", f"{W[19]:#010x}")
    ck(W[20] == 0xE1530000, "B4 w20 = cmp r3,r0")
    ck(W[21] == 0x8A000045
       and branch_target(W[21], A + 4 * 21) == A + 4 * 92,
       "B5 w21 = bhi the refusal store (0x40e4f080)",
       f"target {branch_target(W[21], A + 4 * 21):#010x}")
    ck(W[22] == 0xE58C303C and ((W[22] >> 16) & 0xF) == 12
       and (W[22] & 0xFFF) == 0x3C and ((W[22] >> 20) & 1) == 0,
       "B6 w22 = str r3,[r12,#0x3C] (the end stash)")
    ck(W[13] == 0xE59C1008 and tool.MR_REQ_ARG0_OFF == 0x08,
       "B7a w13 = ldr r1,[r12,#8] = arg0 (the start)")
    ck(W[14] == 0xE59C200C and tool.MR_REQ_ARG1_OFF == 0x0C,
       "B7b w14 = ldr r2,[r12,#0xC] = arg1 (loaded once)")
    ck(sum(1 for w in W if reads_offset(w, 0x0C)) == 1,
       "B7c arg1 is READ only once: no other ldr from [r12,#0xC]")
    nxt = [i for i in range(15, len(W)) if "r2" in regs_written(W[i])]
    ck(nxt and nxt[0] == 16 and W[16] == 0x13A020E0,
       "B7d arg1's r2 is overwritten at w16 and never compared",
       f"next r2 write w{nxt[0] if nxt else '-'}")
    ck(W[61] == 0xE59C1008 and reads_offset(W[61], 0x08),
       "B8a w61 = ldr r1,[r12,#8] (the copy start = arg0)")
    ck(W[62] == 0xE3A0C000, "B8b w62 = mov r12,#0 (the checksum)")
    ck(W[63] == 0xE59C203C and reads_offset(W[63], 0x3C),
       "B8c w63 = ldr r2,[r12,#0x3C] (the loop-head end reload)")
    ck(W[64] == 0xE1510002 and W[65] == 0x2A000003,
       "B8d w64/w65 = cmp r1,r2; bhs")
    ck(W[69] == 0xEAFFFFF8
       and branch_target(W[69], A + 4 * 69) == A + 4 * 63,
       "B8e w69 branches back to w63 (the loop head)",
       f"target {branch_target(W[69], A + 4 * 69):#010x}")
    ck(W[62] < W[63] and (0x40E4EB00 + 0x3C) != 0x3C,
       "B9 the stash address (block+0x3C) is NOT the loop's read address (0x3C)")
    # the captured runtime word at VA 0x3C, from the round-1 capture
    w3c = capture_word(CAPTURE1, 0x40E4EB40 + 0x3C)
    ck(w3c == 0, "B10 the live round-1 capture: PA 0x3C == 0",
       f"{w3c}; capture sha {sha_file(CAPTURE1)[:16]}..")
    # and the remedy needs more than a reorder: r12 is the checksum
    ck(W[68] == 0xE08CC002 and ((W[68] >> 16) & 0xF) == 12,
       "B11 w68 = add r12,r12,r2: r12 is the checksum, so a bare reorder "
       "still corrupts the end pointer")
    return W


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


# ---------------------------------------------------------------------------
# C/D/E/F. the emulation
# ---------------------------------------------------------------------------
def sweep_from_flat(tool, flat, n, arg0, arg1):
    state = flat[tool.MR_STATE_OFF // 4 - tool.MR_OUT_OFF // 4:
                 tool.MR_STATE_OFF // 4 - tool.MR_OUT_OFF // 4 + 4]
    blocks = [flat[4 * i:4 * i + 4] for i in range(tool.MR_OUT_BLOCKS)]
    return tool.memread_sweep(state, blocks, n, 4, arg0, arg1)


def emulation_gates(tool, drv):
    chunks = drv.CHUNKS
    ck(len(chunks) == 50 and all(l == 0x160 for _a, l in chunks),
       "C0 the driver's grid is 50 fixed-0x160 rounds", str(len(chunks)))
    ok_rounds = 0
    for arg0, arg1 in chunks:
        r = drv.m4c_emulate(tool, arg0, arg1, {0x3C: 0})
        flat = r["flat"]
        good = (r["abort"] is None
                and flat[tool.MR_RES_STATE_OFF // 4] == 1
                and flat[tool.MR_RES_COUNT_OFF // 4] == 88
                and flat[tool.MR_RES_MAGIC_OFF // 4] == 0x52454144
                and flat[tool.MR_RES_ARG0_OFF // 4] == 0
                and flat[tool.MR_RES_ARG1_OFF // 4] == 0x6000001F
                and flat[15] == 0
                and r["l1_writes"] == 2 and r["l1"].get(0, 0) == 0)
        # every write is in-window: the L1[0] slot or the OUT block
        inwin = all(va == 0x3F004000 or 0x40E4EB00 <= va < 0x40E4ECA0
                    for va in r["writes"])
        data = flat[tool.MR_DATA_OFF // 4: tool.MR_DATA_OFF // 4 + 88]
        sweep = sweep_from_flat(tool, flat, 1, arg0, arg1)
        if good and inwin and not any(data) and sweep["label"] == "PASS":
            ok_rounds += 1
        else:
            ck(False, f"C round {arg0:#06x}: emulation", f"good={good} inwin={inwin} "
               f"data_nz={sum(1 for x in data if x)} sweep={sweep['label']}")
    ck(ok_rounds == len(chunks),
       "C1 all 50 requests: fields, L1[0] restored, in-window writes, tool PASS",
       f"{ok_rounds}/{len(chunks)}")
    ck(True, "C2 NOTE: the tool's sweep labels an INERT read PASS (data is all "
             "zero; the checksum 0 matches) -- the tool cannot see the defect")

    # D. refusals
    def state_of(**kw):
        rr = drv.m4c_emulate(tool, kw.pop("arg0", 0x160), kw.pop("arg1", 0x160),
                             kw.pop("page0", {0x3C: 0}), **kw)
        return rr["flat"][tool.MR_RES_STATE_OFF // 4], rr

    st, rr = state_of(l1={0: 0x0001D406})
    ck(st == 0xE3 and rr["l1_writes"] == 0 and rr["l1"].get(0) == 0x0001D406,
       "D1 L1[0]!=0 -> 0xE3, no table write", f"{st:#x}")
    st, rr = state_of(l2={0: 0x5615, 1: 0x00005614,
                          **{i: 0x5615 for i in range(2, 16)}})
    ck(st == 0xE4 and rr["l1_writes"] == 0, "D2 L2 mismatch -> 0xE4", f"{st:#x}")
    st, rr = state_of(ttbr0=0x3F00404A ^ 4)
    ck(st == 0xE2 and rr["l1_writes"] == 0, "D3 TTBR0 mismatch -> 0xE2", f"{st:#x}")
    st, rr = state_of(mode=5)
    ck(st == 0xE0 and rr["l1_writes"] == 0, "D4 mode != 4 -> 0xE0", f"{st:#x}")
    st, rr = state_of(arg0=0xFF00)
    ck(st == 0x160 and rr["l1_writes"] == 0,
       "D5 the BOUND refusal stores arg1 (0x160), NOT 0xE0 -- a defect",
       f"{st:#x}; the tool would label it ANOMALY, not REFUSED")

    # E. the n==2 guard
    r2 = drv.m4c_emulate(tool, 0x160, 0x160, {0x3C: 0}, n=2)
    allowed = {0x40E4EB18, 0x40E4EB1C, 0x40E4EB20}   # save r0/r1 + the counter
    ck(r2["abort"] is None and r2["steps"] < 20 and r2["l1_writes"] == 0
       and set(r2["writes"]) <= allowed and r2["l1"].get(0, 0) == 0,
       "E1 n==2: the no-op guard exits in <20 steps, touches no MMU, and "
       "writes only the save/counter slots",
       f"steps {r2['steps']} writes {[hex(x) for x in r2['writes']]}")

    # F. the short-round proof
    a = drv.m4c_emulate(tool, 0x4FC0, 0x40, {0x3C: 0})
    st = a["flat"][tool.MR_RES_STATE_OFF // 4]
    ck(st != 0xE0, "F1 arg0=0x4FC0 arg1=0x40: the bound ACCEPTS it "
       "(0x4FC0+0x160 <= 0x10000)", f"state {st:#x}")
    ck(a["flat"][tool.MR_RES_COUNT_OFF // 4] == 88 and a["abort"] is None,
       "F2 but the read is a fixed 0x160 (count 88), not arg1=0x40")
    canary = {0x3C: 0}
    want = [0xC0DE0000 | (0x4FC0 + 4 * i) for i in range(0x160 // 4)]
    for i, w in enumerate(want):
        canary[0x4FC0 + 4 * i] = w
    c = drv.m4c_emulate(tool, 0x4FC0, 0x40, canary)
    data = c["flat"][tool.MR_DATA_OFF // 4: tool.MR_DATA_OFF // 4 + 0x160 // 4]
    ck(sum(1 for x in data if x) == 0,
       "F3 the canary at [0x4FC0,0x5120) is NOT copied: 0 of 88 words",
       f"nonzero {sum(1 for x in data if x)}")
    b = drv.m4c_emulate(tool, 0xFF00, 0x160, {0x3C: 0})
    ck(b["flat"][tool.MR_RES_STATE_OFF // 4] != 1,
       "F4 arg0=0xFF00 (+0x160 > 0x10000) is REFUSED (state != 1)")
    # the end really is PA 0x3C: a nonzero VA 0x3C makes the loop read there
    d = drv.m4c_emulate(tool, 0x4FC0, 0x40, {0x3C: 0x5000, 0x4FC0: 0x5000})
    ck(d["abort"] is not None or d["steps"] != a["steps"],
       "F5 a nonzero VA 0x3C changes the read (the end is PA 0x3C, not arg1)",
       f"abort {d['abort']}")
    # coverage: 49 full + the shifted final; no short round
    cov = sorted((a0, a0 + a1) for a0, a1 in chunks)
    cursor = cov[0][0]
    gap = None
    for lo, hi in cov:
        if lo > cursor:
            gap = (cursor, lo)
            break
        cursor = max(cursor, hi)
    ck(gap is None and cursor == 0x5000 and cov[0][0] == 0xC60,
       "F6 the grid covers [0xC60,0x5000) exactly (a 0x120 overlap, no over-read)",
       f"end {cursor:#x} gap {gap}")
    ck(drv.PLAN_SHORT_ROUND == (0x4FC0, 0x40)
       and drv.PLAN_SHORT_ROUND not in chunks,
       "F7 the plan's 0x40 round is recorded but excluded (not implementable)")

    # G. the vehicle adequacy blocker (RED)
    ok, lines = drv.vehicle_adequacy(tool)
    ck(ok, "G1 VEHICLE ADEQUACY: the pinned m4c copies a nonzero PA-0 canary")
    for ln in lines:
        print("     " + ln)


# ---------------------------------------------------------------------------
# H. the ABI gate + the standing tests
# ---------------------------------------------------------------------------
def abi_gate(tool):
    ck(tool.abi_gate_current() == [],
       "H1 abi_gate_current(): no callee-saved write in the m4c")
    rc, out, err = run_test(os.path.join(REPO, "tests/t300-abi-gates.py"))
    m = re.search(r"(\d+) checks, (\d+) FAIL", out)
    ck(rc == 0 and m and m.group(2) == "0",
       "H2 tests/t300-abi-gates.py green", m.group(0) if m else (err[-120:] or "no output"))
    rc, out, err = run_test(os.path.join(REPO, "tests/t289c-m4c-image-audit.py"))
    m = re.search(r"(\d+) checks, (\d+) FAIL", out)
    ck(rc == 0 and m and m.group(2) == "0",
       "H3 tests/t289c-m4c-image-audit.py green", m.group(0) if m else (err[-120:] or "no output"))


def t306_gates():
    # the full t306 property suite (the plan's 145/145)
    try:
        r = subprocess.run([sys.executable, "-I",
                            os.path.join(REPO, "tests/t306-driver-safety.py")],
                           capture_output=True, text=True, timeout=1200)
        rc, out, err = r.returncode, r.stdout or "", r.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        rc, out, err = None, "", str(exc)
    m = re.search(r"T306 SUMMARY: (\d+)/(\d+) properties PASS", out)
    ck(rc == 0 and m and m.group(1) == m.group(2),
       "I1 tests/t306-driver-safety.py (full)", m.group(0) if m else (err[-160:] or "no output"))
    rc, out, err = run_test(os.path.join(REPO, "tests/t306-mutation-controls.py"))
    m = re.search(r"T306 CONTROLS: (\d+)/(\d+) bite", out)
    ck(rc == 0 and m and m.group(1) == m.group(2),
       "I2 tests/t306-mutation-controls.py", m.group(0) if m else (err[-160:] or "no output"))


# ---------------------------------------------------------------------------
# J. the dry-run determinism
# ---------------------------------------------------------------------------
def build_trace(drv, tool):
    stub = drv.StubIO(tool)
    if not drv._brn_guard(tool, stub):
        return None
    gstate = {"at": stub.generation()}
    rc, recs = drv.execute_session(tool, stub, gstate, emit=lambda *a, **k: None)
    return rc, list(stub.cmds), [r["arg0"] for r in recs]


def trace_text(cmds):
    out = []
    for rnd, kind, op, detail in cmds:
        if kind in ("R", "W"):
            out.append(f"{rnd}|{kind}|{op:04X}|{detail & 0xFFFF:04X}")
        else:
            out.append(f"{rnd}|{kind}|{op:04X}|" + ",".join(f"{p:08X}" for p in detail))
    return "\n".join(out) + "\n"


def dryrun_gates(drv, tool):
    # the guard's behaviour, not just its needle: a '.brn' object refuses
    clean = drv.StubIO(tool)
    ck(drv._brn_guard(tool, clean) is True, "J0a the .brn guard passes a clean card")
    dirty = drv.StubIO(tool)
    dirty.add_object(3, 0x3000, "UPDATE.BRN")
    ck(drv._brn_guard(tool, dirty) is False,
       "J0b the .brn guard REFUSES a card carrying UPDATE.BRN")
    # the C-3 re-guard: a reconnect between the guard and the arm re-runs it
    reg = drv.StubIO(tool)
    ck(drv._brn_guard(tool, reg) is True, "J0c the pre-round guard passes")
    gs = {"at": reg.generation()}
    reg.gen = 1                         # a mid-session reconnect
    reg.add_object(4, 0x3000, "NEW.BRN")
    rc, _recs = drv.execute_session(tool, reg, gs, emit=lambda *a, **k: None)
    ck(rc != 0, "J0d the C-3 re-guard refuses after a reconnect with a .brn object",
       f"rc {rc}")
    t1 = build_trace(drv, tool)
    t2 = build_trace(drv, tool)
    ck(t1 is not None and t2 is not None, "J0 the stub session completes")
    if t1 is None or t2 is None:
        return
    ck(t1[0] == 0 and len(t1[2]) == 50, "J1 the stub ran all 50 rounds")
    tx1, tx2 = trace_text(t1[1]), trace_text(t2[1])
    ck(tx1 == tx2, "J2 two session traces are byte-identical",
       f"sha {hashlib.sha256(tx1.encode()).hexdigest()[:16]}..")
    ck(t1[1] == t2[1], "J3 the command TUPLES are identical")
    ck(len(t1[1]) == 12753, "J4 the command count", str(len(t1[1])))
    # the order: guard (0x1007, 0x1008 x2) then per-round P0 0x123A
    head = [(k, op) for _r, k, op, _d in t1[1][:3]]
    ck(head == [("C", 0x1007), ("C", 0x1008), ("C", 0x1008)],
       "J5 the trace opens with the .brn guard", str(head))
    first_round = [c for c in t1[1] if c[0] == 1][:3]
    ck([(k, op, d) for _r, k, op, d in first_round]
       == [("R", 0x1027, 0x123A), ("R", 0x1027, 0x124A), ("R", 0x1027, 0x124A)],
       "J6 round 1 opens P0 0x123A then the 0x124A baselines")
    # no forbidden ops, no 0x1025
    ck(all(op in (0x1002, 0x1014, 0x1027, 0x1007, 0x1008, 0x1009)
           for _r, _k, op, _d in t1[1]),
       "J7 only the allowed PTP ops appear")
    # the driver's --plan is deterministic across two processes
    r1 = subprocess.run([sys.executable, "-I", DRIVER, "--plan"],
                        capture_output=True, text=True)
    r2 = subprocess.run([sys.executable, "-I", DRIVER, "--plan"],
                        capture_output=True, text=True)
    ck(r1.returncode == 0 and r1.stdout == r2.stdout,
       "J8 the driver --plan output is byte-identical twice",
       f"sha {hashlib.sha256(r1.stdout.encode()).hexdigest()[:16]}..")
    ck(len(r1.stdout.splitlines()) >= 12000, "J9 --plan prints every command",
       f"{len(r1.stdout.splitlines())} lines")


# ---------------------------------------------------------------------------
# K. the Failure-F107 read-mutants
# ---------------------------------------------------------------------------
def f107_gates(tool, drv, W):
    A = tool.MR_B_A_VA
    bites = 0
    total = 0

    def one(name, good, orig, mut, fault=None):
        nonlocal bites, total
        total += 1
        ck(orig(good) is True, f"K {name}: the gate reads the right source")
        flip = mut(good) is not orig(good)
        miss = False
        if fault is not None:
            miss = (orig(fault) is False) and (mut(fault) is True)
        ck(flip or miss, f"K {name}: the read-mutant bites",
           f"flip={flip} miss={miss}")
        if flip or miss:
            bites += 1

    # 1 the m4c sha pin: the mutant reads a cached (stale) sha
    good = {"sha": M4C_SHA256, "cached": M4C_SHA256}
    one("m4c-sha", good,
        lambda v: v["sha"] == M4C_SHA256,
        lambda v: v["cached"] == M4C_SHA256,
        {"sha": "00" * 32, "cached": M4C_SHA256})
    # 2 the bound word: the mutant decodes w18 instead of w19
    one("bound-word", W,
        lambda w: ((w[19] >> 21) & 0xF) == 4 and decode_imm(w[19]) == 0x160,
        lambda w: ((w[18] >> 21) & 0xF) == 4 and decode_imm(w[18]) == 0x160,
        list(W[:19]) + [0xE0813002] + list(W[20:]))     # add r3,r1,r2 (arg1)
    # 3 arg1 unused: the mutant starts the "next r2 write" scan at w13
    def next_r2(w, start):
        n = [i for i in range(start, len(w)) if "r2" in regs_written(w[i])]
        return n[0] if n else None
    fault_w = list(W)
    fault_w[15] = 0xE3A02000                     # mov r2,#0 (r2 clobbered at w15)
    one("arg1-unused", W,
        lambda w: next_r2(w, 15) == 16,
        lambda w: next_r2(w, 13) == 14,
        fault_w)
    # 4 the loop order: the mutant reads w61/w62 (skipping w63)
    one("loop-end-order", W,
        lambda w: w[62] == 0xE3A0C000 and w[63] == 0xE59C203C,
        lambda w: w[62] == 0xE3A0C000 and w[61] == 0xE59C203C)
    # 5 the L1[0] refusal: the mutant reads L1[1]
    one("refusal-L1", {0: 0x0001D406, 1: 0},
        lambda l: l.get(0, 0) != 0,
        lambda l: l.get(1, 0) != 0)
    # 6 the L2 table check: the mutant reads L2[1..16]
    good_l2 = {i: 0x5615 for i in range(17)}
    bad_l2 = dict(good_l2)
    bad_l2[0] = 0x5614
    one("refusal-L2", good_l2,
        lambda l: all(l.get(i, 0) == 0x5615 for i in range(16)),
        lambda l: all(l.get(i, 0) == 0x5615 for i in range(1, 17)),
        bad_l2)
    # 7 the restore verify: the mutant reads L1[1]
    one("restore-L1", {0: 0, 1: 0},
        lambda l: l.get(0, 0) == 0,
        lambda l: l.get(1, 0) == 0,
        {0: 0x3F006001, 1: 0})
    # 8 the in-window write set: the mutant skips the first write
    one("write-set", [0x40E4EB40, 0x3F004000],
        lambda ws: all(v == 0x3F004000 or 0x40E4EB00 <= v < 0x40E4ECA0 for v in ws),
        lambda ws: all(v == 0x3F004000 or 0x40E4EB00 <= v < 0x40E4ECA0 for v in ws[1:]),
        [0x00000100, 0x3F004000])
    # 9 the .brn guard: the mutant scans for '.jpg' instead
    one("brn-needle", b".\x00b\x00r\x00n\x00" + "CARD".encode("utf-16-le"),
        lambda d: b".\x00b\x00r\x00n\x00" in d.lower(),
        lambda d: b".\x00j\x00p\x00g\x00" in d.lower())
    # 10 the grid end: the mutant reads the 49th round, not the final
    one("grid-end", drv.CHUNKS,
        lambda cs: cs[-1][0] + cs[-1][1] == 0x5000,
        lambda cs: cs[-2][0] + cs[-2][1] == 0x5000)
    # 11 the dry-run determinism: the mutant compares a truncated trace
    one("trace-determinism", "A\nB\nC\n",
        lambda t: t == "A\nB\nC\n",
        lambda t: t.splitlines()[:-1] == "A\nB\nC\n".splitlines())
    # 12 the ABI gate: the mutant truncates the violation list
    one("abi-list", [],
        lambda v: v == [],
        lambda v: v[:-1] == [],
        ["w45: mov r4,#1"])

    ck(bites == total, f"K SUMMARY: {bites}/{total} Failure-F107 read-mutants bite")
    # the derivation the gate performs on the REAL bytes
    ck(((W[19] >> 16) & 0xF) == 1 and ((W[19] >> 12) & 0xF) == 3
       and decode_imm(W[19]) == 0x160,
       "K real: w19 decodes add r3,r1,#0x160 -- arg0 (r1) is the base, 0x160 the addend")


# ---------------------------------------------------------------------------
def main():
    print("# T-324 the PA-0 tail driver-delta gates (offline, no USB, no device)")
    if not pin_gate():
        print(f"\nGATE: FAIL (pin gate) -- {N} checks, {len(FAILS)} FAIL")
        return 1
    tool, drv = load_all()
    W = static_facts(tool, drv)
    emulation_gates(tool, drv)
    abi_gate(tool)
    t306_gates()
    dryrun_gates(drv, tool)
    f107_gates(tool, drv, W)
    gate_sha = sha_file(os.path.abspath(__file__))
    print(f"\n     gate sha256 {gate_sha}")
    print(f"     driver sha256 {sha_file(DRIVER)}")
    if os.path.exists(REPORT):
        print(f"     report sha256 {sha_file(REPORT)}")
    print(f"GATE: {'PASS' if not FAILS else 'FAIL'} -- {N} checks, {len(FAILS)} FAIL")
    if FAILS:
        for f in FAILS:
            print(f"  FAILED: {f}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
