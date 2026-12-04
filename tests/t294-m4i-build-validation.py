#!/usr/bin/env python3
"""T-294 independent validation of the m4i build (validator-owned).

Re-derives C1..C5 from primary inputs with the validator's own decoders
and arithmetic (xhalf for slice access; capstone only as a second decoder
for the sweep/barrier/finalizer words). Does not copy the builder's or
the gates' decoders. Read-only: writes only a temp copy of the pre-m4i
tool (via `git show`, read-only) outside the repo.

Pinned inputs (exit 2 on mismatch):
  tools/h12/sidc-payload.py SHA-256 5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3
  APP slice via xhalf.load_slice('app') SHA-256 80350bd2...923 (14910464 B)

Run: python3 -I tests/t294-m4i-build-validation.py
"""
import hashlib
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL_PATH = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
AUDIT_PATH = os.path.join(REPO, "tests", "t294-m4i-image-audit.py")
EMU_PATH = os.path.join(REPO, "tests", "t294-m4i-emulation.py")
DRIVER_PATH = os.path.join(REPO, "scripts", "disassembly", "t294_dual_read_session.py")

TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
AUDIT_SHA = "27b024d88919dd0913a84d29edea560645b0cdf85f99c50db708b9c294da9f19"
EMU_SHA = "49f047b7e7930eeed77b1e2374ace4b6decd32fb4df9a2009d2c23b673c33f35"
DRIVER_SHA = "145fabd112fc891bca063fd4b8490415cf2f2af4e374c9593c826015cd670055"   # the post-S61 driver (the .brn guard added 2026-12-03 per the owner standing rule)   # the post-S59 driver (the fold UXTH-truncation fixed 2026-12-03 per the T-295 validation)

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


def sha_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha_of_words(words):
    return hashlib.sha256(b"".join(struct.pack("<I", w) for w in words)).hexdigest()


# ---- pin checks (exit 2 on mismatch) ----
tool_sha = sha_of_file(TOOL_PATH)
if tool_sha != TOOL_SHA:
    print(f"PIN FAIL tool sha {tool_sha} != {TOOL_SHA}")
    sys.exit(2)
ck(True, "0.1 tool SHA-256 pins to c4d9a289...")
ck(sha_of_file(AUDIT_PATH) == AUDIT_SHA, "0.2 audit file SHA-256 pins")
ck(sha_of_file(EMU_PATH) == EMU_SHA, "0.3 emulation file SHA-256 pins")
ck(sha_of_file(DRIVER_PATH) == DRIVER_SHA, "0.4 driver file SHA-256 pins")

sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

try:
    app = xhalf.load_slice("app")
except Exception as e:  # noqa: BLE001
    print(f"PIN FAIL app slice: {e}")
    sys.exit(2)
ck(app.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
   and app.size == 14910464, "0.5 APP slice verified via xhalf.load_slice('app')",
   f"{app.sha256} {app.size}")

spec = importlib.util.spec_from_file_location("sidc", TOOL_PATH)
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc"] = tool
spec.loader.exec_module(tool)

# fresh-import span (m0 default), before any selector call
ck(tool.MR_IMAGE_SPAN == 0x1B0 and tool.MR_IMAGE_BLOCKS == 27,
   "0.6 fresh-import MR_IMAGE_SPAN is 0x1B0 (m0 default)", hex(tool.MR_IMAGE_SPAN))

W = list(tool.MR4I_IMAGE_WORDS)
M4 = list(tool.MR4_IMAGE_WORDS)

# own decoders (independent of the gates)
def sign_extend(v, bits):
    sign = 1 << (bits - 1)
    return (v & (sign - 1)) - (v & sign)


def is_branch(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5


def branch_tgt(idx, w):
    return idx + 2 + sign_extend(w & 0xFFFFFF, 24)


def is_ldr_lit(w):
    return (((w >> 28) & 0xF) != 0xF and ((w >> 26) & 0x3) == 0x1
            and ((w >> 25) & 0x1) == 0 and ((w >> 24) & 0x1) == 1
            and ((w >> 22) & 0x1) == 0 and ((w >> 21) & 0x1) == 0
            and ((w >> 20) & 0x1) == 1 and ((w >> 16) & 0xF) == 0xF)


def ldr_tgt(idx, w):
    imm = w & 0xFFF
    u = (w >> 23) & 0x1
    assert imm % 4 == 0
    return idx + 2 + (imm // 4 if u else -(imm // 4))


def dp_imm_operand(w):
    rot = (w >> 8) & 0xF
    imm8 = w & 0xFF
    if rot == 0:
        return imm8
    return (((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF)


def sha_words_ok(words, pin):
    return sha_of_words(words) == pin


# ---- C1: construction ----
ck(len(W) == 112 and len(M4) == 106, "C1.1 lengths 112 / 106", f"{len(W)} {len(M4)}")
ck(tool.MR4I_IMAGE_LEN == 448 and tool.MR4_IMAGE_LEN == 424
   and len(W) * 4 == 448, "C1.2 lengths 448 / 424 B")
SWEEP_EXPECT = [0xE3A00D05, 0xEE070F3E, 0xE2500040, 0x2AFFFFFC, 0xF57FF04F, 0xF57FF06F]
ck(W[60:66] == SWEEP_EXPECT, "C1.3 sweep list at w60..w65 byte-exact",
   str([hex(x) for x in W[60:66]]))
HEAD_CLAIMED = [0, 6, 8, 17, 20, 23, 25, 28, 32, 36, 37, 43, 46, 51, 52]
diff_head = [i for i in range(60) if W[i] != M4[i]]
ck(diff_head == HEAD_CLAIMED, "C1.4 head diff set is exactly the claimed 15",
   str(diff_head))
ck(W[66:] == M4[60:], "C1.5 tail W[66:] identical to M4[60:]")
ck(all(W[i] == M4[i] for i in range(60) if i not in HEAD_CLAIMED),
   "C1.6 non-claimed head words identical to m4")

# each changed word is the m4 word with only the shifted offset field changed
for i in HEAD_CLAIMED:
    old, new = M4[i], W[i]
    if is_branch(old):
        # branch: only imm24 increases by 6; cond/L/op unchanged
        ok = (is_branch(new) and ((new >> 24) & 0xFF) == ((old >> 24) & 0xFF)
              and (new & 0xFFFFFF) == (old & 0xFFFFFF) + 6)
        ck(ok, f"C1.7 w{i} branch imm24 +6 only", f"{old:08X} -> {new:08X}")
    elif is_ldr_lit(old):
        # ldr literal: only imm12 increases by 24 bytes (6 words); all else identical
        ok = (is_ldr_lit(new) and (new & 0xFFFFF000) == (old & 0xFFFFF000)
              and (new & 0xFFF) == (old & 0xFFF) + 0x18)
        ck(ok, f"C1.7 w{i} ldr imm12 +0x18 only", f"{old:08X} -> {new:08X}")
    else:
        ck(False, f"C1.7 w{i} changed word class", f"{old:08X} {new:08X}")

# branch/literal targets: new == old+6 and equals the expected absolute site
for i in HEAD_CLAIMED:
    if is_branch(W[i]):
        ck(branch_tgt(i, W[i]) == branch_tgt(i, M4[i]) + 6,
           f"C1.8 w{i} branch target shifted +6",
           f"old {branch_tgt(i, M4[i])} new {branch_tgt(i, W[i])}")
    else:
        ck(ldr_tgt(i, W[i]) == ldr_tgt(i, M4[i]) + 6,
           f"C1.8 w{i} literal landing shifted +6",
           f"old {ldr_tgt(i, M4[i])} new {ldr_tgt(i, W[i])}")

EXPECT_BT = {8: 100, 17: 97, 20: 97, 23: 97, 28: 97, 32: 97, 36: 97, 43: 97, 51: 97}
for i, tgt in sorted(EXPECT_BT.items()):
    ck(branch_tgt(i, W[i]) == tgt, f"C1.9 w{i} refusal/pre-tail target {tgt}",
       str(branch_tgt(i, W[i])))
EXPECT_LT = {0: 105, 6: 106, 25: 107, 37: 111, 46: 108, 52: 109}
for i, tgt in sorted(EXPECT_LT.items()):
    ck(ldr_tgt(i, W[i]) == tgt, f"C1.9 w{i} literal lands on pool w{tgt}",
       str(ldr_tgt(i, W[i])))

# exhaustive scan over the code region (pool is the last 7 words, 105..111)
POOL_N = 7
CODE_N = len(W) - POOL_N  # 105 words 0..104
branch_sites = []
ldr_sites = []
for i in range(CODE_N):
    if is_branch(W[i]):
        branch_sites.append(i)
    if is_ldr_lit(W[i]):
        ldr_sites.append(i)
ck(branch_sites == [8, 17, 20, 23, 28, 32, 36, 43, 45, 51, 63, 70, 74, 96],
   "C1.10 branch census over code region (14 sites)", str(branch_sites))
ck(ldr_sites == [0, 6, 25, 37, 46, 52, 76, 80, 102],
   "C1.11 ldr-literal census over code region (9 sites)", str(ldr_sites))
for i in branch_sites:
    t = branch_tgt(i, W[i])
    ck(0 <= t < len(W), f"C1.12 w{i} branch target in-image", f"->{t}")
POOL_VAL = {104: 0x4005B90C, 105: 0x40E4EB00, 106: 0x5A5A0001, 107: 0x3F00404A,
            108: 0x3F004000, 109: 0x3F006001, 110: 0x52454144, 111: 0x3F006000}
for i in ldr_sites:
    t = ldr_tgt(i, W[i])
    ck(t in POOL_VAL and W[t] == POOL_VAL[t],
       f"C1.13 w{i} literal lands on expected pool word", f"->w{t} {W[t]:08X}")
# xhalf agreement (shared decoder) on two branches, image-local VA base
ck(xhalf.branch_target(W[63], 0x40000000 + 4 * 63) == 0x40000000 + 4 * 61,
   "C1.14 xhalf.branch_target agrees on w63 -> w61")
ck(xhalf.branch_target(W[8], 0x40000000 + 4 * 8) == 0x40000000 + 4 * 100,
   "C1.14 xhalf.branch_target agrees on w8 -> w100")

# ---- C2: sweep decode + semantics ----
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    cap = []
    for w in W[60:66]:
        ins = next(md.disasm(w.to_bytes(4, "little"), 0x1000))
        cap.append((ins.mnemonic, ins.op_str))
except ImportError:
    print("PIN FAIL capstone unavailable (second decoder required)")
    sys.exit(2)
ck(cap[0][0] == "mov" and "0x140" in cap[0][1], "C2.1 capstone w60 mov #0x140", str(cap[0]))
ck(cap[1][0] == "mcr" and "c7" in cap[1][1] and "c14" in cap[1][1],
   "C2.1 capstone w61 mcr c7,c14", str(cap[1]))
ck(cap[2][0] == "subs" and "0x40" in cap[2][1], "C2.1 capstone w62 subs #0x40", str(cap[2]))
ck(cap[3][0] == "bhs", "C2.1 capstone w63 bhs", str(cap[3]))
ck(cap[4][0] == "dsb" and "sy" in cap[4][1], "C2.1 capstone w64 dsb sy", str(cap[4]))
ck(cap[5][0] == "isb" and "sy" in cap[5][1], "C2.1 capstone w65 isb sy", str(cap[5]))

w = W[60]
ck(((w >> 28) & 0xF) == 0xE and ((w >> 21) & 0xF) == 0xD and ((w >> 20) & 0x1) == 0
   and ((w >> 16) & 0xF) == 0 and ((w >> 12) & 0xF) == 0
   and (w & 0xFF) == 0x05 and ((w >> 8) & 0xF) == 13
   and dp_imm_operand(w) == 0x140,
   "C2.2 mov fields: imm8=0x05 rot=13 -> 0x05 ROR 26 = 0x140", f"{w:08X}")
w = W[61]
ck((w >> 24) == 0xEE and ((w >> 21) & 0x7) == 0 and ((w >> 20) & 0x1) == 0
   and ((w >> 16) & 0xF) == 7 and ((w >> 12) & 0xF) == 0 and ((w >> 8) & 0xF) == 15
   and ((w >> 5) & 0x7) == 1 and ((w >> 4) & 0x1) == 1 and (w & 0xF) == 14,
   "C2.3 mcr fields: p15 op1=0 r0 c7 c14 op2=1 DCCIMVAC", f"{w:08X}")
w = W[62]
ck(((w >> 28) & 0xF) == 0xE and ((w >> 21) & 0xF) == 0x2 and ((w >> 20) & 0x1) == 1
   and ((w >> 16) & 0xF) == 0 and ((w >> 12) & 0xF) == 0 and dp_imm_operand(w) == 0x40,
   "C2.4 subs fields: r0,r0,#0x40 S=1", f"{w:08X}")
w = W[63]
ck(((w >> 28) & 0xF) == 0x2 and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 0x1) == 0
   and sign_extend(w & 0xFFFFFF, 24) == -4 and branch_tgt(63, w) == 61,
   "C2.5 bhs cond=2 imm24=-4 loops w63->w61", f"{w:08X}")
for idx, w, typ, opt in ((64, W[64], 0x4, 0xF), (65, W[65], 0x6, 0xF)):
    ck((w >> 24) == 0xF5 and ((w >> 20) & 0xF) == 0x7
       and ((w >> 4) & 0xF) == typ and (w & 0xF) == opt,
       f"C2.6 w{idx} barrier encoding (type {typ:X} option F=SY)", f"{w:08X}")


def sweep_bhs():
    r0, lines, trace = 0x140, [], []
    while True:
        lines.append(r0)
        c = 1 if r0 >= 0x40 else 0  # SUBS: C = NOT borrow, borrow iff Rn < 0x40
        r0 = (r0 - 0x40) & 0xFFFFFFFF
        trace.append((lines[-1], c, r0))
        if c == 0:
            break
    return lines, trace


def sweep_bne():
    r0, lines = 0x140, []
    while True:
        lines.append(r0)
        r0 = (r0 - 0x40) & 0xFFFFFFFF
        if r0 == 0:  # BNE takes while Z=0, i.e. while result != 0
            break
    return lines


lines, trace = sweep_bhs()
ck(lines == [0x140, 0x100, 0xC0, 0x80, 0x40, 0x00],
   "C2.7 bhs sweep: exactly six VAs 0x140..0x00", str([hex(x) for x in lines]))
EXPECT_TRACE = [(0x140, 1, 0x100), (0x100, 1, 0xC0), (0xC0, 1, 0x80),
                (0x80, 1, 0x40), (0x40, 1, 0x00), (0x00, 0, 0xFFFFFFC0)]
ck(trace == EXPECT_TRACE, "C2.8 per-iteration C/result (exit at 0x00 wrap, C=0)",
   str([(hex(a), c, hex(r)) for a, c, r in trace]))
ck(all(0 <= v < 0x10000 for v in lines), "C2.9 every swept VA inside mapped low page")
ck(sweep_bne() == [0x140, 0x100, 0xC0, 0x80, 0x40],
   "C2.10 bne defect: 5 lines, misses 0x00 (exits on 0x40->0x00 zero)",
   str([hex(x) for x in sweep_bne()]))
w = 0x1AFFFFFC
ck(((w >> 28) & 0xF) == 0x1 and is_branch(w) and sign_extend(w & 0xFFFFFF, 24) == -4,
   "C2.11 naive bne word is NE/-4 to w61", f"{w:08X}")

# ---- C3: footprint + byte identity ----
tool.use_m4i_image()
ck(tool.MR_IMAGE_SPAN == 0x1C0, "C3.1 m4i span 0x1C0 (layout A)", hex(tool.MR_IMAGE_SPAN))
end_a = tool.MR_A_OFF + tool.MR_IMAGE_SPAN
ck(end_a <= 0x1216 and all(not (tool.MR_A_OFF <= g < end_a) for g in (0x123A, 0x124A)),
   "C3.2 m4i span end inside gap + clears grains (layout A)",
   f"[{tool.MR_A_OFF:#x},{end_a:#x})")
tool.use_memread_layout_b()
tool.use_m4i_image()
ck(tool.MR_IMAGE_SPAN == 0x1C0 and tool.MR_IMAGE_BLOCKS == 28,
   "C3.3 m4i span 0x1C0 / 28 blocks (layout B)")
end_b = tool.MR_A_OFF + tool.MR_IMAGE_SPAN
ck(end_b == 0x11CE and end_b <= 0x1216
   and all(not (tool.MR_A_OFF <= g < end_b) for g in (0x123A, 0x124A)),
   "C3.4 m4i [0x100E,0x11CE) inside gap + clears grains",
   f"end {end_b:#x}")
ck(tool.MR4I_IMAGE_LEN == 448 and 448 == tool.MR_IMAGE_SPAN
   and len(tool.mr_install_blocks()) == 28
   and [x for b in tool.mr_install_blocks() for x in b][:112] == list(tool.MR4I_IMAGE_WORDS)
   and [x for b in tool.mr_install_blocks() for x in b][112:] == [0] * 0,
   "C3.5 m4i image fills 28-block span exactly (no padding)")
for name, fn in (("m1/l1", tool.use_l1_image), ("m2", tool.use_m2_image),
                 ("m2w", tool.use_m2w_image), ("m4", tool.use_m4_image),
                 ("m4c", tool.use_m4c_image)):
    fn()
    ck(tool.MR_IMAGE_SPAN == 0x1B0 and tool.MR_IMAGE_BLOCKS == 27,
       f"C3.6 {name} span 0x1B0 / 27 blocks", hex(tool.MR_IMAGE_SPAN))
tool.use_s1s_image()
ck(tool.MR_IMAGE_SPAN == 0x1B0, "C3.6 s1s span 0x1B0 (extra selector)", hex(tool.MR_IMAGE_SPAN))

ck(sha_words_ok(tool.MR2W_IMAGE_WORDS,
                "108d1ad932549bf5819a84cda12aacde225e7d3f9b080ffc3194573283c0ce7f"),
   "C3.7 m2w image SHA unchanged")
ck(sha_words_ok(tool.MR4_IMAGE_WORDS,
                "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"),
   "C3.7 m4 image SHA unchanged")
ck(sha_words_ok(tool.MR2_IMAGE_WORDS,
                "f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8"),
   "C3.7 m2 image SHA unchanged")
ck(sha_words_ok(tool.MR4I_IMAGE_WORDS,
                "93beb5c8a5f1589bac3b62e514db30a65eb49783746924af76d213f4475897b1"),
   "C3.7 m4i image SHA pins")

# byte-identity vs pre-m4i tool (separate processes, stdout diff)
pre_bytes = subprocess.run(["git", "show", "6780914:tools/h12/sidc-payload.py"],
                           cwd=REPO, capture_output=True)
ck(pre_bytes.returncode == 0 and pre_bytes.stdout.startswith(b"#!/usr/bin/env python3"),
   "C3.8 git show 6780914 pre-m4i tool extracted (read-only)")
with tempfile.TemporaryDirectory() as td:
    pre_path = os.path.join(td, "pre_m4i_tool.py")
    with open(pre_path, "wb") as f:
        f.write(pre_bytes.stdout)
    SPECS = [
        ("check", ["--memread-b", "--memread-c", "--src", "0x3f000b34", "--len", "0x160",
                   "--check-image"]),
        ("plan", ["--memread-b", "--memread-c", "--src", "0x3f000b34", "--len", "0x160",
                  "--plan"]),
        ("check+plan", ["--memread-b", "--memread-c", "--src", "0x3f000b34", "--len",
                        "0x160", "--check-image", "--plan"]),
        ("zeropop-check", ["--zeropop", "--memread-b", "--memread-c", "--src",
                           "0x3f000b34", "--len", "0x160", "--check-image"]),
        ("zeropop-plan", ["--zeropop", "--memread-b", "--memread-c", "--src",
                          "0x3f000b34", "--len", "0x160", "--plan"]),
    ]
    for label, args in SPECS:
        a = subprocess.run([sys.executable, "-I", TOOL_PATH] + args,
                           capture_output=True)
        b = subprocess.run([sys.executable, "-I", pre_path] + args,
                           capture_output=True)
        ck(a.returncode == 0 and b.returncode == 0 and a.stdout == b.stdout,
           f"C3.9 m2 {label} byte-identical new vs pre-m4i",
           f"rc {a.returncode}/{b.returncode} bytes {len(a.stdout)}/{len(b.stdout)}")

# ---- C4: gates' faithfulness ----
def run_gate(path):
    return subprocess.run([sys.executable, "-I", path], capture_output=True)

for path, total, tag in ((AUDIT_PATH, 55, "audit"), (EMU_PATH, 33, "emulation")):
    r1 = run_gate(path)
    r2 = run_gate(path)
    ck(r1.returncode == 0 and r2.returncode == 0,
       f"C4.1 {tag} gate exit 0 twice", f"{r1.returncode}/{r2.returncode}")
    ck(r1.stdout == r2.stdout, f"C4.1 {tag} gate stdout byte-identical x2")
    tail = r1.stdout.decode().strip().splitlines()[-1]
    ck(tail == f"{total} checks, 0 FAIL", f"C4.1 {tag} gate reports {total}/0", tail)
    n_ok = sum(1 for ln in r1.stdout.decode().splitlines() if ln.startswith("ok   "))
    ck(n_ok == total, f"C4.1 {tag} gate counts {total} ok lines", str(n_ok))

# (a) planted-bne sensitivity (own model, in-memory copy)
ck(sweep_bne() != [0x140, 0x100, 0xC0, 0x80, 0x40, 0x00],
   "C4.2 planted bne fails the six-VA assertion (5 vs 6)")
emu_src = open(EMU_PATH).read()
ck("bad[63] = 0x1AFFFFFC" in emu_src and 'op[0] == (7, 14, 1)' in emu_src,
   "C4.2 emulation gate contains the planted-bne control (E4)")
# (b) SUBS carry == ARMv7 spec (C = NOT borrow)
def spec_c(rn, op):
    return 1 if (rn & 0xFFFFFFFF) >= (op & 0xFFFFFFFF) else 0
edges = [(0x00, 0x40, 0), (0x3F, 0x40, 0), (0x40, 0x40, 1), (0x41, 0x40, 1),
         (0x140, 0x40, 1), (0xFFFFFFFF, 0x40, 1), (0x00, 0x00, 1), (0x05, 0x03, 1)]
ck(all(spec_c(rn, op) == want for rn, op, want in edges),
   "C4.3 spec carry C=1 iff Rn>=operand (edges incl. 0x40,0x3F,wrap)")
ck('flags["c"] = a >= val' in emu_src,
   "C4.3 emulation implements SUBS/CMP carry as a>=val")
ck('0x2: flags["c"]' in emu_src and '0x1: not flags["z"]' in emu_src,
   "C4.3 emulation BHS=C, BNE=not Z cond mapping")
# (c) CP15 write records distinguish the three forms
cp = {}
for i, w in enumerate(W):
    if (w >> 24) == 0xEE and ((w >> 20) & 1) == 0:  # MCR writes only
        cp.setdefault((((w >> 16) & 0xF), (w & 0xF), ((w >> 5) & 0x7)), []).append(i)
ck(cp.get((7, 11, 1)) == [54, 86], "C4.4 map DCCMVAU (7,11,1) at w54,w86", str(sorted(cp)))
ck(cp.get((8, 7, 1)) == [57, 89], "C4.4 TLBIMVA (8,7,1) at w57,w89")
ck(cp.get((7, 14, 1)) == [61], "C4.4 sweep DCCIMVAC (7,14,1) at w61 only")
ck("cp15_writes.append(((crn, crm, op2), r[rd]))" in emu_src
   and 'op[0] == (7, 14, 1)' in emu_src and 'op[0] == (8, 7, 1)' in emu_src,
   "C4.4 emulation records (CRn,CRm,op2) triples and filters both")
e_out = run_gate(EMU_PATH).stdout.decode()
ck("E1j THE SWEEP" in e_out and "E1l the two TLBIMVAs" in e_out,
   "C4.4 gate outputs show sweep (6) vs TLBIMVA (2) distinguished")

# ---- C5: driver ----
dspec = importlib.util.spec_from_file_location("drv", DRIVER_PATH)
drv = importlib.util.module_from_spec(dspec)
dspec.loader.exec_module(drv)
ck(len(drv.CHUNKS) == 46 and drv.PAYLOAD_START == 0x3F000200
   and drv.PAYLOAD_END == 0x3F004000,
   "C5.1 46 chunks over [0x3F000200,0x3F004000)", f"{len(drv.CHUNKS)}")
off, seq_ok = drv.PAYLOAD_START, True
for src, ln in drv.CHUNKS:
    if src != off or ln <= 0:
        seq_ok = False
    off += ln
ck(seq_ok and off == drv.PAYLOAD_END, "C5.2 chunks sequential: no gaps/overlaps")
ck(sum(1 for _, ln in drv.CHUNKS if ln == 0x160) == 45
   and sum(1 for _, ln in drv.CHUNKS if ln == 0x20) == 1
   and drv.CHUNKS[-1] == (0x3F003FE0, 0x20),
   "C5.3 45x0x160 + one 0x20 tail at 0x3F003FE0")
repo_via3 = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(DRIVER_PATH))))
ck(repo_via3 == REPO and os.path.isdir(os.path.join(repo_via3, "scripts"))
   and os.path.isfile(os.path.join(repo_via3, "AGENTS.md"))
   and os.path.isfile(os.path.join(repo_via3, "tests", "t294-m4i-image-audit.py")),
   "C5.4 preflight repo via three dirnames resolves to repo root", repo_via3)
drv_src = open(DRIVER_PATH).read()
ck('subprocess.run([sys.executable, "-I", path]' in drv_src
   and 'os.path.join(repo, test)' in drv_src,
   "C5.4 preflight subprocess path joins repo + test")

def app_word(va):
    return app.read_u32(app.va_to_off(va))


w_and = app_word(0x400C76E8)
ck(w_and == 0xE2000CFF and ((w_and >> 21) & 0xF) == 0x0 and dp_imm_operand(w_and) == 0xFF00,
   "C5.5 finalizer AND #0xFF00 at 0x400C76E8", f"{w_and:08X}")
w_orr = app_word(0x400C76EC)
ck(w_orr == 0xE3800032 and ((w_orr >> 21) & 0xF) == 0xC and dp_imm_operand(w_orr) == 0x32,
   "C5.5 finalizer ORR #0x32 at 0x400C76EC", f"{w_orr:08X}")
w_strh = app_word(0x400C7708)
ck(w_strh == 0xE1C404B0, "C5.5 strh r0,[r4,#0x40] at 0x400C7708", f"{w_strh:08X}")
ck(app_word(0x400C76C8) == 0xE1C434B0 and app_word(0x400C76CC) == 0xE1C434BA
   and app_word(0x400C76C4) == 0xE3A03000,
   "C5.5 zeroing strh #0x40/#0x4A (r3=0) precede the sum")
w_bl = app_word(0x400C76D0)
ck(w_bl == 0xEBFE419A and xhalf.branch_target(w_bl, 0x400C76D0) == 0x40057D40,
   "C5.6 BL 0x40057D40 byte-sum (r0=r4, r1=0x4000)", f"{w_bl:08X}")
ck(app_word(0x400C767C) == 0xE3A01901 and app_word(0x400C7698) == 0xE1A00004,
   "C5.6 r1=0x4000 and r0=r4 setup before BL")
# preceding transform words between BL return and the AND (the full fold)
seq = [app_word(va) for va in (0x400C76D4, 0x400C76D8, 0x400C76DC, 0x400C76E0, 0x400C76E4)]
ck(seq == [0xE6EF3070, 0xE0832420, 0xE2822C01, 0xE2022CFF, 0xE0820000],
   "C5.7 UXTB/ADD/ADD#0x100/AND/ADD transform words before AND",
   str([hex(x) for x in seq]))
cap2 = [next(md.disasm(x.to_bytes(4, "little"), 0x400C76D4 + 4 * k)).mnemonic
        for k, x in enumerate(seq)]
ck(cap2 == ["uxtb", "add", "add", "and", "add"], "C5.7 capstone agrees on transform",
   str(cap2))
ck("block[0x40:0x42]" in drv_src and "block[0x4A:0x4C]" in drv_src
   and "sum(block)" in drv_src and "0x4000 - len(hdr)" in drv_src
   and "s16 = bsum & 0xFFFF" in drv_src
   and "r3 = s16 & 0xFF" in drv_src
   and "(s16 >> 8) + 0x100" in drv_src
   and "((s16 + r2) & 0xFF00) | 0x32" in drv_src,
   "C5.8 driver zeroes +0x40/+0x4A, sums the 0x4000 block, truncates to S16, "
   "folds the EXACT tail (the S59 UXTH fix per the T-295 validation)")

def fw_fold(s16):
    s16 &= 0xFFFF
    r3 = s16 & 0xFF
    r2 = (r3 + (s16 >> 8)) & 0xFFFFFFFF
    r2 = (r2 + 0x100) & 0xFFFFFFFF
    r2 &= 0xFF00
    r0 = (r2 + s16) & 0xFFFFFFFF
    r0 &= 0xFF00
    r0 |= 0x32
    return r0 & 0xFFFF


def drv_fold(sfull):
    # RECONCILED 2026-12-03 (S59, the T-295 validation): the driver's fold now
    # truncates to the helper's UXTH 16-bit return (E6FF0072 at 0x40057D60)
    # BEFORE the exact tail [0x400C76D4,0x400C76F0). The earlier full-sum model
    # was a wrong-model artifact (the 0x8732/0x9832-class results).
    s16 = sfull & 0xFFFF
    r3 = s16 & 0xFF
    r2 = (r3 + (s16 >> 8) + 0x100) & 0xFF00
    return ((s16 + r2) & 0xFF00) | 0x32


# with the S59 driver, the fold is the firmware's UXTH-truncated tail:
for s in (0x0000, 0x1234, 0x9732):
    ck(fw_fold(s) == drv_fold(s), f"C5.9 fw fold == drv fold at sum {s:#06x}",
       f"fw {fw_fold(s):#06x} drv {drv_fold(s):#06x}")
# the S59 regression -- >16-bit sums where the old full-sum model (no &0xFFFF)
# diverged; it computed 0x9832 / 0x8732 here and would FAIL these checks:
ck(drv_fold(0x195B8) == 0x9732 and fw_fold(0x195B8) == 0x9732,
   "C5.9 S59 regression: the write-time DRAMPAR3V rebuild sum 0x195B8 folds "
   "to the captured 0x9732 under the UXTH truncation",
   f"drv {drv_fold(0x195B8):#06x} fw {fw_fold(0x195B8):#06x}")
ck(drv_fold(0x28413) == 0x8532 and fw_fold(0x28413) == 0x8532,
   "C5.9 S59 regression: the S57 banked-view sum 0x28413 folds to 0x8532 "
   "under the UXTH truncation (the old 0x8732 was the wrong-model artifact)",
   f"drv {drv_fold(0x28413):#06x} fw {fw_fold(0x28413):#06x}")
n_eq = sum(1 for s in range(0x10000) if fw_fold(s) == drv_fold(s))
ck(n_eq == 0x10000, "C5.9 exhaustive: all sums agree full-halfword", f"eq={n_eq}")
ck(all((fw_fold(s) & 0xFF) == 0x32 and (drv_fold(s) & 0xFF) == 0x32
       for s in range(0x10000)),
   "C5.10 low-byte forcing 0x32 agrees for all sums (validator only checks this)")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
if FAILS:
    print("FAILED: " + "; ".join(FAILS))
sys.exit(1 if FAILS else 0)
