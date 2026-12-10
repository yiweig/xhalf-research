#!/usr/bin/env python3
"""T-369 (XHF-603) address/base mutant gate for the T-367 generalised read payload.

Verifies, against the exact rebuilt artifact (code SHA f0f7174b...):
  (a) VALUE mutant - the pre-check expected constant changed 0x3F006401 -> 0x3F006402
      makes the executing round refuse (status 0xE0);
  (b) BASE  mutant - the pre-check read address changed (L1 base literal
      0x3F004000 -> 0x3F004004, so the read becomes [0x3F004FC4]=L1[0x3F1]
      instead of [0x3F004FC0]=L1[0x3F0]) makes the round refuse;
  (c) the pre-existing table-value mutants still bite (cross-section base,
      descriptor low-bit, length >352), with the 352 boundary still passing.

Mutant code bytes are held ONLY in this test's own TemporaryDirectory copies;
build/payloads is never modified. The emulator model is the gates' S4 CPU
(extracted verbatim from scripts/patches/t367_gates.py), driven here with the
held live L1 map (research/captures/l1-map-complete.json) - the same grounding
the fixed gates use. Patch offsets and branch targets are additionally
re-derived with capstone (an independent decoder), so the verdict does not
rest on the emulator alone.

Run: .venv/bin/python3 -I tests/t369-mutant-gate.py
Exit 0 iff every check passes.
"""
import sys, os, json, struct, hashlib, tempfile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(p): return os.path.join(REPO, p)
def sha(b): return hashlib.sha256(b).hexdigest()

PASS = 0; FAIL = 0; FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1; print(f"  PASS {msg}")
    else:
        FAIL += 1; FAILS.append(msg); print(f"  FAIL {msg}")

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
man367 = json.loads(open(R('build/payloads/t367_manifest.json')).read())
CODE_ORIG = bytes(open(R('build/payloads/t367_read_code.bin'), 'rb').read())
OUTIMG = bytes(open(R('build/payloads/t354_buffer_prestate.bin'), 'rb').read())
TABLE_VA = int(man367['table_va'], 16)
CODE_VA = 0x40E4EF10

check(sha(CODE_ORIG) == man367['code_sha'] and len(CODE_ORIG) == man367['code_len'] == 344,
      f"artifact identity: code SHA {sha(CODE_ORIG)[:12]}... len {len(CODE_ORIG)} table_va {TABLE_VA:#x}")
check(TABLE_VA == 0x40E4F068 == CODE_VA + len(CODE_ORIG),
      f"table VA {TABLE_VA:#x} == code end {CODE_VA + len(CODE_ORIG):#x}")

# ---- Independent capstone re-derivation of the new pre-check (check 1 core) ----
def dis_at(code, off):
    w = struct.unpack_from('<I', code, off)[0]
    d = list(md.disasm(struct.pack('<I', w), CODE_VA + off))
    return w, (d[0].mnemonic + ' ' + d[0].op_str) if d else '??'
def lit_of(code, instr_off):
    """Resolve an LDR-literal at file offset instr_off to (lit VA, value)."""
    w = struct.unpack_from('<I', code, instr_off)[0]
    va = CODE_VA + instr_off
    off = w & 0xFFF
    lit_va = va + 8 + (off if ((w >> 23) & 1) else -off)
    val = struct.unpack_from('<I', code, lit_va - CODE_VA)[0]
    return lit_va, val

# 0x5C ldr r2,=EXP ; 0x60 ldr r1,=BASE ; 0x64 add r1,#0xFC0 ; 0x68 ldr r1,[r1] ; 0x6C cmp ; 0x70 bne
w, s = dis_at(CODE_ORIG, 0x5C); print(f"    0x{CODE_VA+0x5C:08X} {w:08X} {s}")
w, s = dis_at(CODE_ORIG, 0x60); print(f"    0x{CODE_VA+0x60:08X} {w:08X} {s}")
w, s = dis_at(CODE_ORIG, 0x64); print(f"    0x{CODE_VA+0x64:08X} {w:08X} {s}")
w, s = dis_at(CODE_ORIG, 0x68); print(f"    0x{CODE_VA+0x68:08X} {w:08X} {s}")
w, s = dis_at(CODE_ORIG, 0x6C); print(f"    0x{CODE_VA+0x6C:08X} {w:08X} {s}")
w, s = dis_at(CODE_ORIG, 0x70); print(f"    0x{CODE_VA+0x70:08X} {w:08X} {s}")
exp_va, exp_val = lit_of(CODE_ORIG, 0x5C)
base_va, base_val = lit_of(CODE_ORIG, 0x60)
check(exp_va == 0x40E4F054 and exp_val == 0x3F006401,
      f"expected constant literal at 0x{exp_va:08X} == 0x{exp_val:08X} (want 0x3F006401)")
check(base_va == 0x40E4F058 and base_val == 0x3F004000,
      f"L1 base literal at 0x{base_va:08X} == 0x{base_val:08X} (want 0x3F004000)")
add_w = struct.unpack_from('<I', CODE_ORIG, 0x64)[0]
add_s = list(md.disasm(struct.pack('<I', add_w), CODE_VA + 0x64))[0].op_str
check(add_s == 'r1, r1, #0xfc0', f"add immediate is #0xFC0 via rotated encoding (capstone: {add_s})")
check(base_val + 0xFC0 == 0x3F004FC0 and 0xFC0 == 0x3F0 * 4,
      f"read address 0x{base_val:08X}+0xFC0 == 0x3F004FC0 == L1 base + 0x3F0*4")
bne_w = struct.unpack_from('<I', CODE_ORIG, 0x70)[0]
imm = bne_w & 0xFFFFFF
if imm & 0x800000: imm -= 0x1000000
tgt = CODE_VA + 0x70 + 8 + (imm << 2)
check(tgt == 0x40E4F01C, f"bne target {tgt:#x} == refuse (0x40E4F01C)")

# ---- Emulator: extract Mem/Cpu verbatim from the gates file ----
src = open(R('scripts/patches/t367_gates.py')).read()
start = src.index('class Mem:')
end = src.index('PLACE_VA=0x40E4E900', start)
ns = {'struct': struct, 'md': md}
exec(src[start:end], ns)
Mem, Cpu = ns['Mem'], ns['Cpu']

OUT_VA = 0x40E4EB00
def run_until(cpu, stop_pc, max_steps=8000):
    n = 0
    while cpu.pc != stop_pc and n < max_steps:
        cpu.step(); n += 1
    if cpu.pc != stop_pc: raise RuntimeError(f"did not reach {stop_pc:#x}, pc={cpu.pc:#x} steps={n}")
    return n

def read_setup(code_bytes, table_entries, fake_reads=None):
    mem = Mem()
    mem.load(OUT_VA, OUTIMG)
    table = struct.pack('<3I', 0x52475431, len(table_entries), sum(l for _, l, _ in table_entries))
    for b, l, d in table_entries: table += struct.pack('<3I', b, l, d)
    table += struct.pack('<3I', 0, 0, 0)
    img = bytearray(code_bytes)
    img += b'\x00' * (TABLE_VA - CODE_VA - len(img)); img += table
    mem.load(CODE_VA, bytes(img))
    mem.d[OUT_VA + 0x20] = 0x5A5A0000
    held = json.loads(open(R('research/captures/l1-map-complete.json')).read())
    for k, word in held.items(): mem.d[0x3F004000 + int(k, 16) * 4] = int(word)
    if fake_reads:
        for va, w in fake_reads.items():
            for i in range(4): mem.d[va + i] = (w >> (8 * i)) & 0xFF
    for a in range(0x40E4E900, 0x40E4E900 + 80, 4): mem.d[a] = 0xCAFE0000
    for a in range(OUT_VA + 0x1A0, OUT_VA + 0x1A0 + 64, 4): mem.d[a] = 0xCAFE0000
    mem.guard = set(range(OUT_VA + 0x1A0, OUT_VA + 0x1A0 + 64))
    cpu = Cpu(mem)
    cpu.r = [0x1111, 0x2222, 0x3333, 0x4444, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xCC, 0x40F00000, 0x40412345, 0]
    cpu.pc = CODE_VA; cpu.cpsr = 0x6000001F
    return mem, cpu

def run_round(code_bytes, entries, fake_reads):
    mem, cpu = read_setup(code_bytes, entries, fake_reads)
    run_until(cpu, 0x4005B8C4, 8000)
    return mem, cpu

GLOBAL = (0x413B5B94, 4, 0x41315406)
FAKE_GLOBAL = {0x413B5B94: 0x413D1C28}

# Control: unmutated round passes
mem, cpu = run_round(CODE_ORIG, [GLOBAL], FAKE_GLOBAL)
check(mem.w(OUT_VA + 0x24) == 1 and mem.w(OUT_VA + 0x28) == 4,
      f"CONTROL unmutated round: status={mem.w(OUT_VA+0x24):#x} count={mem.w(OUT_VA+0x28)} (want 1/4)")
check(mem.w(OUT_VA + 0x20) == 0x5A5A0001, "CONTROL counter advanced past seed 0x5A5A0000 -> 0x5A5A0001")

# Mutants are built as byte copies held in this test's own TemporaryDirectory.
tmp = tempfile.TemporaryDirectory(prefix='t369-mutants-')
def mutant_bytes(name, patch):
    buf = bytearray(CODE_ORIG)
    patch(buf)
    path = os.path.join(tmp.name, name + '.bin')
    open(path, 'wb').write(bytes(buf))
    back = bytes(open(path, 'rb').read())
    return back, path

# (a) VALUE mutant: expected constant 0x3F006401 -> 0x3F006402 (file offset 0x144)
def patch_value(buf):
    assert struct.unpack_from('<I', buf, 0x144)[0] == 0x3F006401, 'value literal offset drift'
    struct.pack_into('<I', buf, 0x144, 0x3F006402)
VAL_CODE, val_path = mutant_bytes('value-0x3F006402', patch_value)
w, s = dis_at(VAL_CODE, 0x5C)
_, v = lit_of(VAL_CODE, 0x5C)
check(v == 0x3F006402, f"VALUE mutant literal decodes to 0x{v:08X} (want 0x3F006402)")
mem, cpu = run_round(VAL_CODE, [GLOBAL], FAKE_GLOBAL)
check(mem.w(OUT_VA + 0x24) == 0xE0,
      f"VALUE mutant (0x3F006402): status={mem.w(OUT_VA+0x24):#x} (want 0xE0 refusal)")
check(mem.w(OUT_VA + 0x20) == 0x5A5A0001 and mem.w(OUT_VA + 0x28) != 4,
      f"VALUE mutant entered (counter={mem.w(OUT_VA+0x20):#x}) but copied nothing as success (count={mem.w(OUT_VA+0x28)})")

# (b) BASE mutant: L1 base literal 0x3F004000 -> 0x3F004004 (file offset 0x148),
#     so the pre-check reads [0x3F004FC4] = L1[0x3F1] (absent -> 0/faault)
def patch_base(buf):
    assert struct.unpack_from('<I', buf, 0x148)[0] == 0x3F004000, 'base literal offset drift'
    struct.pack_into('<I', buf, 0x148, 0x3F004004)
BASE_CODE, base_path = mutant_bytes('base-0x3F004004', patch_base)
_, b = lit_of(BASE_CODE, 0x60)
check(b == 0x3F004004 and b + 0xFC0 == 0x3F004FC4,
      f"BASE mutant read address 0x{b:08X}+0xFC0 == 0x{b+0xFC0:08X} (want 0x3F004FC4 = L1[0x3F1])")
held = json.loads(open(R('research/captures/l1-map-complete.json')).read())
check('0x3f1' not in held,
      "held map has no 0x3F1 entry (BASE mutant reads 0/fault -> mismatch)")
mem, cpu = run_round(BASE_CODE, [GLOBAL], FAKE_GLOBAL)
check(mem.w(OUT_VA + 0x24) == 0xE0,
      f"BASE mutant (read [0x3F004FC4]): status={mem.w(OUT_VA+0x24):#x} (want 0xE0 refusal)")
check(mem.w(OUT_VA + 0x20) == 0x5A5A0001,
      f"BASE mutant entered (counter={mem.w(OUT_VA+0x20):#x}); refusal is the compare, not a harness miss")

# (c) Existing table-value mutants still bite with the rebuilt payload
def status(entries, fake):
    m, _ = run_round(CODE_ORIG, entries, fake)
    return m.w(OUT_VA + 0x24), m.w(OUT_VA + 0x28)
s, n = status([(0x40D7BCE0, 4, 0x41315406)], {0x40D7BCE0: 0xDEADBEEF})
check(s == 0xE0, f"table mutant cross-section base: status={s:#x} (want 0xE0)")
s, n = status([(0x413B5B94, 4, 0x41315407)], FAKE_GLOBAL)
check(s == 0xE0, f"table mutant descriptor low-bit: status={s:#x} (want 0xE0)")
s, n = status([(0x413B5B94, 400, 0x41315406)], FAKE_GLOBAL)
check(s == 0xE0, f"table mutant length 400 (>352): status={s:#x} (want 0xE0)")
s, n = status([(0x413B5B94, 353, 0x41315406)], FAKE_GLOBAL)
check(s == 0xE0, f"table boundary length 353: status={s:#x} (want 0xE0)")
# 352 must still PASS (the T-368 bhi boundary): seed the 352 source bytes
# before execution so the copy loop has defined input.
mem, cpu = read_setup(CODE_ORIG, [(0x413B5B94, 352, 0x41315406)], None)
for i in range(352): mem.d[0x413B5B94 + i] = (0x41 + i) & 0xFF
run_until(cpu, 0x4005B8C4, 8000)
check(mem.w(OUT_VA + 0x24) == 1 and mem.w(OUT_VA + 0x28) == 352,
      f"table boundary length 352: status={mem.w(OUT_VA+0x24):#x} count={mem.w(OUT_VA+0x28)} (want 1/352 PASS)")

# Artifacts untouched
check(sha(bytes(open(R('build/payloads/t367_read_code.bin'), 'rb').read())) == man367['code_sha'],
      "build/payloads/t367_read_code.bin unmodified by this test")
tmp.cleanup()
print(f"T369 mutant gate: PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
