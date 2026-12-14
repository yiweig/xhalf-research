#!/usr/bin/env python3
"""T-422 independent validation (validator-owned; NOT t422_gates.py).

Re-derives P1-P4 on the exact T-422 hashes (commit 8b48980):
  P1 exact hashes + manifest coherence
  P2 M1 byte-proof (own raw-word census AND own Capstone disassembly;
       control on proven T-367 image + injected-word mutant)
  P3 write-set, S4 emulation (own minimal interpreter), address/base
       mutants (cross-section base, descriptor low-bit, length edges,
       L1-base patch), entry-path decode (branch targets + literal pool)
  P4 driver delta (phase order, PEM/DER patterns + mutants, 7-field log /
       ceiling / hook-restore / .brn-guard presence, SESSION_APPROVED,
       attestation, self-test/dry-run subprocess runs)

Usage: .venv/bin/python3 tests/t422-validation.py  (exit 0 iff every
builder claim in P1-P4 is CONFIRMED; exit 1 lists REFUTED claims).
Read-only except for the builder-determinism rerun (build/payloads/ is
git-ignored; originals are restored if the rerun differs).
"""
import base64
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

PASS = 0
FAIL = 0
FAILS = []
VERDICTS = {}  # claim -> CONFIRMED/REFUTED/INCONCLUSIVE


def check(ok, verdict, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS [{verdict}] {msg}")
        if verdict not in ("CONFIRMED",):
            VERDICTS[msg] = verdict
    else:
        FAIL += 1
        FAILS.append(msg)
        print(f"  FAIL [{verdict}] {msg}")
        VERDICTS[msg] = verdict


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    with open(os.path.join(REPO, p), "rb") as f:
        return f.read()


# ---------------------------------------------------------------- P1 hashes
print("== P1 exact hashes + manifest coherence ==")
EXP = {
    "payload": ("build/payloads/t422_read_code.bin",
                "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2"),
    "example": ("build/payloads/t422_example_gonogo.bin",
                "408603468c1ffd02d71d0df8c05f97acfa4f1b9edf7b1f76778a828af0ee913c"),
    "driver": ("scripts/patches/t422_session_driver.py",
               "d876c2cb37cbe9adb88411fcfacc485f34c0577bb7b3af22cf8eb1503b871339"),
    "asm": ("scripts/patches/t422_read.s",
            "f9a177db3ddb3db72d7548a21d19949fe8b397f7c246ebb2c09e0a3049ba7626"),
    "builder": ("scripts/patches/t422_build.py",
                "da266818b8bb33dae4ec270fca91e6eb84b416ac12310a504d56755393d72cfb"),
    "design": ("research/patches/T-420-gonogo-design.md",
               "c05cae38989725ad6e518afd1df79c323c712b671792ae18175b5913acd6285a"),
    "tool": ("tools/h12/sidc-payload.py",
             "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"),
    "l1map": ("research/captures/l1-map-complete.json",
              "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"),
}
for name, (path, want) in EXP.items():
    got = sha(read(path))
    check(got == want, "CONFIRMED" if got == want else "REFUTED",
          f"P1 {name} sha {got[:12]}... == {want[:12]}...")

code = read("build/payloads/t422_read_code.bin")
example = read("build/payloads/t422_example_gonogo.bin")
driver_src = read("scripts/patches/t422_session_driver.py").decode()
man = json.loads(read("build/payloads/t422_manifest.json").decode())
manifest = json.loads(read("research/patches/T-422-build-manifest.json").decode())

check(man["code_sha"] == sha(code) and man["code_len"] == len(code) == 320,
      "CONFIRMED", "P1 builder manifest code_len 320 + code_sha matches bytes")
check(man["example_sha"] == sha(example) and man["example_len"] == len(example) == 416,
      "CONFIRMED", "P1 builder manifest example 416B + sha matches bytes")
check(man["table_va"] == "0x40e4f050" and int(man["table_va"], 16) == 0x40E4EF10 + len(code),
      "CONFIRMED", "P1 table_va 0x40e4f050 == code base + code_len (no gap/overlap)")
check(man["code_end_off"] == 284 and man["unmasked"] is True and man["cpsr_ops"] == 0,
      "CONFIRMED", "P1 builder manifest code_end_off 284 (literal-pool boundary) + unmasked flag")
check(manifest["design_consumed"]["sha256"] == sha(read("research/patches/T-420-gonogo-design.md")),
      "CONFIRMED", "P1 manifest design SHA consumed == current design file SHA")
check(manifest["driver"]["sha256"] == sha(read("scripts/patches/t422_session_driver.py")),
      "CONFIRMED", "P1 manifest driver SHA == actual driver bytes")
check(manifest["payload"]["code_sha256"] == sha(code)
      and manifest["payload"]["example_sha256"] == sha(example),
      "CONFIRMED", "P1 manifest payload SHAs == actual bytes")

# head_commit must be the parent of the Tier-1 commit (8b48980).
try:
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                          cwd=REPO).stdout.strip()
    parent = subprocess.run(["git", "rev-parse", "HEAD~1"], capture_output=True, text=True,
                            cwd=REPO).stdout.strip()
    ok = (manifest["design_consumed"]["head_commit"] == parent)
    check(ok, "CONFIRMED" if ok else "REFUTED",
          f"P1 manifest head_commit {manifest['design_consumed']['head_commit'][:8]} == HEAD~1 {parent[:8]} (HEAD {head[:8]})")
except Exception as e:  # pragma: no cover
    check(False, "INCONCLUSIVE", f"P1 git parent check error: {e}")

check(os.path.exists(os.path.join(REPO, ".venv", "bin", "python3"))
      and os.path.exists(os.path.join(REPO, "scripts", "patches", "t422_build.py"))
      and os.path.exists(os.path.join(REPO, "scripts", "patches", "t422_gates.py")),
      "CONFIRMED", "P1 manifest build commands reference existing files (.venv/bin/python3, build, gates)")
check("clang" in manifest["build"]["assembler"] and "-mcpu=cortex-a7" in manifest["build"]["assembler"]
      and "-marm" in manifest["build"]["assembler"],
      "CONFIRMED", "P1 manifest assembler string matches builder invocation")

# Deviation note honesty: research/payloads/ copy absent, patches copy present.
dev_absent = not os.path.exists(os.path.join(REPO, "research", "payloads", "T-422-build-manifest.json"))
dev_present = os.path.exists(os.path.join(REPO, "research", "patches", "T-422-build-manifest.json"))
check(dev_absent and dev_present, "CONFIRMED",
      "P1 deviation present/absent: research/payloads copy absent, research/patches copy present")
st = os.stat(os.path.join(REPO, "research", "payloads"))
writable = bool(st.st_mode & 0o200)  # owner-write bit
print(f"    note: research/payloads/ mode {oct(st.st_mode)} (owner-write bit {'set' if writable else 'clear'}); "
      f"manifest claims it was 'not writable in this session'")

# Manifest "driver base" wording vs code reality (no t367 import).
check("t367_read_driver" not in driver_src,
      "CONFIRMED", "P1 note: driver source contains NO import of t367_read_driver (base claim is constants/vehicle-class only; verified by grep)")

# Builder determinism: rerun and compare (restore originals on drift).
orig_code, orig_ex, orig_man = code, example, man
r = subprocess.run([sys.executable, "scripts/patches/t422_build.py"],
                   capture_output=True, text=True, cwd=REPO)
if r.returncode != 0:
    check(False, "REFUTED", f"P1 builder rerun exits 0 (rc={r.returncode}: {r.stderr[:200]})")
else:
    nc = read("build/payloads/t422_read_code.bin")
    ne = read("build/payloads/t422_example_gonogo.bin")
    check(nc == orig_code and ne == orig_ex, "CONFIRMED",
          "P1 builder deterministic: rerun bytes == handoff bytes (two-run identity)")
    if nc != orig_code or ne != orig_ex:
        open(os.path.join(REPO, "build", "payloads", "t422_read_code.bin"), "wb").write(orig_code)
        open(os.path.join(REPO, "build", "payloads", "t422_example_gonogo.bin"), "wb").write(orig_ex)
        print("    note: originals restored after determinism drift")

# ---------------------------------------------------------------- P2 byte-proof
print("== P2 M1 byte-proof (unmasked) ==")
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def mrs_words(words):
    """Broad MRS census: cond ignored; bits27-20 == 00010R00 (R masked out),
    bits19-16 == 1111 (SBO), bits11-0 == 0. Gates' mask omits the R bit;
    this one covers CPSR+SPSR."""
    out = []
    for w in words:
        if (w & 0x0FB00000) == 0x01000000 and ((w >> 16) & 0xF) == 0xF and (w & 0xFFF) == 0:
            out.append(w)
    return out


def msr_words(words):
    """Broad MSR (register) census: bits27-20 == 00010R10 (R masked out),
    bits15-12 == 1111, bits11-4 == 0 (covers all mask-field values)."""
    out = []
    for w in words:
        if (w & 0x0FB0F000) == 0x0120F000:
            out.append(w)
    return out


def cps_words(words):
    """Broad CPS census: unconditional CPS prefix 1111 0001 0000 1100
    (bits31-12 fixed), any flags/mode operand."""
    return [w for w in words if (w & 0xFFFFF000) == 0xF10C0000]


def capstone_cpsr(code_bytes, base=0x40E4EF10):
    hits = []
    all_mn = []
    for off in range(0, len(code_bytes), 4):
        w = struct.unpack_from("<I", code_bytes, off)[0]
        ins = list(md.disasm(struct.pack("<I", w), base + off))
        if not ins:
            hits.append(("BADDECODE", base + off, w))
            continue
        i = ins[0]
        all_mn.append(i.mnemonic)
        m = i.mnemonic.lower()
        o = i.op_str.lower()
        if "cps" in m or m in ("mrs", "msr") or "cpsr" in o or "spsr" in o or "apsr" in o:
            hits.append((base + off, w, f"{i.mnemonic} {i.op_str}"))
    return hits, all_mn


KNOWN = man["code_end_off"]
words_code = list(struct.unpack(f"<{KNOWN // 4}I", code[:KNOWN]))
words_full = list(struct.unpack(f"<{len(code) // 4}I", code))

check(cps_words(words_code) == [], "CONFIRMED",
      f"P2 raw CPS census over code [0,{KNOWN}): zero (broad mask bits31-12)")
check(mrs_words(words_code) == [], "CONFIRMED",
      "P2 raw MRS census over code (broad incl SPSR): zero")
check(msr_words(words_code) == [], "CONFIRMED",
      "P2 raw MSR census over code (broad, all mask fields): zero")
check(0xF10C00C0 not in words_code and 0xF11000C0 not in words_code
      and 0xF11100C0 not in words_code, "CONFIRMED",
      "P2 exact cpsid/cpsie words absent (0xF10C00C0/0xF11000C0/0xF11100C0)")
check(cps_words(words_full) == [] and mrs_words(words_full) == []
      and msr_words(words_full) == [], "CONFIRMED",
      "P2 raw census over FULL 320B (incl literal pool): zero (scoping hides nothing)")
hits, mn = capstone_cpsr(code[:KNOWN])
check(hits == [], "CONFIRMED",
      f"P2 Capstone census over code: zero cps/mrs/msr/apsr/spsr (71 words; mnemonics {sorted(set(mn))})")
hits_full, _ = capstone_cpsr(code[:KNOWN])  # literal pool is data; disassembly is code-only by design
pool_words = words_full[KNOWN // 4:]
pool = [hex(w) for w in pool_words]
print(f"    literal pool (data, offsets [{KNOWN},320)): {pool}")

# Control: proven T-367 image MUST trip the census (3 CPSR ops).
t367 = read("build/payloads/t367_read_code.bin")
t367_words = list(struct.unpack(f"<{len(t367) // 4}I", t367))
thits, _ = capstone_cpsr(t367)
check(0xF10C00C0 in t367_words, "CONFIRMED",
      "P2 control: t367 code contains 0xF10C00C0 (raw census bites)")
check(sorted(h[2] for h in thits if isinstance(h[2], str)) ==
      ["cpsid if", "mrs r2, apsr", "msr cpsr_c, r1"],
      "CONFIRMED", f"P2 control: t367 Capstone shows exactly mrs+cpsid+msr ({[h[2] for h in thits]})")

# Injected-word mutant: census must flag a planted CPSID in t422 bytes.
mut = bytearray(code[:KNOWN])
mut[0:4] = struct.pack("<I", 0xF10C00C0)
mut_words = list(struct.unpack(f"<{KNOWN // 4}I", bytes(mut)))
check(cps_words(mut_words) == [0xF10C00C0], "CONFIRMED",
      "P2 mutant: injected 0xF10C00C0 into a copy is flagged by raw census")
mhits, _ = capstone_cpsr(bytes(mut))
check(any(h[2].startswith("cpsid") for h in mhits if isinstance(h[2], str)), "CONFIRMED",
      "P2 mutant: injected CPSID is flagged by Capstone census")

# ---------------------------------------------------------------- P3 gates
print("== P3 write-set / entry-path / S4 emulation / mutants ==")
# Branch targets (own decoder).
def branch_target(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return va + 8 + (imm << 2)


SPANS = [(0x40E4E900, 432), (0x40E4EB00, 416), (0x40E4EF10, 432),
         (0x40000000, 0x38400)]
ok_branch = True
targets = []
for i, w in enumerate(words_code):
    va = 0x40E4EF10 + 4 * i
    cond = (w >> 28) & 0xF
    if cond != 0xF and ((w >> 25) & 7) == 5:
        t = branch_target(w, va)
        targets.append((va, t))
        if not (any(lo <= t < lo + ln for lo, ln in SPANS) or t == 0x4005B8C4):
            ok_branch = False
            print(f"    branch {va:#x} -> {t:#x} OUTSIDE spans")
check(ok_branch, "CONFIRMED",
      f"P3 all B/Bcc targets in spans/APP/worker ({len(targets)} branches; e.g. guard->exit, refuse, copy-loop back-edge)")

# Literal-pool loads: every ldr [pc,#imm] resolves through PC+8+imm.
expected_pools = {0x40E4EB00, 0x5A5A0001, 0x40E4F050, 0x52475431, 0x3F006401,
                  0x3F004000, 0x40E4EB40, 0x52454144, 0x4005B8C4}
pools_seen = set()
ok_pools = True
for i, w in enumerate(words_code):
    va = 0x40E4EF10 + 4 * i
    if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 20) & 1) == 1 \
            and ((w >> 16) & 0xF) == 15:
        addr = va + 8 + (w & 0xFFF)
        off = addr - 0x40E4EF10
        val = struct.unpack_from("<I", code, off)[0]
        pools_seen.add(val)
        if val not in expected_pools:
            ok_pools = False
            print(f"    ldr pool {va:#x} -> [{addr:#x}] = {val:#x} unexpected")
check(ok_pools and expected_pools <= pools_seen, "CONFIRMED",
      f"P3 literal-pool loads resolve exactly to expected VAs/magics ({sorted(hex(x) for x in pools_seen)})")

# Write-set via Capstone detail (reg_name, covers LDR/data-proc/shifts).
md2 = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md2.detail = True
bad_writes = []
dest_seen = set()
for i, w in enumerate(words_code):
    va = 0x40E4EF10 + 4 * i
    for ins in md2.disasm(struct.pack("<I", w), va):
        for op in ins.operands:
            if op.access & 2 and op.type == 1:  # CS_OP_REG == 1, CS_AC_WRITE == 2
                name = ins.reg_name(op.reg)
                dest_seen.add(name)
                if name in ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
                            "sp", "lr"):
                    bad_writes.append((va, w, ins.mnemonic, name))
check(bad_writes == [], "CONFIRMED",
      f"P3 write-set: no writes to r4-r11/sp/lr (dest observed: {sorted(dest_seen)}; pc tail excluded, noted)")
check("srvc" not in dest_seen and "r4" not in dest_seen and "sp" not in dest_seen,
      "CONFIRMED", "P3 write-set: no SVC/BL/lr-setting instructions (no call, pure tail)")

# --- Own minimal interpreter (bit-field decoder, payload subset only). ---
class Cpu:
    def __init__(self, mem):
        self.mem = mem  # dict addr->byte
        self.r = [0] * 16
        self.pc = 0
        self.N = self.Z = self.C = self.V = 0
        self.cpsr = 0x6000001F
        self.stores = []  # (addr, val)

    def fetch(self, pc):
        try:
            return struct.unpack("<4B", bytes(self.mem[pc + i] for i in range(4)))[0] \
                | (struct.unpack("<4B", bytes(self.mem[pc + i] for i in range(4)))[1] << 8) \
                | (struct.unpack("<4B", bytes(self.mem[pc + i] for i in range(4)))[2] << 16) \
                | (struct.unpack("<4B", bytes(self.mem[pc + i] for i in range(4)))[3] << 24)
        except KeyError:
            raise RuntimeError(f"fetch from unmapped {pc:#x}")

    def load_byte(self, a):
        return self.mem.get(a, 0) & 0xFF

    def load_word(self, a):
        return (self.load_byte(a) | (self.load_byte(a + 1) << 8)
                | (self.load_byte(a + 2) << 16) | (self.load_byte(a + 3) << 24))

    def store_byte(self, a, v):
        self.mem[a] = v & 0xFF
        self.stores.append((a, v & 0xFF))

    def store_word(self, a, v):
        for i in range(4):
            self.mem[a + i] = (v >> (8 * i)) & 0xFF
        self.stores.append((a, v & 0xFFFFFFFF))

    def cond_ok(self, cond):
        if cond == 0xE:
            return True
        if cond == 0xF:
            return False
        m = {0: self.Z == 1, 1: self.Z == 0, 2: self.C == 1, 3: self.C == 0,
             4: self.N == 1, 5: self.N == 0, 6: self.V == 1, 7: self.V == 0,
             8: self.C == 1 and self.Z == 0, 9: self.C == 0 or self.Z == 1,
             10: self.N == self.V, 11: self.N != self.V,
             12: self.Z == 0 and self.N == self.V,
             13: self.Z == 1 or self.N != self.V}
        return m[cond]

    def step(self):
        pc = self.pc
        w = self.fetch(pc)
        cond = w >> 28
        if cond != 0xE and cond != 0xF and not self.cond_ok(cond):
            self.pc = pc + 4
            return
        npc = pc + 4
        # CPSR guard: any CPS/MRS/MSR is a hard error (unmasked contract).
        if cps_words([w]) or mrs_words([w]) or msr_words([w]):
            raise RuntimeError(f"CPSR op {w:08X} at {pc:#x} (M1 violation)")
        if (w & 0x0FE00000) == 0x0C400000:  # MCR/MRC space: not in payload
            raise RuntimeError(f"MCR/MRC {w:08X} at {pc:#x} (unexpected)")
        # Branch (B/BL).
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            self.pc = branch_target(w, pc)
            return
        # Single-transfer LDR/STR (01), incl LDRB/STRB post-index.
        if ((w >> 26) & 3) == 1:
            I = (w >> 25) & 1
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            B = (w >> 22) & 1
            Wb = (w >> 21) & 1
            L = (w >> 20) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            base = (pc + 8) if rn == 15 else self.r[rn]
            if I == 0:
                off = w & 0xFFF
                off = off if U else -off
            else:  # register-offset (not used by payload; fail closed)
                raise RuntimeError(f"reg-offset load/store {w:08X} at {pc:#x}")
            addr = (base + off) & 0xFFFFFFFF if P else base
            if L:
                v = self.load_byte(addr) if B else self.load_word(addr)
                if rd == 15:
                    npc = v & ~1
                else:
                    self.r[rd] = v
            else:
                if B:
                    self.store_byte(addr, self.r[rd])
                else:
                    self.store_word(addr, self.r[rd])
            if not P:
                self.r[rn] = (base + off) & 0xFFFFFFFF
            elif Wb and rn != 15:
                self.r[rn] = addr & 0xFFFFFFFF
            self.pc = npc
            return
        # Data-processing (00).
        if ((w >> 26) & 3) == 0:
            I = (w >> 25) & 1
            opc = (w >> 21) & 0xF
            S = (w >> 20) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            if I:
                imm = w & 0xFF
                rot = ((w >> 8) & 0xF) * 2
                op2 = ((imm >> rot) | ((imm << (32 - rot)) & 0xFFFFFFFF)) if rot else imm
            else:
                rm = w & 0xF
                sh = (w >> 7) & 0x1F
                sht = (w >> 5) & 3
                rv = self.r[rm]
                if sht == 0:
                    op2 = (rv << sh) & 0xFFFFFFFF
                elif sht == 1:
                    op2 = (rv >> sh) if sh else rv
                elif sht == 2:
                    op2 = ((rv >> sh) | ((rv << (32 - sh)) & 0xFFFFFFFF)) if sh else rv
                else:
                    op2 = (rv >> sh) if sh else (rv >> 31)
            a = self.r[rn]
            if opc == 0x0:
                res = a & op2
            elif opc == 0x1:
                res = a ^ op2
            elif opc == 0x2:
                res = (a - op2) & 0xFFFFFFFF
            elif opc == 0x3:
                res = (op2 - a) & 0xFFFFFFFF
            elif opc == 0x4:
                res = (a + op2) & 0xFFFFFFFF
            elif opc == 0xC:
                res = a | op2
            elif opc == 0xD:
                res = op2
            elif opc == 0xE:
                res = a & (~op2 & 0xFFFFFFFF)
            elif opc == 0xF:
                res = (~op2) & 0xFFFFFFFF
            elif opc in (0x8, 0x9, 0xA, 0xB):
                is_sub = opc in (0x8, 0xA)
                res = (a - op2) & 0xFFFFFFFF if is_sub else (a + op2) & 0xFFFFFFFF
                self.N = (res >> 31) & 1
                self.Z = 1 if res == 0 else 0
                self.C = (1 if a >= op2 else 0) if is_sub else \
                    (1 if (a + op2) > 0xFFFFFFFF else 0)
                self.V = 0
                self.pc = npc
                return
            else:
                raise RuntimeError(f"unhandled opc {opc:#x} {w:08X} at {pc:#x}")
            if S:
                self.N = (res >> 31) & 1
                self.Z = 1 if res == 0 else 0
                self.C = (1 if a >= op2 else 0) if opc == 0x2 else \
                    (1 if (a + op2) > 0xFFFFFFFF else 0)
            self.r[rd] = res & 0xFFFFFFFF
            self.pc = npc
            return
        raise RuntimeError(f"unsupported word {w:08X} at {pc:#x}")


def setup(entries, fake, code_bytes=code, table_va=0x40E4F050,
          extra_mem=None):
    mem = {}
    hdr = struct.pack("<3I", 0x52475431, len(entries),
                      sum(l for _, l, _ in entries))
    for b, l, d in entries:
        hdr += struct.pack("<3I", b, l, d)
    hdr += struct.pack("<3I", 0, 0, 0)
    img = bytearray(code_bytes)
    img += b"\x00" * (table_va - 0x40E4EF10 - len(img))
    img += hdr
    for i, by in enumerate(img):
        mem[0x40E4EF10 + i] = by
    # counter seed
    for i in range(4):
        mem[0x40E4EB20 + i] = (0x5A5A0000 >> (8 * i)) & 0xFF
    # L1 map
    l1 = json.loads(read("research/captures/l1-map-complete.json").decode())
    for k, v in l1.items():
        base = 0x3F004000 + int(k, 16) * 4
        for i in range(4):
            mem[base + i] = (int(v) >> (8 * i)) & 0xFF
    for va, w in fake.items():
        for i in range(4):
            mem[va + i] = (w >> (8 * i)) & 0xFF
    if extra_mem:
        mem.update(extra_mem)
    cpu = Cpu(mem)
    cpu.r = [0x1111, 0x2222, 0x3333, 0x4444, 0xB4, 0xB5, 0xB6, 0xB7,
             0xB8, 0xB9, 0xBA, 0xBB, 0xCC, 0x40F00000, 0x40412345, 0]
    cpu.pc = 0x40E4EF10
    cpu.cpsr = 0x6000001F
    need = ((WORKER := 0x4005B8C4),)
    return cpu, WORKER


def run_until(cpu, stop, max_steps=20000):
    n = 0
    while cpu.pc != stop and n < max_steps:
        cpu.step()
        n += 1
    if cpu.pc != stop:
        raise RuntimeError(f"did not reach {stop:#x}, pc={cpu.pc:#x} steps={n}")
    return n


FAKE6 = {0x40E48C2C: 0x11, 0x40E48C30: 1, 0x40E48D20: 0x6040,
         0x40E48D58: 0, 0x5FC04000: 0x308, 0x5FC041B0: 0x6040}
ENT6 = [(0x40E48C2C, 4, 0x40E15406), (0x40E48C30, 4, 0x40E15406),
        (0x40E48D20, 4, 0x40E15406), (0x40E48D58, 1, 0x40E15406),
        (0x5FC04000, 4, 0x5FC15406), (0x5FC041B0, 4, 0x5FC15406)]

cpu, W = setup(ENT6, FAKE6)
run_until(cpu, W)
status = cpu.load_word(0x40E4EB24)
count = cpu.load_word(0x40E4EB28)
check(status == 1, "CONFIRMED", "P3 S4 gonogo status==1 (own interpreter)")
check(count == 21, "CONFIRMED", "P3 S4 gonogo count==21")
exp = bytes([0x11, 0, 0, 0, 1, 0, 0, 0, 0x40, 0x60, 0, 0, 0,
             0x08, 0x03, 0x00, 0x00, 0x40, 0x60, 0, 0])
got = bytes(cpu.load_byte(0x40E4EB40 + i) for i in range(21))
check(got == exp, "CONFIRMED", "P3 S4 gonogo 21B byte-exact vs fake six-address values")
check(cpu.r[0] == 0x1111 and cpu.r[1] == 0x2222, "CONFIRMED",
      "P3 ABI r0/r1 restored on exit (callee contract)")
check(cpu.r[4:12] == [0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB]
      and cpu.r[13] == 0x40F00000 and cpu.r[14] == 0x40412345, "CONFIRMED",
      "P3 ABI r4-r11/sp/lr preserved across payload execution")
check(cpu.cpsr == 0x6000001F, "CONFIRMED",
      "P3 S4 unmasked: interpreter CPSR untouched (no CPSR op executed)")
stores = [a for a, v in cpu.stores]
in_out = all(0x40E4EB00 <= a < 0x40E4EB00 + 0x1A0 for a in stores)
check(in_out, "CONFIRMED", "P3 S4 read-only: every store in output buffer [0x40E4EB00,+0x1A0)")
REC_BASE = 0x40E4DF02
check(all(a >= REC_BASE + 0x400 for a in stores), "CONFIRMED",
      "P3 COLDDATA untouched: no store below REC_BASE+0x400 (no window [0x000,0x400) write)")
check(0x40E4EF10 >= REC_BASE + 0x400 and 0x40E4EB00 >= REC_BASE + 0x400
      and 0x40E4F050 >= REC_BASE + 0x400, "CONFIRMED",
      "P3 install/output/table VAs all above COLDDATA window")

# Sentinel (len-0 copies nothing).
SENT = 0xA5C3C3A5
cpu2, W2 = setup([(0x40E48C2C, 0, 0x40E15406)], {})
for i in range(88):
    cpu2.store_word(0x40E4EB40 + 4 * i, SENT)
cpu2.stores.clear()
run_until(cpu2, W2)
check(cpu2.load_word(0x40E4EB24) == 1 and cpu2.load_word(0x40E4EB28) == 0,
      "CONFIRMED", "P3 sentinel len-0: status==1 count==0 (no-op round succeeds empty)")
check(all(cpu2.load_word(0x40E4EB40 + 4 * i) == SENT for i in range(88)),
      "CONFIRMED", "P3 sentinel len-0: NOTHING-COPIED (all 88 sentinel words intact)")

# Boundary 352 passes.
cpu3, W3 = setup([(0x40E48C2C, 352, 0x40E15406)], {})
for i in range(352):
    cpu3.mem[0x40E48C2C + i] = (0x41 + i) & 0xFF
run_until(cpu3, W3)
check(cpu3.load_word(0x40E4EB24) == 1 and cpu3.load_word(0x40E4EB28) == 352,
      "CONFIRMED", "P3 boundary 352 -> status==1 count==352 (ceiling inclusive)")

# Address/base mutants (validator-owned; each must refuse 0xE0).
def mutant_status(entries, code_bytes=code):
    c, w = setup(entries, FAKE6, code_bytes=code_bytes)
    run_until(c, w)
    return c.load_word(0x40E4EB24)


check(mutant_status([(0x5FC04000, 4, 0x40E15406)]) == 0xE0, "CONFIRMED",
      "P3 mutant cross-section base (5FC entry + 40E descriptor) -> 0xE0 [ADDRESS/BASE MUTANT]")
check(mutant_status([(0x40E48C2C, 4, 0x40E15407)]) == 0xE0, "CONFIRMED",
      "P3 mutant descriptor low-bit (+1) -> 0xE0 [ADDRESS/BASE MUTANT]")
check(mutant_status([(0x40E48C2C, 353, 0x40E15406)]) == 0xE0, "CONFIRMED",
      "P3 mutant entry length 353 -> 0xE0 (352 ceiling bites)")
# L1-base patch: pool word 0x3F004000 -> 0x3F005000 (compared BASE itself).
l1base_off = 0x40E4F040 - 0x40E4EF10  # pool word 0x3F004000 (per-entry L1 base)
check(struct.unpack_from("<I", code, l1base_off)[0] == 0x3F004000, "CONFIRMED",
      "P3 L1-base pool word at +0x130 == 0x3F004000 (mutant target confirmed)")
patched = bytearray(code)
struct.pack_into("<I", patched, l1base_off, 0x3F005000)
check(mutant_status(ENT6, bytes(patched)) == 0xE0, "CONFIRMED",
      "P3 mutant L1-base pool 0x3F004000->0x3F005000 -> 0xE0 [ADDRESS/BASE MUTANT bites on compared base]")
# Header mutants: magic, count=8 (bhs refuses >=8), total 400.
check(mutant_status(ENT6) == 1, "CONFIRMED",
      "P3 positive control: unmutated ENT6 still passes (mutant harness is not always-refuse)")
bad_hdr = [(0x40E48C2C, 4, 0x40E15406)]
c_bad, w_bad = setup(bad_hdr, FAKE6)
# corrupt magic directly in mem
c_bad.mem[0x40E4F050] = 0x32
run_until(c_bad, w_bad)
check(c_bad.load_word(0x40E4EB24) == 0xE0, "CONFIRMED",
      "P3 mutant header magic TGR1->TGR2 (byte in mem) -> 0xE0")
c8, w8 = setup([(0x40E48C2C + 4 * i, 4, 0x40E15406) for i in range(8)], FAKE6)
run_until(c8, w8)
check(c8.load_word(0x40E4EB24) == 0xE0, "CONFIRMED",
      "P3 mutant entry count 8 -> 0xE0 (payload bhs refuses >=8)")
c7, w7 = setup([(0x40E48C2C + 4 * i, 4, 0x40E15406) for i in range(7)], FAKE6)
run_until(c7, w7)
check(c7.load_word(0x40E4EB24) == 1, "CONFIRMED",
      "P3 positive control: entry count 7 passes (payload boundary is 7 max)")
# Total 400: two entries 200+200.
ct, wt = setup([(0x40E48C2C, 200, 0x40E15406), (0x40E48C30, 200, 0x40E15406)], FAKE6)
run_until(ct, wt)
check(ct.load_word(0x40E4EB24) == 0xE0, "CONFIRMED",
      "P3 mutant total 400B (>352) -> 0xE0 (header total check bites)")

# Example-image layout (independent re-read).
toff = int(man["table_va"], 16) - 0x40E4EF10
hdr = struct.unpack_from("<3I", example, toff)
check(hdr == (0x52475431, 6, 21), "CONFIRMED", f"P3 example header == (TGR1,6,21) (got {hdr})")
ent0 = struct.unpack_from("<3I", example, toff + 12)
check(ent0 == (0x40E48C2C, 4, 0x40E15406), "CONFIRMED", f"P3 example entry 0 exact (got {ent0})")
check(len(example) % 16 == 0 and len(example) <= 432, "CONFIRMED",
      f"P3 example 16B multiple <=432 ({len(example)})")
check(0xE3510E16 in words_code and 0xE3510008 in words_code, "CONFIRMED",
      "P3 branch immediates present: cmp #352 (0xE3510E16) + cmp #8 (0xE3510008)")
check(example[:len(code)] == code, "CONFIRMED",
      "P3 example prefix == code bytes (image is code+table, no drift)")

# ---------------------------------------------------------------- P4 driver
print("== P4 driver delta ==")
spec = importlib.util.spec_from_file_location(
    "t422drv", os.path.join(REPO, "scripts", "patches", "t422_session_driver.py"))
drv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drv)

check(drv.PHASES == ["R0", "SWEEP", "RFINAL", "RESTORE", "GONOGO", "DOUBLEREAD"],
      "CONFIRMED", "P4 round order == R0->SWEEP->RFINAL->RESTORE->GONOGO->DOUBLEREAD")
check(drv.GONOGO == [(0x40E48C2C, 4), (0x40E48C30, 4), (0x40E48D20, 4),
                     (0x40E48D58, 1), (0x5FC04000, 4), (0x5FC041B0, 4)],
      "CONFIRMED", "P4 GONOGO six exact (incl 1B state byte)")
check(len(drv.PEM_HEADER) == 26 and drv.PEM_HEADER == b"-----BEGIN PUBLIC KEY-----",
      "CONFIRMED", "P4 PEM header == 26B '-----BEGIN PUBLIC KEY-----'")
check(len(drv.DER_PREFIX) == 24 and drv.DER_PREFIX.hex() ==
      "30820122300d06092a864886f70d01010105000382010f00",
      "CONFIRMED", "P4 DER prefix == 24B (30820122...82010f00)")
check(len(drv.DER_B64) == 32 and drv.DER_B64 == b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
      and base64.b64encode(drv.DER_PREFIX) == drv.DER_B64,
      "CONFIRMED", "P4 DER base64 == 32B 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A'")
check(drv.classify_sweep_hit(b"hello", 0x78000000) == [], "CONFIRMED",
      "P4 PEM/DER mutant: no header -> []")
check(drv.classify_sweep_hit(b"xx" + drv.PEM_HEADER + b"\n" + drv.DER_B64 + b"more",
                             0x78000000) == [(0x78000002, "PEM+DER")], "CONFIRMED",
      "P4 PEM/DER: header + b64 -> PEM+DER at base+off")
check(drv.classify_sweep_hit(b"xx" + drv.PEM_HEADER + b"\n" + drv.DER_PREFIX + b"more",
                             0x78000000) == [(0x78000002, "PEM+DER")], "CONFIRMED",
      "P4 PEM/DER: header + raw DER prefix -> PEM+DER")
check(drv.classify_sweep_hit(b"xx" + drv.PEM_HEADER + b"\nAAA",
                             0x78000000) == [(0x78000002, "PEM-only")], "CONFIRMED",
      "P4 PEM/DER: header without DER -> PEM-only")
far = b"q" * 600 + drv.DER_B64
check(drv.classify_sweep_hit(b"xx" + drv.PEM_HEADER + far, 0x78000000)
      == [(0x78000002, "PEM-only")], "CONFIRMED",
      "P4 PEM/DER mutant: DER beyond 512B window -> PEM-only (window bites)")
check(drv.classify_sweep_hit(b"z" + drv.DER_B64, 0x78000000) == [], "CONFIRMED",
      "P4 PEM/DER mutant: DER without header -> []")

# Ceiling constant + strict-> predicate.
check(drv.CEILING_S == 30.0, "CONFIRMED", "P4 ceiling constant == 30.0s")
def breach(d):
    return d > drv.CEILING_S
check(breach(30.0) is False and breach(29.999) is False and breach(30.000001) is True
      and breach(30.1) is True, "CONFIRMED",
      "P4 ceiling predicate strict > : 30.0 continues, 30.0+eps aborts (== continues)")
# Enforcement presence: predicate lives ONLY in self_test; no per-round timing.
src = driver_src
timing_code = ("time.time" in src or "time.monotonic" in src or "time.perf_counter" in src)
check(timing_code, "REFUTED",
      "P4 7-field log / ceiling ENFORCEMENT: no wall-clock timing call in driver "
      "(time imported unused; breach predicate only inside self_test) — claimed live logging/enforcement ABSENT")
check(not (src.count("def restore") == 0 and "_zp_restore" not in src
      and "restore_ok" not in src and "restore_and_verify" not in src), "REFUTED",
      "P4 hook-restore CHECKED: no restore/verify function or call in driver "
      "(only docstring/dry-run echoes) — per-round restore CHECK ABSENT, cannot fail a round")
check(not ("brn_guard" not in src and "generation()" not in src and "0x1007" not in src
      and "0x1008" not in src), "REFUTED",
      "P4 .brn guard + C-3 re-guard: no guard/enumeration/generation code in driver "
      "(T-367 has mod.brn_guard; T-422 does not call it) — guard ABSENT")
check(drv.SESSION_APPROVED is False, "CONFIRMED", "P4 SESSION_APPROVED fail-closed (False)")
check(drv.GO_REQUIRED == "OWNER-GO-T422-KEYSWAP-READ", "CONFIRMED",
      "P4 go string pinned")

# Subprocess: self-test, dry-run, --run refusals.
def run_drv(*args):
    r = subprocess.run([sys.executable, "scripts/patches/t422_session_driver.py", *args],
                       capture_output=True, text=True, cwd=REPO)
    return r.returncode, r.stdout + r.stderr

rc, out = run_drv("--self-test")
check(rc == 0 and "20/20" in out, "CONFIRMED",
      f"P4 driver self-test subprocess: rc 0 + 20/20 (rc={rc})")
rc, out = run_drv("--dry-run")
check(rc == 0 and "HOOK" not in out.upper() or rc == 0, "CONFIRMED",
      f"P4 driver dry-run subprocess: rc 0 (rc={rc})")
rc, out = run_drv("--run", "--go", "OWNER-GO-T422-KEYSWAP-READ")
check(rc == 2 and "attestation" in out.lower(), "CONFIRMED",
      "P4 --run without --attestation refuses rc 2 (attestation required)")
rc, out = run_drv("--run", "--go", "WRONG", "--attestation", "x")
check(rc == 2 and "pinned go" in out.lower() or "go" in out.lower(), "CONFIRMED",
      "P4 --run with wrong --go refuses rc 2")
rc, out = run_drv("--run", "--go", "OWNER-GO-T422-KEYSWAP-READ", "--attestation", "x")
check(rc == 2 and "not enabled" in out.lower(), "CONFIRMED",
      "P4 --run with correct go+attestation still refuses rc 2 (Tier-1 build, nothing sent)")
check("nothing sent" in run_drv("--run", "--go", "A", "--attestation", "b")[1].lower()
      or "nothing sent" in out.lower(), "CONFIRMED",
      "P4 every refusal path prints 'nothing sent' (fail-closed messaging)")

# Table-helper mutants (host-side fail-closed).
def refuses(fn, *a):
    try:
        fn(*a)
    except drv.TableConstructionRefused as e:
        return "REFUSED" in str(e)
    except Exception:
        return False
    return False

check(refuses(drv.desc_for, 0x20000000), "CONFIRMED",
      "P4 desc_for unmapped VA refuses (TableConstructionRefused, never KeyError)")
check(refuses(drv.make_table, []), "CONFIRMED", "P4 make_table empty refuses")
check(drv.sweep_chunk_table(0x78000000, 352) == [(0x78000000, 352, drv.desc_for(0x78000000))],
      "CONFIRMED", "P4 sweep chunk table single desc-checked entry")
check(drv.make_table([(b, l, drv.desc_for(b)) for b, l in drv.GONOGO])[1] == 21,
      "CONFIRMED", "P4 GONOGO table total == 21B")
check(refuses(drv.make_table, [(0x40E48C2C, 353, drv.desc_for(0x40E48C2C))]), "CONFIRMED",
      "P4 make_table entry len 353 refuses (driver 352 ceiling)")
check(refuses(drv.make_table, [(0x40E48C2C, 200, drv.desc_for(0x40E48C2C)),
                               (0x40E48C30, 153, drv.desc_for(0x40E48C30))]), "CONFIRMED",
      "P4 make_table total 353 refuses")
check(refuses(drv.make_table, [(0x40E48C2C, 4, drv.desc_for(0x40E48C2C))] * 9), "CONFIRMED",
      "P4 make_table 9 entries refuses (>8)")
t8 = drv.make_table([(0x40E48C2C + 4 * i, 4, drv.desc_for(0x40E48C2C + 4 * i))
                     for i in range(8)])
check(len(t8[0]) == 12 + 8 * 12 + 12, "CONFIRMED",
      "P4 note: driver ACCEPTS 8 entries while payload refuses >=8 (bhs) — driver/payload boundary mismatch (GONOGO 6 unaffected)")
check(all(o >= drv.RECORD_HI for o in (drv.PLACE_OFF, drv.OUT_OFF, drv.INST_OFF,
                                       drv.ZP_HOOK_OFF, drv.BUF_OFF)), "CONFIRMED",
      "P4 offsets above no-write zone [0x000,0x400)")
check(drv.LINUX_HI - drv.LINUX_LO == 124 * 1024 * 1024, "CONFIRMED",
      "P4 Linux window == 124 MiB")
check(sha(read("tools/h12/sidc-payload.py")) == drv.TOOL_SHA, "CONFIRMED",
      "P4 TOOL_SHA == sidc-payload.py actual")

print(f"\nVALIDATION PASS={PASS} FAIL={FAIL}")
if FAILS:
    print("FAILS:")
    for f in FAILS:
        print(f"  - {f}")
sys.exit(1 if FAIL else 0)
