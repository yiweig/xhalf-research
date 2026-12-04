#!/usr/bin/env python3
"""T-313 sign-off probes (independent validator, offline, USB-stub only).

Independent checks beyond re-running the t306 battery:
  P1  Link.generation increments on reconnect (the value C-3 compares).
  P2  brn_guard refuses a mid-sweep reconnect / a failed listing / a .brn hit
      (fail-closed, arm-nothing at the guard level; EXIT_BRN_REFUSED == 72).
  P3  go_zeropop_run: a reconnect before the P2 arm re-runs the guard and arms
      nothing when the card now holds a .brn (own minimal stub, own writes).
  P4  go_zeropop_run: a reconnect while the slot holds the merged gadget
      restores and stops; the payload target is never written.
  P5  C-4: the widened classifier flags the sign-off's ten missed encodings,
      the narrow reference misses them, and capstone 5.0.7 (own scan of the
      pinned m2s code words) finds 0 bad writes. abi_gate_current() runs.
  P6  Mutants that change what is READ (not the branch): a stub whose
      generation never moves makes P2's guard PASS (the refusal depends on
      the compared value); flipping _ABI_WIDENED off misses the corpus.

Deterministic: two runs are byte-identical. Hash pins fail closed (P7).
No device, no network, no USB. Run: python3 -I tests/t313-signoff-probes.py
"""
import hashlib
import importlib.util
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PINS = {
    "tools/h12/sidc-payload.py":
        "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "scripts/disassembly/t294_dual_read_session.py":
        "145fabd112fc891bca063fd4b8490415cf2f2af4e374c9593c826015cd670055",
    "scripts/disassembly/t300_strap_read_session.py":
        "9eb693be3a6d8039f3d364953f86373ded30cb58baf940ed78b8d0fa458e7cbc",
}

N = 0
FAILS = []


def ck(name, cond, detail=""):
    global N
    N += 1
    if cond:
        print(f"ok   {name} {detail}")
    else:
        FAILS.append(name)
        print(f"FAIL {name} {detail}")


def sha(rel):
    with open(os.path.join(REPO, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


for rel, want in sorted(PINS.items()):
    ck(f"P7 pin {rel}", sha(rel) == want,
       "" if sha(rel) == want else f"got {sha(rel)[:12]} want {want[:12]}")

spec = importlib.util.spec_from_file_location(
    "sidc_t313", os.path.join(REPO, "tools/h12/sidc-payload.py"))
tool = importlib.util.module_from_spec(spec)
sys.modules["sidc_t313"] = tool
spec.loader.exec_module(tool)

ck("EXIT_BRN_REFUSED==72", tool.EXIT_BRN_REFUSED == 72, f"got {tool.EXIT_BRN_REFUSED}")

# ---- P1: Link.generation increments on reconnect (stub factory, no USB) ----
class _FakePtp:
    def __init__(self):
        self.closed = False
    def cmd(self, op, params):
        pass
    def read_reply(self):
        return (0x2001, 1, [])
    def close(self):
        self.closed = True


link = tool.Link(factory=_FakePtp, port_reset=lambda: None,
                 log_fn=lambda *a: None, retries=1, backoff_s=0)
ck("P1 generation starts 0", link.generation == 0, f"got {link.generation}")
link.reconnect("probe")
link.reconnect("probe2")
ck("P1 generation increments per fresh session", link.generation == 2,
   f"got {link.generation}")
link.close()

# ---- P2: brn_guard fail-closed (own stub adapter) ----
class GuardIO:
    """Minimal cmd_data adapter for brn_guard (0x1007/0x1008 only)."""
    def __init__(self, listing_code=0x2001, brn=False, bump_mid_sweep=False,
                 never_bump=False):
        self.gen = 5
        self.listing_code = listing_code
        self.brn = brn
        self.bump_mid_sweep = bump_mid_sweep
        self.never_bump = never_bump
        self.ops = []
    def generation(self):
        return self.gen
    def cmd_data(self, op, params):
        self.ops.append(op)
        if op == 0x1007:
            if self.listing_code != 0x2001:
                return (self.listing_code, [], b"")
            data = struct.pack("<I", 1) + struct.pack("<I", 0x11)
            return (0x2001, [], data)
        if op == 0x1008:
            if self.bump_mid_sweep and not self.never_bump:
                self.gen += 1  # the reconnect lands mid-sweep
            name = (b"X\x00.\x00B\x00R\x00N\x00" if self.brn
                    else b"D\x00C\x00:\x00\\\x00A\x00\x00\x00")
            odata = b"\x00" * 4 + struct.pack("<H", 0x3801) + name
            return (0x2001, [], odata)
        raise AssertionError(f"unexpected op {op:#x}")


silent = lambda *a: None
ck("P2 clean card passes", tool.brn_guard(GuardIO(), silent) is True)
ck("P2 listing error refuses", tool.brn_guard(GuardIO(listing_code=0x2019), silent) is False)
ck("P2 .brn hit refuses", tool.brn_guard(GuardIO(brn=True), silent) is False)
ck("P2 mid-sweep reconnect refuses",
   tool.brn_guard(GuardIO(bump_mid_sweep=True), silent) is False)
# P6 (part 1): if the compared value never moves, the same sweep passes --
# the refusal depends on the generation VALUE being read, not the branch.
ck("P6 never-moving generation lets the sweep pass (what-is-read mutant)",
   tool.brn_guard(GuardIO(bump_mid_sweep=True, never_bump=True), silent) is True)

# ---- P3/P4: go_zeropop_run with an own minimal stub ----
class ZpIO:
    """Own stub for go_zeropop_run: hook block, image/request storage, JPG."""
    def __init__(self, bump_at="before_p2", brn_now=True):
        self.gen = 5
        self.bump_at = bump_at
        self.brn_now = brn_now
        self.mem = {}            # off -> [4 words]
        self.hook_writes = []    # (off, words) to ZP_HOOK_OFF
        self.ops = []
        self.mem[tool.ZP_HOOK_OFF] = [tool.ZP_WORKER, 0, 0, 0xAAAA]
    def generation(self):
        return self.gen
    def read16(self, off):
        blk = self.mem.get(off, [0, 0, 0, 0])
        return (0x2001, list(blk))
    def write16(self, off, words):
        words = [int(w) & 0xFFFFFFFF for w in words]
        for i, w in enumerate(words):
            self.mem[off + 4 * i] = None  # placeholder; block reads below
        self.mem[off] = list(words)
        if off == tool.ZP_HOOK_OFF:
            self.hook_writes.append(list(words))
        if self.bump_at == "before_p2" and off == tool.MR_OUT_OFF + 16 * (tool.ZP_RES_BLOCKS - 1):
            self.gen += 1  # reconnect after P1, before the P2 arm
            self.brn_now = True
        return (0x2001, [])
    def cmd_data(self, op, params):
        self.ops.append(op)
        if op == 0x1007:
            return (0x2001, [], struct.pack("<I", 1) + struct.pack("<I", 0x11))
        if op == 0x1008:
            if self.bump_at == "armed" and tool.ZP_HOOK_OFF in self.mem \
                    and self.mem[tool.ZP_HOOK_OFF][0] == tool.MERGED_GADGET:
                self.gen += 1  # reconnect while the slot is armed
            name = (b"X\x00.\x00B\x00R\x00N\x00" if self.brn_now
                    else b"D\x00C\x00:\x00\\\x00A\x00\x00\x00")
            return (0x2001, [], b"\x00" * 4 + struct.pack("<H", 0x3801) + name)
        raise AssertionError(f"unexpected op {op:#x}")


def guard_for(io):
    return lambda: tool.brn_guard(io, silent)


# P3: reconnect + .brn before P2 -> the re-guard refuses, no arm write.
io3 = ZpIO(bump_at="before_p2", brn_now=False)
res3 = tool.go_zeropop_run(io3, 0, 0, 0, emit=silent,
                            guard=guard_for(io3),
                            guard_generation=io3.generation, guarded_at=5)
ck("P3 reconnect+.brn before P2 arms nothing",
   all(w[0] != tool.MERGED_GADGET for w in io3.hook_writes)
   and res3["verdict"] != "PASS",
   f"hook_writes={len(io3.hook_writes)} verdict={res3['verdict']}")
ck("P3 slot restored to worker", io3.mem[tool.ZP_HOOK_OFF][0] == tool.ZP_WORKER)

# P4: reconnect while armed -> restore+stop, payload target never written.
io4 = ZpIO(bump_at="armed", brn_now=False)
res4 = tool.go_zeropop_run(io4, 0, 0, 0, emit=silent,
                            guard=guard_for(io4),
                            guard_generation=io4.generation, guarded_at=5)
ck("P4 armed-slot reconnect writes no payload arm",
   all(w[0] != tool.MR_A_VA for w in io4.hook_writes),
   f"hook_writes={len(io4.hook_writes)}")
ck("P4 slot restored to worker", io4.mem[tool.ZP_HOOK_OFF][0] == tool.ZP_WORKER,
   f"verdict={res4['verdict']} reasons={res4['reasons'][:1]}")

# ---- P5: C-4 classifier + own capstone rescan of the pinned m2s image ----
# canonical encodings (identical to tests/t306-driver-safety.py ABI_MUST_FLAG;
# capstone 5.0.7 decodes each to the named mnemonic -- defect W1: the first
# draft of this probe carried wrong Rd fields and one undecodable word)
TEN = [0xE3A04001,  # mov r4,#1
       0xE2844001,  # add r4,r4,#1
       0xE24DD008,  # sub sp,sp,#8
       0xE0406001,  # sub r6,r0,r1
       0xE8BD8010,  # pop {r4,pc}
       0xE92D4010,  # push {r4,lr}
       0xE0040190,  # mul r4,r0,r1
       0xE1D040B0,  # ldrh r4,[r0]
       0xEB000000,  # bl
       0xE20070FF]  # and r7,r0,#255
ck("P5 widened flags all ten sign-off encodings",
   all(tool._abi_writes_bad_reg_wide(w) for w in TEN),
   f"missed={[hex(w) for w in TEN if not tool._abi_writes_bad_reg_wide(w)]}")
ck("P5 narrow reference misses all ten (revert anchor)",
   all(not tool._abi_writes_bad_reg_narrow(w) for w in TEN),
   f"flagged={[hex(w) for w in TEN if tool._abi_writes_bad_reg_narrow(w)]}")
ck("P5 dispatcher is widened", tool._abi_writes_bad_reg is tool._abi_writes_bad_reg_wide
   or tool._ABI_WIDENED is True)
tool.use_m2s_image()
tool.use_memread_layout_b()
ck("P5 abi_gate_current() runs and is empty on the pinned image",
   tool.abi_gate_current() == [], f"got {tool.abi_gate_current()[:4]}")

try:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    BAD = set()
    for regid, nm in ((capstone.arm.ARM_REG_R4, "r4"), (capstone.arm.ARM_REG_R5, "r5"),
                      (capstone.arm.ARM_REG_R6, "r6"), (capstone.arm.ARM_REG_R7, "r7"),
                      (capstone.arm.ARM_REG_R8, "r8"), (capstone.arm.ARM_REG_R9, "r9"),
                      (capstone.arm.ARM_REG_R10, "r10"), (capstone.arm.ARM_REG_R11, "r11"),
                      (capstone.arm.ARM_REG_SP, "sp"), (capstone.arm.ARM_REG_LR, "lr")):
        BAD.add(regid)
    words = list(tool.MR_IMAGE_WORDS)
    end = len(words) - tool.MR_POOL_WORDS
    skip = tool._abi_data_positions(words) | set(range(76, 92))
    scanned = badwrites = 0
    for i in range(end):
        if i in skip:
            continue
        scanned += 1
        for ins in md.disasm(struct.pack("<I", words[i]), 0x1000 + 4 * i):
            for op in getattr(ins, "operands", []):
                if (op.access & capstone.CS_AC_WRITE) and getattr(op, "reg", 0) in BAD:
                    badwrites += 1
    ck("P5 own capstone rescan: 0 bad writes in m2s code words",
       badwrites == 0 and scanned > 0,
       f"capstone {capstone.__version__} scanned={scanned} bad={badwrites}")
    # P6 (part 2): the what-is-selected mutant -- with the narrow dispatch,
    # the same ten are missed, so the check depends on the flag VALUE.
    tool._ABI_WIDENED = False
    ck("P6 narrow dispatch misses the corpus ( flag-value mutant )",
       not all(tool._abi_writes_bad_reg(w) for w in TEN))
    tool._ABI_WIDENED = True
    ck("P6 widened dispatch flags the corpus again",
       all(tool._abi_writes_bad_reg(w) for w in TEN))
except ImportError:
    ck("P5 capstone available", False, "capstone import failed")

print(f"T313 PROBES: {N - len(FAILS)}/{N} PASS")
sys.exit(1 if FAILS else 0)
