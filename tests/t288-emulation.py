#!/usr/bin/env python3
"""T-288 §4 (the 2026-12-02 external review): the instruction-level emulation
gate for the m2w image.

MANDATE (the review's §4, standing rule from 2026-12-02): before any live
session arms a new or patched payload image, the image must be EXECUTED
instruction-by-instruction at its live address, with the live entry registers
and the request block, for EVERY request the session will send plus a
non-matching request. A structural audit that pins words and branch targets
cannot see an image's own register bug -- the committed w45 was E59CC038
(ldr ip,[ip,#0x38] -- the count loaded into the request-block base) instead of
E59C3038 (ldr r3,[ip,#0x38]), and the 39/0 structural audit passed it. An
entry>1 pass then computed the copy destination from the destroyed ip
(VA 0x44) and the first str took the data abort: three live camera crashes.
The §4 gate also caught a second defect the structural audit missed: the
count was never stored back, so a non-matching request could not terminate
(the refusal was unreachable) -- fixed by the w47 store-back (the review's
§5 rewrite; the image is now 107 words / 428 B).

This gate asserts, for every session request + a non-matching one:
  - the emulation reaches the image's own exit (a pc form), not a fault;
  - every store lands inside the output region (an outside store IS the
    live crash class: L1[0] is a fault section at runtime -- F99/F101);
  - the copy destination is the data area and exactly len/4 words are copied;
  - ip (r12) is intact at the w59 copy-dest computation (the invariance the
    whitelist loop must preserve -- the w45 regression);
  - the pass tail stores the status/src/len/count/'READ' slots;
  - the non-matching request terminates and reaches the 0xE1 refusal.

The P8 NEGATIVE CONTROLS re-run the gate against the committed defective
word (E59CC038, planted at the count-load position) and assert the gate
FAILS: entry 1 unaffected (why every live gate_outputs round passed), while
entry>1 and non-matching requests fault at the first ip-relative store after
the destroyed base (VA 0x3C at the store-back). In the historical image
(committed before this fix: no store-back, 106 words) the same defective word
produced the observed live signature: the copy destination VA 0x44 and the
data abort at the first copy store -- three camera crashes. A gate that
cannot fail proves nothing.

Modeling assumptions (documented, deliberate):
  - the whitelisted source ranges are modelled as 0xAAAAAAAA words; the
    checksum slot (+0x2C) is asserted to exist, not to a data-dependent value;
  - Mem uses the module IMG for in-image reads: the P8 controls patch only a
    CODE word (the count load), which no data path ever reads;
  - the S bit is modelled for SUBS/ADDS/RSBS (z, and c per the op); other
    S-forms fault rather than half-execute (only SUBS at w46 and the
    CMP/TST forms are encoded in this image);
  - LSR #0 is modelled as no-shift (never encoded in this image); ASR/ROR
    fault;
  - the step bound (5000) is the runaway safety net: no session request
    reaches it -- a non-terminating loop is a gate failure.
"""
import importlib.util
import os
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
tool.use_memread_layout_b()
tool.use_m2w_image()

IMG = [int(w) & 0xFFFFFFFF for w in tool.MR2W_IMAGE_WORDS]
BASE = tool.MR_B_A_VA
OUT = tool.MR_OUT_VA
CODE_END = 96                    # w96+ = the literal pool (data, never fetched)


class Mem:
    """The modelled memory. Writable: ONLY the output region. Readable: the
    request block, the in-image whitelist table (via the image-body fallback),
    the whitelisted source ranges (modelled 0xAAAAAAAA), the image body (the
    pool literals), and the output region's pre-state zeros. Everything else
    returns None -- at runtime that access takes the L1[0] fault section
    (F99/F101), i.e. the live crash."""

    def __init__(self, request):
        self.w = {}
        for off, val in request.items():
            self.w[OUT + off] = val
        for lo, hi in tool.MR2W_RANGES:         # the whitelisted loader record
            addr = lo
            while addr < hi:
                self.w[addr] = 0xAAAAAAAA
                addr += 4

    def read(self, addr):
        if addr in self.w:
            return self.w[addr]
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            return 0
        if BASE <= addr < BASE + len(IMG) * 4:
            return IMG[(addr - BASE) // 4]
        return None

    def write(self, addr, val):
        if OUT <= addr < OUT + tool.MR_OUT_LEN:
            self.w[addr] = val
            return True
        return False


def emulate(src, ln, img=None, max_steps=5000):
    """Execute the m2w image word-by-word at its live address. Returns
    (kind, info, stores): 'exit' (a pc form / the code bound reached;
    info = (r, stores, ip_seen, ip_at_copy)), 'fault' (info = the reason
    string -- an out-of-region access or an unmodelled word), 'runoff'
    (the step bound -- a non-terminating loop). stores is the (addr, val)
    list of every store executed."""
    words = IMG if img is None else img
    r = {0: 0x4185B700, 1: src, 2: ln, 3: 0, 12: OUT}
    mem = Mem({0x00: tool.MR_REQ_MAGIC, 0x04: 2, 0x08: src, 0x0C: ln,
               0x10: 0, 0x14: tool.mr_request_check(2, src, ln),
               0x20: tool.MR_SEED, 0x24: 0})
    flags = {"c": False, "z": False}
    pc = 0
    stores = []
    ip_seen = [r[12]]
    ip_at_copy = None
    steps = 0
    while pc < CODE_END and steps < max_steps:
        steps += 1
        w = words[pc]
        if pc == 59:
            ip_at_copy = r[12]      # the copy-dest base (w59): must still be OUT
        # ---- branches FIRST: a branch word is never a pc form, but its
        # imm24 can put 0xf in bits[15:12] (b #-7 = eafffff9); checking the
        # pc-guard first ends every such backward branch as a false "exit".
        if (w >> 25) & 7 == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            tgt = pc + 2 + imm
            cond = (w >> 28) & 0xF
            if cond == 0xE:                       # B (AL)
                pc = tgt
                continue
            taken = {0x0: flags["z"], 0x1: not flags["z"],
                     0x2: flags["c"], 0x3: not flags["c"],
                     0x8: flags["c"] and not flags["z"]}.get(cond, None)
            if taken is None:
                return "fault", f"unmodelled branch cond {cond:#x} at w{pc}", stores
            pc = tgt if taken else pc + 1
            continue
        # ---- the tail-call / pc forms end the emulation (bx lr / ldr pc)
        if (w & 0x0FF0FFF0) == 0x012FFF10 or ((w >> 12) & 0xF) == 15:
            return "exit", (r, stores, ip_seen, ip_at_copy), stores
        # ---- LDR/STR (immediate, pre- and post-index)
        if (w >> 26) & 3 == 1:
            L = (w >> 20) & 1
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            imm = w & 0xFFF
            rbase = (BASE + 4 * pc + 8) if rn == 15 else r[rn]
            addr = (rbase + (imm if U else -imm)) & 0xFFFFFFFF if P else rbase
            if L:
                v = mem.read(addr)
                if v is None:
                    return "fault", f"unmapped read at {addr:#010x} (w{pc})", stores
                r[rd] = v
            else:
                if not mem.write(addr, r[rd]):
                    return "fault", f"STORE OUTSIDE at {addr:#010x} (w{pc})", stores
                stores.append((addr, r[rd]))
            if not P and rn != 15:
                r[rn] = (r[rn] + (imm if U else -imm)) & 0xFFFFFFFF
            if rd == 12:
                ip_seen.append(r[12])
            pc += 1
            continue
        # ---- data processing: the rotated-immediate form, the plain-register
        # form, and the immediate-shifted-register form (lsr r3,r3,#2 at w72).
        # bit4=1 (the register-shifted form) is not in this image: fault.
        imm_form = ((w >> 25) & 1) == 1 and ((w >> 26) & 3) == 0
        reg_form = ((w >> 25) & 1) == 0 and ((w >> 26) & 3) == 0 \
            and ((w >> 4) & 1) == 0
        if imm_form or reg_form:
            opc = (w >> 21) & 0xF
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            S = (w >> 20) & 1
            if imm_form:
                rot = (w >> 8) & 0xF
                imm8 = w & 0xFF
                imm = (((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot)))
                       & 0xFFFFFFFF) if rot else imm8
            else:
                val = r.get(w & 0xF, 0)
                sh = (w >> 7) & 0x1F
                typ = (w >> 5) & 0x3
                if typ == 0 and sh:              # LSL #sh
                    val = (val << sh) & 0xFFFFFFFF
                elif typ == 1 and sh:             # LSR #sh (LSR #0: no-shift
                    val = val >> sh               # simplification; not encoded)
                elif typ == 3 and sh:             # ROR (not in this image)
                    val = ((val >> sh) | (val << (32 - sh))) & 0xFFFFFFFF
                elif typ == 2:
                    return "fault", f"unmodelled ASR at w{pc}", stores
                imm = val
            a = r[rn] if rn != 15 else 0
            if opc == 0x0:
                res = a & imm
            elif opc == 0x2:
                res = (a - imm) & 0xFFFFFFFF
            elif opc == 0x4:
                res = (a + imm) & 0xFFFFFFFF
            elif opc == 0x3:
                res = (imm - a) & 0xFFFFFFFF
            elif opc == 0xA:                      # CMP (flags, no writeback)
                flags["z"] = ((a - imm) & 0xFFFFFFFF) == 0
                flags["c"] = a >= imm
                pc += 1
                continue
            elif opc == 0x8:                      # TST (flags, no writeback)
                flags["z"] = (a & imm) == 0
                pc += 1
                continue
            elif opc == 0xD:
                res = imm
            elif opc == 0x1:
                res = a | imm
            else:
                return "fault", f"unmodelled DP {opc:#x} at w{pc}", stores
            if S:
                flags["z"] = res == 0
                if opc == 0x2:                    # SUBS: c = no borrow
                    flags["c"] = a >= imm
                elif opc == 0x4:                  # ADDS: c = carry out
                    flags["c"] = (a + imm) > 0xFFFFFFFF
                elif opc == 0x3:                  # RSBS: c = no borrow (rev)
                    flags["c"] = imm >= a
                else:
                    return "fault", f"unmodelled S-form {opc:#x} at w{pc}", stores
            r[rd] = res
            pc += 1
            if rd == 12:
                ip_seen.append(r[12])
            continue
        return "fault", f"unmodelled word {w:#010x} at w{pc}", stores
    if steps >= max_steps:
        return "runoff", "the step bound hit (a non-terminating loop)", stores
    return "exit", (r, stores, ip_seen, ip_at_copy), stores


# ---- P6: every request the remaining F100 session will send -------------
CHUNKS = [
    ("gate_outputs", 0x40000AD0, 0x10),
    ("adc_snapshot", 0x40000C40, 0x04),
    ("window_p1", 0x40000C80, 0x160),
    ("window_p2", 0x40000DE0, 0xA0),
    ("second_snapshot", 0x40000E80, 0x24),
]
for name, src, ln in CHUNKS:
    kind, info, stores = emulate(src, ln)
    ck(kind == "exit", f"P6a {name}: the emulation reaches the exit",
       f"{kind} {info}")
    if kind != "exit":
        continue
    r, st, ip_seen, ip_at_copy = info
    ck(all(OUT <= a < OUT + tool.MR_OUT_LEN for a, _ in st),
       f"P6b {name}: every store lands in the output region",
       str([hex(a) for a, _ in st[:4]]))
    data = [a for a, _ in st if a >= OUT + tool.MR_DATA_OFF]
    ck(data and data[0] == OUT + tool.MR_DATA_OFF,
       f"P6c {name}: the copy destination is the data area",
       str([hex(a) for a in data[:2]]))
    ck(len(data) == ln // 4, f"P6d {name}: {ln // 4} words copied",
       str(len(data)))
    ck(ip_at_copy == OUT,
       f"P6e {name}: ip intact at the w59 copy-dest computation",
       hex(ip_at_copy) if ip_at_copy is not None else "w59 unreached")
    got = {a: v for a, v in st}
    ck(got.get(OUT + 0x24) == 1, f"P6f {name}: the status slot says PASS (1)",
       hex(got.get(OUT + 0x24, -1)))
    ck(got.get(OUT + 0x34) == src and got.get(OUT + 0x38) == ln,
       f"P6g {name}: the src/len echoed at +0x34/+0x38", "")
    ck(got.get(OUT + 0x28) == ln // 4,
       f"P6h {name}: the copied-count slot at +0x28", "")
    ck(got.get(OUT + 0x30) == 0x52454144,
       f"P6i {name}: the 'READ' success magic at +0x30", "")
    ck(OUT + 0x2C in got, f"P6j {name}: the checksum stored at +0x2C", "")

# ---- P7: the non-matching request (the refusal path) --------------------
kind, info, stores = emulate(0x3F006000, 0x160)
ck(kind == "exit", "P7a non-matching: the emulation terminates (the refusal path)",
   f"{kind} {info}")
if kind == "exit":
    r, st, ip_seen, ip_at_copy = info
    got = {a: v for a, v in st}
    ck(got.get(OUT + 0x24) == 0xE1,
       "P7b non-matching: the 0xE1 whitelist-refusal code at +0x24",
       hex(got.get(OUT + 0x24, -1)))
    ck(ip_at_copy is None,
       "P7c non-matching: the copy path never entered (w59 unreached)", "")
    ck(not any(a >= OUT + tool.MR_DATA_OFF for a, _ in st),
       "P7d non-matching: no data copied", "")

# ---- P8: the NEGATIVE CONTROLS -- the committed defective word -----------
BUGGY = list(IMG)
BUGGY[45] = 0xE59CC038      # the 2026-12-02 defect: ldr ip,[ip,#0x38]

# entry 1 never executes the count-load word: the defective image is SAFE
# for gate_outputs -- exactly why every live gate_outputs round passed and
# read back correct.
kind, info, stores = emulate(0x40000AD0, 0x10, img=BUGGY)
ck(kind == "exit", "P8a buggy w45, entry 1: still exits (w45 never runs)",
   f"{kind} {info}")
if kind == "exit":
    r, st, ip_seen, ip_at_copy = info
    data = [a for a, _ in st if a >= OUT + tool.MR_DATA_OFF]
    ck(len(data) == 4 and ip_at_copy == OUT,
       "P8b buggy w45, entry 1: 4 words copied, ip intact (the live rounds' proof)",
       f"{len(data)} {ip_at_copy}")

# entry 2: the destroyed ip -> the first ip-relative store after the loop
# (the store-back at w47) writes to VA 0x3C and faults -- in the historical
# image the same destruction reached the copy and faulted at VA 0x44.
kind, info, stores = emulate(0x40000C40, 0x04, img=BUGGY)
ck(kind == "fault" and "STORE OUTSIDE at 0x0000003c" in str(info),
   "P8c buggy w45, entry 2: the first ip-relative store faults (VA 0x3C)",
   f"{kind} {info}")

# non-matching: the first counter pass already runs on the destroyed base
# (ip=4) -> the store-back at w47 writes to VA 0x3C and faults at once --
# the refusal path is unreachable with the defective word (the review's §1).
kind, info, stores = emulate(0x3F006000, 0x160, img=BUGGY)
ck(kind == "fault" and "0x0000003c" in str(info),
   "P8d buggy w45, non-matching: the counter path faults at once (the refusal unreachable)",
   f"{kind} {info}")

print()
print(f"{N} checks, {len(FAILS)} FAIL")
sys.exit(1 if FAILS else 0)
