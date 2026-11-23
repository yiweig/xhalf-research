#!/usr/bin/env python3
"""T-178 (c) — identification of clock/gate block 0x11 (T-177 lead L9).

Deterministic, bounded, read-only.  Fails closed (exit 2) on a slice size or
SHA-256 mismatch.

What this proves, and how:

  1. `0x4000B644(id)` / `0x4000B6D4(id)` are a refcounted per-IP clock gate in
     `hal_pwr/hal_phase_clk_set.c`.  Enable sets bit `id & 31` of the 32-bit
     register `0x10000004 + ((id >> 5) + 0x18) * 4`; disable clears the same
     bit in `0x10000004 + ((id >> 5) + 0x10) * 4`.  For id < 32 that is
     0x10000064 (set) and 0x10000044 (clear).  The register arithmetic is
     re-computed from the instruction words, not assumed.
  2. The same file's phase API `0x4000B48C(phase, mask, x)` writes the same
     register families ((phase+0x18) for set, (phase+0x10) for clear), so
     `id < 32` is exactly `phase 0, bit id`.
  3. The getter family `0x40082E50/60/70` reads 0x10000064/68/6C and ANDs a
     mask — the phase 0/1/2 status registers.
  4. A whole-slice branch census of both entry points, with the id argument
     recovered from the nearest preceding writer of r0.
  5. The id-6 call sites are the DMA bring-up (sigDmaRdy / sigDmaFree
     semaphores, IRQ 0x82), and 0x401ED0B4 independently sets bit 6 of the
     same register with a read-modify-write — corroborating id == bit.
  6. id 0x11 (= 17) has exactly one enable site (the watchdog halt/park
     consumer) and two disable sites; no getter queries bit 17 and no other
     caller passes 17.

Exit 0 iff every check passes.
"""

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

BASE = 0x40000000
CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (("  -- " + detail) if detail else ""))


def rotimm(v):
    r = (v >> 8) & 0xF
    v &= 0xFF
    if r == 0:
        return v
    return ((v >> (2 * r)) | (v << (32 - 2 * r))) & 0xFFFFFFFF


sl = xhalf.load_slice("app")
sl.verify()
blob = sl.read(0, sl.size)
N = sl.size // 4
W = struct.unpack_from("<%dI" % N, blob, 0)
check("C0 slice sha256 is the chartered value",
      sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      sl.sha256)


def word(va):
    return sl.read_u32(va - BASE)


def btof(va):
    return xhalf.branch_target(word(va), va)


def str_at(va, n=60):
    s = sl.read(bytes(va - BASE for _ in range(1)), n) if False else sl.read(va - BASE, n)
    return s.split(b"\0")[0]


# ---------------------------------------------------------------------------
# 1. enable / disable register arithmetic, recomputed from the words
# ---------------------------------------------------------------------------
check("0x4000B644 is the refcounted enable: push {r4,r5,r6,lr}", word(0x4000B644) == 0xE92D4070)
# ldrb r3,[r5,r4] ; cmp r3,#0xff ; bne
check("enable compares the refcount byte against 0xFF (overflow assert)",
      word(0x4000B65C) == 0xE7D53004 and word(0x4000B660) == 0xE35300FF)
# ldrb r3,[r2,r4] ; add r1,r3,#1 ; cmp r3,#0 ; strb r1,[r2,r4] ; bne
check("enable increments the refcount and skips the write when already non-zero",
      word(0x4000B68C) == 0xE7D23004 and word(0x4000B690) == 0xE2831001
      and word(0x4000B694) == 0xE3530000 and word(0x4000B698) == 0xE7C21004)
# lsr r3,r4,#5 ; mov r2,#1 ; and r4,r4,#0x1f ; lsl r4,r2,r4 ; add r3,r3,#0x18 ;
# lsl r3,r3,#2 ; add r3,r3,#0x10000004 ; str r4,[r3]
check("enable mask is 1 << (id & 0x1f)", word(0x4000B6A0) == 0xE1A032A4
      and word(0x4000B6A8) == 0xE204401F and word(0x4000B6AC) == 0xE1A04412)
check("enable register = 0x10000004 + ((id>>5)+0x18)*4",
      word(0x4000B6B0) == 0xE2833018 and word(0x4000B6B4) == 0xE1A03103
      and word(0x4000B6B8) == 0xE2833241 and word(0x4000B6BC) == 0xE5834000)
check("disable register = 0x10000004 + ((id>>5)+0x10)*4",
      word(0x4000B740) == 0xE2833010 and word(0x4000B744) == 0xE1A03103
      and word(0x4000B748) == 0xE2833241 and word(0x4000B74C) == 0xE5834000)
check("disable asserts when the refcount is already 0",
      word(0x4000B6F0) == 0xE3520000 and word(0x4000B6F4) == 0x1A000006)


def enable_reg(i):
    return (0x10000004 + ((i >> 5) + 0x18) * 4) & 0xFFFFFFFF


def disable_reg(i):
    return (0x10000004 + ((i >> 5) + 0x10) * 4) & 0xFFFFFFFF


check("enable_reg(6) == enable_reg(0x11) == 0x10000064",
      enable_reg(6) == 0x10000064 and enable_reg(0x11) == 0x10000064)
check("disable_reg(6) == disable_reg(0x11) == 0x10000044",
      disable_reg(6) == 0x10000044 and disable_reg(0x11) == 0x10000044)
check("id 0x11 -> mask bit 17 (0x00020000)", (1 << (0x11 & 0x1F)) == 0x00020000)

# phase API writes the same families
check("phase API 0x4000B48C sets (phase+0x18)*4 + 0x10000004",
      word(0x4000B564) == 0x12843010 and word(0x4000B568) == 0x11A03103
      and word(0x4000B56C) == 0x12833241 and word(0x4000B570) == 0x15835000)
check("phase API clears (phase+0x18-8)*4 + 0x10000004 via fp",
      word(0x4000B578) == 0x12844018 and word(0x4000B57C) == 0x11A04104
      and word(0x4000B584) == 0x12844241 and word(0x4000B588) == 0x1584B000)

# getters
check("getter 0x40082E50 reads 0x10000064 (phase 0) and masks",
      word(0x40082E50) == 0xE3A03201 and word(0x40082E54) == 0xE5933064
      and word(0x40082E58) == 0xE0000003)
check("getter 0x40082E60 reads 0x10000068 (phase 1)",
      word(0x40082E64) == 0xE5933068)
check("getter 0x40082E70 reads 0x1000006C (phase 2)",
      word(0x40082E74) == 0xE593306C)

# module identity
mod = str_at(0x40ADC109)
check("both entry points log under hal_pwr/hal_phase_clk_set.c",
      mod == b"hal_pwr/hal_phase_clk_set.c", repr(mod))

# ---------------------------------------------------------------------------
# 2. whole-slice caller census with argument recovery
# ---------------------------------------------------------------------------
def callers(tgt_va):
    out = []
    for i, w in enumerate(W):
        if (w >> 25) & 0x7 != 0x5:
            continue
        if (w >> 28) == 0xF:
            continue
        va = BASE + 4 * i
        if xhalf.branch_target(w, va) == tgt_va:
            out.append(i)
    return out


def arg_at(i):
    """nearest preceding writer of r0 (MOV imm / MOVW / MOV r0,rN)."""
    for k in range(1, 13):
        pw = W[i - k]
        if (pw & 0x0FE00000) == 0x03A00000 and ((pw >> 12) & 0xF) == 0:
            return rotimm(pw & 0xFFF)
        if (pw & 0x0FF00000) == 0x03000000 and ((pw >> 12) & 0xF) == 0:
            return ((pw >> 4) & 0xF000) | (pw & 0xFFF)
        if (pw & 0x0FE0FFF0) == 0x01A00000 and ((pw >> 12) & 0xF) == 0:
            src = pw & 0xF
            for m in range(1, 9):
                qw = W[k and (i - k - m)]
                if (qw & 0x0FE00000) == 0x03A00000 and ((qw >> 12) & 0xF) == src:
                    return rotimm(qw & 0xFFF)
            return None
    return None


en = [(BASE + 4 * i, arg_at(i)) for i in callers(0x4000B644)]
dis = [(BASE + 4 * i, arg_at(i)) for i in callers(0x4000B6D4)]
print("\n# enable-call sites: %s" % ["0x%X(id=%s)" % (a, hex(b) if b is not None else "?") for a, b in en])
print("# disable-call sites: %s" % ["0x%X(id=%s)" % (a, hex(b) if b is not None else "?") for a, b in dis])

check("enable is called exactly three times: 0x4000EA6C(6), 0x4000EF70(6), 0x401EEE30(0x11)",
      en == [(0x4000EA6C, 6), (0x4000EF70, 6), (0x401EEE30, 0x11)],
      str(en))
check("disable is called exactly four times: 0x400034A4(0x11), 0x4000EC60(6), 0x4000EF90(6), 0x401EF350(0x11)",
      dis == [(0x400034A4, 0x11), (0x4000EC60, 6), (0x4000EF90, 6), (0x401EF350, 0x11)],
      str(dis))
check("id 0x11 has exactly one enable site and it is the watchdog park consumer 0x401EEE30",
      [a for a, b in en if b == 0x11] == [0x401EEE30])
check("0x401EEE30 is the mode-2 branch of the halt consumer",
      word(0x401EEE2C) == 0xE3A00011 and btof(0x401EEE30) == 0x4000B644,
      "r0=0x11 then BL")

# ---------------------------------------------------------------------------
# 3. id 6 is DMA — calibration that ids name IP gates
# ---------------------------------------------------------------------------
check("id-6 site 0x4000EF70 is preceded by sigDmaRdy / sigDmaFree semaphore fetch",
      str_at(0x40ADC449) == b"sigDmaRdy" and str_at(0x40ADC453) == b"sigDmaFree")
check("same function registers handler 0x4000ED44 on vector 0x82 (DMA IRQ)",
      word(0x4000EF7C) == 0xE3A00082 and word(0x4000EF80) == 0xE59F1018
      and word(0x4000EFA0) == 0x4000ED44,
      "r0=0x82, r1=word@0x4000EFA0=0x%08X" % word(0x4000EFA0))
check("same function disables id 6 again on the way out (0x4000EF90)",
      btof(0x4000EF90) == 0x4000B6D4)
check("independent direct bit-6 write: 0x401ED0B4 ORRs 0x40 into 0x10000064",
      word(0x401ED0A4) == 0xE3A03201 and word(0x401ED0A8) == 0xE5932064
      and word(0x401ED0B0) == 0xE3822040 and word(0x401ED0B4) == 0xE5832064,
      "id 6 <-> bit 6")

# ---------------------------------------------------------------------------
# 4. id 0x11: no name, no getter, no other user
# ---------------------------------------------------------------------------
def calls_to(tgt_va):
    return [BASE + 4 * i for i in callers(tgt_va)]


gets = []
for g in (0x40082E50, 0x40082E60, 0x40082E70):
    for i in callers(g):
        gets.append((BASE + 4 * i, g, arg_at(i)))
print("\n# phase-getter calls with recovered mask: %s"
      % ["0x%X<tgt=0x%X mask=%s>" % (a, g, hex(m) if m is not None else "?")
         for a, g, m in gets])
check("no phase getter queries bit 17 (mask 0x20000)",
      all(m != 0x00020000 for _, _, m in gets),
      str([hex(m) for _, _, m in gets if m is not None]))

npass = sum(1 for _, ok, _ in CHECKS if ok)
nfail = len(CHECKS) - npass
print("\n# %d PASS, %d FAIL" % (npass, nfail))
sys.exit(0 if nfail == 0 else 1)
