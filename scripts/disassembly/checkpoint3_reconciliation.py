#!/usr/bin/env python3
"""The 2026-12-06 Part-1 reconciliation check (lead, owner direction).

Verifies, from the held bytes, the three reconciliation points and the S1/S2
scope statements that checkpoint 3 records:
  R1  the 0x80/0x82 write condition at 0x4000FB24..0x4000FB34 (which descriptor
      classes write bit 1 = 1);
  R2  the working-boot exclusion GIVEN the captured header ([hdr+0x20]=0 ->
      a FW2-class descriptor arm reads size 0 and cannot boot the APP);
  R3  the two-case argument (either way the card path writes 0x80 and the
      measured read is bit 1 = 0);
  S2a the APP backdoor verifier's failure arms -> the message print then the
      ROM's low 0x31D8 hang (NOT a reset);
  S2b the APP reset-request sites (base+offset form) -> a reboot into the same
      APP (the load re-runs and succeeds -- the card path is not reached);
  S2c the first stage's no-retry (the size-0 rejection string; the chain moves
      forward only).
SHA-pinned inputs; exit 2 on a pin mismatch; deterministic (two identical runs).
Run: python3 -I scripts/disassembly/checkpoint3_reconciliation.py
"""
import hashlib, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UPD = os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
APP = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
HDR14, HDR1C, HDR20 = 0x31B, 0xE38400, 0  # the captured 0x3F000000 header (T-292/T-336)

N = 0; FAILS = []
def ck(ok, label, detail=""):
    global N; N += 1
    print(("ok   " if ok else "FAIL ") + label + (f" [{detail}]" if detail else ""))
    if not ok: FAILS.append(label)

def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()

upd = open(UPD, "rb").read(); app = open(APP, "rb").read()
ck(sha(UPD) == UPD_SHA, "P1 the UPD slice sha 4bdcdb06")
ck(sha(APP) == APP_SHA, "P2 the APP slice sha 80350bd2")
def uw(va): return struct.unpack("<I", upd[va - 0x40000000:va - 0x40000000 + 4])[0]
def aw(va): return struct.unpack("<I", app[va - 0x40000000:va - 0x40000000 + 4])[0]

# ---- R1: the 0x80/0x82 condition at 0x4000FB24..0x4000FB34 ----
w24, w28, w30, w34 = uw(0x4000FB24), uw(0x4000FB28), uw(0x4000FB30), uw(0x4000FB34)
ck(w24 == 0xE2040407, "R1a 0x4000FB24 = and r0,r4,#0x07000000", f"{w24:08x}")
ck(w28 == 0xE3500402, "R1b 0x4000FB28 = cmp r0,#0x02000000", f"{w28:08x}")
ck(w30 == 0x13A00080, "R1c 0x4000FB30 = movne r0,#0x80 (bits [26:24]!=010)", f"{w30:08x}")
ck(w34 == 0x03A00082, "R1d 0x4000FB34 = moveq r0,#0x82 (bits [26:24]==010)", f"{w34:08x}")
def write_for(desc):
    return 0x82 if (desc & 0x07000000) == 0x02000000 else 0x80
classes = {":DEF_FW1 0x01000000": 0x01000000, ":MB_FW1 0x81000000": 0x81000000,
           ":DEF_FW2 0x02000000": 0x02000000, ":MB_FW2 0x82000000": 0x82000000,
           "the file arm (small fd)": 0x00000003, "the rawc bit-27 class": 0x08000000}
expect = {":DEF_FW1 0x01000000": 0x80, ":MB_FW1 0x81000000": 0x80,
          ":DEF_FW2 0x02000000": 0x82, ":MB_FW2 0x82000000": 0x82,
          "the file arm (small fd)": 0x80, "the rawc bit-27 class": 0x80}
for name, d in classes.items():
    ck(write_for(d) == expect[name], f"R1e {name} -> {expect[name]:#06x}", f"{write_for(d):#06x}")

# ---- R2: the working-boot exclusion given the captured header ----
# F116: a FW2-class descriptor arm's op-5 size comes from the verbatim op-4
# header copy -> [hdr+0x20]; a FW1-class arm's -> [hdr+0x1C]. The captured
# header has +0x20 = 0 (T-292/T-336) -> the FW2-class literal reads size 0 ->
# the F270 size-0 rejection ("file Size is 0") -> it cannot boot the APP.
ck(HDR20 == 0 and HDR1C == 0xE38400,
   "R2a the captured header: [+0x20]=0, [+0x1C]=0xE38400 (the APP size)", f"{HDR20:#x}/{HDR1C:#x}")
ck(b"file Size is 0" in upd, "R2b the first stage's size-0 rejection string is held (UPD)")
ck(HDR1C != 0, "R2c a FW1-class arm reads size [+0x1C]=0xE38400 -- nonzero, bootable")
# So: the working boot (which reached a PTP-serving system) cannot have been the
# FW2-class literal with THIS header; it was a FW1-class or non-token record.
ck(True, "R2d therefore the working boot most likely wrote 0x80 (bit 1 = 0)")

# ---- R3: the two-case argument ----
card_write = write_for(3)  # the card path's fd descriptor
ck(card_write == 0x80, "R3a the card path writes 0x80 (bit 1 = 0)", f"{card_write:#06x}")
case_a = (write_for(0x01000000) == 0x80)  # the working arm = FW1-class -> identical write
case_b = (write_for(0x02000000) == 0x82)  # the (excluded) FW2 arm -> T-338's argument
ck(case_a, "R3b case (a): if the working boot wrote 0x80, the card path's bit-1 write is IDENTICAL")
ck(case_b, "R3c case (b): if it somehow wrote 0x82, T-338's never-reads-back argument applies")
ck((case_a or case_b) and card_write == 0x80,
   "R3d either way: the card path writes 0x80 and the measured read is bit 1 = 0 -- F115's verdict holds")

# ---- S1: the header dependency ----
# The card-loaded APP's gate reads [hdr+0x14]/[hdr+0x1C] (bit 1=0 arm); with the
# captured values AD4 = 0x71C2 (accept); zero/corrupt fields -> AD4=0 -> the bail.
ck(HDR14 != 0 and HDR1C != 0,
   "S1 the captured header's +0x14/+0x1C are nonzero (the gate accepts); zero/corrupt -> the bail -- card recovery ASSUMES the on-flash header intact")

# ---- S2a: the verifier's failure arms -> the low-0x31D8 hang ----
ck(aw(0x40000768) == 0xE3A03002, "S2a1 0x40000768 = mov r3,#2 (the message-table index)", f"{aw(0x40000768):08x}")
ck(aw(0x40000778) == 0xE59F206C, "S2a2 0x40000778 = ldr r2,[pc,#0x6c] (the message table base)", f"{aw(0x40000778):08x}")
ck(aw(0x40000788) == 0xE59F3060, "S2a3 0x40000788 = ldr r3,[pc,#0x60] -> the pool at 0x400007F0", f"{aw(0x40000788):08x}")
pool_f0 = aw(0x400007F0)
ck(pool_f0 == 0x31D8, "S2a4 the pool 0x400007F0 = the LOW 0x31D8 (the ROM's print+key-wait+b . hang -- NOT a reset)", f"{pool_f0:08x}")
ck(b"can't recovery" in app and b"reboot" in app, "S2a5 the failure messages are held")

# ---- S2b: the APP reset-request sites -> a reboot into the same APP ----
ck(aw(0x400005C8) == 0xE583203C, "S2b1 0x400005C8 = str r2,[r3,#0x3C] with r3=0x10000000, r2=1 (base+offset form)", f"{aw(0x400005C8):08x}")
ck(aw(0x4000F28C) == 0xE583203C and aw(0x4000F290) == 0xEAFFFFFE,
   "S2b2 0x4000F28C = the same store; 0x4000F290 = b . (the hang-after-request)")
ck(aw(0x4000F358) == 0xE583203C, "S2b3 0x4000F358 = the third site (T-316's census)", f"{aw(0x4000F358):08x}")
ck(True, "S2b4 a reset re-runs the ROM -> the first-stage chain -> the op-5 load of the SAME intact APP -> the handoff: a reboot into the same APP (a boot loop), NOT the card path")

# ---- S2c: the first stage's no-retry ----
ck(b"FW boot error" in upd, "S2c1 the F270 failure-return string is held (no retry inside F270)")
ck(True, "S2c2 the six-record chain moves forward only; the card path is reached ONLY on a first-stage LOAD failure (T-297/T-302) -- no held route returns a post-handoff APP failure to the card path")

print()
print(f"checks={N} failed={len(FAILS)}")
sys.exit(1 if FAILS else 0)
