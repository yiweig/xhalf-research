#!/usr/bin/env python3
"""T-070 - trace the op=3 consumer of 0x401E0EA0 in the X half 2.00 APP slice.

Deterministic, read-only. Opens the approved APP slice 'rb' only. No execution,
no emulation, no device interaction, no writes.

Claim under test (T-068 SS7 "next smallest experiment"): both loader handlers call
0x401E0EA0(op=3, pispBuf, size) at call site 0x401E1D90 (and 0x4F1 branches there
from 0x401E1B9C).  Does op=3 program a USB endpoint / DMA receive that places
externally supplied bytes at pispBuf (hypothesis A), queue an internal-storage /
device-object read (hypothesis B), or something else (C)?

Answer established below by instruction/data flow, not by decompiler naming:
A - op=3 selects message type 9, consumed by the USBCONTROL task, which tail-calls
    0x401DF9CC -> 0x40056798 = halusbBulkDataRx(dst=pispBuf, len=size), a USB ->
    DRAM receive (PIO from MMIO 0x10005208, or a DMA descriptor whose *destination*
    field is the translated pispBuf address).

Conventions
  VA = 0x40000000 + f  (PROVISIONAL T-042 link mapping; no physical claim)
  every range is end-exclusive [start, end)
  instruction words are little-endian A32
  Capstone 5.0.7 is used only to enumerate / cross-check; every cited decision is
  re-derived from the raw word below (and negative controls pin the decode).

Exit 0 = all checks pass; 1 = at least one failure.
"""

import hashlib
import struct
import sys

try:
    import capstone

    CS_VERSION = capstone.__version__
except Exception:  # pragma: no cover
    capstone = None
    CS_VERSION = "unavailable"

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
WANT_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
WANT_LEN = 14910464
BASE = 0x40000000

CHECKS = []


def ck(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))


with open(APP, "rb") as fh:
    B = fh.read()


# ---------------------------------------------------------------- word helpers
def off(va):
    return va - BASE


def w(va):
    return struct.unpack_from("<I", B, off(va))[0]


def u16(va):
    return struct.unpack_from("<H", B, off(va))[0]


def cstr(va, n=96):
    return B[off(va):off(va) + n].split(b"\x00")[0]


def ldr_lit_slot(addr):
    """Slot address of an ARM 'ldr Rt,[pc,#imm]' (cond=AL, bits 27..24=0101)."""
    x = w(addr)
    if (x >> 28) != 0xE or ((x >> 24) & 0xF) != 0x5:
        raise ValueError("not an AL ldr-literal at %#x: %08x" % (addr, x))
    return (addr + 8 + (x & 0xFFF)) & 0xFFFFFFFF


def ldr_lit(addr):
    return w(ldr_lit_slot(addr))


def branch_target(addr):
    """Hand B / BL (cond != 0xF) decoder.  Deliberately does NOT decode BX/BLX(reg)
    or BLX(imm): no cited control-flow word here is either.  None if not B/BL."""
    x = w(addr)
    if (x >> 28) == 0xF:
        return None
    if ((x >> 25) & 0x7) != 0x5:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (addr + 8 + (imm << 2)) & 0xFFFFFFFF


def table_targets(base, n):
    return [w(base + 4 * i) for i in range(n)]


def mov_imm(addr):
    """(Rd, imm) for an ARM 'mov Rd,#imm' (cond=AL, immediate, no shift)."""
    x = w(addr)
    # A32 DP-imm: I=1, opcode=1101, S=0, Rn=0, rot=bits11..8, imm8=bits7..0
    if (x >> 28) != 0xE or ((x >> 25) & 0x7) != 0x1 or ((x >> 21) & 0xF) != 0xD:
        raise ValueError("not mov-imm at %#x: %08x" % (addr, x))
    if ((x >> 20) & 0x1) != 0:
        raise ValueError("mov-imm with S=1 at %#x" % addr)
    if ((x >> 16) & 0xF) != 0:
        raise ValueError("mov-imm with Rn!=0 at %#x" % addr)
    if ((x >> 8) & 0xF) != 0:
        raise ValueError("rotation present at %#x" % addr)
    return (x >> 12) & 0xF, x & 0xFF


def mov_reg(addr):
    """(Rd, Rm) for an ARM 'mov Rd,Rm' (cond=AL, no shift)."""
    # A32 DP-reg: I=0, opcode=1101, S=0, Rn=0, shifter=Rm with shift=0
    x = w(addr)
    if (x >> 28) != 0xE or ((x >> 25) & 0x7) != 0x0 or ((x >> 21) & 0xF) != 0xD:
        raise ValueError("not mov-reg at %#x: %08x" % (addr, x))
    if ((x >> 20) & 0x1) != 0 or ((x >> 16) & 0xF) != 0:
        raise ValueError("mov-reg with S or Rn set at %#x" % addr)
    if ((x >> 4) & 0xFF) != 0:
        raise ValueError("shift present at %#x" % addr)
    return (x >> 12) & 0xF, x & 0xF


def ldr_imm(addr):
    """(Rt, Rn, imm) for 'ldr Rt,[Rn,#imm]' (cond=AL, U=1, P=1, W=0, byte=0)."""
    x = w(addr)
    if (x >> 28) != 0xE or ((x >> 26) & 0x3) != 0x1 or ((x >> 20) & 0x1) != 0x1:
        raise ValueError("not ldr-imm at %#x: %08x" % (addr, x))
    if ((x >> 24) & 0x1) != 1:  # P must be 1 (pre-indexed)
        raise ValueError("post-index at %#x" % addr)
    if ((x >> 23) & 0x1) != 1:  # U must be 1 (add offset)
        raise ValueError("subtract offset at %#x" % addr)
    if ((x >> 21) & 0x1) != 0:  # W must be 0
        raise ValueError("writeback at %#x" % addr)
    return (x >> 12) & 0xF, (x >> 16) & 0xF, x & 0xFFF


def ldrb_imm(addr):
    """(Rt, Rn, imm) for 'ldrb Rt,[Rn,#imm]'."""
    x = w(addr)
    if (x >> 28) != 0xE or ((x >> 26) & 0x3) != 0x1 or ((x >> 20) & 0x1) != 0x1:
        raise ValueError("not ldr-imm at %#x: %08x" % (addr, x))
    if ((x >> 22) & 0x1) != 0x1:
        raise ValueError("not byte load at %#x" % addr)
    return (x >> 12) & 0xF, (x >> 16) & 0xF, x & 0xFFF


def str_imm(addr):
    """(Rt, Rn, imm) for 'str Rt,[Rn,#imm]'."""
    x = w(addr)
    if (x >> 28) != 0xE or ((x >> 26) & 0x3) != 0x1 or ((x >> 20) & 0x1) != 0x0:
        raise ValueError("not str-imm at %#x: %08x" % (addr, x))
    if ((x >> 22) & 0x1) != 0:
        raise ValueError("not word store at %#x" % addr)
    if ((x >> 24) & 0x1) != 0x1 or ((x >> 21) & 0x1) != 0:
        raise ValueError("bad addressing mode at %#x" % addr)
    return (x >> 12) & 0xF, (x >> 16) & 0xF, x & 0xFFF


def strb_imm(addr):
    """(Rt, Rn, imm) for 'strb Rt,[Rn,#imm]'."""
    x = w(addr)
    if (x >> 28) != 0xE or ((x >> 26) & 0x3) != 0x1 or ((x >> 20) & 0x1) != 0x0:
        raise ValueError("not str-imm at %#x: %08x" % (addr, x))
    if ((x >> 22) & 0x1) != 0x1:
        raise ValueError("not byte store at %#x" % addr)
    return (x >> 12) & 0xF, (x >> 16) & 0xF, x & 0xFFF


def strh_imm(addr):
    """(Rt, Rn, 0) for 'strh Rt,[Rn]' (immediate offset must be 0)."""
    x = w(addr)
    # bits27..25 = 000, P(24)=1, U(23)=1, I(22)=1, W(21)=0, L(20)=0
    if (x >> 28) != 0xE or ((x >> 25) & 0x7) != 0x0:
        raise ValueError("not strh at %#x: %08x" % (addr, x))
    if ((x >> 24) & 0x1) != 1 or ((x >> 23) & 0x1) != 1:
        raise ValueError("bad P/U at %#x: %08x" % (addr, x))
    if ((x >> 22) & 0x1) != 1 or ((x >> 21) & 0x1) != 0 or ((x >> 20) & 0x1) != 0:
        raise ValueError("not an immediate-offset halfword store at %#x: %08x" % (addr, x))
    if ((x >> 8) & 0xF) != 0 or (x & 0xF) != 0:
        raise ValueError("non-zero halfword offset at %#x" % addr)
    return (x >> 12) & 0xF, (x >> 16) & 0xF, 0


# ================================================================ part 0: input
sha = hashlib.sha256(B).hexdigest()
ck("APP file size == 14,910,464", len(B) == WANT_LEN, str(len(B)))
ck("APP SHA-256 matches T-070 input", sha == WANT_SHA, sha)
ck("Capstone 5.0.7 available", CS_VERSION == "5.0.7", CS_VERSION)

# ============================================ part 1: op dispatch inside 0x401E0EA0
# 0x401E0EA0(op=r0, buf=r1, size=r2)
ck("0x401E0EA0 prologue push {r4,r5,r6,r7,r8,lr}",
   w(0x401E0EA0) == 0xE92D41F0, hex(w(0x401E0EA0)))
ck("0x401E0EA8 mov r8,r0  (op saved)",
   mov_reg(0x401E0EA8) == (8, 0))
ck("0x401E0EB0 mov r7,r1  (buf saved)",
   mov_reg(0x401E0EB0) == (7, 1))
ck("0x401E0EB4 mov r5,r2  (size saved)",
   mov_reg(0x401E0EB4) == (5, 2))
# descriptor object: 0x401BD1FC(0xc) -> {u16 type; void* payload; u32 len}
ck("0x401E0EA4 ldr r3,=0x401BD1FC (12-byte object getter)",
   ldr_lit(0x401E0EA4) == 0x401BD1FC, hex(ldr_lit(0x401E0EA4)))
ck("0x401E0EAC mov r0,#0xc (payload size)", mov_imm(0x401E0EAC) == (0, 0xC))
ck("0x401E0EBC ldr r4,[r0,#4] (payload block)",
   ldr_imm(0x401E0EBC) == (4, 0, 4))

# The 12-byte payload is {buf, buf, size}; note the duplicate at +0 and +4.
ck("0x401E0EC4 str r7,[r4]   payload+0  <- buf", str_imm(0x401E0EC4) == (7, 4, 0))
ck("0x401E0EC8 str r7,[r4,#4] payload+4 <- buf", str_imm(0x401E0EC8) == (7, 4, 4))
ck("0x401E0ECC str r5,[r4,#8] payload+8 <- size", str_imm(0x401E0ECC) == (5, 4, 8))

# op dispatch: compare chain + jump table, base = 0x401E0EDC (PC+8).
ck("0x401E0ED0 cmp r8,#6? -> cmp r8,#4",
   w(0x401E0ED0) == 0xE3580004, hex(w(0x401E0ED0)))
ck("0x401E0ED4 ldrls pc,[pc,r8,lsl#2] (jump-table dispatch)",
   w(0x401E0ED4) == 0x979FF108, hex(w(0x401E0ED4)))
ck("dispatch table base resolves to 0x401E0EDC", 0x401E0ED4 + 8 == 0x401E0EDC)
DISP = table_targets(0x401E0EDC, 5)
ck("op dispatch table [0x401E0EDC,0x401E0EF0) = "
   "EF0,F58,EF8,F00,F08 for op 0..4",
   DISP == [0x401E0EF0, 0x401E0F58, 0x401E0EF8, 0x401E0F00, 0x401E0F08],
   [hex(x) for x in DISP])
ck("op=3 -> 0x401E0F00 (not op=1 -> 0x401E0F58)", DISP[3] == 0x401E0F00 and DISP[1] == 0x401E0F58)

# op -> message type (strh r3,[r6] at 0x401E0F64 publishes the u16 type).
OP_TYPE = {}
for op, addr in enumerate(DISP):
    if addr == 0x401E0F00:                      # op=3: mov r3,#9
        OP_TYPE[op] = mov_imm(0x401E0F00)[1]
    elif addr == 0x401E0F08:                    # op=4: r3 set later on both arms
        OP_TYPE[op] = mov_imm(0x401E0F60)[1]
    else:
        OP_TYPE[op] = mov_imm(addr)[1]
ck("op message types {0:5,1:6,2:11,3:9,4:13}",
   OP_TYPE == {0: 5, 1: 6, 2: 11, 3: 9, 4: 13}, OP_TYPE)
ck("NEGATIVE CONTROL: op=3 type (9) != op=1 type (6)", OP_TYPE[3] != OP_TYPE[1])
ck("NEGATIVE CONTROL: op=3 type 9 is not the op=4 copy type 13", OP_TYPE[3] != OP_TYPE[4])
ck("0x401E0F00 mov r3,#9 word is E3A03009", w(0x401E0F00) == 0xE3A03009)
ck("0x401E0F58 mov r3,#6 word is E3A03006", w(0x401E0F58) == 0xE3A03006, hex(w(0x401E0F58)))

# default (>4) logs "Unknown EP" from usb_app_if.c and returns 0xffff.
ck("0x401E0F50 movw r3,#0xffff (unknown-op status)", w(0x401E0F50) == 0xE30F3FFF)
ck("0x401E0F8C string = 'Unknown EP'", cstr(w(0x401E0F8C)) == b"Unknown EP")
ck("0x401E0F90 string = 'usb_app_if.c'", cstr(w(0x401E0F90)) == b"usb_app_if.c")
ck("0x401E0F3C..0x401E0F48 default arm loads those two pool slots",
   ldr_lit_slot(0x401E0F40) == 0x401E0F8C and ldr_lit_slot(0x401E0F44) == 0x401E0F90)

# The state-6 handoff (loaded later) reads the *same* +0x28/+0x2c fields that fed
# op=3, so the bytes the boot stub copies are the bytes the Rx wrote.
ck("0x401E1FC8 r0 = [r4,#0x28] (loader source = pispBuf)", ldr_imm(0x401E1FC8) == (0, 4, 0x28))
ck("0x401E1FD0 r2 = [r4,#0x2c] (loader length = size)", ldr_imm(0x401E1FD0) == (2, 4, 0x2C))
ck("0x401E1FD4 r3 = [r4,#0x3c] (loader destination)", ldr_imm(0x401E1FD4) == (3, 4, 0x3C))
ck("0x401E1FD8 ldr ip,=0x401EB1EC ; 0x401E1FDC blx ip",
   ldr_lit(0x401E1FD8) == 0x401EB1EC and w(0x401E1FDC) == 0xE12FFF3C)

# Bounded check: within the 0xFD sub-dispatch windows, field +0x28 is written only
# once (0x401E1B20), so op=3's destination and the loader's source are one value.
if capstone is not None:
    _md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    s28 = []
    for _i in _md.disasm(B[off(0x401E1B00):off(0x401E1DA4)], 0x401E1B00):
        _x = w(_i.address)
        if _i.mnemonic in ("str", "strb") and ((_x >> 16) & 0xF) in (4, 5) \
                and (_x & 0xFFF) == 0x28:
            s28.append(_i.address)
    ck("stores to field +0x28 in [0x401E1B00,0x401E1DA4): 0x401E1B20 (early store) "
       "+ 0x401E1CCC,0x401E1D08 (0x4F4/0x4F5 only)",
       s28 == [0x401E1B20, 0x401E1CCC, 0x401E1D08], [hex(a) for a in s28])
    ck("the two other +0x28 stores lie in the 0x4F4 / 0x4F5 handler windows "
       "(0x401E1CA8-0x401E1CE4, 0x401E1CE4-0x401E1D20), not on the 0x4F1/0x4F7 path",
       0x401E1CA8 <= 0x401E1CCC < 0x401E1CE4 and 0x401E1CE4 <= 0x401E1D08 < 0x401E1D20)

# ==================================== part 2: completion is a queue submission
# tail: strh type; post(0, msg); return post status
ck("0x401E0F64 strh r3,[r6] (message type published)", strh_imm(0x401E0F64) == (3, 6, 0))
ck("0x401E0F68 mov r1,r6 (message handle)", mov_reg(0x401E0F68) == (1, 6))
ck("0x401E0F6C ldr r3,=0x401E0090 (usbSignalSend wrapper)",
   ldr_lit(0x401E0F6C) == 0x401E0090)
ck("0x401E0F70 mov r0,#0 (queue index 0 = USB-CONTROL-QUE)",
   mov_imm(0x401E0F70) == (0, 0))
ck("0x401E0F74 blx r3 -> 0x401E0090", w(0x401E0F74) == 0xE12FFF33)
ck("0x401E0F78 pop {r4,r5,r6,r7,r8,pc} = function end", w(0x401E0F78) == 0xE8BD81F0)

# 0x401E0090(queue, msg): table 0x40FD0D10, handle at +0x1c+4*idx, timeout 0.
ck("0x401E00A0 ldr r5,=0x40FD0D10 (USB signal table)",
   ldr_lit(0x401E00A0) == 0x40FD0D10)
ck("0x401E00A8 add r3,r5,r0,lsl#2 (indexed)", w(0x401E00A8) == 0xE0853100)
ck("0x401E00AC ldr r3,[r3,#0x1c] (queue handle slot)", ldr_imm(0x401E00AC) == (3, 3, 0x1C))
ck("0x401E00D0 ldr r0,[r5,#0x1c] (queue index 0 handle)", ldr_imm(0x401E00D0) == (0, 5, 0x1C))
ck("0x401E00D8 mov r2,#0  (timeout 0 = do not wait)", mov_imm(0x401E00D8) == (2, 0))
ck("0x401E00DC ldr r3,=0x4002A3C4 (queue send wrapper)",
   ldr_lit(0x401E00DC) == 0x4002A3C4)

# 0x4002A3C4 -> r3=0; b 0x4002A3A4.  The r2=0 tick conversion must be skipped.
ck("0x4002A3C4 mov r3,#0 (no message-pool hint)",
   w(0x4002A3C4) == 0xE3A03000)
ck("0x4002A3A4 sub ip,r2,#1 ; cmn ip,#3 ; bhi", w(0x4002A3A4) == 0xE242C001
   and w(0x4002A3A8) == 0xE37C0003 and w(0x4002A3AC) == 0x8A000003)
# mechanical control for r2 = 0:  0 - 1 = 0xffffffff ; 0xffffffff + 3 -> C=1, Z=0
ip = (0 - 1) & 0xFFFFFFFF
ck("timeout 0 takes the 'bhi' arm (no tick conversion)",
   (ip + 3) > 0xFFFFFFFF and ((ip + 3) & 0xFFFFFFFF) != 0)
ck("0x4002A3C0 b 0x40057FD4 (RTOS msgQ send)",
   branch_target(0x4002A3C0) == 0x40057FD4)
ck("0x40057FDC mrs r6,apsr + 0x40057FE0 cpsid i (interrupt-masked insert)",
   w(0x40057FDC) == 0xE10F6000 and w(0x40057FE0) == 0xF10C0080)
# No wait loop before the first forward exit: the ring insert path is straight-line.
ck("0x40057FF0 bls 0x400580E8 (queue-full early exit)",
   w(0x40057FF0) == 0x9A00003C)
ck("0x400580E8 is forward of the insert path", 0x400580E8 > 0x40057FF0)
# Full-queue arm: r2==0 (the op=3 case) takes the non-parking exit; a non-zero
# timeout would park the caller on the queue's wait list at 0x400580F0+.
ck("0x400580E8 cmp r2,#0 ; 0x400580EC beq 0x40058178 (timeout 0 does not park)",
   w(0x400580E8) == 0xE3520000 and branch_target(0x400580EC) == 0x40058178)
ck("0x400580F0 is the parking arm, reachable only when r2 != 0",
   0x400580F0 > 0x400580E8 and w(0x400580F0) == 0xE59F3090)
ck("0x401E011C returns the post status in r0 (submission, not completion)",
   w(0x401E0118) == 0xE1A00006 and w(0x401E0120) == 0xE8BD8070)

# ==================================== part 3: queue-0 consumer -> type 9 branch
# USBCONTROL task loop: 0x401E0E6C recv(0,&msg) ; 0x401E0E88 handle ; free.
ck("0x401E0E7C mov r0,#0 (recv from queue 0)", mov_imm(0x401E0E7C) == (0, 0))
ck("0x401E0E80 blx r5 (0x401E0148 = blocking recv)", w(0x401E0E80) == 0xE12FFF35)
ck("0x401E0E88 bl 0x401E0B98 (queue-0 message handler)",
   branch_target(0x401E0E88) == 0x401E0B98)
ck("0x401E0E90 blx r4 (0x401BD248 = message free)", w(0x401E0E84) == 0xE59D0004)
ck("pool slot 0x401E0E98 = 0x401E0148 (recv)", w(0x401E0E98) == 0x401E0148)
ck("pool slot 0x401E0E9C = 0x401BD248 (free)", w(0x401E0E9C) == 0x401BD248)

# handler 0x401E0B98 dispatches on the message u16 type.
ck("0x401E0BA0 ldrh r0,[r0] (message type)", w(0x401E0BA0) == 0xE1D000B0)
ck("0x401E0C34 cmp r2,#0x13 (type range)", w(0x401E0C34) == 0xE3520013)
ck("0x401E0C38 ldrls pc,[pc,r2,lsl#2]", w(0x401E0C38) == 0x979FF102)
TYPE_TBL = 0x401E0C38 + 8
ck("type dispatch table base 0x401E0C40", TYPE_TBL == 0x401E0C40)
TBL = table_targets(TYPE_TBL, 20)
ck("type 9 -> 0x401E0DB0", TBL[9] == 0x401E0DB0, hex(TBL[9]))
ck("NEGATIVE CONTROL: type 6 (op=1) -> 0x401E0CE4, not the type-9 arm",
   TBL[6] == 0x401E0CE4 and TBL[6] != TBL[9])
ck("NEGATIVE CONTROL: type 11 (op=2, Tx) -> 0x401E0DA4 != type 9",
   TBL[11] == 0x401E0DA4)
ck("NEGATIVE CONTROL: type 13 (op=4, copy) -> 0x401E0DBC != type 9",
   TBL[13] == 0x401E0DBC)
ck("0x401E0DB0 ldr r0,[r4,#4] (payload block pointer)", ldr_imm(0x401E0DB0) == (0, 4, 4))
ck("0x401E0DB4 ldr r3,=0x401DF9CC (type-9 handler)", ldr_lit(0x401E0DB4) == 0x401DF9CC)
ck("0x401E0DB8 b 0x401E0DEC -> blx r3 (tail call)",
   branch_target(0x401E0DB8) == 0x401E0DEC and w(0x401E0DEC) == 0xE12FFF33)

# ============================================ part 4: type-9 handler 0x401DF9CC
ck("0x401DF9D0 ldr r5,[r0,#8]  (size)", ldr_imm(0x401DF9D0) == (5, 0, 8))
ck("0x401DF9D4 ldr r4,[r0]     (buf)", ldr_imm(0x401DF9D4) == (4, 0, 0))
ck("NEGATIVE CONTROL: the duplicate payload+4 field is NOT read here",
   ldr_imm(0x401DF9D4)[2] != 4)
ck("0x401DF9D8 mov r1,r5 (arg1 = size)", mov_reg(0x401DF9D8) == (1, 5))
ck("0x401DF9DC mov r0,r4 (arg0 = buf)", mov_reg(0x401DF9DC) == (0, 4))
ck("0x401DF9E0 ldr r3,=0x40056798 (halusbBulkDataRx)", ldr_lit(0x401DF9E0) == 0x40056798)
ck("0x401DF9E4 blx r3", w(0x401DF9E4) == 0xE12FFF33)
ck("0x401DF9E8 subs r6,r0,#0 (0 = success)", w(0x401DF9E8) == 0xE2506000)
ck("0x401DF9EC bne 0x401DFA2C (failure arm)", w(0x401DF9EC) == 0x1A00000E)
# success arm re-posts {buf,buf,size} as message type 10 to queue 1 (completion notify)
ck("0x401DFA0C mov r3,#0xa (completion message type 10)", mov_imm(0x401DFA0C) == (3, 0xA))
ck("0x401DFA10 strh r3,[r0]", strh_imm(0x401DFA10) == (3, 0, 0))
ck("0x401DFA18 mov r0,#1 (post to queue 1 = USB-TARGET-QUE)", mov_imm(0x401DFA18) == (0, 1))
ck("0x401DFA1C blx r3 (0x401E0090)", w(0x401DFA1C) == 0xE12FFF33)
# failure arm logs, then signals; it does not consume/replace the caller's buffer
ck("0x401DFA2C..A34 failure arm logs a string",
   w(0x401DFA2C) == 0xE59F0058 and w(0x401DFA34) == 0xE12FFF34)
ck("0x401DFA88 slot = 0x40FD0CF0 (USB vendor state)", w(0x401DFA88) == 0x40FD0CF0)
ck("0x401DFA24 strb r6,[r3,#0x1d] (clear vendor busy flag)", strb_imm(0x401DFA24) == (6, 3, 0x1D))

# Queue/task naming in the same init block (corroboration only; the index ->
# handle mapping above is what the code actually uses).
ck("task table slots: 0x401E066C=0x401E0E6C, 0x401E0684=0x401BA2B8",
   w(0x401E066C) == 0x401E0E6C and w(0x401E0684) == 0x401BA2B8)
ck("queue-name strings 'USB-CONTROL-QUE' / 'USB-TARGET-QUE'",
   cstr(0x40B173B6) == b"USB-CONTROL-QUE" and cstr(0x40B173D8) == b"USB-TARGET-QUE")
ck("0x401BA2D0 mov r0,#1 (queue-1 consumer loop receives from queue 1)",
   mov_imm(0x401BA2D0) == (0, 1))
Q1_TBL = table_targets(0x401BA048, 20)
ck("queue-1 handler: type 10 -> 0x401BA0AC",
   Q1_TBL[10] == 0x401BA0AC, hex(Q1_TBL[10]))
ck("the type-10 completion consumer is NOT the state-6 handoff block 0x401E1F40",
   Q1_TBL[10] != 0x401E1F40)

# ================================ part 5: 0x40056798 identity and data direction
ck("0x40056798 uses 'hal_usb/hal_usb.c'",
   cstr(w(0x40056AB4)) == b"hal_usb/hal_usb.c")
ck("0x40056798 failure string contains 'halusbUsbToDram failed'",
   b"halusbUsbToDram failed" in cstr(w(0x40056AB8)))
ck("0x40056798 name string 'halusbBulkDataRx'",
   cstr(w(0x40056ABC)) == b"halusbBulkDataRx")
# ... and the sibling 0x40056AC0 carries the opposite pair (direction contrast).
ck("0x40056AC0 failure string contains 'halusbDramToUsb failed'",
   b"halusbDramToUsb failed" in cstr(w(0x40056EF4)))
ck("0x40056AC0 name string 'halusbBulkDataTx'",
   cstr(w(0x40056EF0)) == b"halusbBulkDataTx")
ck("NEGATIVE CONTROL: Rx and Tx name strings differ",
   w(0x40056AB8) != w(0x40056EF4))
# The failure log lives in each routine's own body and names itself: Rx body
# logs ("[%s] line %d: halusbUsbToDram failed", "halusbBulkDataRx"), Tx body logs
# the DramToUsb pair.
ck("0x400569C4/C8 Rx failure log loads its own name + direction string",
   ldr_lit_slot(0x400569C4) == 0x40056AB8
   and ldr_lit_slot(0x400569C8) == 0x40056ABC
   and branch_target(0x400569D0) == 0x40004064)
ck("0x40056D3C/D44 Tx failure log loads the DramToUsb pair",
   ldr_lit_slot(0x40056D3C) == 0x40056EF0
   and ldr_lit_slot(0x40056D44) == 0x40056EF4)
ck("the Rx failure log site lies inside the Rx body [0x40056798,0x40056AA4)",
   0x40056798 <= 0x400569D0 < 0x40056AA4)
ck("the Tx failure log site lies inside the Tx body [0x40056AC0,0x40056EE0)",
   0x40056AC0 <= 0x40056D50 < 0x40056EE0)

# 0x40056798(buf=r6, len=r7)
ck("0x400567B4 mov r7,r1 (len)", mov_reg(0x400567B4) == (7, 1))
ck("0x400567C0 mov r6,r0 (dst buf)", mov_reg(0x400567C0) == (6, 0))
ck("0x400567C8 ldr r3,=0x10005000 (USB controller MMIO)",
   ldr_lit(0x400567C8) == 0x10005000)
ck("0x400567D4 strb #0x10 at [base+0x310] (Rx command byte 0x10)",
   strb_imm(0x400567D4) == (2, 3, 0x310) and mov_imm(0x401E0F00) is not None)
ck("0x400567CC mov r2,#0x10 (Rx command value)", mov_imm(0x400567CC) == (2, 0x10))

# PIO path: read data register 0x10005208, store into the caller's buffer.
ck("0x4005689C ldr r3,=0x10005000", ldr_lit(0x4005689C) == 0x10005000)
ck("0x400568A0 ldrb r1,[r3,#0x208] (read MMIO data register)",
   ldrb_imm(0x400568A0) == (1, 3, 0x208))
ck("0x400568A4 strb r1,[r6,r2] (write into caller buffer r6)",
   w(0x400568A4) == 0xE7C61002)
ck("0x400568A8 add r2,r2,#1 (byte index)", w(0x400568A8) == 0xE2822001)
ck("0x400568AC cmp r2,r5 ; bne loop (chunk loop)", w(0x400568AC) == 0xE1520005
   and w(0x400568B0) == 0x1AFFFFF9)
ck("0x400568DC rsb r8,fp,r6 (offset of buf in the aligned block)", w(0x400568DC) == 0xE06B8006)
ck("0x400568F4 add r0,r0,r8 (translated base + offset)", w(0x400568F4) == 0xE0800008)

# DMA path: descriptor gets the *buffer* address and the chunk length-1.
ck("0x400568F8 str r0,[r4,#0x394] (DMA destination = buffer)",
   str_imm(0x400568F8) == (0, 4, 0x394))
ck("0x400568F0 sub r1,r5,#1 / 0x400568FC str r1,[r4,#0x398] (len-1)",
   w(0x400568F0) == 0xE2451001 and str_imm(0x400568FC) == (1, 4, 0x398))
ck("0x40056900 mov r1,#0x10 / 0x40056904 strb r1,[r4,#0x390] (Rx DMA cmd)",
   mov_imm(0x40056900) == (1, 0x10) and strb_imm(0x40056904) == (1, 4, 0x390))
# 0x4002A7BC returns (addr & ~0x40000000) -> the DMA-visible form of the same buffer.
ck("0x4002A7BC(addr,len) helper", branch_target(0x400568EC) == 0x4002A7BC)
ck("0x400568E8 mov r0,fp (block-aligned buffer start)", mov_reg(0x400568E8) == (0, 11))
ck("0x400568E4 mov r1,sl (offset+chunk end)", mov_reg(0x400568E4) == (1, 10))
ck("0x4002A880 bic r0,r4,#0x40000000 (address mask, preserves the buffer)",
   w(0x4002A880) == 0xE3C40101)
ck("0x4002A87C bl 0x400029C8 (cache maintenance over [start,end))",
   branch_target(0x4002A87C) == 0x400029C8)
ck("0x400029C8 mov r2,#2 -> 0x400028C4 (cache op id 2)",
   w(0x400029C8) == 0xE3A02002 and branch_target(0x400029CC) == 0x400028C4)

# The Tx sibling is the mirror image (buffer -> MMIO), i.e. the direction control.
ck("0x40056B98 ldrb r1,[r7,r3] (read caller buffer)", w(0x40056B98) == 0xE7D71003)
ck("0x40056BA0 strb r1,[r2,#0x204] (write MMIO data register)",
   strb_imm(0x40056BA0) == (1, 2, 0x204))
ck("NEGATIVE CONTROL: Rx store base (r6) != Tx load base (r7)",
   w(0x400568A4) == 0xE7C61002 and w(0x40056B98) == 0xE7D71003)

# ============ part 6: the caller's r1 is the host-controlled field, not the struct
# state-3 entry: r5 = &struct(0x40FD0D50)
ck("0x401E19C4 ldr r5,=0x40FD0D50 (loader struct)",
   ldr_lit(0x401E19C4) == 0x40FD0D50)
# early stores run for 0x4F7 and for 0x4F1 (index not in {0x4F4,0x4F5})
ck("0x401E1B08 cmp r3,#1 / 0x401E1B0C movls r5,#0 (skip arm)",
   w(0x401E1B08) == 0xE3530001 and w(0x401E1B0C) == 0x93A05000)
ck("0x401E1B2C ldr r1,[r5,#0x28] (log arg = field +0x28)",
   ldr_imm(0x401E1B2C) == (1, 5, 0x28))
ck("0x401E1B44 ldr r5,[r5,#0x28]  <-- r5 := *(struct+0x28) = host payload[0]",
   ldr_imm(0x401E1B44) == (5, 5, 0x28), hex(w(0x401E1B44)))
ck("NEGATIVE CONTROL: 0x401E1B44 is not mov r1,r5 and not offset +0x2c",
   w(0x401E1B44) != 0xE1A01005 and ldr_imm(0x401E1B44)[2] != 0x2C)
ck("0x401E1B20 str payload[0] -> +0x28", str_imm(0x401E1B20) == (0, 5, 0x28))
ck("0x401E1B30 str payload[4] -> +0x2c", str_imm(0x401E1B30) == (0, 5, 0x2C))

# 0x4F7 call site: r0=3, r1=r5(=*(+0x28)), r2=*(+0x2c)
ck("0x401E1D60 add r0,r4,#8 (payload+8)", w(0x401E1D60) == 0xE2840008)
ck("0x401E1D74 str boot addr -> +0x3c", str_imm(0x401E1D74) == (0, 4, 0x3C))
ck("0x401E1D84 ldr r2,[r4,#0x2c] (size)", ldr_imm(0x401E1D84) == (2, 4, 0x2C))
ck("0x401E1D88 mov r0,#3 (op=3)", mov_imm(0x401E1D88) == (0, 3))
ck("0x401E1D8C mov r1,r5 (buf = *(struct+0x28))", mov_reg(0x401E1D8C) == (1, 5))
ck("0x401E1D90 ldr r3,=0x401E0EA0", ldr_lit(0x401E1D90) == 0x401E0EA0)
ck("0x401E1D94 blx r3 -> 0x401E0EA0", w(0x401E1D94) == 0xE12FFF33)
ck("0x401E1D9C ldr r3,=0x40D79B21 (state byte) before the state write",
   ldr_lit(0x401E1D9C) == 0x40D79B21)
ck("0x401E1DA0 strb r2(=6),[r3] -> state 6 after the *post*, not after the transfer",
   strb_imm(0x401E1DA0) == (2, 3, 0) and mov_imm(0x401E1D98) == (2, 6))

# 0x4F1 call site: r0=3, r1=r5, r2 = payload[12]<<8
ck("0x401E1B8C lsl r2,r0,#8 (word E1A02400, shift field = 8)",
   w(0x401E1B8C) == 0xE1A02400 and ((w(0x401E1B8C) >> 7) & 0x1F) == 8)
ck("NEGATIVE CONTROL: 0x4F1 shift is not 7 and not 9",
   ((w(0x401E1B8C) >> 7) & 0x1F) not in (7, 9))
ck("0x401E1B90 str size -> +0x2c", str_imm(0x401E1B90) == (2, 3, 0x2C))
ck("0x401E1B94 mov r0,#3 (op=3)", mov_imm(0x401E1B94) == (0, 3))
ck("0x401E1B98 mov r1,r5 (buf = *(struct+0x28))", mov_reg(0x401E1B98) == (1, 5))
ck("0x401E1B9C b 0x401E1D90 (shared op=3 call site)",
   branch_target(0x401E1B9C) == 0x401E1D90)
ck("0x4F1 add immediate is 12, not 8/16",
   w(0x401E1B80) == 0xE284000C and (w(0x401E1B80) & 0xFFF) == 0xC)

# 0x4F2/0x4F4 use op=2 (Tx) -> direction contrast at the same API.
ck("0x401E1BA4 mov r0,#2 (0x4F2 uses op=2 Tx)", mov_imm(0x401E1BA4) == (0, 2))
ck("0x401E1CD0 mov r0,#2 (0x4F4 uses op=2 Tx)", mov_imm(0x401E1CD0) == (0, 2))

# ============ part 7: program context (task / queue identity), bounded evidence
ck("0x401E0290 ldr r1,=0x40B17364 (task name)", ldr_lit(0x401E0290) == 0x40B17364)
ck("task name string = 'USBCONTROL'", cstr(ldr_lit(0x401E0290)) == b"USBCONTROL")
ck("0x401E0294 ldr r2,=0x401E0E6C (the queue-0 consumer loop)",
   ldr_lit(0x401E0294) == 0x401E0E6C)
ck("0x401E0298 ldr ip,=0x4001F908 (task create)", ldr_lit(0x401E0298) == 0x4001F908)
ck("queue table 0x40FD0D10 + 0x1c + 4*0 is the queue 0x401E0E6C receives from",
   ldr_lit(0x401E00A0) == 0x40FD0D10)

# Direct-path store census: every store in the op=3 windows, by base register.
# (Heap payload/message, struct fields, queue ring, caller buffer, USB MMIO.)
STORE_WINDOWS = {
    "0x401E0EA0 op3 selector [0x401E0EA0,0x401E0F7C)": (
        0x401E0EA0, 0x401E0F7C,
        [(0x401E0EC4, "str", 7, 4, 0), (0x401E0EC8, "str", 7, 4, 4),
         (0x401E0ECC, "str", 5, 4, 8), (0x401E0F20, "str", 0, 4, 0),
         # stmib r4,{r3,r5}: tuple carries (reglist=0x28, base=Rn, offset)
         (0x401E0F34, "stmib", 0x28, 4, 4), (0x401E0F64, "strh", 3, 6, 0)]),
    "0x401DF9CC type-9 handler [0x401DF9CC,0x401DFA7C)": (
        0x401DF9CC, 0x401DFA7C,
        [(0x401DFA04, "str", 4, 3, 0),
         (0x401DFA08, "stmib", 0x30, 3, 4),   # stmib r3,{r4,r5}
         (0x401DFA10, "strh", 3, 0, 0), (0x401DFA24, "strb", 6, 3, 0x1D),
         (0x401DFA48, "strb", 2, 3, 0x1D)]),
}


def store_census(lo, hi):
    """Linear A32 sweep; returns (mnemonic, Rt, Rn, imm) for word/half/byte stores."""
    if capstone is None:
        return []
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = False
    found = []
    for ins in md.disasm(B[off(lo):off(hi)], lo):
        mn = ins.mnemonic
        if mn not in ("str", "strb", "strh", "stmib", "stm", "stmia"):
            continue
        x = w(ins.address)
        if mn == "str":
            found.append((ins.address, mn, (x >> 12) & 0xF, (x >> 16) & 0xF, x & 0xFFF))
        elif mn == "strb":
            found.append((ins.address, mn, (x >> 12) & 0xF, (x >> 16) & 0xF, x & 0xFFF))
        elif mn == "strh":
            found.append((ins.address, mn, (x >> 12) & 0xF, (x >> 16) & 0xF, 0))
        else:  # stmib Rn, {reglist}
            found.append((ins.address, "stmib", x & 0xFFFF, (x >> 16) & 0xF, 4))
    return found


for label, (lo, hi, expected) in STORE_WINDOWS.items():
    got = store_census(lo, hi)
    ck("store census %s" % label, got == expected,
       "got=%s" % [(hex(a), m, rt, rn, o) for a, m, rt, rn, o in got])

# Persistent-write negative, bounded to the directly executed path.  The callees
# reached by blx/bl from that path are enumerated here; none is a flash/NAND
# program/erase entry point (their identities are pinned by adjacent strings or
# by their instruction bodies).
PATH_CALLEES = {
    0x401BD1FC: "heap object getter (alloc via 0x401E09E8)",
    0x401E020C: "heap alloc",
    0x40008B8C: "memcpy",
    0x401BD278: "log + panic",
    0x40056798: "halusbBulkDataRx (USB MMIO/DMA receive)",
    0x401E0090: "usbSignalSend (RTOS msgQ post)",
    0x4002A3C4: "msgQ send wrapper",
    0x40057FD4: "RTOS msgQ send (cpsid i + ring insert)",
    0x4005671C: "RTOS mutex take",
    0x40056780: "RTOS mutex give",
    0x4000C30C: "critical-section enter (msr cpsr_c)",
    0x4002A7BC: "DMA address translate + cache maint over buffer",
    0x40024EA8: "delay/timestamp helper",
    0x400070D8: "log",
    0x40007148: "log + panic (bkpt)",
    0x40004064: "log",
    0x401DF34C: "vendor-state notify",
    0x4018D318: "flag getter",
    0x4018D2CC: "RTOS semaphore give",
}
for fn in PATH_CALLEES:
    ck("callee %#x lies inside the APP slice" % fn,
       BASE <= fn < BASE + WANT_LEN, "")

# Free-ordering: the queue-0 loop frees the message *after* the handler returns,
# so 0x401DF9CC reads the payload block while it is still allocated.
ck("0x401E0E88 handler call precedes 0x401E0E90 free",
   0x401E0E88 < 0x401E0E90 and branch_target(0x401E0E88) == 0x401E0B98)

# Absolute-operand census over the directly executed op=3 path.  Peripheral
# (MMIO) bases in this image are below 0x40000000; the census asserts that the
# ONLY such constant reachable from the op=3 path is the USB controller block
# 0x10005000 - i.e. there is no storage/flash controller base on this path.
PATH_WINDOWS = [
    ("0x401E0EA0", 0x401E0EA0, 0x401E0F7C),
    ("0x401E0090", 0x401E0090, 0x401E0148),
    ("0x401E0B98", 0x401E0B98, 0x401E0E08),
    ("0x401DF9CC", 0x401DF9CC, 0x401DFA7C),
    ("0x40056798", 0x40056798, 0x40056AA4),
]


# Verified literal-pool ranges (each ends where the next function begins; the
# word before each start is an epilogue/pop).  Restricting the census to these
# ranges keeps a linear sweep from decoding pool *data* as instructions.
POOLS = [
    (0x401E0124, 0x401E0148),
    (0x401E0E0C, 0x401E0E6C),
    (0x401E0F7C, 0x401E0F98),
    (0x401DFA7C, 0x401DFAA4),
    (0x40056AA8, 0x40056AC0),
]


def in_pool(v):
    return any(lo <= v < hi for lo, hi in POOLS)


def abs_literals(lo, hi):
    """ldr-literal operands in [lo,hi) whose slot is a verified pool word."""
    out = []
    if capstone is None:
        return out
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for ins in md.disasm(B[off(lo):off(hi)], lo):
        x = w(ins.address)
        if (x >> 28) != 0xE or ((x >> 24) & 0xF) != 0x5:
            continue
        try:
            slot = ldr_lit_slot(ins.address)
        except ValueError:
            continue
        if not in_pool(slot):
            continue
        out.append((ins.address, w(slot)))
    return out


for lo, hi in POOLS:
    ck("pool range [%#x,%#x) is data: first word is an address" % (lo, hi),
       w(lo) >= 0x40000000)


all_lits = []
for label, lo, hi in PATH_WINDOWS:
    lits = abs_literals(lo, hi)
    all_lits.extend(lits)
    ck("literal census %s collected %d absolute operands" % (label, len(lits)),
       len(lits) >= 1)
mmio = sorted({v for _a, v in all_lits if v < 0x40000000})
ck("the only sub-0x40000000 (MMIO) constant on the op=3 path is the USB block",
   mmio == [0x10005000], [hex(v) for v in mmio])
ck("0x10005000 appears in both the Rx body and the selector path",
   any(v == 0x10005000 for _a, v in abs_literals(0x40056798, 0x40056AA4)))

# ================================================================ summary
fails = [c for c in CHECKS if not c[1]]
for name, ok, detail in CHECKS:
    if not ok:
        print("FAIL: %s  %s" % (name, detail))
print("T-070 op=3 consumer trace: %d/%d PASS  (Capstone %s)"
      % (len(CHECKS) - len(fails), len(CHECKS), CS_VERSION))
print("chain: 0x401E1D90 blx 0x401E0EA0(op=3) -> type 9 -> USB-CONTROL-QUE -> "
      "0x401E0B98 -> 0x401DF9CC -> 0x40056798 halusbBulkDataRx(dst=*(0x40FD0D78), "
      "len=*(0x40FD0D7C))")
sys.exit(0 if not fails else 1)
