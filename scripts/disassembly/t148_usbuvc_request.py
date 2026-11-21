#!/usr/bin/env python3
"""T-148 — ThreadX USBUVC request constructor: deterministic evidence checks.

Read-only over the hash-pinned 2.00 APP slice.  No firmware I/O beyond reading
the verified slice and the committed function index.  No Capstone dependency:
every assertion is a raw little-endian word plus an independent field/branch
recomputation built on ``scripts/analysis/xhalf.py``.

Question: in the ThreadX USBUVC path, are the EUC request's service byte
(``pSR[1]``) and command string (``pSR+4``) host-supplied USB data?

Checks:
  * provenance (slice size/SHA-256, index SHA-256, VA model);
  * the actual EUC post site 0x401BCD10 and the wrong site 0x401E1EB0;
  * the UVC class handler 0x401BC540: setup-packet read, OUT data-stage
    submission (0x401E0EA0) into [0x40FC7C0C+0xd8], completion post;
  * the dispatcher 0x401C16CC / registration 0x401C16B8 / handler 0x4061B004;
  * the EUC handler 0x40645900 reads pSR[1] and pSR+4;
  * USBUVC.BIN resource-load and EUC-registration path 0x405E2A44 /
    0x40523528 -> 0x4015CA94, -> 0x405E67B8 -> 0x4061B0BC;
  * scoped negatives: only one literal for 0x4061B004, none for 0x40645900,
    five literal dispatch sites of 0x401C16CC, and the 0x401E1EB0 guard.

Exit codes: 0 all checks passed; 1 a check failed; 2 provenance failure.
Writes nothing.
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "analysis"))

import xhalf  # noqa: E402

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
VA_BASE = 0x40000000

S = xhalf.get_slice("app")
try:
    S.verify()
except Exception as exc:  # provenance is fail-closed
    print(f"PROVENANCE FAILURE: {exc}")
    raise SystemExit(2)

CODE = S.read(0, S.size)
assert len(CODE) == APP_SIZE, (len(CODE), APP_SIZE)

_INDEX = os.path.join(xhalf.find_repo_root(), xhalf.INDEX_RELPATH)
import hashlib  # noqa: E402

with open(_INDEX, "rb") as fh:
    index_sha = hashlib.sha256(fh.read()).hexdigest()
if index_sha != INDEX_SHA256:
    print(f"PROVENANCE FAILURE: index SHA-256 {index_sha} != {INDEX_SHA256}")
    raise SystemExit(2)

PASS = 0
FAIL = 0


def word(va: int) -> int:
    return struct.unpack_from("<I", CODE, va - VA_BASE)[0]


def check(cond: bool, label: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL: {label}" + (f" ({detail})" if detail else ""))


def check_word(va: int, expected: int, label: str) -> None:
    got = word(va)
    check(got == expected, label, f"{va:#010x}: got {got:#010x}, want {expected:#010x}")


def check_branch(va: int, target: int, label: str) -> None:
    w = word(va)
    check(xhalf._is_branch(w) or xhalf._is_blx_imm(w), f"{label}: branch class", f"{va:#x} {w:#x}")
    got = xhalf.branch_target(w, va)
    check(got == target, label, f"{va:#x} -> {got:#x}, want {target:#x}")


def ldr_lit(va: int):
    """Decode an A32 LDR-literal word; return (Rt, pool_va, pool_value)."""
    w = word(va)
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) or not ((w >> 24) & 1):
        return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return rt, pool, word(pool)


def check_lit(va: int, expected_rt: int, expected_pool: int, expected_value: int, label: str) -> None:
    r = ldr_lit(va)
    check(r is not None, f"{label}: is LDR-literal", f"{va:#x}")
    if r is None:
        return
    rt, pool, value = r
    check(rt == expected_rt, f"{label}: Rt", f"r{rt} != r{expected_rt}")
    check(pool == expected_pool, f"{label}: pool VA", f"{pool:#x} != {expected_pool:#x}")
    check(value == expected_value, f"{label}: pool value", f"{value:#x} != {expected_value:#x}")


# ---------------------------------------------------------------------------
# C0 — provenance and address model
# ---------------------------------------------------------------------------
check(S.sha256 == APP_SHA256, "C0 slice SHA-256", S.sha256)
check(S.size == APP_SIZE, "C0 slice size", str(S.size))
check(VA_BASE + S.size == 0x40E38400, "C0 VA end", hex(VA_BASE + S.size))
# decoder controls: known branch and literal words
check(xhalf._is_branch(0xEA000000), "C0 control: B class")
check(not xhalf._is_branch(0xE1A00000), "C0 control: MOV is not B")
check(xhalf.branch_target(0xEB000000, 0x40100000) == 0x40100008, "C0 control: BL +0")
check(word(0x40645904) == 0xE5D01001, "C0 control: EUC handler first load word")

# ---------------------------------------------------------------------------
# C1 — the EUC dispatcher, registration and table arithmetic
# ---------------------------------------------------------------------------
check_lit(0x401C16CC, 12, 0x401C1710, 0x40FC84C0, "C1 dispatcher base")
check_word(0x401C16D0, 0xE3500000, "C1 dispatcher cmp r0,#0")
check_word(0x401C16D4, 0x108C1101, "C1 dispatcher addne r1,ip,r1,lsl#2")
check_word(0x401C16D8, 0x079CC101, "C1 dispatcher ldreq [ip,r1,lsl#2]")
check_word(0x401C16DC, 0x1591C3FC, "C1 dispatcher ldrne [r1,#0x3fc]")
check_word(0x401C16EC, 0xE1A01003, "C1 dispatcher mov r1,r3")
check_word(0x401C16F0, 0xE1A00002, "C1 dispatcher mov r0,r2")
check_word(0x401C16F4, 0xE1DD30BC, "C1 dispatcher ldrh r3,[sp,#0xc]")
check_word(0x401C16F8, 0xE59D2008, "C1 dispatcher ldr r2,[sp,#8]")
check_word(0x401C16FC, 0xE12FFF3C, "C1 dispatcher blx ip")

check_lit(0x401C16B8, 3, 0x401C16C8, 0x40FC84C0, "C1 setter base")
check_word(0x401C16BC, 0xE0830100, "C1 setter add r0,r3,r0,lsl#2")
check_word(0x401C16C0, 0xE58013FC, "C1 setter str r1,[r0,#0x3fc]")

# registration 0x501/1 -> 0x4061B004
check_word(0x4061B0C0, 0xE3A01001, "C1 registration mov r1,#1")
check_lit(0x4061B0C4, 2, 0x4061B144, 0x4061B004, "C1 registration callback")
check_word(0x4061B0C8, 0xE3000501, "C1 registration movw r0,#0x501")
check_branch(0x4061B0CC, 0x4038DDB0, "C1 registration bl registrar")
check_word(0x4038E1A4, 0xE5D30000, "C1 0x501 case ldrb r0,[r3]")
check_word(0x4038E1A8, 0xE5931004, "C1 0x501 case ldr r1,[r3,#4]")
check_branch(0x4038E1AC, 0x401C16B8, "C1 0x501 case bl setter")

# ---------------------------------------------------------------------------
# C2 — handler 0x4061B004 selects 0x40645900 on (wValue>>8)==0x1C, pSR[0]==3
# ---------------------------------------------------------------------------
check_word(0x4061B004, 0xE92D4038, "C2 handler push")
check_word(0x4061B008, 0xE1A04421, "C2 handler lsr r4,r1,#8")
check_word(0x4061B00C, 0xE354001C, "C2 handler cmp r4,#0x1c")
check_word(0x4061B040, 0xE5D21000, "C2 handler ldrb r1,[r2]")
check_word(0x4061B044, 0xE3510001, "C2 handler cmp r1,#1")
check_word(0x4061B04C, 0xE3510003, "C2 handler cmp r1,#3")
check_word(0x4061B058, 0xE1A01002, "C2 handler mov r1,r2")
check_word(0x4061B05C, 0xE1A00002, "C2 handler mov r0,r2")
check_word(0x4061B060, 0xE1A02003, "C2 handler mov r2,r3")
check_branch(0x4061B078, 0x40645900, "C2 handler bl EUC handler")

# ---------------------------------------------------------------------------
# C3 — EUC handler 0x40645900 reads pSR[1] and passes pSR+4 to the parser
# ---------------------------------------------------------------------------
check_word(0x40645904, 0xE5D01001, "C3 EUC ldrb r1,[r0,#1]")
check_word(0x4064590C, 0xE3510014, "C3 EUC cmp r1,#0x14")
check_word(0x40645918, 0xE3510013, "C3 EUC cmp r1,#0x13")
check_word(0x40645924, 0xE3510020, "C3 EUC cmp r1,#0x20")
check_word(0x40645938, 0xE59F0048, "C3 EUC 0x20 log")
check_word(0x40645940, 0xE2840004, "C3 EUC add r0,r4,#4")
check_word(0x4064595C, 0xE2804004, "C3 EUC 0xFF add r4,r0,#4")
check_word(0x4064596C, 0xE1A00004, "C3 EUC 0xFF mov r0,r4")
check_branch(0x40645970, 0x401EFACC, "C3 EUC bl parser")

# ---------------------------------------------------------------------------
# C4 — the actual post 0x401BCD10: pSR = [0x40FC7C0C+0xd8], id = setup bRequest
# ---------------------------------------------------------------------------
check_lit(0x401BCBDC, 0, 0x401BCD6C, 0x40FC7C0C, "C4 completion base")
check_word(0x401BCBE0, 0xE5D010DF, "C4 ldrb r1,[r0,#0xdf]")
check_word(0x401BCBE4, 0xE5D030E0, "C4 ldrb r3,[r0,#0xe0]")
check_word(0x401BCBE8, 0xE5D080E1, "C4 ldrb r8,[r0,#0xe1]")
check_word(0x401BCBEC, 0xE5D020E2, "C4 ldrb r2,[r0,#0xe2]")
check_word(0x401BCBF0, 0xE5D070E3, "C4 ldrb r7,[r0,#0xe3]")
check_word(0x401BCBF4, 0xE5D040E4, "C4 ldrb r4,[r0,#0xe4]")
check_word(0x401BCBF8, 0xE5D060E5, "C4 ldrb r6,[r0,#0xe5]")
check_word(0x401BCBFC, 0xE590C0D8, "C4 ldr ip,[r0,#0xd8]")
check_word(0x401BCC00, 0xE5D000DE, "C4 ldrb r0,[r0,#0xde]")
check_word(0x401BCC04, 0xE2000060, "C4 and r0,r0,#0x60")
check_word(0x401BCC08, 0xE3500020, "C4 cmp r0,#0x20")
check_word(0x401BCCF8, 0xE1A00422, "C4 lsr r0,r2,#8")
check_word(0x401BCCFC, 0xE3500005, "C4 cmp r0,#5 (wIndex high)")
check_word(0x401BCD04, 0xE58DC000, "C4 str ip,[sp] (pSR)")
check_word(0x401BCD08, 0xE58D4004, "C4 str r4,[sp,#4] (wLength)")
check_word(0x401BCD0C, 0xE3A00001, "C4 mov r0,#1 (direction post-out)")
check_lit(0x401BCD10, 12, 0x401BCD98, 0x401C16CC, "C4 dispatcher literal")
check_word(0x401BCD14, 0xE12FFF3C, "C4 blx dispatcher")

# The dispatcher forwards handler(r0=r2_orig, r1=r3_orig, r2=[sp], r3=[sp+4]).
# At the post: r2_orig=wIndex, r3_orig=wValue, [sp]=buffer, [sp+4]=wLength.
# Handler 0x4061B004 therefore gets r1=wValue and r2=buffer; pSR=buffer.

# ---------------------------------------------------------------------------
# C5 — the OUT data stage: 0x401BC540 submits 0x401E0EA0(1, buffer, wLength)
# ---------------------------------------------------------------------------
check_word(0x401BC540, 0xE92D4FF0, "C5 handler entry push")
check_word(0x401BC554, 0xE3510001, "C5 cmp state,#1")
check_word(0x401BC558, 0x3A0001FB, "C5 blo error")
check_word(0x401BC55C, 0xE3510002, "C5 cmp state,#2")
check_word(0x401BC560, 0x9A000002, "C5 bls request path")
check_word(0x401BC564, 0xE3510003, "C5 cmp state,#3")
check_word(0x401BC568, 0x1A0001F7, "C5 bne error")
check_branch(0x401BC56C, 0x401BCBDC, "C5 state 3 -> completion path")
check_branch(0x401BC5F4, 0x401BCB9C, "C5 OUT -> receive path")
check_lit(0x401BC5AC, 2, 0x401BCD70, 0x401E020C, "C5 allocator literal")
check_word(0x401BC5B0, 0xE12FFF32, "C5 blx allocator")
check_word(0x401BCBC4, 0xE3A00001, "C5 receive channel 1")
check_word(0x401BCBC8, 0xE1A01005, "C5 receive buffer")
check_word(0x401BCBCC, 0xE1A0200A, "C5 receive length")
check_word(0x401BC54C, 0xE5D5123F, "C5 state ldrb r1,[r5,#0x23f]")
check_word(0x401BC550, 0xE1A06000, "C5 mov r6,r0 (setup pointer)")
check_word(0x401BC574, 0xE5D03004, "C5 setup b4")
check_word(0x401BC588, 0xE5D0B000, "C5 setup b0")
check_word(0x401BC58C, 0xE5D04001, "C5 setup b1")
check_word(0x401BC590, 0xE5D07002, "C5 setup b2")
check_word(0x401BC594, 0xE5D08003, "C5 setup b3")
check_word(0x401BC59C, 0xE5D0A006, "C5 setup b6")
check_word(0x401BC5A0, 0xE5D09007, "C5 setup b7")
check_word(0x401BC5D4, 0xE20BB060, "C5 and fp,fp,#0x60")
check_word(0x401BC5E4, 0xE1D620D0, "C5 ldrsb r2,[r6]")
check_word(0x401BC5F4, 0xAA000168, "C5 bge 0x401bcb9c (OUT path)")
check_word(0x401BC578, 0xE59520D8, "C5 ldr r2,[r5,#0xd8] (buffer)")
check_word(0x401BC5DC, 0xE59550D8, "C5 ldr r5,[r5,#0xd8] (buffer)")
check_word(0x401BC600, 0xE0877408, "C5 add r7,r7,r8,lsl#8 (wValue)")
check_word(0x401BC604, 0xE0816402, "C5 add r6,r1,r2,lsl#8 (wIndex)")
check_word(0x401BC60C, 0xE6EF2076, "C5 uxtb r2,r6 (wIndex low)")
check_word(0x401BC610, 0xE6FF3077, "C5 uxth r3,r7 (wValue)")
check_word(0x401BC614, 0xE3520005, "C5 cmp r2,#5")
check_word(0x401BC618, 0x979FF102, "C5 switch on wIndex low")

# OUT path: wLength != 0 -> state=3 -> receive
check_word(0x401BCB9C, 0xE35A0000, "C5 cmp sl,#0 (wLength)")
check_word(0x401BCBA4, 0xE59F21BC, "C5 state base literal")
check_word(0x401BCBA8, 0xE3A01003, "C5 mov r1,#3")
check_word(0x401BCBAC, 0xE5C2123F, "C5 strb r1,[r2,#0x23f] (state=3)")
check_lit(0x401BCBB0, 3, 0x401BCDA0, 0x40008B8C, "C5 log helper literal")
check_lit(0x401BCBBC, 0, 0x401BCDA4, 0x40FC7CEA, "C5 log tag literal")
check_lit(0x401BCBD0, 3, 0x401BCD9C, 0x401E0EA0, "C5 submit helper literal")
check_word(0x401BCBD4, 0xE12FFF33, "C5 blx submit")
# args: r0=1 (0x401BCBC4), r1=r5 (buffer), r2=sl (wLength)

check_word(0x401BC5B8, 0xE58500D8, "C5 store buffer pointer at +0xd8")
check_word(0x401BC5A8, 0xE3A00801, "C5 0x10000 buffer size")

# 0x401E0EA0 submits an async transfer whose descriptor points at the buffer.
check_lit(0x401E0EA4, 3, 0x401E0F7C, 0x401BD1FC, "C5 transfer allocator literal")
check_word(0x401E0EAC, 0xE3A0000C, "C5 transfer alloc size 0xc")
check_word(0x401E0EBC, 0xE5904004, "C5 ldr r4,[r0,#4] (descriptor)")
check_word(0x401E0EC4, 0xE5847000, "C5 descriptor buf[0] = buffer")
check_word(0x401E0EC8, 0xE5847004, "C5 descriptor buf[1] = buffer")
check_word(0x401E0ECC, 0xE5845008, "C5 descriptor len = wLength")
check_word(0x401E0EE0, 0x401E0F58, "C5 table[1]=channel-1")
check_word(0x401E0F58, 0xE3A03006, "C5 channel-1 opcode 6")
check_word(0x401E0F64, 0xE1C630B0, "C5 strh opcode,[r6]")
check_lit(0x401E0F6C, 3, 0x401E0F94, 0x401E0090, "C5 submit helper literal")
check_word(0x401E0F74, 0xE12FFF33, "C5 blx submit")

# ---------------------------------------------------------------------------
# C5b — USBTARGET queue 1 -> type 7/10/12 -> target 4 +0x2c -> 0x402E0EC4
# ---------------------------------------------------------------------------
check_word(0x401BA2C4, 0xE59F5024, "C5b USBTARGET receive literal")
check_lit(0x401BA2C4, 5, 0x401BA2F0, 0x401E0148, "C5b receive helper")
check_word(0x401BA2CC, 0xE28D1004, "C5b out pointer sp+4")
check_word(0x401BA2D0, 0xE3A00001, "C5b queue 1")
check_word(0x401BA2D4, 0xE12FFF35, "C5b blx receive")
check_word(0x401BA2D8, 0xE59D0004, "C5b ldr r0,[sp,#4]")
check_branch(0x401BA2DC, 0x401BA030, "C5b bl dispatcher")

check_word(0x401BA034, 0xE1D030B0, "C5b ldrh r3,[r0] (type)")
check_word(0x401BA03C, 0xE3530013, "C5b cmp type,#0x13")
check_word(0x401BA040, 0x979FF103, "C5b switch table")
# raw table entries (data words, not instructions)
for va, target in ((0x401BA064, 0x401BA0AC), (0x401BA070, 0x401BA0AC), (0x401BA078, 0x401BA0AC)):
    check_word(va, target, f"C5b table entry {va:#x}")

check_lit(0x401BA0AC, 3, 0x401BA14C, 0x40FC7B78, "C5b stub target table")
check_word(0x401BA0B0, 0xE5D31014, "C5b ldrb r1,[r3,#0x14] (current target)")
check_word(0x401BA0B4, 0xE0833101, "C5b add r3,r3,r1,lsl#2")
check_word(0x401BA0B8, 0xE593302C, "C5b ldr r3,[r3,#0x2c]")
check_word(0x401BA130, 0xE3530000, "C5b cmp handler,#0")
check_word(0x401BA138, 0xE9920003, "C5b ldmib r2,{r0,r1}")
check_word(0x401BA13C, 0xE12FFF33, "C5b blx handler")

# target 4 registration: 0x402E0F1C
check_word(0x402E0F40, 0xE3A00004, "C5b registrar index 4")
check_lit(0x402E0F44, 1, 0x402E0F68, 0x402E0EA4, "C5b thread entry")
check_lit(0x402E0F4C, 12, 0x402E0F6C, 0x401BA258, "C5b registrar literal")
check_word(0x402E0F5C, 0x401BCECC, "C5b pool 0x401BCECC")
check_word(0x402E0F60, 0x401BBCAC, "C5b pool 0x401BBCAC")
check_word(0x402E0F64, 0x402E0EC4, "C5b pool 0x402E0EC4")
check_word(0x401BA26C, 0xE580202C, "C5b registrar stores +0x2c")

# 0x402E0EC4 -> 0x401BC540, gated by [setup+4]==2 or mode byte 0x4138DD48==2
check_word(0x402E0EC4, 0xE92D4008, "C5b 0x402E0EC4 entry")
check_word(0x402E0EC8, 0xE5D0C004, "C5b ldrb ip,[r0,#4]")
check_word(0x402E0ED0, 0xE35C0002, "C5b cmp ip,#2")
check_lit(0x402E0EDC, 12, 0x402E0F10, 0x4138DD48, "C5b mode byte literal")
check_word(0x402E0EE4, 0xE35C0002, "C5b cmp mode,#2")
check_lit(0x402E0EF4, 3, 0x402E0F14, 0x4032F874, "C5b HID handler literal")
check_word(0x402E0EF8, 0xE12FFF33, "C5b blx HID handler")
check_lit(0x402E0F00, 3, 0x402E0F18, 0x401BC540, "C5b UVC handler literal")
check_word(0x402E0F04, 0xE12FFF33, "C5b blx UVC handler")
# Branch logic: [setup+4]==2 OR mode(0x4138DD48)==2 -> HID; else UVC.
check_word(0x402E0ED8, 0x0A000003, "C5b beq HID on wIndex low==2")
check_word(0x402E0EE8, 0x1A000004, "C5b bne UVC on mode!=2")

# ---------------------------------------------------------------------------
# C6 — the wrong site 0x401E1EB0 cannot select id 1
# ---------------------------------------------------------------------------
check_lit(0x401E1EB0, 12, 0x401E2078, 0x401C16CC, "C6 0x401E1EB0 dispatcher literal")
check_word(0x401E1EB4, 0xE3A00001, "C6 0x401E1EB0 direction 1")
check_word(0x401E1E68, 0xE2813070, "C6 add r3,r1,#0x70")
check_word(0x401E1E6C, 0xE6EF3073, "C6 uxtb r3,r3")
check_word(0x401E1E70, 0xE353004F, "C6 cmp r3,#0x4f")
check_word(0x401E1E74, 0x8A000011, "C6 bhi 0x401e1ec0")
# (r1 + 0x70) & 0xFF <= 0x4F  <=>  r1 in [0x90,0xDF]; 1 is outside.
lo = (0x00 - 0x70) & 0xFF
hi = (0x4F - 0x70) & 0xFF
check(lo == 0x90 and hi == 0xDF, "C6 guard range arithmetic", f"{lo:#x}..{hi:#x}")
check(not (lo <= 1 <= hi), "C6 id 1 excluded by 0x401E1EB0 guard")

# The 0x401E1EB0 header is the 8-byte personality header copied at 0x401E1338:
check_word(0x401E1338, 0xE59F7CC4, "C6 personality base literal")
check_word(0x401E1360, 0xE5C7600E, "C6 personality +0xe = sb[1]")
check_word(0x401E1364, 0xE1C7A1B0, "C6 personality +0x10 = sb[2:3]")
check_word(0x401E1368, 0xE1C751B2, "C6 personality +0x12 = sb[4:5]")
check_word(0x401E136C, 0xE1C781B4, "C6 personality +0x14 = sb[6:7]")
check_word(0x401E1370, 0xE5974000, "C6 personality data pointer")

# ---------------------------------------------------------------------------
# C7 — USBUVC.BIN resource load and EUC registration
# ---------------------------------------------------------------------------
# "A:\RO_RES\USBUVC.BIN" at 0x40C03D12
buf = S.read(0x40C03D12 - VA_BASE, 24)
check(buf.split(b"\0")[0] == b"A:\\RO_RES\\USBUVC.BIN", "C7 USBUVC.BIN string")
check_lit(0x405E2E1C, 1, 0x405E3AB4, 0x40C03D12, "C7 0x405E2A44 path literal")
check_word(0x405E2E20, 0xE3A00051, "C7 mov r0,#0x51 (resource id)")
check_branch(0x405E2E24, 0x4015CA94, "C7 bl sp5kResourceFileLoad")
check_branch(0x405E2E28, 0x405E67B8, "C7 bl register")
check_lit(0x4052351C, 1, 0x40523BE4, 0x40C03D12, "C7 0x40523528 path literal")
check_word(0x40523520, 0xE3A00051, "C7 0x40523528 mov r0,#0x51")
check_branch(0x40523524, 0x4015CA94, "C7 0x40523528 bl load")
check_branch(0x40523528, 0x405E67B8, "C7 0x40523528 bl register")

# 0x405E67B8 registers event 0x200 then tail-calls 0x4061B0BC
check_word(0x405E67B8, 0xE92D4008, "C7 0x405E67B8 push")
check_lit(0x405E67BC, 1, 0x405E67D8, 0x405E6688, "C7 event handler literal")
check_lit(0x405E67C0, 2, 0x405E67DC, 0x405E6430, "C7 start callback literal")
check_lit(0x405E67C4, 3, 0x405E67E0, 0x405E6370, "C7 stop callback literal")
check_word(0x405E67C8, 0xE3A00C02, "C7 mov r0,#0x200")
check_branch(0x405E67D4, 0x4061B0BC, "C7 tail-call EUC registration")

# 0x4015CA94 is sp5kResourceFileLoad (string in its literal pool)
check(any(m["text"] == "sp5kResourceFileLoad" for m in S.find_strings("sp5kResourceFileLoad")),
      "C7 sp5kResourceFileLoad string present")

# ---------------------------------------------------------------------------
# C8 — scoped negatives
# ---------------------------------------------------------------------------
def literal_words(value: int):
    return [VA_BASE + i for i in range(0, len(CODE) - 3, 4)
            if struct.unpack_from("<I", CODE, i)[0] == value]


disp_sites = literal_words(0x401C16CC)
disp_instr = [x for x in disp_sites if x in (0x401BA8DC, 0x401BCD98, 0x401E2078)]
check(len(disp_sites) == 3, "C8 dispatcher pool words", str([hex(x) for x in disp_sites]))
check(disp_instr == [0x401BA8DC, 0x401BCD98, 0x401E2078],
      "C8 dispatcher pool identities", str([hex(x) for x in disp_instr]))

# Five instructions load those pools.
uses = []
for va in range(VA_BASE, VA_BASE + S.size, 4):
    r = ldr_lit(va)
    if r and r[2] == 0x401C16CC:
        uses.append(va)
check(uses == [0x401BA8CC, 0x401BCB34, 0x401BCD10, 0x401E1780, 0x401E1EB0],
      "C8 five dispatcher uses", str([hex(x) for x in uses]))

check(literal_words(0x40645900) == [], "C8 no literal for 0x40645900")
check(literal_words(0x4061B004) == [0x4061B144], "C8 single literal for 0x4061B004")

# 0x401E1EB0's index is the personality header byte sb[1], not a constant.
check_word(0x401E19C8, 0xE5D5100E, "C6 ldrb r1,[r5,#0xe] (sb[1])")
# (the guard is asserted by exact words and the [0x90,0xDF] arithmetic above)

# 0x401BC540 has no direct BL callers; it is a data-table / literal target.
bc_lits = literal_words(0x401BC540)
check(len(bc_lits) == 2 and bc_lits == [0x401BD048, 0x402E0F18],
      "C8 0x401BC540 literal targets", str([hex(x) for x in bc_lits]))

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print(f"T-148 checks: {PASS} PASS, {FAIL} FAIL")
print(f"slice sha256 {S.sha256}")
print(f"index sha256 {index_sha}")
if FAIL:
    raise SystemExit(1)
raise SystemExit(0)
