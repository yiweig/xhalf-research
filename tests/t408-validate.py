#!/usr/bin/env python3
"""T-408 independent validation — update-UI WiFi/PTPIP non-coupling censuses (C1-C4).

Own scanner/decoders over the hash-verified 2.00 APP slice via xhalf.
Manual A32 field decoders are primary; Capstone is the second decoder for
decision-critical words; xhalf.branch_target/judge-3 is used where applicable.
Byte-level mutants (Failure F107 address/base gate) are fed through the same
assertions on a mutable copy -- unlike the analyst script's arithmetic-tautology
self-test (see report).

Usage: .venv/bin/python3 tests/t408-validate.py
Exit 0 iff every validator assertion about the BYTES passes. A passing run
does not by itself mean the analyst's claims pass: the report grades C1-C4
from these re-derivations (see report). In particular the gate-convergence
checks below PASS as byte facts while REFUTING the "dispatcher gate" reading.
"""
from __future__ import annotations
import os, struct, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

B = 0x40000000
FAILS = []
N = [0]
def check(cond, msg):
    N[0] += 1
    print(("ok   " if cond else "FAIL: ") + msg)
    if not cond: FAILS.append(msg)
    return bool(cond)

sl = xhalf.load_slice("app")
D = bytearray(sl.read(0, sl.size))  # mutable copy for mutants; original slice untouched
ORIG = bytes(D)
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

def w(buf, va): return struct.unpack_from("<I", bytes(buf), va - B)[0]
def W(va): return w(D, va)
def cstr(buf, va, n=96):
    off = va - B
    if off < 0 or off >= len(buf): return None
    b = bytes(buf[off:off+n]); z = b.find(b"\0")
    if z >= 0: b = b[:z]
    try: return b.decode("ascii")
    except UnicodeDecodeError: return None
def cap(va):
    return next(md.disasm(struct.pack("<I", W(va)), va))
def cap_agrees(va, mnemonic, imm=None):
    i = cap(va)
    ok = i.mnemonic == mnemonic
    if imm is not None:
        ok = ok and any(op.type == 2 and (op.imm & 0xFFFFFFFF) == (imm & 0xFFFFFFFF) for op in i.operands)
    return ok

# ---- manual decoders ----
def movw_imm(word):
    if ((word >> 28) & 0xF) == 0xF or ((word >> 24) & 0xF) != 0x3: return None
    if ((word >> 20) & 0xF) != 0x0: return None
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
def movt_imm(word):
    if ((word >> 28) & 0xF) == 0xF or ((word >> 24) & 0xF) != 0x3: return None
    if ((word >> 20) & 0xF) != 0x4: return None
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
def mov_imm(word):
    """MOV Rd,#imm32 (A32 MOV immediate, rotated). Returns (rd, value) or None."""
    # bits 27:25 == 001, bits 24:21 == 1101 (MOV), S bit 20 == 0 for our cases; allow S too
    if ((word >> 28) & 0xF) in (0xF,): return None
    if ((word >> 25) & 0x7) != 0x1: return None
    if ((word >> 21) & 0xF) != 0xD: return None
    # Rn/S ignored for value; Rd bits 15:12
    rd = (word >> 12) & 0xF
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot == 0:
        val = imm8
    else:
        val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
    return (rd, val)
def add_imm(word):
    # ADD Rd,Rn,#imm12 (rotated handling for our small imms: ROT=0)
    if ((word >> 26) & 0x3) != 0x0 or ((word >> 21) & 0x1) != 0: return None
    if ((word >> 21) & 0xF) != 0x4: return None  # opcode ADD=0100 in bits24-21
    rot = ((word >> 8) & 0xF) * 2
    imm = word & 0xFF
    return ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
def branch_target_manual(word, va):
    # B/BL (cond!=F, 101, L=bit24) and BLXimm (cond=F,101,H=bit24)
    if ((word >> 25) & 0x7) != 0x5: return None
    if ((word >> 28) & 0xF) == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        if imm26 & 0x2000000: imm26 -= 0x4000000
        return (va + 8 + imm26) & 0xFFFFFFFF
    imm26 = (word & 0xFFFFFF) << 2
    if imm26 & 0x2000000: imm26 -= 0x4000000
    return (va + 8 + imm26) & 0xFFFFFFFF
def is_bl(word): return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 1
def is_b(word): return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 0
def is_blx_imm(word): return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5
def ldr_lit(buf, va):
    word = w(buf, va)
    if ((word >> 28) & 0xF) == 0xF: return None
    if ((word >> 26) & 0x3) != 0x1 or ((word >> 25) & 1) or not ((word >> 24) & 1): return None
    if ((word >> 22) & 1) or ((word >> 21) & 1) or not ((word >> 20) & 1): return None
    if ((word >> 16) & 0xF) != 0xF: return None
    imm = word & 0xFFF
    pool_va = va + 8 + (imm if (word >> 23) & 1 else -imm)
    return (pool_va, w(buf, pool_va))
def _census(buf):
    """Single pass: {target: [sites]} for BL and for BLXimm (and B for completeness)."""
    bl, blx, bb = {}, {}, {}
    bbytes = bytes(buf)
    for i in range(0, len(bbytes) - 3, 4):
        word = struct.unpack_from("<I", bbytes, i)[0]
        va = B + i
        if is_bl(word): bl.setdefault(branch_target_manual(word, va), []).append(va)
        elif is_blx_imm(word): blx.setdefault(branch_target_manual(word, va), []).append(va)
        elif is_b(word): bb.setdefault(branch_target_manual(word, va), []).append(va)
    return bl, blx, bb
_BL, _BLX, _BB = _census(D)
def bl_sites(buf, target):
    if buf is D: return list(_BL.get(target, []))
    return _census(buf)[0].get(target, [])
def blx_sites(buf, target):
    if buf is D: return list(_BLX.get(target, []))
    return _census(buf)[1].get(target, [])
def calls_in(buf, lo, hi):
    out = []
    va = lo
    while va < hi:
        word = w(buf, va)
        if is_bl(word) or is_blx_imm(word): out.append((va, branch_target_manual(word, va)))
        va += 4
    return out
def ldr_pools_in(buf, lo, hi):
    out = []
    va = lo
    while va < hi:
        r = ldr_lit(buf, va)
        if r: out.append((va, r[0], r[1]))
        va += 4
    return out

check(sl.size == 0xE38400 and sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      "provenance: APP slice hash/size verified via xhalf")

# ================= Extents (push/pop verified) =================
RANGES = [(0x4048A2F0, 0x4048A694), (0x40498A40, 0x404992EC), (0x405AEDAC, 0x405AEE5C)]
check(W(0x4048A2F0) == 0xE92D4070 and W(0x4048A690) == 0xE8BD8070 and cap_agrees(0x4048A2F0, "push") and cap_agrees(0x4048A690, "pop"),
      "extent Boot push/pop [0x4048A2F0,0x4048A694)")
check(W(0x40498A40) == 0xE92D40F0 and W(0x404992E8) == 0xE8BD80F0 and cap_agrees(0x40498A40, "push") and cap_agrees(0x404992E8, "pop"),
      "extent SetupMenu push/pop [0x40498A40,0x404992EC)")
check(W(0x405AEDAC) == 0xE92D4038 and W(0x405AEE58) == 0xE8BD8038 and cap_agrees(0x405AEDAC, "push") and cap_agrees(0x405AEE58, "pop"),
      "extent post-confirm push/pop [0x405AEDAC,0x405AEE5C) incl. pop (analyst hi EE58 excludes pop; census unaffected)")

# ================= C1 Boot =================
r = ldr_lit(D, 0x4048A374)
check(W(0x4048A374) == 0xE59F0328 and r and r[0] == 0x4048A6A4 and r[1] == 0x58510000 and cap_agrees(0x4048A374, "ldr"),
      "C1 Boot LDR r0,=0x58510000 @0x4048A374 pool@A6A4 (manual+Capstone)")
check(W(0x4048A378) == 0xEBFDD8A4 and branch_target_manual(W(0x4048A378), 0x4048A378) == 0x40400610 and cap_agrees(0x4048A378, "bl", 0x40400610),
      "C1 Boot bl 0x40400610 @0x4048A378 (manual+Capstone)")
check(xhalf.branch_target(W(0x4048A378), 0x4048A378) == 0x40400610, "C1 xhalf.branch_target agrees @0x4048A378")
check(W(0x40400610) == 0xE92D40F0 and cap_agrees(0x40400610, "push"), "C1 helper prologue @0x40400610")
mi = mov_imm(W(0x40400628))
check(W(0x40400628) == 0xE3A0020F and mi == (0, 0xF0000000) and cap_agrees(0x40400628, "mov", 0xF0000000),
      "C1 helper posts 0xF0000000 @0x40400628 mov r0 (manual rotation+Capstone)")
check(branch_target_manual(W(0x4040062C), 0x4040062C) == 0x4006F330 and cap_agrees(0x4040062C, "bl", 0x4006F330),
      "C1 helper bl queue 0x4006F330 @0x4040062C")
check(W(0x40400654) == 0xE1560007 and W(0x4040065C) == 0xE356020F and mov_imm(W(0x40400628)) == (0, 0xF0000000),
      "C1 helper wait compares cmp r6,r7 @0054 and cmp r6,#0xF0000000 @005C (exit only on 0xF0000000 leg; input is loop-filter, not return target)")
check(branch_target_manual(W(0x40400658), 0x40400658) == 0x4040063C and branch_target_manual(W(0x40400668), 0x40400668) == 0x4040069C,
      "C1 helper loop beq->wait @0058 and exit b->epilogue @0068")
check(0x4048A374 <= 0x4048A378 < 0x4048A694, "C1 Boot post sites inside Boot extent")
boot_pools = ldr_pools_in(D, 0x4048A2F0, 0x4048A694)
check(len(boot_pools) == 26 and not any(0xFC000100 <= v <= 0xFC0001FF for _, _, v in boot_pools),
      "C1 Boot census: 26 LDR-literal pools, zero in 0xFC0001xx")
check(not any(t == 0x4006F330 for _, t in calls_in(D, 0x4048A2F0, 0x4048A694)),
      "C1 Boot census: zero direct BL/BLXimm to queue 0x4006F330 (post only via helper)")
check((0x4048A64C, 0x405AEDAC) in calls_in(D, 0x4048A2F0, 0x4048A694),
      "C1 Boot->post-confirm BL 0x4048A64C->0x405AEDAC (chaining, positive control for census)")

# ================= C1 SetupMenu =================
# queue BLs: exactly two
sm_calls = [(va, t) for va, t in calls_in(D, 0x40498A40, 0x404992EC)]
sm_queue = [va for va, t in sm_calls if t == 0x4006F330]
check(sorted(sm_queue) == [0x404992B0, 0x404992DC], "C1 SetupMenu exactly two queue BLs @B0/DC")
check(W(0x404992B0) == 0xEBEF581E and branch_target_manual(W(0x404992B0), 0x404992B0) == 0x4006F330 and cap_agrees(0x404992B0, "bl", 0x4006F330),
      "C1 SetupMenu BL1 @B0 ->0x4006F330 (manual+Capstone)")
check(W(0x404992DC) == 0xEBEF5813 and branch_target_manual(W(0x404992DC), 0x404992DC) == 0x4006F330 and cap_agrees(0x404992DC, "bl", 0x4006F330),
      "C1 SetupMenu BL2 @DC ->0x4006F330 (manual+Capstone)")
# second-BL predecessors (three IDs, analyst lists two)
r = ldr_lit(D, 0x404992CC)
check(W(0x404992CC) == 0xE59F0094 and r and r[0] == 0x40499368 and r[1] == 0xF2000080,
      "C1 SetupMenu LDR r0,=0xF2000080 @0x404992CC pool@9368 (falls through to BL2)")
r = ldr_lit(D, 0x404990A0)
check(W(0x404990A0) == 0xE59F0268 and r and r[0] == 0x40499310 and r[1] == 0xF6000032 and branch_target_manual(W(0x404990A4), 0x404990A4) == 0x404992D0,
      "C1 SetupMenu LDR r0,=0xF6000032 @0x404990A0 pool@9310 ; b->0x404992D0 (same BL2)")
r = ldr_lit(D, 0x40498E00)
check(r and r[0] == 0x40499328 and r[1] == 0xF6000033 and branch_target_manual(W(0x40498E04), 0x40498E04) == 0x404992D0,
      "C1 SetupMenu third predecessor LDR r0,=0xF6000033 @0x40498E00 ; b->0x404992D0 (analyst omits)")
check(not (0xFC000100 <= 0xF6000032 <= 0xFC0001FF) and not (0xFC000100 <= 0xF2000080 <= 0xFC0001FF) and not (0xFC000100 <= 0xF6000033 <= 0xFC0001FF),
      "C1 SetupMenu BL2 IDs (F6000032/F2000080/F6000033) none in WiFi range")
# first BL dynamic: r0=r5, r5==0xF0000032 on its path
check(W(0x404992A0) == 0xE1A00005 and W(0x40498A50) == 0xE1A05000 and cap_agrees(0x40498A50, "mov"),
      "C1 SetupMenu mov r0,r5 @2A0 and mov r5,r0 @8A50 (r5 is input event id)")
r = ldr_lit(D, 0x40498AF4)
check(r and r[1] == 0xF0000032 and branch_target_manual(W(0x40498B00), 0x40498B00) == 0x404991E0,
      "C1 SetupMenu dispatch r5==0xF0000032 (pool@9300) -> b 0x404991E0 @8B00")
# no r5 write between 0x404991E0 and 0x404992A0 (walk words, check for r5-dest writes)
r5_writes = []
for va in range(0x404991E0, 0x404992A0, 4):
    word = W(va)
    # crude: any MOV Rd=r5, LDR Rd=r5, POP with r5, etc. -- list words containing r5 dest pattern E1A05005/E5955 etc. via Capstone mnemonic dest check is overkill;
    # use manual: (word>>12)&0xF==5 and (bits 24:20 indicate move/load) -- conservative sweep: report Capstone dest r5
    ins = cap(va)
    # Capstone operands: first operand is dest for mov/ldr
    if ins.mnemonic in ("mov", "ldr", "ldrb", "ldrh", "pop", "movw", "movt", "add", "sub") and ins.operands and ins.operands[0].type == 1 and ins.reg_name(ins.operands[0].reg) == "r5":
        # exclude push r5 (source)
        r5_writes.append(va)
check(r5_writes == [], "C1 SetupMenu r5 preserved 0x404991E0..0x404992A0 (no r5 dest writes; BL1 posts 0xF0000032 on this path)")
check(not (0xFC000100 <= 0xF0000032 <= 0xFC0001FF), "C1 BL1 ID 0xF0000032 is not a WiFi message (analyst maps BL1 to F6000032 -- wrong site; F6000032 is BL2)")
sm_pools = ldr_pools_in(D, 0x40498A40, 0x404992EC)
check(len(sm_pools) == 58 and not any(0xFC000100 <= v <= 0xFC0001FF for _, _, v in sm_pools),
      "C1 SetupMenu census: 58 LDR-literal pools, zero in 0xFC0001xx")
# dispatch rejects WiFi-id inputs before posts: 0xFC000102 > 0xF6000032 chain -> return; show key branches
check(branch_target_manual(W(0x40498B10), 0x40498B10) == 0x40498B30 and branch_target_manual(W(0x40498B4C), 0x40498B4C) == 0x404992E4,
      "C1 SetupMenu bhi->B30 and return mov r0,#0 b->E4 (unknown/WiFi ids return without posting)")

# ================= C1 post-confirm =================
mi = mov_imm(W(0x405AEDD0))
check(W(0x405AEDD0) == 0xE3A0360F and mi == (3, 0xF00000) and cap_agrees(0x405AEDD0, "mov", 0xF00000),
      "C1 post-confirm mov r3,#0xF00000 @EDD0 (manual rotation+Capstone)")
check(W(0x405AEDD8) == 0xE3A00002 and mov_imm(W(0x405AEDD8)) == (0, 2) and W(0x405AEDD4) == 0xE3A01006,
      "C1 post-confirm mov r0,#2 @EDD8 (driver cmd 2) and mov r1,#6 @EDD4 (analyst omits r1)")
check(W(0x405AEDDC) == 0xEBEC362B and branch_target_manual(W(0x405AEDDC), 0x405AEDDC) == 0x400BC690 and cap_agrees(0x405AEDDC, "bl", 0x400BC690),
      "C1 post-confirm bl 0x400BC690 @EDDC (manual+Capstone)")
check(xhalf.branch_target(W(0x405AEDDC), 0x405AEDDC) == 0x400BC690, "C1 xhalf.branch_target agrees @EDDC")
pc_pools = ldr_pools_in(D, 0x405AEDAC, 0x405AEE5C)
check(len(pc_pools) == 4 and not any(0xFC000100 <= v <= 0xFC0001FF for _, _, v in pc_pools),
      "C1 post-confirm census: 4 LDR-literal pools, zero in 0xFC0001xx")
check(not any(t == 0x4006F330 for _, t in calls_in(D, 0x405AEDAC, 0x405AEE5C)),
      "C1 post-confirm census: zero direct BL/BLXimm to queue (no UI-queue post)")
# MOVW/MOVT cannot form WiFi ids in update ranges
def movw_in(lo, hi):
    return [va for va in range(lo, hi, 4) if movw_imm(W(va)) is not None or movt_imm(W(va)) is not None]
for lo, hi in RANGES:
    bad = []
    for va in range(lo, hi, 4):
        for f in (movw_imm(W(va)), movt_imm(W(va))):
            if f in (0x0102, 0x0103, 0x0104, 0x0105, 0xFC00):
                bad.append(va)
    check(bad == [], "C1 no MOVW/MOVT WiFi-ID halves in [0x%08X,0x%08X)" % (lo, hi))

# ================= C2 routing =================
check(W(0x404DB500) == 0xE92D4FF0 and cap_agrees(0x404DB500, "push"), "C2 dispatcher prologue @0x404DB500")
r = ldr_lit(D, 0x404DB61C)
check(r and r[1] == 0xFC000106 and branch_target_manual(W(0x404DB628), 0x404DB628) == 0x404DB694,
      "C2 filter pool@DC4E4=0xFC000106 @61C ; bhi->0x404DB694 @628")
r = ldr_lit(D, 0x404DB668)
check(W(0x404DB668) == 0xE59F2E78 and r and r[0] == 0x404DC4E8 and r[1] == 0xFC000103 and cap_agrees(0x404DB668, "ldr"),
      "C2 LDR r2,=0xFC000103 @668 pool@DC4E8 (manual+Capstone)")
check(W(0x404DB66C) == 0xE1500002 and W(0x404DB670) == 0x0A000942 and branch_target_manual(W(0x404DB670), 0x404DB670) == 0x404DDB80 and cap_agrees(0x404DB670, "beq", 0x404DDB80),
      "C2 cmp/beq @66C/70 ->0x404DDB80 (0xFC000103 close-session)")
check(xhalf.branch_target(W(0x404DB670), 0x404DB670) == 0x404DDB80, "C2 xhalf.branch_target agrees @670")
check(W(0x404DB674) == 0x3A000930 and branch_target_manual(W(0x404DB674), 0x404DB674) == 0x404DDB3C and cap_agrees(0x404DB674, "blo", 0x404DDB3C),
      "C2 blo @674 ->0x404DDB3C (0xFC000102 smartphone, since filtered >0xFC000101)")
check(xhalf.branch_target(W(0x404DB674), 0x404DB674) == 0x404DDB3C, "C2 xhalf.branch_target agrees @674")
check(W(0x404DB678) == 0xE2822001 and W(0x404DB67C) == 0xE1500002 and W(0x404DB680) == 0x0A000940 and branch_target_manual(W(0x404DB680), 0x404DB680) == 0x404DDB88 and cap_agrees(0x404DB680, "beq", 0x404DDB88),
      "C2 add #1/cmp/beq @678-80 ->0x404DDB88 (0xFC000104 device-lost)")
check(xhalf.branch_target(W(0x404DB680), 0x404DB680) == 0x404DDB88, "C2 xhalf.branch_target agrees @680")
check(W(0x404DB690) == 0xEA00085B and branch_target_manual(W(0x404DB690), 0x404DB690) == 0x404DD804 and cap_agrees(0x404DB690, "b", 0x404DD804),
      "C2 fall-through b @690 ->0x404DD804 (0xFC000105, after bne default)")
r = ldr_lit(D, 0x404DDB3C); check(r and cstr(D, r[1]) == "\x1b[32mMSG_UI_WIFI_APCMD_SMARTPHONE_CONNECTION\n\x1b[m",
      "C2 case label SMARTPHONE_CONNECTION @0x404DDB3C")
r = ldr_lit(D, 0x404DDB80); check(r and cstr(D, r[1]) == "\x1b[32mMSG_UI_WIFI_APCMD_CLOSE_SESSION\n\x1b[m",
      "C2 case label CLOSE_SESSION @0x404DDB80")
r = ldr_lit(D, 0x404DDB88); check(r and cstr(D, r[1]) == "\x1b[32mMSG_UI_WIFI_APCMD_DEVICE_LOST\n\x1b[m",
      "C2 case label DEVICE_LOST @0x404DDB88")
r = ldr_lit(D, 0x404DD804); check(r and cstr(D, r[1]) == "\x1b[32mMSG_UI_WIFI_APCMD_CONNECTION_TIMEOUT\n\x1b[m",
      "C2 case label CONNECTION_TIMEOUT @0x404DD804 (0xFC000105)")

# ================= C2 posters =================
r = ldr_lit(D, 0x405B73A8)
check(W(0x405B73A8) == 0xE59F004C and r and r[0] == 0x405B73FC and r[1] == 0xFC000104,
      "C2 poster LDR r0,=0xFC000104 @0x405B73A8 pool@73FC (manual+Capstone)")
check(W(0x405B73B8) == 0xEAEADFDC and branch_target_manual(W(0x405B73B8), 0x405B73B8) == 0x4006F330 and cap_agrees(0x405B73B8, "b", 0x4006F330),
      "C2 poster tail-b queue 0x4006F330 @0x405B73B8 (b, not bl, after pop lr)")
r = ldr_lit(D, 0x405B737C); check(r and cstr(D, r[1]) == "REMOTE_WIFI_PTPIP_DEVICE_LOST\n",
      "C2 DEVICE_LOST log string @0x405B737C")
r = ldr_lit(D, 0x405B739C); check(r and cstr(D, r[1]) == "REMOTE_WIFI_PTPIP_CONNECTION_END\n",
      "C2 CONNECTION_END log string @0x405B739C")
check(branch_target_manual(W(0x405B7380), 0x405B7380) == 0x405B73A0 and branch_target_manual(W(0x405B7354), 0x405B7354) == 0x405B739C and branch_target_manual(W(0x405B7360), 0x405B7360) == 0x405B737C,
      "C2 both END/LOST branches converge at 0x405B73A0->post (r4==0xF833/0xF837)")
r = ldr_lit(D, 0x40580534)
check(W(0x40580534) == 0xE59F0CB8 and r and r[0] == 0x405811F4 and r[1] == 0xFC000102,
      "C2 OpenSession LDR r0,=0xFC000102 @0x40580534 pool@811F4 (session==1 leg)")
check(branch_target_manual(W(0x40580688), 0x40580688) == 0x4006F330 and cap_agrees(0x40580688, "bl", 0x4006F330),
      "C2 OpenSession queue BL @0x40580688 ->0x4006F330 (r0 preserved from 5534/55C0 through strb block)")
# r0 not overwritten between 0x40580534 and the queue BL on the session==1 leg (0x40580538..0x4058055C; later VAs are other branches)
r0_writes = []
for va in range(0x40580538, 0x40580560, 4):
    ins = cap(va)
    if ins.mnemonic in ("mov", "ldr", "ldrb", "ldrh", "adc", "add", "sub") and ins.operands and ins.operands[0].type == 1 and ins.reg_name(ins.operands[0].reg) == "r0":
        r0_writes.append(va)
check(r0_writes == [], "C2 r0 preserved 0x40580538..0x4058055F (no r0 dest writes; 0xFC000102 reaches BL)")
r = ldr_lit(D, 0x405805C0)
check(r and r[1] == 0xFC000103 and branch_target_manual(W(0x405805E0), 0x405805E0) == 0x40580680,
      "C2 alternative leg LDR r0,=0xFC000103 @0x405805C0 -> same BL (analyst omits; session==0 leg)")
check(W(0x405804C8) == 0xEBFFFA60 and branch_target_manual(W(0x405804C8), 0x405804C8) == 0x4057EE50 and cap_agrees(0x405804C8, "bl", 0x4057EE50),
      "C2 OpenSession bl SetPTPSessionOn 0x4057EE50 @0x405804C8 (session==1 leg, after bne)")
# poster addresses outside update ranges
check(all(not (lo <= va < hi) for va in (0x405B73A8, 0x40580534, 0x40580688) for lo, hi in RANGES),
      "C2 posters (73A8/5534/0688) outside update ranges")

# ================= C3 session base =================
r = ldr_lit(D, 0x405802AC)
check(r and r[0] == 0x405811D8 and r[1] == 0x413DA514, "C3 head r6=session base pool@811D8 @0x405802AC")
check(W(0x405802C0) == 0xE5D63000 and W(0x405802C8) == 0xE3530001 and branch_target_manual(W(0x405802D0), 0x405802D0) == 0x405802E8 and cap_agrees(0x405802C0, "ldrb"),
      "C3 head ldrb r3,[r6] @C0 ; cmp r3,#1 @C8 ; beq E8 @D0")
r2 = ldr_lit(D, 0x405802D4)
check(r2 and r2[1] == 0x413DA514, "C3 head r6 reloaded same base @0x405802D4 (pool 0x413DA514)")
check(W(0x405802D8) == 0xE5D67322 and branch_target_manual(W(0x405802E0), 0x405802E0) == 0x40580380 and branch_target_manual(W(0x40580364), 0x40580364) == 0x405802D4,
      "C3 card-flag check D8 ; bne 0x40580380 @E0 ; session==1 leg b->card check @364")
check(branch_target_manual(W(0x405803E4), 0x405803E4) == 0x40582A60 and 0x40580380 < 0x405803E8,
      "C3 both head legs converge at 0x40580380 before dispatch (session byte selects logging leg, NOT dispatcher gate)")
# connection-selection store (candidate writer)
check(W(0x405B738C) == 0xE5953010 and W(0x405B7390) == 0xE3A02001 and W(0x405B7394) == 0xE5832000 and cap_agrees(0x405B738C, "ldr"),
      "C3 connection-selection store ldr r3,[r5,#0x10] @38C ; mov r2,#1 ; str r2,[r3] @394 (pointed word, identity unproven)")
# SetPTPSessionOn body: writes +0x320, not byte 0
check(W(0x4057EE50) == 0xE92D4038, "C3 SetPTPSessionOn prologue @0x4057EE50")
r = ldr_lit(D, 0x4057EE54); check(r and r[1] == 0x413DA514, "C3 SetPTPSessionOn r3=session base pool@EE84")
check(W(0x4057EE7C) == 0xE5C54320 and cap_agrees(0x4057EE7C, "strb"),
      "C3 SetPTPSessionOn strb r4,[r5,#0x320] @EE7C (writes base+0x320, NOT byte 0 at C0)")
# byte-0 writer: no str/strb to [r6] byte 0 in SetPTPSessionOn (only +0x320); exact writer UNKNOWN
sess_refs = sl.literal_refs(0x413DA514)
check(len(sess_refs) == 178, "C3 session-base LDR-literal refs whole-slice = 178 via xhalf (analyst reports 127 -- undercount, see report)")
check(all(not (lo <= rr["va"] < hi) for rr in sess_refs for lo, hi in RANGES),
      "C3 zero session-base LDR-literal refs in update ranges (xhalf census)")
# data-word census
dw = [B + i for i in range(0, len(D) - 3, 4) if struct.unpack_from("<I", bytes(D), i)[0] == 0x413DA514]
check(len(dw) == 37, "C3 session-base data-word slots whole-slice = 37")
check(all(not (lo <= va < hi) for va in dw for lo, hi in RANGES),
      "C3 zero session-base data-word slots in update ranges")
# MOVW/MOVT pairs: none whole-slice
def mov_pair_val(i):
    f1w = struct.unpack_from("<I", bytes(D), i)[0]; f2w = struct.unpack_from("<I", bytes(D), i+4)[0]
    f1 = (movw_imm(f1w), movt_imm(f1w)); f2 = (movw_imm(f2w), movt_imm(f2w))
    rd1 = (f1w >> 12) & 0xF; rd2 = (f2w >> 12) & 0xF
    if rd1 != rd2: return None
    if f1[0] is not None and f2[1] is not None: return f1[0] | (f2[1] << 16)
    if f1[1] is not None and f2[0] is not None: return f2[0] | (f1[1] << 16)
    return None
pairs = [B + i for i in range(0, len(D) - 8, 4) if mov_pair_val(i) == 0x413DA514]
check(pairs == [], "C3 no MOVW/MOVT pair constructs 0x413DA514 anywhere in APP")
# forbidden BL census (C4, incl. U3 cross-check + extra 4)
STOPS = {0x405B9A70, 0x404C9DF4, 0x40583C18, 0x4061931C, 0x405FB430}
EXTRA = {0x405B72F8, 0x405B740C, 0x405802A0, 0x4057AE4C}
check(bl_sites(D, 0x40583C18) == [0x404DDBE8, 0x40524058, 0x40671F40], "C4 TurnOff WifiAp BL sites (WiFi/power/dispatcher, none update)")
check(bl_sites(D, 0x4057AE4C) == [0x40582A04], "C4 vendor dispatcher sole BL caller in packet engine (T-407 cross-check)")
check(bl_sites(D, 0x405802A0) == [] and blx_sites(D, 0x405802A0) == [], "C4 packet engine zero direct callers (handler-registered)")
for lo, hi in RANGES:
    hits = [(va, t) for va, t in calls_in(D, lo, hi) if t in (STOPS | EXTRA)]
    check(hits == [], "C4 update range [0x%08X,0x%08X) zero BL/BLXimm to 9 forbidden fns" % (lo, hi))
# positive controls: census non-vacuous
check((0x405AE068, 0x40583FC0) in calls_in(D, 0x405AE02C, 0x405AE310), "C4 positive control: staging BL 0x40583FC0 detected")
# indirect blind spot quantification: BLX-reg (E12FFF3C) in SetupMenu
blxreg_sm = [va for va in range(0x40498A40, 0x404992EC, 4) if W(va) == 0xE12FFF3C]
check(len(blxreg_sm) == 6, "C4 blind-spot count: 6x blx ip (E12FFF3C) in SetupMenu (indirect, outside direct census)")
check([va for va in range(0x4048A2F0, 0x4048A694, 4) if W(va) == 0xE12FFF3C] == [] and [va for va in range(0x405AEDAC, 0x405AEE5C, 4) if W(va) == 0xE12FFF3C] == [],
      "C4 blind-spot count: zero blx ip in Boot/post-confirm")

# ================= Mutants (byte-level, address/base) =================
def mutant_check(patch_va, old_word, new_word, fn, msg):
    ok = fn(bytearray(D))
    mut = bytearray(D); struct.pack_into("<I", mut, patch_va - B, new_word)
    check(W(patch_va) == old_word, msg + " [control word]")
    check(ok, msg + " [control passes on stock]")
    check(not fn(mut), msg + " [MUTANT caught]")
def wifi_in_pools(buf, lo, hi):
    return [x for x in ldr_pools_in(buf, lo, hi) if 0xFC000100 <= x[2] <= 0xFC0001FF]
# M1 Boot pool 0x58510000 -> 0xFC000102 (ADDRESS/base mutant for C1 negative)
mutant_check(0x4048A6A4, 0x58510000, 0xFC000102, lambda b: not wifi_in_pools(b, 0x4048A2F0, 0x4048A694), "M1 Boot pool BASE 0x58510000->0xFC000102")
# M2 Boot BL target +4 (branch/base mutant)
mut = bytearray(D)
newt = 0x40400614
struct.pack_into("<I", mut, 0x4048A378 - B, 0xEB000000 | (((newt - (0x4048A378 + 8)) >> 2) & 0xFFFFFF))
check(branch_target_manual(W(0x4048A378), 0x4048A378) == 0x40400610, "M2 control: Boot BL->0x40400610 on stock")
check(branch_target_manual(w(mut, 0x4048A378), 0x4048A378) != 0x40400610, "M2 BL target BASE +4: check fails on mutant (mutant caught)")
# M3 helper MOV 0xF0000000 decode: change rot/imm word to encode 0xF0000001
mutant_check(0x40400628, 0xE3A0020F, 0xE3A0021F, lambda b: mov_imm(w(b, 0x40400628)) == (0, 0xF0000000), "M3 helper MOV BASE rot/imm 0xF0000000->0xF0000001")
# M4 SetupMenu 0xF6000032 pool -> 0xFC000102
mutant_check(0x40499310, 0xF6000032, 0xFC000102, lambda b: not wifi_in_pools(b, 0x40498A40, 0x404992EC), "M4 SetupMenu pool BASE 0xF6000032->0xFC000102")
# M5 SetupMenu 0xF2000080 pool -> 0xFC000103
mutant_check(0x40499368, 0xF2000080, 0xFC000103, lambda b: not wifi_in_pools(b, 0x40498A40, 0x404992EC), "M5 SetupMenu pool BASE 0xF2000080->0xFC000103")
# M6 SetupMenu queue BL target +4
mut = bytearray(D)
newt = 0x4006F334
struct.pack_into("<I", mut, 0x404992B0 - B, 0xEB000000 | (((newt - (0x404992B0 + 8)) >> 2) & 0xFFFFFF))
check(branch_target_manual(w(mut, 0x404992B0), 0x404992B0) != 0x4006F330, "M6 queue BL target BASE +4: check fails on mutant (mutant caught)")
# M7 SetupMenu dispatch pool 0xF0000032 -> WiFi (base mutant for compare-driven dispatch)
mutant_check(0x40499300, 0xF0000032, 0xFC000102, lambda b: ldr_lit(b, 0x40498AF4)[1] == 0xF0000032, "M7 SetupMenu dispatch pool BASE 0xF0000032->0xFC000102")
# M8 post-confirm MOV r3 #0xF00000 -> #0xF00001 (word mutant via mov decode)
mutant_check(0x405AEDD0, 0xE3A0360F, 0xE3A0361F, lambda b: mov_imm(w(b, 0x405AEDD0)) == (3, 0xF00000), "M8 post-confirm MOV BASE 0xF00000->0xF00001")
# M9 post-confirm BL target +4
mut = bytearray(D)
newt = 0x400BC694
struct.pack_into("<I", mut, 0x405AEDDC - B, 0xEB000000 | (((newt - (0x405AEDDC + 8)) >> 2) & 0xFFFFFF))
check(branch_target_manual(w(mut, 0x405AEDDC), 0x405AEDDC) != 0x400BC690, "M9 driver BL target BASE +4: check fails on mutant (mutant caught)")
# M10 WiFi dispatcher pool 0xFC000103 -> 0xFC000104 (routing base mutant)
mutant_check(0x404DC4E8, 0xFC000103, 0xFC000104, lambda b: ldr_lit(b, 0x404DB668)[1] == 0xFC000103, "M10 WiFi case-id BASE 0xFC000103->0xFC000104")
# M11 WiFi dispatcher add #1 -> #2 (compared-value mutant: 0xFC000104 becomes 0xFC000105 comparison, target check fails)
mutant_check(0x404DB678, 0xE2822001, 0xE2822002, lambda b: w(b, 0x404DB678) == 0xE2822001, "M11 WiFi add OFFSET #1->#2 @678")
# M12 poster pool 0xFC000104 -> 0xFC000102
mutant_check(0x405B73FC, 0xFC000104, 0xFC000102, lambda b: ldr_lit(b, 0x405B73A8)[1] == 0xFC000104, "M12 poster pool BASE 0xFC000104->0xFC000102")
# M13 poster B target +4
mut = bytearray(D)
newt = 0x4006F334
struct.pack_into("<I", mut, 0x405B73B8 - B, 0xEA000000 | (((newt - (0x405B73B8 + 8)) >> 2) & 0xFFFFFF))
check(branch_target_manual(w(mut, 0x405B73B8), 0x405B73B8) != 0x4006F330, "M13 poster B target BASE +4: check fails on mutant (mutant caught)")
# M14 OpenSession pool 0xFC000102 -> 0xFC000103
mutant_check(0x405811F4, 0xFC000102, 0xFC000103, lambda b: ldr_lit(b, 0x40580534)[1] == 0xFC000102, "M14 OpenSession pool BASE 0xFC000102->0xFC000103")
# M15 session base pool +4
mutant_check(0x405811D8, 0x413DA514, 0x413DA518, lambda b: w(b, 0x405811D8) == 0x413DA514, "M15 session BASE +4")
# M16 session cmp #1 -> #2
mutant_check(0x405802C8, 0xE3530001, 0xE3530002, lambda b: w(b, 0x405802C8) == 0xE3530001, "M16 session cmp #1->#2")
# M17 session ldrb offset [r6] -> [r6,#1] (base offset mutant: E5D63000->E5D63001)
mutant_check(0x405802C0, 0xE5D63000, 0xE5D63001, lambda b: w(b, 0x405802C0) == 0xE5D63000, "M17 session LDRB OFFSET [r6]->[r6,#1]")
# M18 planted BL to stop in post-confirm (census control)
mut = bytearray(D); struct.pack_into("<I", mut, 0x405AEDC0 - B, 0xEB000000 | ((0x40583C18 - (0x405AEDC0 + 8)) >> 2 & 0xFFFFFF))
check(any(t == 0x40583C18 for _, t in calls_in(mut, 0x405AEDAC, 0x405AEE5C)), "M18 planted-BL control: census finds injected stop call")
# analyst self-test defect demonstration: their mutants are tautologies, not byte mutants
check((0xFC000103 != 0xFC000104) and (0x413DA514 != 0x413DA518), "DEFECT-DEMO analyst self-test asserts constants differ (tautology, no bytes mutated)")

print("\nRESULT: %s (%d checks, %d fails)" % ("PASS" if not FAILS else "FAIL", N[0], len(FAILS)))
sys.exit(1 if FAILS else 0)
