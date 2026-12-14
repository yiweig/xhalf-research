#!/usr/bin/env python3
"""T-407 independent validation — PTP/IP H:\\ write lane (U1-U4).

Own scanner/decoders over the hash-verified 2.00 APP slice via xhalf.
Manual A32 field decoders are primary; Capstone is the second decoder for
decision-critical words. Byte-level mutants (Failure F107 address/base gate)
are fed through the same assertions on a mutable copy -- unlike the analyst
script's arithmetic-tautology self-test (see report).

Usage: .venv/bin/python3 tests/t407-validate.py
Exit 0 iff every validator assertion about the BYTES passes. A passing run
does not mean the analyst's claims pass: U1/U2/U4 contain refutations that
this script demonstrates (see report grades).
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
        ok = ok and any(op.type == 2 and op.imm == imm for op in i.operands)
    return ok

# ---- manual decoders ----
def movw_imm(word):
    if ((word >> 28) & 0xF) == 0xF or ((word >> 24) & 0xF) != 0x3: return None
    if ((word >> 20) & 0xF) != 0x0: return None
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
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
    """Single pass: {target: [sites]} for BL and for BLXimm."""
    bl, blx = {}, {}
    bb = bytes(buf)
    for i in range(0, len(bb) - 3, 4):
        word = struct.unpack_from("<I", bb, i)[0]
        va = B + i
        if is_bl(word): bl.setdefault(branch_target_manual(word, va), []).append(va)
        elif is_blx_imm(word): blx.setdefault(branch_target_manual(word, va), []).append(va)
    return bl, blx
_BL, _BLX = _census(D)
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
_DW = {}
def data_words(buf, target):
    if buf is D:
        if not _DW:
            bb = bytes(D)
            for i in range(0, len(bb) - 3, 4):
                _DW.setdefault(struct.unpack_from("<I", bb, i)[0], []).append(B + i)
        return list(_DW.get(target, []))
    return [B + i for i in range(0, len(buf) - 3, 4) if struct.unpack_from("<I", bytes(buf), i)[0] == target]

check(sl.size == 0xE38400 and sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      "provenance: APP slice hash/size verified via xhalf")

# ================= U1 dispatcher =================
check(W(0x4057AE4C) == 0xE92D4FF0 and cap_agrees(0x4057AE4C, "push"), "U1 dispatcher prologue 0x4057AE4C")
check(W(0x4057AE88) == 0xE309302B and movw_imm(W(0x4057AE88)) == 0x902B and cap_agrees(0x4057AE88, "movw", 0x902B),
      "U1 movw r3,#0x902B @AE88 (manual+Capstone)")
check(W(0x4057AE94) == 0xE2833015 and add_imm(W(0x4057AE94)) == 0x15 and 0x902B + 0x15 == 0x9040 and cap_agrees(0x4057AE94, "add"),
      "U1 add r3,r3,#0x15 -> 0x9040 @AE94")
check(W(0x4057AE98) == 0xE1500003 and W(0x4057AE9C) == 0x1A000FE4 and branch_target_manual(W(0x4057AE9C), 0x4057AE9C) == 0x4057EE34,
      "U1 cmp r0,r3 @AE98 ; bne default @AE9C")
check(W(0x4057AEA0) == 0xEA000ECE and branch_target_manual(W(0x4057AEA0), 0x4057AEA0) == 0x4057E9E0 and cap_agrees(0x4057AEA0, "b", 0x4057E9E0),
      "U1 b 0x4057E9E0 @AEA0 (manual+Capstone+xhalf agree)")
check(xhalf.branch_target(W(0x4057AEA0), 0x4057AEA0) == 0x4057E9E0, "U1 xhalf.branch_target agrees @AEA0")
check(W(0x4057AE8C) == 0xE1500003 and branch_target_manual(W(0x4057AE90), 0x4057AE90) == 0x4057AF0C,
      "U1 0x902B itself beqs to AF0C (distinct from 0x9040 case)")
# name source / cap
check(W(0x4057EB14) == 0xE5993010 and W(0x4057EB18) == 0xE3530000, "U1 param gate EB14/18")
check(W(0x4057EB1C) == 0x05D91058 and cap_agrees(0x4057EB1C, "ldrbeq"), "U1 ldrbeq r1,[sb,#0x58] name length EB1C")
check(W(0x4057EB20) == 0x02892059 and cap_agrees(0x4057EB20, "addeq"), "U1 addeq r2,sb,#0x59 name bytes EB20")
check(W(0x4057EB48) == 0xE552C002 and cap_agrees(0x4057EB48, "ldrb"), "U1 UTF-16 low-byte load EB48")
check(W(0x4057EB64) == 0xE3530028 and cap_agrees(0x4057EB64, "cmp", 0x28), "U1 cmp r3,#0x28 cap EB64")
check(W(0x4057EB68) == 0xE2822002 and cap_agrees(0x4057EB68, "add"), "U1 add r2,r2,#2 EB68")
check(len("FW_TEMP.DAT") == 11 and 11 <= 0x28 and 3 + 11 < 0x28 and cstr(D, 0x40BAC252) == "H:\\FW_TEMP.DAT",
      "U1 FW_TEMP.DAT name fits conversion cap and snprintf dest (11 chars, 14 formatted; analyst wrote 12 - off by one, immaterial)")
# no extension filter: literal census in case range + no '.' cmp imm
case_lits = []
va = 0x4057E9E0
while va < 0x4057EE40:
    r = ldr_lit(D, va)
    if r: case_lits.append((va, r[1], cstr(D, r[1])))
    va += 4
case_strs = [s for _, _, s in case_lits if s]
check(not any(s == "H:\\FW_TEMP.DAT" for s in case_strs), "U1 no FW_TEMP literal in 9040 case (no name blacklist by literal)")
check(not any(".DAT" in (s or "") for s in case_strs), "U1 no .DAT extension literal in case")
dot_cmp = [va for va in range(0x4057E9E0, 0x4057EE40, 4) if (W(va) & 0x0FF00000) == 0x03500000 and (W(va) & 0xFFF) == 0x2E]
# cmp imm encoding E35300xx: mask check above is approximate; do exact word scan for cmp r?,#0x2E
dot_cmp = [va for va in range(0x4057E9E0, 0x4057EE40, 4) if W(va) == 0xE353002E or (W(va) & 0x0FFFF000) == 0xE3530000 and (W(va) & 0xFFF) == 0x2E]
check(dot_cmp == [], "U1 no cmp #0x2E ('.') in case (no extension check by immediate)")
# StorageID log-only
check(cstr(D, 0x40BDA205) == "StorageID;             0x%08x \n", "U1 StorageID log format string")
r = ldr_lit(D, 0x4057EA6C); check(r and r[1] == 0x40BDA205, "U1 EA6C loads StorageID log fmt")
sb_loads = [va for va in range(0x4057E9E0, 0x4057EE40, 4) if (W(va) & 0x0FF00000) == 0x05900000 and ((W(va) >> 16) & 0xF) == 0x9]
# destination snprintf
check(W(0x4057EC58) == 0xE28D3F52 and W(0x4057EC5C) == 0xE28D0E1D and W(0x4057EC60) == 0xE3A01028, "U1 snprintf args EC58-60 (r3=name, r0=dest, r1=0x28)")
r = ldr_lit(D, 0x4057EC64); check(r and r[0] == 0x4057DCBC and r[1] == 0x40BDA6DF and cstr(D, r[1]) == "H:\\%s",
      "U1 EC64 pool@DCBC = 0x40BDA6DF 'H:\\%s' (manual pool resolution)")
check(branch_target_manual(W(0x4057EC68), 0x4057EC68) == 0x40007240 and cap_agrees(0x4057EC68, "bl", 0x40007240), "U1 snprintf call EC68")
check(bytes(D[0x40BDA6DF - B:0x40BDA6DF - B + 6]) == b"H:\\%s\0", "U1 format bytes exactly H:\\%s NUL")
# probe
r = ldr_lit(D, 0x4057ECB0); check(r and r[1] == 0x40BDA6E5 and cstr(D, r[1]) == "H:\\FW_DUMMY.TMP", "U1 probe pool ECB0 = FW_DUMMY")
check(W(0x4057ECB4) == 0xE3A01004 and branch_target_manual(W(0x4057ECB8), 0x4057ECB8) == 0x4013F4AC, "U1 probe open ECB8 -> 4013F4AC mode 4")
check(branch_target_manual(W(0x4057ED54), 0x4057ED54) == 0x4013F604, "U1 probe close ED54 -> 4013F604")
r = ldr_lit(D, 0x4057ED7C); check(r and r[1] == 0x40BDA6E5, "U1 delete ED7C loads FW_DUMMY")
check(branch_target_manual(W(0x4057ED80), 0x4057ED80) == 0x40140948 and W(0x40140948) == 0xEAFB40A5 and branch_target_manual(W(0x40140948), 0x40140948) == 0x40010BE4,
      "U1 delete ED80 -> thunk 40140948 -> b 40010BE4")
case_bls = [t for _, t in calls_in(D, 0x4057E9E0, 0x4057EE40)]
check(0x4013F598 not in case_bls, "U1 no fwrite (4013F598) BL in 9040 case (probe is open/close/delete, no data write)")
# ---- REFUTATION: 405E6A18 call does NOT open destination ----
r = ldr_lit(D, 0x4057ECD0); check(r and r[0] == 0x4057EE44 and r[1] == 0x40BDA6E5 and cstr(D, r[1]) == "H:\\FW_DUMMY.TMP",
      "U1-REFUTE: ECD0 r1 pool = FW_DUMMY (same pool VA EE44 as delete), NOT destination")
check(W(0x4057ECD4) == 0xE3000202 and movw_imm(W(0x4057ECD4)) == 0x202 and branch_target_manual(W(0x4057ECD8), 0x4057ECD8) == 0x405E6A18,
      "U1 ECD4 movw r0,#0x202 ; ECD8 bl 405E6A18 (words true, interpretation false)")
check(W(0x4057ECCC) == 0xE28D2078, "U1 ECCC r2 = sp+0x78 out-pointer for 405E6A18")
# 405E6A18 dispatcher decode
check(W(0x405E6A2C) == 0xE2433C02 and W(0x405E6A30) == 0xE2433002 and W(0x405E6A34) == 0xE3530003,
      "U1 405E6A18: r3 = op-0x202 (sub/subs at 6A2C/30, cmp #3)")
jt = [struct.unpack_from("<I", bytes(D), va - B)[0] for va in (0x405E6A40, 0x405E6A44, 0x405E6A48, 0x405E6A4C)]
check(jt == [0x405E6A50, 0x405E6A60, 0x405E6A74, 0x405E6A94], "U1 405E6A18 jump table [202..205]")
check(W(0x405E6A50) == 0xE59D3004 and W(0x405E6A54) == 0xE8930011 and branch_target_manual(W(0x405E6A58), 0x405E6A58) == 0x4032FFB4,
      "U1 op202 -> 6A50 ldm {r0,r4} from saved args ; bl 4032FFB4 (PIMA lookup on r1 path)")
# destination store AFTER the call
check(0x4057ECD8 < 0x4057ECE4 < 0x4057ED04, "U1-REFUTE order: ECD8 call precedes ECE4/ED04 destination store")
r = ldr_lit(D, 0x4057ECBC); check(r and r[1] == 0x413DA514, "U1 ECBC r5 = session base 0x413DA514")
check(W(0x4057ECE4) == 0xE2850020 and branch_target_manual(W(0x4057ECEC), 0x4057ECEC) == 0x4000CDF0, "U1 ECE4 r0=r5+0x20 ; ECEC bl memset (state+0x20)")
check(W(0x4057ECE8) == 0xE5856050, "U1 ECE8 str r6,[r5,#0x50] size store")
check(W(0x4057ECF0) == 0xE28D0E1D and branch_target_manual(W(0x4057ECF4), 0x4057ECF4) == 0x40008CAC, "U1 ECF0 r0=sp+1D0 dest ; ECF4 strlen")
check(W(0x4057ED00) == 0xE2850020 and branch_target_manual(W(0x4057ED04), 0x4057ED04) == 0x40008B8C, "U1 ED00/04 memcpy(state+0x20, sp+1D0, len)")
check(0x413DA514 + 0x20 == 0x413DA534 and 0x413DA534 + 3 == 0x413DA537, "U1 state+0x20 arithmetic (T-142 corroboration)")
# comparison site: a genuine path query passes formatted buffer in r1
check(W(0x405807E4) == 0xE28D1F55 and W(0x405807E8) == 0xE28D203C, "U1 control: 807E4 r1=sp+154 formatted path for 405E6A18 (contrast ECD0)")
# snprintf overflow convergence
check(branch_target_manual(W(0x4057EC74), 0x4057EC74) == 0x4057EC90 and branch_target_manual(W(0x4057EC90), 0x4057EC90) == 0x4057ECB0,
      "U1 snprintf length check EC74/EC90 converge to probe ECB0 (truncation still proceeds)")

# ================= U2 reachability =================
check(bl_sites(D, 0x4057AE4C) == [0x40582A04], "U2 whole-slice BL census to dispatcher = [0x40582A04] only")
check(blx_sites(D, 0x4057AE4C) == [], "U2 whole-slice BLX(imm) census to dispatcher = [] (analyst BL-only scan missed this class)")
check(data_words(D, 0x4057AE4C) == [], "U2 no aligned data word equals dispatcher VA (no static function-pointer table entry in APP)")
check(sl.literal_refs(0x4057AE4C) == [], "U2 no LDR-literal ref to dispatcher VA (xhalf census)")
check(bl_sites(D, 0x405802A0) == [] and blx_sites(D, 0x405802A0) == [], "U2 packet engine has ZERO direct BL/BLXimm callers (handler-registered, indirect)")
check(data_words(D, 0x405802A0) == [0x405B93DC], "U2 packet engine sole data-word ref = pool 405B93DC (registration)")
check(W(0x405802A0) == 0xE92D4FF0 and cstr(D, 0x40BD9042) == "Hce_PTP_RecvPacket_Process", "U2 caller function prologue + log tag")
check(0x405802A0 <= 0x40582A04 < 0x40582BDC, "U2 BL site in packet engine second index range [40581388,40582BDC)")
check(branch_target_manual(W(0x40582A04), 0x40582A04) == 0x4057AE4C and cap_agrees(0x40582A04, "bl", 0x4057AE4C), "U2 82A04 bl dispatcher (manual+Capstone)")
# head gate bytes exist but do NOT gate dispatcher
r = ldr_lit(D, 0x405802AC); check(r and r[1] == 0x413DA514, "U2 head r6 = session base via pool 811D8")
check(W(0x405802C0) == 0xE5D63000 and W(0x405802C8) == 0xE3530001 and branch_target_manual(W(0x405802D0), 0x405802D0) == 0x405802E8,
      "U2 head ldrb/cmp#1/beq E8 @802C0-C8-D0")
check(W(0x405802D8) == 0xE5D67322 and W(0x405802DC) == 0xE3570001 and branch_target_manual(W(0x405802E0), 0x405802E0) == 0x40580380,
      "U2 card-flag check D8/DC ; bne 80380 @802E0")
check(branch_target_manual(W(0x40580364), 0x40580364) == 0x405802D4, "U2 state==1 leg loops back to card check @80364")
check(0x40580380 < 0x405803E8 and branch_target_manual(W(0x405803E4), 0x405803E4) == 0x40582A60,
      "U2 both head legs converge at 80380 -> opcode dispatch 803E8 (session byte is NOT a dispatcher gate)")
# PIMA direct-BL negative (scoped)
check(all(not (0x402E0000 <= s < 0x40300000) for s in bl_sites(D, 0x4057AE4C)), "U2 no PIMA-range BL caller (scoped direct-BL statement only)")
# registration bytes (transport provisional context)
check(W(0x405B933C) == 0xE5842008 and W(0x405B9334) == 0xE3A03004, "U2 registration mov r3,#4 @9334 ; str r2,[r4,#8] @933C")
r = ldr_lit(D, 0x405B9330); check(r and r[1] == 0x405802A0 and r[0] == 0x405B93DC, "U2 registration pool 405B93DC = packet engine VA")

# ================= U3 not-stopped =================
STOPS = {0x405B9A70, 0x404C9DF4, 0x40583C18, 0x4061931C, 0x405FB430}
for va, tag in [(0x405B9A70, "HcePTP_PTPIPDeInitial"), (0x40583C18, "TurnOff WifiAp [%d]\n"), (0x4061931C, "HceWiFi_PTPIP_DeInit")]:
    check(any(cstr(D, p) == tag for v in range(va, va + 0x80, 4) for p in [(ldr_lit(D, v)[1] if ldr_lit(D, v) else 0)]),
          "U3 stop identity %s @%08X" % (tag.split()[0], va))
check(W(0x404C9DF4) == 0xE92D4010 and W(0x40583C18) == 0xE92D4010 and W(0x4061931C) == 0xE92D4010 and W(0x405FB430) == 0xE92D4070,
      "U3 stop prologues")
check(bl_sites(D, 0x40583C18) == [0x404DDBE8, 0x40524058, 0x40671F40], "U3 TurnOff WifiAp BL sites (WiFi msg/power/dispatcher, none update)")
ranges = [(0x4048A2F0, 0x4048A694), (0x40498A40, 0x404992EC), (0x405AEDAC, 0x405AEE58)]
check(bytes(D[0x4048A2F0 - B:0x4048A2F0 - B + 4]) and W(0x4048A2F0) == 0xE92D4070 and W(0x4048A690) == 0xE8BD8070, "U3 Boot extent push/pop")
check(W(0x40498A40) == 0xE92D40F0 and W(0x404992E8) == 0xE8BD80F0, "U3 SetupMenu extent push/pop")
check(W(0x405AEDAC) == 0xE92D4038 and W(0x405AEE58) == 0xE8BD8038, "U3 post-confirm extent push/pop (analyst hi EE58 excludes pop; census unaffected)")
hits = [(va, t) for lo, hi in ranges for va, t in calls_in(D, lo, hi) if t in STOPS]
check(hits == [], "U3 update ranges: zero BL/BLXimm to any stop function (own manual scan)")
hits_exp = [(va, t) for lo, hi in ranges + [(0x405AEDAC, 0x405AEE5C)] for va, t in calls_in(D, lo, hi) if t in STOPS]
check(hits_exp == [], "U3 expanded post-confirm range incl. pop: still zero")
# positive control: census detects known BL to verifier in staging, and planted BL
check((0x405AE068, 0x40583FC0) in calls_in(D, 0x405AE02C, 0x405AE310), "U3 positive control: staging BL 40583FC0 detected by same scanner")
mut = bytearray(D); struct.pack_into("<I", mut, 0x405AEDC0 - B, 0xEB000000 | ((0x40583C18 - (0x405AEDC0 + 8)) >> 2 & 0xFFFFFF))
check(any(t == 0x40583C18 for _, t in calls_in(mut, 0x405AEDAC, 0x405AEE58)), "U3 planted-BL control: scanner finds injected stop call")
# literal refs to stops/session base inside update ranges
upd_lits = [r for lo, hi in ranges for va in range(lo, hi, 4) for r in [ldr_lit(D, va)] if r]
check(not any(p in STOPS or p == 0x413DA514 for _, p in upd_lits), "U3 update ranges: zero LDR-literal refs to stop VAs or session base")

# ================= U4 indeterminability =================
sess_refs = sl.literal_refs(0x413DA514)
check(len(sess_refs) == 178, "U4 session-base literal refs whole-slice = 178 (state is widely used elsewhere)")
check(all(not (lo <= r["va"] < hi) for r in sess_refs for lo, hi in ranges), "U4 zero session-base refs in update ranges")
check(not any(t in (0x405802A0, 0x4057AE4C) for lo, hi in ranges for _, t in calls_in(D, lo, hi)),
      "U4 update ranges never call packet engine or vendor dispatcher")
check(not any(t in STOPS for lo, hi in ranges for _, t in calls_in(D, lo, hi)), "U4 update ranges never call stop functions (not-stopped leg)")

# ================= Mutants (byte-level, address/base) =================
def mutant_check(patch_va, old_word, new_word, fn, msg):
    ok = fn(bytearray(D))
    mut = bytearray(D); struct.pack_into("<I", mut, patch_va - B, new_word)
    check(W(patch_va) == old_word, msg + " [control word]")
    check(ok, msg + " [control passes on stock]")
    check(not fn(mut), msg + " [MUTANT caught]")
def opcode_of(buf): return movw_imm(w(buf, 0x4057AE88)) + add_imm(w(buf, 0x4057AE94))
mutant_check(0x4057AE88, 0xE309302B, 0xE309302C, lambda b: opcode_of(b) == 0x9040, "M1 opcode BASE movw 902B->902C")
mutant_check(0x4057AE94, 0xE2833015, 0xE2833014, lambda b: opcode_of(b) == 0x9040, "M2 opcode OFFSET add 15->14")
mutant_check(0x4057AE98, 0xE1500003, 0xE1510003, lambda b: w(b, 0x4057AE98) == 0xE1500003, "M3 cmp BASE r0->r1")
mutant_check(0x4057EB64, 0xE3530028, 0xE3530029, lambda b: w(b, 0x4057EB64) == 0xE3530028, "M4 name CAP 28->29")
mutant_check(0x4057EB1C, 0x05D91058, 0x05D91059, lambda b: w(b, 0x4057EB1C) == 0x05D91058, "M5 name LENGTH offset 58->59")
mutant_check(0x4057EB20, 0x02892059, 0x0289205A, lambda b: w(b, 0x4057EB20) == 0x02892059, "M6 name SOURCE offset 59->5A")
mutant_check(0x4057DCBC, 0x40BDA6DF, 0x40BDA6E0, lambda b: cstr(b, w(b, 0x4057DCBC)) == "H:\\%s", "M7 format literal BASE +1")
mutant_check(0x4057DCCC, 0x40BDA6E5, 0x40BDA6E6, lambda b: cstr(b, w(b, 0x4057DCCC)) == "H:\\FW_DUMMY.TMP", "M8 probe literal BASE +1")
mutant_check(0x4057EE44, 0x40BDA6E5, 0x40BDA6DF, lambda b: cstr(b, w(b, 0x4057EE44)) == "H:\\FW_DUMMY.TMP", "M9 ECD0 r1 literal FW_DUMMY->H:%s (refutation guard)")
mutant_check(0x405811D8, 0x413DA514, 0x413DA518, lambda b: w(b, 0x405811D8) == 0x413DA514, "M10 session BASE +4")
mutant_check(0x405802C8, 0xE3530001, 0xE3530002, lambda b: w(b, 0x405802C8) == 0xE3530001, "M11 session cmp #1->#2")
mutant_check(0x405802D8, 0xE5D67322, 0xE5D67323, lambda b: w(b, 0x405802D8) == 0xE5D67322, "M12 card-flag OFFSET 322->323")
mutant_check(0x4057ECD4, 0xE3000202, 0xE3000203, lambda b: movw_imm(w(b, 0x4057ECD4)) == 0x202, "M13 VFS op 202->203")
mutant_check(0x4057ECE4, 0xE2850020, 0xE2850024, lambda b: w(b, 0x4057ECE4) == 0xE2850020, "M14 dest store BASE +0x20->+0x24")
mutant_check(0x4057EC60, 0xE3A01028, 0xE3A01029, lambda b: w(b, 0x4057EC60) == 0xE3A01028, "M15 snprintf SIZE 28->29")
# BL PC-relative mutant: patch BL at 82A04 to target dispatcher+4
mut = bytearray(D)
old = W(0x40582A04); newt = 0x4057AE50
struct.pack_into("<I", mut, 0x40582A04 - B, 0xEB000000 | (((newt - (0x40582A04 + 8)) >> 2) & 0xFFFFFF))
check(bl_sites(mut, 0x4057AE4C) == [], "M16 BL target BASE dispatcher->+4: census finds no caller (mutant caught)")
check(bl_sites(mut, 0x4057AE50) == [0x40582A04], "M16 control: mutant BL now targets +4 (scanner not vacuous)")
# analyst self-test defect demonstration: their mutants are tautologies, not byte mutants
check((0x28 != 0x29) and (0x902B + 1 + 0x15 != 0x9040), "DEFECT-DEMO analyst self-test asserts constants differ (tautology, no bytes mutated)")

print("\nRESULT: %s (%d checks, %d fails)" % ("PASS" if not FAILS else "FAIL", N[0], len(FAILS)))
sys.exit(1 if FAILS else 0)
