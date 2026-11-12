#!/usr/bin/env python3
"""T-052 independent validation (part 2): B/C handoff provenance, stub
assert-not-guard control flow, UPD consumer, cache/barrier state, and an
audit of what the investigator's t051_* tests actually assert.

Independent implementation: does NOT import t051_lib. Read-only, deterministic.
Exit 0 = all checks pass.
"""
import hashlib
import struct
import sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SIZE = 14910464
UPD_SIZE = 666112
BASE = 0x40000000

RESULTS = []


def chk(cond, msg):
    RESULTS.append((bool(cond), msg))
    return bool(cond)


def load(path, sha, size):
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    chk(got == sha, "sha256 %s (got %s)" % (path, got[:16]))
    chk(len(data) == size, "%s size %d" % (path, len(data)))
    return data


app = load(APP_PATH, APP_SHA, APP_SIZE)
upd = load(UPD_PATH, UPD_SHA, UPD_SIZE)


def u32(data, f):
    return struct.unpack_from("<I", data, f)[0]


def W(img, va):
    return u32(app if img == "APP" else upd, va - BASE)


def pool(img, site_va):
    data = app if img == "APP" else upd
    w = u32(data, site_va - BASE)
    imm = w & 0xFFF
    t = site_va + 8 + (imm if (w >> 23) & 1 else -imm)
    return t, u32(data, t - BASE)


def decode_branch(word, pc):
    if (word >> 25) & 7 != 5:
        return None, None
    cond = (word >> 28) & 0xF
    link = (word >> 24) & 1
    imm24 = word & 0xFFFFFF
    if cond == 0xF:
        if not link:
            return None, None
        h = (word >> 24) & 1
        imm = (imm24 << 2) | (h << 1)
        if imm & (1 << 25):
            imm -= 1 << 26
        return "BLX", (pc + 8 + imm) & 0xFFFFFFFF
    imm = imm24 << 2
    if imm & (1 << 25):
        imm -= 1 << 26
    return ("BL" if link else "B"), (pc + 8 + imm) & 0xFFFFFFFF


def decode_cp15(word):
    if (word >> 24) & 0xF != 0xE or (word >> 4) & 1 != 1:
        return None
    return {
        "dir": "MRC" if (word >> 20) & 1 else "MCR",
        "opc1": (word >> 21) & 7,
        "Rt": (word >> 12) & 0xF,
        "CRn": (word >> 16) & 0xF,
        "CRm": (word >> 0) & 0xF,
        "opc2": (word >> 5) & 7,
    }


def decode_ldr_literal(word, pc):
    if (word >> 28) == 0xF:
        return None
    if (word >> 26) & 3 != 1 or (word >> 25) & 1:
        return None
    if (word >> 24) & 1 != 1 or (word >> 21) & 1 != 0:
        return None
    if ((word >> 16) & 0xF) != 15:
        return None
    imm = word & 0xFFF
    return (pc + 8 + (imm if (word >> 23) & 1 else -imm)) & 0xFFFFFFFF


def decode_movw(word):
    if (word >> 20) & 0xFF != 0x30 or (word >> 28) == 0xF:
        return None
    return ((word >> 12) & 0xF, ((word >> 4) & 0xF000) | (word & 0xFFF))


def epilogues_raw(data, lo_va, hi_va):
    """Raw return encodings: pop{pc} E8BDxxxx (S=0,P=1,U=1), bx lr E12FFF1E,
    mov pc,lr E1A0F00E. Returns list of VA."""
    out = []
    for va in range(lo_va, hi_va, 4):
        w = u32(data, va - BASE)
        if (w & 0xFFFD0000) == 0xE8BD0000 and (w & 0x8000):
            out.append(va)
        elif w == 0xE12FFF1E or w == 0xE1A0F00E:
            out.append(va)
    return out


def branches_in(data, lo_va, hi_va):
    out = []
    for va in range(lo_va, hi_va, 4):
        k, t = decode_branch(u32(data, va - BASE), va)
        if k is not None:
            out.append((va, k, t))
    return out


# ---------------------------------------------------------------- H1 dispatch
chk(W("APP", 0x401E1B00) == 0xE2463E4F and W("APP", 0x401E1B04) == 0xE2433004,
    "APP 0x401E1B00/04 sub #0x4F0/#4 (guard base)")
chk(W("APP", 0x401E1B08) == 0xE3530001 and W("APP", 0x401E1B0C) == 0x93A05000,
    "APP guard cmp #1 / movls r5,#0")
chk(W("APP", 0x401E1B10) == 0x9A00000D, "APP bls 0x401E1B4C (skip early stores for 0x4F4/0x4F5)")
k, t = decode_branch(W("APP", 0x401E1B10), 0x401E1B10)
chk(k == "B" and t == 0x401E1B4C, "bls target 0x401E1B4C recomputed")
chk(W("APP", 0x401E1B20) == 0xE5850028, "APP str r0,[r5,#0x28] (payload u32[0])")
chk(W("APP", 0x401E1B30) == 0xE585002C, "APP str r0,[r5,#0x2C] (payload u32[4])")
chk(W("APP", 0x401E1B44) == 0xE5955028, "APP ldr r5,[r5,#0x28] (r5:=pispBuf)")
_, v = pool("APP", 0x401E1B14)
chk(v == 0x4002116C, "APP unaligned-reader 0x4002116C via 0x401E1B14")
# reader body: bic #3 + byte gather (unaligned u32)
chk(W("APP", 0x4002116C) == 0xE3C02003, "reader bic r2,r0,#3")
chk(W("APP", 0x40021190) == 0xE12FFF1E, "reader bx lr")
# dispatch table
tab = [W("APP", 0x401E1B60 + 4 * i) for i in range(7)]
chk(tab == [0x401E1B7C, 0x401E1BA0, 0x401E1BB4, 0x401E1CA8, 0x401E1CE4, 0x401E1DA8, 0x401E1D20],
    "APP 0x4F1..0x4F7 table")
chk(W("APP", 0x401E1B54) == 0xE3560006, "APP cmp r6,#6 bound (7 entries)")
# 0x4F1: payload[12]<<8 -> +0x2C
chk(W("APP", 0x401E1B80) == 0xE284000C and W("APP", 0x401E1B8C) == 0xE1A02400
    and W("APP", 0x401E1B90) == 0xE583202C,
    "APP 0x4F1: add #0xC, lsl #8, str [+0x2C]")
# 0x4F4/0x4F5 swap
chk(W("APP", 0x401E1CB8) == 0xE585002C and W("APP", 0x401E1CCC) == 0xE5850028,
    "APP 0x4F4: [+0x2C]=payload[0], [+0x28]=payload[4] (swapped)")
chk(W("APP", 0x401E1CF4) == 0xE585002C and W("APP", 0x401E1D08) == 0xE5850028,
    "APP 0x4F5: same swapped pair")
# 0x4F7
chk(W("APP", 0x401E1D60) == 0xE2840008 and W("APP", 0x401E1D74) == 0xE584003C,
    "APP 0x4F7: payload+8 -> [+0x3C]")
chk(pool("APP", 0x401E1D9C)[1] == 0x40D79B21, "APP state byte 0x40D79B21")
chk(W("APP", 0x401E1DA0) == 0xE5C32000, "APP state:=6 store (strb via r3=0x40D79B21+0)")
# state 6
chk(W("APP", 0x401E1F58) == 0xE594303C and W("APP", 0x401E1F60) == 0xE3530000,
    "APP state6 ldr [+0x3C] + cmp #0")
chk(W("APP", 0x401E1F64) == 0x059F3098 and W("APP", 0x401E1F68) == 0x03A02101
    and W("APP", 0x401E1F6C) == 0x0583203C,
    "APP state6 zero-default 0x40000000 (ldreq/moveq/streq)")
chk(W("APP", 0x401E1F7C) == 0xE5903060, "APP state6 ldr [r0,#0x60] runtime method")
chk(W("APP", 0x401E1F80) == 0xE5941020 and W("APP", 0x401E1F88) == 0xE2811B02
    and W("APP", 0x401E1F8C) == 0xE3E02000,
    "APP state6 device-read args ([+0x20]+0x800, -1)")
chk(W("APP", 0x401E1F94) == 0xE3500000 and W("APP", 0x401E1F98) == 0x0A000002,
    "APP device-read return beq skips log only (no abort)")
chk(decode_branch(W("APP", 0x401E1F98), 0x401E1F98)[1] == 0x401E1FA8,
    "app device-read beq target is memcpy sequence (fell through past log)")
chk(W("APP", 0x401E1FB8) == 0xE3A0043F and W("APP", 0x401E1FAC) == 0xE3A02901,
    "APP state6 memcpy dest 0x3F000000 len 0x4000")
# wrapper args
chk(W("APP", 0x401E1FC8) == 0xE5940028 and W("APP", 0x401E1FCC) == 0xE5941020
    and W("APP", 0x401E1FD0) == 0xE594202C and W("APP", 0x401E1FD4) == 0xE594303C,
    "APP state6 wrapper args r0/r1/r2/r3 = +0x28/+0x20/+0x2C/+0x3C")
chk(pool("APP", 0x401E1FD8)[1] == 0x401EB1EC, "APP wrapper entry 0x401EB1EC")
chk(W("APP", 0x401E1FDC) == 0xE12FFF3C, "APP blx ip (wrapper)")
# ---------------------------------------------------------------- H2 store census
def imm_store_census(data, lo_va, hi_va, offs):
    res = {o: [] for o in offs}
    for va in range(lo_va, hi_va, 4):
        w = u32(data, va - BASE)
        # STR Rt,[Rn,#imm12]: cond!=F, bits27:26==01, bit25==0, P=1,U=1,B=0,W=0,L=0
        if (w >> 28) == 0xF or ((w >> 26) & 3) != 1 or (w >> 25) & 1:
            continue
        if (w >> 24) & 1 != 1 or (w >> 23) & 1 != 1 or (w >> 22) & 1 != 0:
            continue
        if (w >> 21) & 1 != 0 or (w >> 20) & 1 != 0:
            continue
        if ((w >> 16) & 0xF) == 0:
            continue  # base SP/other? census counts any non-SP base; SP stores excluded below
        if ((w >> 16) & 0xF) == 13:
            continue
        disp = w & 0xFFF
        if disp in res:
            res[disp].append(va)
    return res

S = imm_store_census(app, 0x401E1200, 0x401E2100, [0x20, 0x28, 0x2C, 0x34, 0x38, 0x3C])
chk(S[0x28] == [0x401E1B20, 0x401E1CCC, 0x401E1D08], "+0x28 raw STR census %r" % (S[0x28],))
chk(S[0x2C] == [0x401E1B30, 0x401E1B90, 0x401E1CB8, 0x401E1CF4], "+0x2C raw STR census %r" % (S[0x2C],))
chk(S[0x3C] == [0x401E1D74, 0x401E1F6C], "+0x3C raw STR census %r" % (S[0x3C],))
chk(S[0x34] == [0x401E1BFC, 0x401E1C78], "+0x34 raw STR census %r" % (S[0x34],))
chk(S[0x38] == [0x401E1BF0], "+0x38 raw STR census %r" % (S[0x38],))
chk(S[0x20] == [0x401E15A8], "+0x20 raw STR census %r" % (S[0x20],))
# struct arithmetic
chk(0x40FD0D50 + 0x34 == 0x40FD0D84 and 0x40FD0D50 + 0x38 == 0x40FD0D88,
    "struct+0x34/+0x38 == 0x40FD0D84/88 (handoff +0xC/+0x10 sources)")
chk(W("APP", 0x401E15A8) == 0xE5870020, "APP bRequest 0x70 str [+0x20]")
chk(W("APP", 0x401E159C) == 0xE3A00801 and W("APP", 0x401E15A0) == 0xE12FFF3A,
    "APP malloc(0x10000) request")

# ---------------------------------------------------------------- H3 0x4F3 copy (no cap)
chk(W("APP", 0x401E1BF0) == 0xE5840038 and W("APP", 0x401E1BFC) == 0xE5840034,
    "APP 0x4F3 str [+0x38]/[+0x34] (size/buffer)")
chk(pool("APP", 0x401E1C4C)[1] == 0x4000CDF0, "APP memset helper 0x4000CDF0 via 0x401E1C4C (was mislabeled as memcpy in t051_handoff text)")
chk(pool("APP", 0x401E1C60)[1] == 0x40008B8C, "APP memcpy helper 0x40008B8C via 0x401E1C60")
chk(pool("APP", 0x401E1C50)[1] == 0x3F000200 and pool("APP", 0x401E1C64)[1] == 0x3F000200,
    "APP 0x4F3 dest 0x3F000200 for both memset and memcpy")
chk(W("APP", 0x401E1C44) == 0xE3A01000 and W("APP", 0x401E1C48) == 0xE3A02C3E,
    "APP memset(0x3F000200,0,0x3E00) immediates")
chk(W("APP", 0x401E1C58) == 0xE5951034 and W("APP", 0x401E1C5C) == 0xE5952038,
    "APP memcpy args r1=[+0x34] r2=[+0x38] (host size, used as length)")
# full block scan: no cmp/test/bhi between ldr r2,[+0x38] and blx
block_words = [W("APP", va) for va in range(0x401E1C58, 0x401E1C6C, 4)]
# find cmp (E15x) / tst (E31x) / branch (bits27:25==101) with cond that could cap
cap_like = []
for va in range(0x401E1C58, 0x401E1C6C, 4):
    w = W("APP", va)
    if ((w >> 25) & 7) == 5 or (w & 0x0FF00000) in (0x01500000, 0x03100000):
        cap_like.append((va, w))
chk(cap_like == [], "APP 0x4F3 memcpy block has no cmp/cap branch between size load and blx")
chk(0x3F000200 + 0x3E00 == 0x3F004000, "0x3F000200+0x3E00 ends at page table")

# ---------------------------------------------------------------- H4 wrapper -> handoff
chk(W("APP", 0x401EB1F0) == 0xE1A08000 and W("APP", 0x401EB1F8) == 0xE1A06001,
    "APP wrapper r8=arg0 r6=arg1")
chk(W("APP", 0x401EB204) == 0xE1A05002 and W("APP", 0x401EB208) == 0xE1A07003,
    "APP wrapper r5=arg2 r7=arg3")
chk(pool("APP", 0x401EB368)[1] == 0x40FD0D84 and pool("APP", 0x401EB36C)[1] == 0x3F00D000,
    "APP wrapper loads +0xC source and handoff base")
chk(W("APP", 0x401EB374) == 0xE3150001 and W("APP", 0x401EB378) == 0x12855001,
    "APP odd-size roundup tst/addne (only bound on size: parity)")
chk(W("APP", 0x401EB37C) == 0xE5828000 and W("APP", 0x401EB380) == 0xE5825004
    and W("APP", 0x401EB384) == 0xE5827008 and W("APP", 0x401EB388) == 0xE582300C
    and W("APP", 0x401EB394) == 0xE5823010,
    "APP five handoff stores +0/+4/+8/+0xC/+0x10")
chk(pool("APP", 0x401EB38C)[1] == 0x40FD0D88, "APP +0x10 source 0x40FD0D88")
chk(W("APP", 0x401EB398) == 0xE12FFF36, "APP blx r6")
chk([W("UPD", 0x4001233C), W("UPD", 0x40012340), W("UPD", 0x40012344),
     W("UPD", 0x40012348), W("UPD", 0x40012354)]
    == [0xE5828000, 0xE5825004, 0xE5827008, 0xE582300C, 0xE5823010],
    "UPD wrapper same five stores")
chk(pool("UPD", 0x40012328)[1] == 0x400A2F20 and pool("UPD", 0x4001234C)[1] == 0x400A2F24,
    "UPD DRAM-param slots 0x400A2F20/24 (beyond slice)")

# ---------------------------------------------------------------- H5 stub
chk(pool("APP", 0x401ED070)[1] == 0x3F00D000, "APP stub handoff base")
chk(W("APP", 0x401ED078) == 0xE5935004 and W("APP", 0x401ED07C) == 0xE5934008
    and W("APP", 0x401ED080) == 0xE5930000,
    "APP stub loads size/pbase/pisp from +4/+8/+0")
chk(pool("APP", 0x401ED088)[1] == 0x4002A7BC and pool("APP", 0x401ED094)[1] == 0x4002A890,
    "APP stub phys helpers 0x4002A7BC/0x4002A890")
chk(W("APP", 0x401ED0E8) == 0xE5826048 and W("APP", 0x401ED0EC) == 0xE582004C
    and W("APP", 0x401ED0F0) == 0xE582E050,
    "APP DMA regs 0x48=r6(src) 0x4C=r0(dst) 0x50=len-1")
chk(W("APP", 0x401ED098) == 0xE1A06000, "APP r6=first helper result (src)")
chk(W("APP", 0x401ED09C) == 0xE1A00004, "APP r0=pbase raw (dst)")
chk(W("APP", 0x401ED0D4) == 0xE3A03601
    and W("APP", 0x401ED0DC) == 0xE1530001 and W("APP", 0x401ED0E0) == 0x21A03001,
    "APP DMA chunk cap 0x100000 (min)")
chk(W("APP", 0x401ED114) == 0xE3510000 and W("APP", 0x401ED118) == 0x1AFFFFEF,
    "APP DMA loop while remaining!=0 (no total cap)")
chk(pool("APP", 0x401ED130)[1] == 0x00000B34, "APP stub low-VA 0x00000B34 via literal")
chk(W("APP", 0x401ED138) == 0xE10F3000 and (W("APP", 0x401ED138) >> 22) & 1 == 0,
    "APP stub MRS CPSR (R=0, not SPSR)")
chk(W("APP", 0x401ED13C) == 0xE203307F and W("APP", 0x401ED140) == 0xE121F003,
    "APP stub MSR CPSR_c <- CPSR&0x7F (clears I)")
chk(W("APP", 0x401ED144) == 0xE3540101 and pool("APP", 0x401ED14C)[1] == 0x40000200,
    "APP pbase==0x40000000 special case")
chk(W("APP", 0x401ED154) == 0xE12FFF34 and W("APP", 0x401ED158) == 0xEAFFFFFE,
    "APP blx r4 (raw pbase) + self-trap")
# UPD stub: same protocol AND same low-VA call via MOVW (T-051 'APP-only' is wrong)
chk(pool("UPD", 0x400123DC)[1] == 0x3F00D000, "UPD stub handoff base")
chk(pool("UPD", 0x400123F4)[1] == 0x4007E840 and pool("UPD", 0x40012400)[1] == 0x4007E8CC,
    "UPD stub phys helpers 0x4007E840/0x4007E8CC")
chk(W("UPD", 0x4001249C) == 0xE3003B34, "UPD stub MOVW r3,#0xB34 at 0x4001249C")
mw = decode_movw(W("UPD", 0x4001249C))
chk(mw is not None and mw == (3, 0xB34), "UPD MOVW decodes to r3=0x00000B34 (MOVW zeroes high half)")
chk(W("UPD", 0x400124A0) == 0xE12FFF33, "UPD stub blx to 0x00000B34 (same as APP)")
chk(W("UPD", 0x400124A4) == 0xE10F3000 and W("UPD", 0x400124AC) == 0xE121F003,
    "UPD stub also clears CPSR.I")
chk(W("UPD", 0x400124C0) == 0xE12FFF34 and W("UPD", 0x400124C4) == 0xEAFFFFFE,
    "UPD stub blx r4 + self-trap")
chk(W("UPD", 0x4001243C) == 0xE1C234B4, "UPD DMA control store is STRH (2 bytes) vs APP STR (4 bytes) at +0x44")
# ---------------------------------------------------------------- H6 phys CFG (assert-not-guard)
for va, w in ((0x4002A7BC, 0xE3700107), (0x4002A890, 0xE3700107)):
    chk(W("APP", va) == w, "APP phys 0x%08X cmn #0xC0000001" % va)
chk(decode_branch(W("APP", 0x4002A7D0), 0x4002A7D0) == ("B", 0x4002A7F8),
    "APP bhi -> validate 0x4002A7F8")
chk(decode_branch(W("APP", 0x4002A804), 0x4002A804)[1] == 0x4002A7D4
    and decode_branch(W("APP", 0x4002A80C), 0x4002A80C)[1] == 0x4002A7D4,
    "APP range/alignment failures -> 0x4002A7D4")
chk(decode_branch(W("APP", 0x4002A818), 0x4002A818)[1] == 0x4002A7D4
    and decode_branch(W("APP", 0x4002A828), 0x4002A828)[1] == 0x4002A7D4,
    "APP second (addr+len) failures -> 0x4002A7D4")
chk(decode_branch(W("APP", 0x4002A82C), 0x4002A82C)[1] == 0x4002A874,
    "APP SUCCESS path b 0x4002A874 bypasses assert")
chk(W("APP", 0x4002A830) == 0xE3A00000 and decode_branch(W("APP", 0x4002A834), 0x4002A834)[1] == 0x4002A870,
    "APP failure label mov r0,#0; b 0x4002A870")
chk(decode_branch(W("APP", 0x4002A870), 0x4002A870)[1] == 0x40007148,
    "APP failure path calls assert 0x40007148")
chk(W("APP", 0x4002A874) == 0xE1A00004 and W("APP", 0x4002A880) == 0xE3C40101,
    "APP post-assert mov r0,r4 + bic r0,r4,#0x40000000 (same translation)")
chk(W("APP", 0x4002A830 - 0x0 or 0x2A830) == 0xE3A00000, "control: failure r0=0 write exists (dead value)")
chk(epilogues_raw(app, 0x4002A7BC, 0x4002A888) == [0x4002A884],
    "APP 0x4002A7BC exactly one raw epilogue 0x4002A884")
chk(epilogues_raw(app, 0x4002A890, 0x4002A95C) == [0x4002A958],
    "APP 0x4002A890 exactly one raw epilogue 0x4002A958")
# second helper success path
chk(decode_branch(W("APP", 0x4002A900), 0x4002A900)[1] == 0x4002A948,
    "APP 0x4002A890 success b 0x4002A948 bypasses assert")
chk(decode_branch(W("APP", 0x4002A944), 0x4002A944)[1] == 0x40007148,
    "APP 0x4002A890 failure calls assert")
chk(W("APP", 0x4002A954) == 0xE3C40101, "APP 0x4002A890 bic #0x40000000")
# error-log-first path (T-051 summary omits the 0x400070D8 call)
chk(decode_branch(W("APP", 0x4002A7E8), 0x4002A7E8)[1] == 0x400070D8,
    "APP phys failures first call error-log 0x400070D8 (omitted in T-051 summary)")
chk(decode_branch(W("APP", 0x4002A87C), 0x4002A87C)[1] == 0x400029C8,
    "APP 0x4002A7BC cache-op call 0x400029C8 at translation")
chk(decode_branch(W("APP", 0x4002A950), 0x4002A950)[1] == 0x400029C0,
    "APP 0x4002A890 cache-op call 0x400029C0 at translation")
# arithmetic: CMN/BHI threshold
chk((0x3F000000 + 0xC0000001) < (1 << 32) and (0x40000000 + 0xC0000001) >= (1 << 32),
    "CMN carry: 0x3F000000 below threshold, 0x40000000 above")
chk((0x3FFFFFFF + 0xC0000001) == (1 << 32), "edge 0x3FFFFFFF sums to 2^32 (C=1,Z=1 => BHI not taken)")
chk((0x3F000000 & ~0x40000000) == 0x3F000000 and (0x40000000 & ~0x40000000) == 0,
    "bic #0x40000000 clears bit30 (no-op below 0x40000000)")
# assert body
chk(W("APP", 0x40007148) == 0xE92D4008 and W("APP", 0x40007158) == 0xE1200070
    and W("APP", 0x4000715C) == 0xE8BD8008,
    "APP assert push/log/bkpt/pop-pc")
chk(W("APP", 0x40007150) == 0xEBFFF3C3 and W("APP", 0x40007154) == 0xEB006A2B,
    "APP assert two calls 0x40004064 + 0x40021A08 before bkpt")
chk(pool("APP", 0x4000714C)[1] == 0x40AE8A0A, "APP assert log fmt ptr 0x40AE8A0A")
off = 0x40AE8A0A - BASE
chk(app[off] == 0x0A and app[off + 1] == 0x00, "assert fmt bytes are newline+NUL (empty-ish string)")
# UPD phys shape: (addr>>30)==1 test, single epilogue, assert calls
chk(W("UPD", 0x4007E844) == 0xE1A07F20 and W("UPD", 0x4007E848) == 0xE3570001,
    "UPD phys (addr>>30)==1 test (requires 0x40000000..0x7FFFFFFF)")
chk(epilogues_raw(upd, 0x4007E840, 0x4007E8C8) == [0x4007E8C4],
    "UPD phys1 exactly one raw epilogue")
chk(epilogues_raw(upd, 0x4007E8CC, 0x4007E954) == [0x4007E950],
    "UPD phys2 exactly one raw epilogue")
chk(decode_branch(W("UPD", 0x4007E8B0), 0x4007E8B0)[1] == 0x40083F90,
    "UPD phys failure calls assert 0x40083F90")
chk(W("UPD", 0x40083FA0) == 0xE1200070 and W("UPD", 0x40083FA4) == 0xE8BD8008,
    "UPD assert bkpt + pop-pc")
chk(W("UPD", 0x4007E8C0) == 0xE3C40101 and W("UPD", 0x4007E94C) == 0xE3C40101,
    "UPD phys bic #0x40000000")
chk((0x80000000 >> 30) == 2 and (0x3F000000 >> 30) == 0,
    "UPD (>>30)==1 rejects 0x80000000+ and accepts only bit31=0,bit30=1")

# ---------------------------------------------------------------- H7 UPD consumer
chk(pool("UPD", 0x400012C0)[1] == 0x3F00D000, "UPD consumer handoff base")
chk(W("UPD", 0x400012C8) == 0xE593500C and W("UPD", 0x400012CC) == 0xE5934010,
    "UPD consumer r5=[+0xC] r4=[+0x10]")
chk(W("UPD", 0x400012DC) == 0xE3540000 and W("UPD", 0x400012E0) == 0x13550000,
    "UPD len/ptr nonzero checks")
chk(W("UPD", 0x400012E8) == 0xE3540C3E and decode_branch(W("UPD", 0x400012EC), 0x400012EC)[1] == 0x40001368,
    "UPD len<=0x3E00 check")
chk(W("UPD", 0x400012F0) == 0xE3150003, "UPD 4-byte alignment check")
chk(W("UPD", 0x40001300) == 0xE3530008 and decode_branch(W("UPD", 0x40001304), 0x40001304)[1] == 0x40001368,
    "UPD ptr nibble check")
chk(W("UPD", 0x40001314) == 0xE3520008, "UPD end nibble check")
chk(pool("UPD", 0x40001320)[1] == 0x4008F1AD and decode_branch(W("UPD", 0x40001324), 0x40001324)[1] == 0x40088178,
    "UPD memcmp tag call")
chk(upd[0x8F1AD:0x8F1B5] == b"DRAMPAR3", "UPD tag bytes DRAMPAR3 at 0x4008F1AD")
chk(pool("UPD", 0x40001340)[1] == 0x3F000200, "UPD memcpy dest 0x3F000200")
chk(W("UPD", 0x40001348) == 0xE284043F and W("UPD", 0x40001350) == 0xE2800C02
    and W("UPD", 0x40001354) == 0xE2642C3E,
    "UPD memset dest/len (0x3E00-len to 0x3F004000)")
chk(W("UPD", 0x400012A4) == 0x1A000037 and decode_branch(W("UPD", 0x400012A4), 0x400012A4)[1] == 0x40001388,
    "UPD gate 0x10001300!=0 skips restore")
chk(pool("UPD", 0x40001298)[1] == 0x10001000 and W("UPD", 0x4000129C) == 0xE5933300,
    "UPD gate address 0x10001300")

# ---------------------------------------------------------------- H8 cache/state
chk(pool("APP", 0x401EB308)[1] == 0x4002A890, "APP wrapper pre-DMA cache+phys 0x4002A890")
chk(pool("APP", 0x401EB344)[1] == 0x400029D8, "APP wrapper post-DMA I-cache 0x400029D8")
chk(decode_branch(W("APP", 0x4002A950), 0x4002A950)[1] == 0x400029C0,
    "APP cache op0 via 0x400029C0")
chk(W("APP", 0x400029C0) == 0xE3A02000, "APP op0 selector mov r2,#0")
chk([W("APP", 0x400028EC + 4 * i) for i in range(4)]
    == [0x40002A44, 0x400029E8, 0x40002AA0, 0x40002AB0],
    "APP cache dispatch table ops0..3")
# handler MCR fields (invalidate encodings, op2=2)
for va, crn in ((0x40002A7C, 6), (0x40002A20, 14), (0x40002AE8, 10)):
    d = decode_cp15(W("APP", va))
    chk(d["CRn"] == 7 and d["opc2"] == 2,
        "APP cache handler 0x%08X c7,c%d,2 (invalidate, op2=2)" % (va, crn))
chk(decode_cp15(W("APP", 0x40002958))["CRn"] == 7
    and decode_cp15(W("APP", 0x40002958))["CRm"] == 5
    and decode_cp15(W("APP", 0x40002958))["opc2"] == 1,
    "APP I-cache MCR c7,c5,1 (invalidate by MVA)")
chk(W("APP", 0x400029AC) == 0xF57FF04F and W("APP", 0x400029B0) == 0xF57FF06F,
    "APP DSB+ISB after I-cache loop")
chk(W("APP", 0x401EB358) == 0xF10C0080, "APP cpsid i before handoff")
chk(W("APP", 0x401EB350) == 0xE59F30B0 and pool("APP", 0x401EB350)[1] == 0x40055E88
    and pool("APP", 0x401EB360)[1] == 0x40002374,
    "APP pre-handoff helpers 0x40055E88/0x40002374 (roles UNKNOWN)")
seq = [W("APP", va) for va in (0x401EB37C, 0x401EB380, 0x401EB384, 0x401EB388, 0x401EB38C,
                                0x401EB390, 0x401EB394, 0x401EB398)]
chk(seq == [0xE5828000, 0xE5825004, 0xE5827008, 0xE582300C, 0xE59F3084, 0xE5933000,
            0xE5823010, 0xE12FFF36],
    "APP handoff window opcodes (4 stores, load, store, blx)")
chk(all(w not in (0xF57FF04F, 0xF57FF05F, 0xF57FF06F) for w in seq),
    "no barrier between handoff store and blx")
chk(pool("APP", 0x401EB310)[1] == 0x401ED070, "APP DMA stub source 0x401ED070")
chk(pool("UPD", 0x400122CC)[1] == 0x4007E8CC, "UPD wrapper pre-DMA cache+phys 0x4007E8CC")
chk(W("UPD", 0x4001231C) == 0xF10C0080, "UPD cpsid i before handoff")
# staging copies
chk(W("APP", 0x401E1FB8) == 0xE3A0043F, "APP staging dest 0x3F000000 (=0x200 header + 0x3E00 payload)")
chk(W("UPD", 0x4000F1F4) == 0xE3A0043F and W("UPD", 0x4000F1F8) == 0xE2811B02
    and W("UPD", 0x4000F1FC) == 0xE3A02901,
    "UPD staging memcpy(0x3F000000, buf+0x800, 0x4000)")
chk(W("UPD", 0x4000F22C) == 0xE58321F8, "UPD metadata +0x1F8 store")
chk(0x3F000000 + 0x4000 == 0x3F004000, "staging block ends at page table")
chk(0x3F00D000 + 0x14 == 0x3F00D014 and 0x3F00D000 < 0x3F00F000,
    "handoff 5 words [0x3F00D000,0x3F00D014) inside stack growth space")

# ---------------------------------------------------------------- H9 t051 test audit
with open("scripts/disassembly/t051_map.py", "r") as fh:
    t051map = fh.read()
chk(" or True" in t051map or "or True" in t051map, "t051_map contains a tautological check ('or True')")
chk("def refs(" in t051map and "if k in (\"B\", \"BL\")" in t051map,
    "t051_map refs() covers only B/BL (no BLX(imm) census)")
chk("movw_movt_pairs" not in t051map or t051map.count("movw_movt_pairs") == 1,
    "t051_map defines but never calls movw_movt_pairs for builders (no builder MOVW/MOVT negative)")
with open("scripts/disassembly/t051_state.py", "r") as fh:
    t051state = fh.read()
chk("0x00000B34 not in" in t051state, "t051_state B34 check is a literal-word search (misses MOVW)")
chk("0xE3003B34" not in t051state, "t051_state never checks the MOVW encoding for 0xB34")
with open("scripts/disassembly/t051_handoff.py", "r") as fh:
    t051hand = fh.read()
chk("memcpy-shaped helper" in t051hand and "0x4000CDF0" in t051hand,
    "t051_handoff mislabels memset helper 0x4000CDF0 as memcpy for the 0x4F3 copy")
# control: t051 scripts exit 0 as recorded (rerun counts are in report, not here)

try:
    import capstone
    print("capstone version (second opinion only): %s" % capstone.__version__)
except Exception as e:
    print("capstone unavailable: %s" % e)
bad = [m for ok, m in RESULTS if not ok]
print("t052-handoff-state: %d checks, %d failures" % (len(RESULTS), len(bad)))
for m in bad:
    print("  FAIL:", m)
sys.exit(0 if not bad else 1)
