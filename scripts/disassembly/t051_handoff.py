#!/usr/bin/env python3
"""T-051 / part B: handoff-field provenance and validation (read-only).

Producer -> conditional -> consumer graph for 0x3F00D000 {+0,+4,+8,+0xC,+0x10},
plus every check that the two images apply to those values.

Exit 0 = all assertions passed.
"""
import sys
sys.path.insert(0, "scripts/disassembly")
import t051_lib as L
import capstone as _cs

app = L.load(L.APP_PATH, L.APP_SHA)
upd = L.load(L.UPD_PATH, L.UPD_SHA)
R = []


def W(img, f):
    return L.u32(app if img == "APP" else upd, f)


def pool(img, site):
    """Value of the LDR-literal pool word consumed at instruction `site`."""
    data = app if img == "APP" else upd
    t = L.ldr_literal_target(L.u32(data, site), L.va(site))
    assert t is not None, "no literal load at 0x%X" % site
    return L.u32(data, t - L.LINK_BASE)


# ============================================================ 1. APP producer path
# state-3 / bRequest 0xFD dispatch -----------------------------------------------------------------
L.check(W("APP", 0x1E1B00) == 0xE2463E4F and W("APP", 0x1E1B04) == 0xE2433004,
        "APP 0x401E1B00/04 = sub r3,r6,#0x4f0 ; sub r3,r3,#4", R)
L.check(W("APP", 0x1E1B08) == 0xE3530001 and W("APP", 0x1E1B0C) == 0x93A05000,
        "APP guard: cmp r3,#1 ; movls r5,#0 (wIndex 0x4F4/0x4F5 skip early stores)", R)
L.check(W("APP", 0x1E1B10) == 0x9A00000D, "APP 0x401E1B10 = bls 0x401E1B4C (skip stores)", R)
L.check(W("APP", 0x1E1B14) == 0xE59F757C and pool("APP", 0x1E1B14) == 0x4002116C,
        "APP early stores use unaligned u32 reader 0x4002116C", R)
L.check(W("APP", 0x1E1B20) == 0xE5850028, "APP 0x401E1B20 = str r0,[r5,#0x28] (payload u32[0])", R)
L.check(W("APP", 0x1E1B2C) == 0xE5951028 and W("APP", 0x1E1B30) == 0xE585002C,
        "APP 0x401E1B2C/30 = ldr r1,[r5,#0x28] ; str r0,[r5,#0x2c] (payload u32[4])", R)
L.check(W("APP", 0x1E1B44) == 0xE5955028, "APP 0x401E1B44 = ldr r5,[r5,#0x28] (r5 := pispBuf)", R)

# dispatch table
L.check(W("APP", 0x1E1B4C) == 0xE2466E4F and W("APP", 0x1E1B50) == 0xE2466001,
        "APP 0x401E1B4C/50 = sub r6,r6,#0x4f0 ; sub r6,r6,#1", R)
L.check(W("APP", 0x1E1B54) == 0xE3560006 and W("APP", 0x1E1B58) == 0x979FF106,
        "APP dispatch: cmp r6,#6 ; ldrls pc,[pc,r6,lsl #2]", R)
TAB = [W("APP", 0x1E1B60 + 4 * i) for i in range(7)]
L.check(TAB == [0x401E1B7C, 0x401E1BA0, 0x401E1BB4, 0x401E1CA8, 0x401E1CE4,
                0x401E1DA8, 0x401E1D20],
        "APP 0x4F1..0x4F7 dispatch table entries", R)
L.check(TAB[6] == 0x401E1D20, "wIndex 0x4F7 -> handler 0x401E1D20", R)

# 0x4F7 handler: +0x3c
L.check(W("APP", 0x1E1D60) == 0xE2840008, "APP 0x401E1D60 = add r0,r4,#8 (payload+8)", R)
L.check(W("APP", 0x1E1D64) == 0xE59F332C and pool("APP", 0x1E1D64) == 0x4002116C,
        "APP 0x401E1D64 reads payload u32[8] via 0x4002116C", R)
L.check(W("APP", 0x1E1D6C) == 0xE59F4290 and pool("APP", 0x1E1D6C) == 0x40FD0D50,
        "APP 0x4F7 reloads struct 0x40FD0D50 into r4 after the payload read", R)
L.check(W("APP", 0x1E1D74) == 0xE584003C, "APP 0x401E1D74 = str r0,[r4,#0x3c]", R)
L.check(W("APP", 0x1E1D98) == 0xE3A02006 and W("APP", 0x1E1D9C) == 0xE59F325C,
        "APP 0x4F7 ends with mov r2,#6 ; ldr r3,=state byte", R)
L.check(pool("APP", 0x1E1D9C) == 0x40D79B21 and W("APP", 0x1E1DA0) == 0xE5C32000,
        "APP 0x4F7 sets dispatcher state byte 0x40D79B21 := 6", R)

# state 6
L.check(W("APP", 0x1E1F58) == 0xE594303C, "state 6: ldr r3,[r4,#0x3c]", R)
L.check(W("APP", 0x1E1F60) == 0xE3530000 and W("APP", 0x1E1F64) == 0x059F3098,
        "state 6: cmp r3,#0 ; ldreq r3,=struct", R)
L.check(pool("APP", 0x1E1F64) == 0x40FD0D50 and W("APP", 0x1E1F68) == 0x03A02101,
        "state 6 default: moveq r2,#0x40000000 (pool struct reload + immediate)", R)
L.check(W("APP", 0x1E1F6C) == 0x0583203C, "state 6: streq r2,[r3,#0x3c] -> default 0x40000000", R)
L.check(W("APP", 0x1E1F7C) == 0xE5903060, "state 6: ldr r3,[r0,#0x60] (runtime device method)", R)
L.check(W("APP", 0x1E1F80) == 0xE5941020 and W("APP", 0x1E1F88) == 0xE2811B02,
        "state 6: r1 = [struct+0x20] + 0x800 (device read destination)", R)
L.check(W("APP", 0x1E1F8C) == 0xE3E02000, "state 6: r2 = -1 (runtime length)", R)
L.check(W("APP", 0x1E1F94) == 0xE3500000 and W("APP", 0x1E1F98) == 0x0A000002,
        "state 6: device-read return value tested; beq skips a log call only (no abort)", R)
L.check(W("APP", 0x1E1FB8) == 0xE3A0043F, "state 6: mov r0,#0x3f000000 (memcpy destination)", R)
L.check(W("APP", 0x1E1FAC) == 0xE3A02901, "state 6: memcpy length 0x4000", R)
# wrapper arguments
L.check(W("APP", 0x1E1FC8) == 0xE5940028 and W("APP", 0x1E1FCC) == 0xE5941020,
        "state 6: r0 = [struct+0x28], r1 = [struct+0x20]", R)
L.check(W("APP", 0x1E1FD0) == 0xE594202C and W("APP", 0x1E1FD4) == 0xE594303C,
        "state 6: r2 = [struct+0x2c], r3 = [struct+0x3c]", R)
L.check(W("APP", 0x1E1FD8) == 0xE59FC104 and pool("APP", 0x1E1FD8) == 0x401EB1EC,
        "state 6: ip = 0x401EB1EC (loader wrapper)", R)
L.check(W("APP", 0x1E1FDC) == 0xE12FFF3C, "state 6: blx ip", R)
L.check(W("APP", 0x1E1FC0) == 0xE3A03002 and W("APP", 0x1E1FC4) == 0xE58D3000,
        "state 6: 5th argument (stack) = 2", R)

# ============================================================ 2. wrapper -> handoff
L.check(W("APP", 0x1EB1F0) == 0xE1A08000 and W("APP", 0x1EB1F8) == 0xE1A06001,
        "wrapper: r8=arg0 (pispBuf), r6=arg1 (base)", R)
L.check(W("APP", 0x1EB204) == 0xE1A05002 and W("APP", 0x1EB208) == 0xE1A07003,
        "wrapper: r5=arg2 (size), r7=arg3 (pbaseBuf)", R)
L.check(W("APP", 0x1EB368) == 0xE59F30A0 and pool("APP", 0x1EB368) == 0x40FD0D84,
        "wrapper: r3 = &[0x40FD0D84] (= struct+0x34)", R)
L.check(W("APP", 0x1EB36C) == 0xE59F20A0 and pool("APP", 0x1EB36C) == 0x3F00D000,
        "wrapper: r2 = 0x3F00D000", R)
L.check(W("APP", 0x1EB370) == 0xE5933000, "wrapper: r3 = [0x40FD0D84] (dereferenced)", R)
L.check(W("APP", 0x1EB374) == 0xE3150001 and W("APP", 0x1EB378) == 0x12855001,
        "wrapper: tst r5,#1 ; addne r5,r5,#1 (size rounded up to even)", R)
L.check(W("APP", 0x1EB37C) == 0xE5828000, "handoff +0x0 := pispBuf (r8)", R)
L.check(W("APP", 0x1EB380) == 0xE5825004, "handoff +0x4 := size (r5)", R)
L.check(W("APP", 0x1EB384) == 0xE5827008, "handoff +0x8 := pbaseBuf (r7)", R)
L.check(W("APP", 0x1EB388) == 0xE582300C, "handoff +0xC := [0x40FD0D84] (DRAM-param ptr slot)", R)
L.check(W("APP", 0x1EB38C) == 0xE59F3084 and pool("APP", 0x1EB38C) == 0x40FD0D88,
        "wrapper: r3 = &[0x40FD0D88] (= struct+0x38)", R)
L.check(W("APP", 0x1EB394) == 0xE5823010, "handoff +0x10 := [0x40FD0D88] (DRAM-param length slot)", R)
L.check(W("APP", 0x1EB398) == 0xE12FFF36, "wrapper: blx r6 (buffer base = stub)", R)

# UPD wrapper mirror
L.check(W("UPD", 0x12328) == 0xE59F30A0 and pool("UPD", 0x12328) == 0x400A2F20,
        "UPD wrapper: r3 = &[0x400A2F20]", R)
L.check(W("UPD", 0x1234C) == 0xE59F3084 and pool("UPD", 0x1234C) == 0x400A2F24,
        "UPD wrapper: r3 = &[0x400A2F24]", R)
L.check([W("UPD", 0x1233C), W("UPD", 0x12340), W("UPD", 0x12344),
         W("UPD", 0x12348), W("UPD", 0x12354)] ==
        [0xE5828000, 0xE5825004, 0xE5827008, 0xE582300C, 0xE5823010],
        "UPD wrapper writes the same five words +0/+4/+8/+0xC/+0x10", R)

# no in-slice writer of the DRAM-param globals
for img, val, data in (("APP", 0x40FD0D84, app), ("APP", 0x40FD0D88, app),
                       ("UPD", 0x400A2F20, upd), ("UPD", 0x400A2F24, upd)):
    hits = [f for f in range(0, len(data) - 4, 4) if L.u32(data, f) == val]
    L.check(len(hits) >= 1,
            "%s: the address 0x%08X appears as a pool word (sites %s)"
            % (img, val, [hex(h) for h in hits]), R)
    L.check(hits == [h for h in hits if h in (0x123D0, 0x123D8, 0x1EB410, 0x1EB418)],
            "%s 0x%08X has no other whole-slice word occurrence" % (img, val), R)

# ============================================================ 3. extra APP producer: 0x4F3 -> struct+0x34/0x38
L.check(W("APP", 0x1E1BF0) == 0xE5840038, "0x4F3: str r0,[r4,#0x38] (size)", R)
L.check(W("APP", 0x1E1BFC) == 0xE5840034, "0x4F3: str r0,[r4,#0x34] (RX buffer pointer)", R)
L.check(W("APP", 0x1E1BE8) == 0xE594002C, "0x4F3: request size from [struct+0x2c] (same field as +0x28/+0x2c pair)", R)
L.check(W("APP", 0x1E1C10) == 0xE59F3490 and pool("APP", 0x1E1C10) == 0x40056798,
        "0x4F3 bulk RX via 0x40056798 (halusbBulkDataRx)", R)
L.check(W("APP", 0x1E1C20) == 0xE59F3484 and pool("APP", 0x1E1C20) == 0x4000DBEC,
        "0x4F3 parses the RX buffer with 0x4000DBEC", R)
L.check(W("APP", 0x1E1C30) == 0xE5950034, "0x4F3 reloads [struct+0x34]", R)
L.check(W("APP", 0x1E1C38) == 0xE3A01C02, "0x4F3: r1 = 0x200 (header length)", R)
L.check(W("APP", 0x1E1C48) == 0xE3A02C3E, "0x4F3: r2 = 0x3E00 (payload capacity)", R)
L.check(W("APP", 0x1E1C50) == 0xE59F045C and pool("APP", 0x1E1C50) == 0x3F000200,
        "0x4F3 copy destination = 0x3F000200", R)
L.check(W("APP", 0x1E1C4C) == 0xE59F33E4 and pool("APP", 0x1E1C4C) == 0x4000CDF0,
        "0x4F3 copies via 0x4000CDF0 (memcpy-shaped helper, body not decoded here)", R)
L.check(W("APP", 0x1E1C54) == 0xE12FFF33, "0x4F3 copy is an indirect call (blx r3)", R)
L.check(W("APP", 0x1E1C64) == 0xE59F0448 and pool("APP", 0x1E1C64) == 0x3F000200,
        "0x4F3 second 0x3F000200 use at 0x401E1C64", R)

# store census in the dispatcher window
def imm_stores(img, lo, hi, offs):
    data = app if img == "APP" else upd
    res = {o: [] for o in offs}
    f = lo
    while f < hi:
        ins = list(L.MD.disasm(data[f:f + 4], L.va(f)))
        if not ins:
            f += 4
            continue
        i = ins[0]
        if i.mnemonic.startswith("str"):
            for op in i.operands:
                if op.type == _cs.arm.ARM_OP_MEM and op.mem.base != 0 and op.mem.disp in res:
                    res[op.mem.disp].append(f)
        f += i.size
    return res


S = imm_stores("APP", 0x1E1200, 0x1E2100, [0x20, 0x28, 0x2c, 0x34, 0x38, 0x3c])
L.check(S[0x28] == [0x1E1B20, 0x1E1CCC, 0x1E1D08],
        "+0x28 stores in dispatcher window: 0x4F6 early, 0x4F4, 0x4F5", R)
L.check(S[0x2c] == [0x1E1B30, 0x1E1B90, 0x1E1CB8, 0x1E1CF4],
        "+0x2c stores: 0x4F6 early, 0x4F1 (shifted payload[12]), 0x4F4, 0x4F5", R)
L.check(S[0x3c] == [0x1E1D74, 0x1E1F6C],
        "+0x3c stores: 0x4F7 payload[8] and the state-6 zero-default", R)
L.check(S[0x34] == [0x1E1BFC, 0x1E1C78], "+0x34 stores: 0x4F3 buffer pointer (two paths)", R)
L.check(S[0x38] == [0x1E1BF0], "+0x38 store: 0x4F3 size", R)
L.check(S[0x20] == [0x1E15A8], "+0x20 store: bRequest 0x70 allocation only", R)

# ============================================================ 4. stub consumer + its checks
L.check(W("APP", 0x1ED070) == 0xE59F30E4 and pool("APP", 0x1ED070) == 0x3F00D000,
        "stub: ldr r3,=0x3F00D000", R)
L.check(W("APP", 0x1ED078) == 0xE5935004 and W("APP", 0x1ED07C) == 0xE5934008,
        "stub: r5=[+4] size ; r4=[+8] pbaseBuf", R)
L.check(W("APP", 0x1ED080) == 0xE5930000, "stub: r0=[+0] pispBuf", R)
L.check(W("APP", 0x1ED088) == 0xE59F30D0 and pool("APP", 0x1ED088) == 0x4002A7BC,
        "stub: phys(pispBuf) via 0x4002A7BC", R)
L.check(W("APP", 0x1ED094) == 0xE59F30C8 and pool("APP", 0x1ED094) == 0x4002A890,
        "stub: phys(pbaseBuf) via 0x4002A890", R)
L.check(W("APP", 0x1ED0D4) == 0xE3A03601, "stub: single-transfer cap = 0x100000 (1 MB)", R)
L.check(W("APP", 0x1ED0DC) == 0xE1530001 and W("APP", 0x1ED0E0) == 0x21A03001,
        "stub: cmp r3,r1 ; movhs r3,r1 (chunk = min(1 MB, remaining))", R)
L.check(W("APP", 0x1ED0E4) == 0xE243E001, "stub: sub lr,r3,#1 (DMA length register = n-1)", R)
L.check([W("APP", 0x1ED0E8), W("APP", 0x1ED0EC), W("APP", 0x1ED0F0)] ==
        [0xE5826048, 0xE582004C, 0xE582E050],
        "stub: DMA reg 0x48 = translated source, 0x4c = translated destination, 0x50 = len-1", R)
L.check(W("APP", 0x1ED114) == 0xE3510000 and W("APP", 0x1ED118) == 0x1AFFFFEF,
        "stub: loop while remaining != 0 (no total-size bound)", R)
L.check(W("APP", 0x1ED124) == 0xE5C32000, "stub: strb #1 to [0x10003000] (DMA/clock enable)", R)
L.check(W("APP", 0x1ED138) == 0xE10F3000 and W("APP", 0x1ED13C) == 0xE203307F,
        "stub: mrs r3,CPSR (R bit=0) ; and r3,r3,#0x7f", R)
L.check(W("APP", 0x1ED140) == 0xE121F003, "stub: msr cpsr_c,r3 (clears I; preserves F/T/mode)", R)
L.check(W("APP", 0x1ED144) == 0xE3540101 and W("APP", 0x1ED148) == 0x1A000001,
        "stub: cmp r4,#0x40000000 ; bne +1", R)
L.check(W("APP", 0x1ED14C) == 0xE59F301C and pool("APP", 0x1ED14C) == 0x40000200,
        "stub: pbase==0x40000000 -> call 0x40000200", R)
L.check(W("APP", 0x1ED154) == 0xE12FFF34, "stub: blx r4 (raw pbaseBuf, not the translated value)", R)
L.check(W("APP", 0x1ED158) == 0xEAFFFFFE, "stub: self-branch trap if the payload returns", R)

# phys helper preconditions (0x4002A7BC)
L.check(W("APP", 0x2A7BC) == 0xE3700107, "phys helper 0x4002A7BC: cmn r0,#0xc0000001", R)
L.check(W("APP", 0x2A7D0) == 0x8A000008, "phys helper: bhi 0x4002A7F8 (only if r0 > 0x3FFFFFFF)", R)
L.check(W("APP", 0x2A800) == 0xE1540A00 and W("APP", 0x2A804) == 0x2AFFFFF2,
        "phys helper: cmp r4,(ret+0x400)<<20 ; bhs error path", R)
L.check(W("APP", 0x2A808) == 0xE314003F and W("APP", 0x2A80C) == 0x1AFFFFF0,
        "phys helper: tst r4,#0x3f ; bne 0x4002A7D4 (64-byte alignment check)", R)
L.check(W("APP", 0x2A830) == 0xE3A00000 and W("APP", 0x2A834) == 0xEA00000D,
        "phys helper 'failure' label 0x4002A830: mov r0,#0 ; b 0x4002A870", R)
L.check(W("APP", 0x2A870) == 0xEBFF7234
        and L.decode_branch(0xEBFF7234, 0x4002A870)[1] == 0x40007148,
        "phys helper: both check paths call 0x40007148 (assert/panic-shaped)", R)
L.check(W("APP", 0x2A874) == 0xE1A00004 and W("APP", 0x2A880) == 0xE3C40101,
        "phys helper: after the check the translation still runs (bic r0,r4,#0x40000000)", R)
L.check(W("APP", 0x7148) == 0xE92D4008 and W("APP", 0x7158) == 0xE1200070,
        "0x40007148 logs then executes bkpt #0 (no clean early return)", R)
L.check(W("APP", 0x2A838) == 0xEBFF60B3, "phys helper second validation block calls 0x40002b0c", R)
L.check(W("APP", 0x2B10) == 0xE5D30872 and W("APP", 0x2B14) == 0xE200001F,
        "0x40002b0c: ldrb r0,[r3,#0x872] ; and r0,r0,#0x1f", R)
L.check(W("APP", 0x2B18) == 0xE1A00300, "0x40002b0c: lsl r0,r0,#6 (DRAM size in MB units)", R)
L.check(W("APP", 0x2A890) == 0xE3700107 and W("APP", 0x2A8B0) == 0xE3A0102C,
        "second helper 0x4002A890 has the same precondition shape (and c7,c5 maintenance)", R)

# 0x3F000000 cannot pass the translation precondition
L.check((0x3F000000 + 0xC0000001) < 2 ** 32 and (0x40000000 + 0xC0000001) >= 2 ** 32,
        "arithmetic: CMN carry = 0 for 0x3F000000 (bhi not taken) and 1 for 0x40000000 (bhi taken)", R)
L.check(0x3F000000 <= 0x3FFFFFFF and 0x40000000 > 0x3FFFFFFF,
        "arithmetic: threshold is 0x3FFFFFFF (0x3F000000 below, 0x40000000 above)", R)

def epilogues(img, lo, hi):
    data = app if img == "APP" else upd
    out = []
    f = lo
    while f < hi:
        ins = list(L.MD.disasm(data[f:f + 4], L.va(f)))
        if not ins:
            f += 4
            continue
        i = ins[0]
        if (i.mnemonic == "pop" and "pc" in i.op_str) or i.mnemonic in ("bx", "mov") and i.op_str.endswith("pc"):
            out.append(f)
        f += i.size
    return out


L.check(epilogues("APP", 0x2A7BC, 0x2A888) == [0x2A884],
        "0x4002A7BC has exactly one epilogue (0x4002A884): checks cannot skip the translation", R)
L.check(epilogues("APP", 0x2A890, 0x2A95C) == [0x2A958],
        "0x4002A890 has exactly one epilogue (0x4002A958)", R)
L.check(W("APP", 0x2A904) == 0xE3A00000 and W("APP", 0x2A908) == 0xEA00000D,
        "0x4002A890 failure label also falls through to the same translation", R)

# UPD stub differences (same protocol; no low-address 0xB34 call)
L.check(W("UPD", 0x123DC) == 0xE59F30E4 and pool("UPD", 0x123DC) == 0x3F00D000,
        "UPD stub loads 0x3F00D000 the same way", R)
L.check(W("UPD", 0x124B8) == 0xE59F3018 and pool("UPD", 0x124B8) == 0x40000200,
        "UPD stub: pbase==0x40000000 special case retained", R)
L.check(pool("UPD", 0x12400) == 0x4007E8CC, "UPD stub: phys(pbaseBuf) via 0x4007E8CC", R)
L.check(W("UPD", 0x124C0) == 0xE12FFF34, "UPD stub: blx r4", R)

# ============================================================ 5. UPD consumer validation
L.check(W("UPD", 0x12C0) == 0xE59F30F0 and pool("UPD", 0x12C0) == 0x3F00D000,
        "UPD consumer: r3 = 0x3F00D000", R)
L.check(W("UPD", 0x12C8) == 0xE593500C, "UPD consumer: r5 = handoff[+0xC] (source pointer)", R)
L.check(W("UPD", 0x12CC) == 0xE5934010, "UPD consumer: r4 = handoff[+0x10] (length)", R)
L.check(W("UPD", 0x12DC) == 0xE3540000, "UPD consumer: cmp r4,#0", R)
L.check(W("UPD", 0x12E0) == 0x13550000, "UPD consumer: cmpne r5,#0", R)
L.check(W("UPD", 0x12E8) == 0xE3540C3E and W("UPD", 0x12EC) == 0x8A00001D,
        "UPD consumer: cmp r4,#0x3e00 ; bhi skip", R)
L.check(W("UPD", 0x12F0) == 0xE3150003 and W("UPD", 0x12F4) == 0x1A00001B,
        "UPD consumer: tst r5,#3 ; bne skip (4-byte alignment)", R)
L.check(W("UPD", 0x12F8) == 0xE1A03E25 and W("UPD", 0x12FC) == 0xE3C33002,
        "UPD consumer: lsr r3,r5,#0x1c ; bic r3,r3,#2", R)
L.check(W("UPD", 0x1300) == 0xE3530008 and W("UPD", 0x1304) == 0x1A000017,
        "UPD consumer: cmp r3,#8 ; bne skip (top nibble in {8,0xA})", R)
L.check(W("UPD", 0x1308) == 0xE0842005 and W("UPD", 0x130C) == 0xE1A02E22,
        "UPD consumer: add r2,r4,r5 ; lsr r2,r2,#0x1c (end address range)", R)
L.check(W("UPD", 0x1314) == 0xE3520008 and W("UPD", 0x1318) == 0x1A000012,
        "UPD consumer: end-address nibble test", R)
L.check(W("UPD", 0x131C) == 0xE1A00005 and W("UPD", 0x1320) == 0xE59F108C,
        "UPD consumer: r0 = source ptr ; r1 = fixed reference", R)
L.check(pool("UPD", 0x1320) == 0x4008F1AD and W("UPD", 0x1324) == 0xEB021B93,
        "UPD consumer: 0x4008F1AD, call 0x40088178", R)
L.check(L.decode_branch(W("UPD", 0x1324), 0x40001324)[1] == 0x40088178,
        "hand decoder: 0x40001324 -> 0x40088178 (memcmp)", R)
L.check(W("UPD", 0x1328) == 0xE2506000 and W("UPD", 0x132C) == 0x1A00000D,
        "UPD consumer: subs r6,r0,#0 ; bne skip (memcmp must equal 0)", R)
L.check(upd[0x8F1AD:0x8F1B5] == b"DRAMPAR3",
        "reference bytes at 0x4008F1AD are the 8-byte tag 'DRAMPAR3'", R)
L.check(W("UPD", 0x1340) == 0xE59F0068 and pool("UPD", 0x1340) == 0x3F000200,
        "UPD consumer: memcpy destination = 0x3F000200", R)
L.check(W("UPD", 0x1344) == 0xEB021B9A, "UPD consumer: bl 0x400881B4 (memcpy)", R)
L.check(W("UPD", 0x1348) == 0xE284043F and W("UPD", 0x1350) == 0xE2800C02,
        "UPD consumer: r0 = 0x3F000200 + len", R)
L.check(W("UPD", 0x1354) == 0xE2642C3E, "UPD consumer: r2 = 0x3e00 - len (zero-fill up to 0x3F004000)", R)
L.check((0x3F000200 + 0x3E00) == 0x3F004000,
        "arithmetic: copy + zero-fill ends exactly at the page-table base 0x3F004000", R)
L.check(W("UPD", 0x1358) == 0xEB021BB4, "UPD consumer: bl 0x40088230 (memset)", R)

# gate + pre-check in the startup task
L.check(W("UPD", 0x1298) == 0xE59F310C and pool("UPD", 0x1298) == 0x10001000,
        "startup task: r3 = 0x10001000", R)
L.check(W("UPD", 0x129C) == 0xE5933300, "startup task: ldr r3,[r3,#0x300] (= 0x10001300)", R)
L.check(W("UPD", 0x12A4) == 0x1A000037, "startup task: bne 0x40001388 when 0x10001300 != 0", R)
L.check(W("UPD", 0x12A8) == 0xE59F0100 and pool("UPD", 0x12A8) == 0x3F000200,
        "startup task: pre-check reads 0x3F000200", R)
L.check(W("UPD", 0x12AC) == 0xE59F1100 and pool("UPD", 0x12AC) == 0x4008F1AD,
        "startup task: compares 0x3F000200 with 'DRAMPAR3'", R)
L.check(W("UPD", 0x12B0) == 0xE3A02008 and W("UPD", 0x12B8) == 0xE3500000,
        "startup task: memcmp length 8 ; cmp result", R)
L.check(W("UPD", 0x12BC) == 0x0A00002F, "startup task: beq 0x40001380 when the tag is already present", R)

# the memcmp body
L.check(W("UPD", 0x88178) == 0xE52D4004 and W("UPD", 0x8817C) == 0xE3A03000,
        "0x40088178 begins 'str r4,[sp,#-4]! ; mov r3,#0'", R)
L.check(W("UPD", 0x88184) == 0xE7D04003 and W("UPD", 0x88194) == 0xE154000C,
        "0x40088178 body: byte load + compare loop", R)
L.check(W("UPD", 0x881A0) == 0xE1530002 and W("UPD", 0x881A4) == 0x1AFFFFF6,
        "0x40088178 body: length loop (cmp r3,r2 ; bne)", R)

print("=== handoff graph (edges as asserted above) ===")
print("host bRequest 0xFD payload u32[0/4]        -> struct+0x28 / struct+0x2c        DIRECT (0x401E1B20/1B30)")
print("host bRequest 0xFD payload u32[8]           -> struct+0x3c                      DIRECT (0x401E1D74)")
print("struct+0x3c == 0                            -> 0x40000000 (default)             DIRECT (0x401E1F6C)")
print("struct+0x20 (malloc 0x10000)                -> wrapper arg r1                  DATA FLOW (0x401E1FCC)")
print("struct+0x28/0x2c/0x3c                       -> wrapper args r0/r2/r3           DATA FLOW (0x401E1FC8..1FD4)")
print("wrapper                                     -> 0x3F00D000 +0/+4/+8/+0xC/+0x10  DIRECT (0x401EB37C..394)")
print("struct+0x34/+0x38 (0x4F3 RX buffer/size)    -> handoff +0xC/+0x10               DATA FLOW (0x40FD0D84/88)")
print("struct+0x34/0x38                            -> 0x3F000200 copy (0x200/0x3E00)   DATA FLOW (0x401E1C50)")
print("handoff +0/+4/+8                           -> stub DMA src/dst/len regs        DATA FLOW (0x401ED078..0F0)")
print("handoff +8 (raw)                            -> blx r4                           DIRECT (0x401ED154)")
print("handoff +0xC/+0x10 (UPD)                    -> validated copy to 0x3F000200     DIRECT (0x400012C8..1344)")
print("device #1 [obj+0x60] byte content           -> base+0x800 -> 0x3F000000         UNKNOWN method (0x401E1F90)")

sys.exit(L.summarize(R, "t051_handoff"))
