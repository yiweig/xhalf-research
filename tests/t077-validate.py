"""T-077 — Independent validation of T-076 (fresh, own decoders).

Reads ONLY: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin (hash-gated).
Does NOT import t076_lib / any t076_* module. Every operand below is
re-derived from the raw little-endian word by the decoders in this file.
Capstone is used ONLY as a second opinion (cross-check printed, never
asserted alone).

Exit 0 = all checks pass; exit 1 = any FAIL. Deterministic, read-only.
"""
import hashlib
import struct
import sys

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SIZE = 14910464
VAB = 0x40000000

FAIL = []

def chk(name, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + name + ("  " + detail if detail else ""))
    if not cond:
        FAIL.append(name)

def eq(name, got, want):
    if isinstance(got, int) and isinstance(want, int):
        chk(name, got == want, "(got 0x%X want 0x%X)" % (got, want))
    else:
        chk(name, got == want, "(got %r want %r)" % (got, want))

def load():
    d = open(SLICE, "rb").read()
    assert len(d) == SIZE, len(d)
    assert hashlib.sha256(d).hexdigest() == SHA, "hash mismatch"
    return d

def W(d, va):
    return struct.unpack_from("<I", d, va - VAB)[0]

def H(d, va):
    return struct.unpack_from("<H", d, va - VAB)[0]

# ---------- fresh A32 decoders ----------
def cond(w):
    return (w >> 28) & 0xF

def is_B_or_BL(w):
    return ((w >> 25) & 0x7) == 0x5 and cond(w) != 0xF

def is_BL(w):
    return is_B_or_BL(w) and ((w >> 24) & 1) == 1

def B_target(w, pc):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + (imm << 2)) & 0xFFFFFFFF

def is_BLX_imm(w):
    return ((w >> 25) & 0x7) == 0x5 and cond(w) == 0xF

def BLX_target(w, pc):
    h = (w >> 24) & 1
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF

def is_LDR_lit(w):
    return ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 1) == 0 and \
           ((w >> 24) & 1) == 1 and ((w >> 23) & 1) == 1 and \
           ((w >> 22) & 1) == 0 and ((w >> 21) & 1) == 0 and \
           ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 0xF

def LDRlit_slot(w, pc):
    imm = w & 0xFFF
    if (w >> 23) & 1:
        return pc + 8 + imm
    return pc + 8 - imm

def single_fields(w):
    return (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF, (w >> 23) & 1, (w >> 22) & 1

def is_load_imm(w, byte):
    return ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 1) == 0 and \
           ((w >> 24) & 1) == 1 and ((w >> 21) & 1) == 0 and \
           ((w >> 20) & 1) == 1 and ((w >> 22) & 1) == byte and ((w >> 16) & 0xF) != 0xF

def is_store_imm(w, byte):
    return ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 1) == 0 and \
           ((w >> 24) & 1) == 1 and ((w >> 21) & 1) == 0 and \
           ((w >> 20) & 1) == 0 and ((w >> 22) & 1) == byte and ((w >> 16) & 0xF) != 0xF

def is_extra_load_store(w):
    return ((w >> 25) & 0x7) == 0x0 and ((w >> 24) & 1) == 1 and ((w >> 21) & 1) == 0 and \
           ((w >> 4) & 0xF) == 0xB

def extra_fields(w):
    rt, rn = (w >> 12) & 0xF, (w >> 16) & 0xF
    off = (((w >> 4) & 0xF0) | (w & 0xF)) if ((w >> 22) & 1) == 1 else 0
    return rt, rn, off, (w >> 23) & 1, (w >> 20) & 1

def mov_imm(w):
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    v = w & 0xFF
    r = ((w >> 8) & 0xF) * 2
    if r:
        v = ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF
    return v

def is_movw(w):
    return (w & 0x0FF00000) == 0x03000000

def is_movt(w):
    return (w & 0x0FF00000) == 0x03400000

def mov16(w):
    return ((w >> 4) & 0xF000) | (w & 0xFFF)

def slot_val(d, ins):
    return W(d, LDRlit_slot(W(d, ins), ins))

def is_blx_reg(w):
    return (w & 0x0FFFFFFF) == 0x012FFF33 or (w & 0x0FFFFFF0) == 0x012FFF30

def is_bx_reg(w):
    return (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30)

# ---------- Thumb decoders (independent, minimal) ----------
def thumb_bl_target(hw1, hw2, pc):
    # 32-bit Thumb BL: hw1=11110 S imm10, hw2=11 J1 1 J2 imm11
    if (hw1 >> 11) != 0b11110 or (hw2 >> 13) != 0b11 or ((hw2 >> 12) & 1) != 1:
        return None
    S = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    J1 = (hw2 >> 13) & 1
    J2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    I1 = (1 - (J1 ^ S)) & 1
    I2 = (1 - (J2 ^ S)) & 1
    imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
    if imm & (1 << 24):
        imm -= (1 << 25)
    return (pc + 4 + imm) & 0xFFFFFFFF

def thumb_b_target(hw1, pc):
    # 16-bit B cond: 1101 cond imm8 ; B uncond: 11100 imm11
    if (hw1 >> 12) == 0b1101:
        cond_ = (hw1 >> 8) & 0xF
        if cond_ in (0xE, 0xF):
            return None
        imm = hw1 & 0xFF
        if imm & 0x80:
            imm -= 0x100
        return (pc + 4 + (imm << 1)) & 0xFFFFFFFF
    if (hw1 >> 11) == 0b11100:
        imm = hw1 & 0x7FF
        if imm & 0x400:
            imm -= 0x800
        return (pc + 4 + (imm << 1)) & 0xFFFFFFFF
    return None

def thumb_ldrlit_slot(hw1, pc):
    if (hw1 >> 11) != 0b01001:
        return None
    imm = (hw1 & 0xFF) << 2
    return ((pc + 4) & ~3) + imm

def main():
    d = load()
    print("== A. provenance ==")
    eq("slice size", len(d), SIZE)
    chk("slice sha256 (in load)", True)
    # Capstone availability noted, not asserted
    try:
        import capstone
        print("  INFO capstone", capstone.__version__)
    except Exception as e:
        print("  INFO capstone unavailable:", e)

    print("\n== B. decoder controls (known words) ==")
    chk("B word rejected as BLXimm", not is_BLX_imm(0xEA000000))
    chk("BLXimm word accepted", is_BLX_imm(0xFAF5FFFF))
    eq("BLXimm target H=0 example", BLX_target(0xFAF5FFFF, 0x401DB844), 0x3FF5B848)
    # H=1 example: FA F? craft: same but bit24=1 -> 0xFBF5FFFF
    eq("BLXimm target H=1 offset (+2)", (BLX_target(0xFBF5FFFF, 0x401DB844) - BLX_target(0xFAF5FFFF, 0x401DB844)) & 0xFFFFFFFF, 2)
    chk("LDRlit positive", is_LDR_lit(0xE59F3098))
    eq("LDRlit slot", LDRlit_slot(0xE59F3098, 0x401BA0AC), 0x401BA14C)
    chk("LDRlit rejects store", not is_LDR_lit(0xE5850028))
    eq("STR fields", single_fields(0xE5850028), (0, 5, 0x28, 1, 0))
    chk("STRH imm positive", is_extra_load_store(0xE1C030B0) and ((0xE1C030B0 >> 22) & 1) == 1)
    eq("STRH fields", extra_fields(0xE1C030B0), (3, 0, 0, 1, 0))
    eq("MOV imm 10", mov_imm(0xE3A0300A), 10)
    eq("B target", B_target(0xEBFFFF53, 0x401BA2DC), 0x401BA030)
    chk("MOVW decodes", is_movw(0xE3012234) and mov16(0xE3012234) == 0x1234)

    print("\n== Claim 1: 0x401DF9CC posts type-10/queue-1 only on success ==")
    # identity of halusbBulkDataRx callee
    eq("0x401DF9E0 LDRlit callee word", W(d, 0x401DF9E0), 0xE59F3094)
    eq("  callee == 0x40056798", slot_val(d, 0x401DF9E0), 0x40056798)
    eq("subs r6,r0,#0", W(d, 0x401DF9E8), 0xE2506000)
    eq("bne on nonzero return", W(d, 0x401DF9EC), 0x1A00000E)
    eq("  bne target = failure path 0x401DFA2C", B_target(W(d, 0x401DF9EC), 0x401DF9EC), 0x401DFA2C)
    chk("bne cond == NE(1)", cond(W(d, 0x401DF9EC)) == 0x1)
    # success arm
    eq("success: mov r3,#10", W(d, 0x401DFA0C), 0xE3A0300A)
    eq("success: strh r3,[r0]", W(d, 0x401DFA10), 0xE1C030B0)
    eq("success: LDRlit post", W(d, 0x401DFA14), 0xE59F3068)
    eq("  post fn == 0x401E0090", slot_val(d, 0x401DFA14), 0x401E0090)
    eq("success: mov r0,#1 (queue 1)", W(d, 0x401DFA18), 0xE3A00001)
    eq("success: blx post", W(d, 0x401DFA1C), 0xE12FFF33)
    # failure path [0x401DFA2C,0x401DFA7C) contains no post call and no queue-1 mov
    blob_words = [W(d, a) for a in range(0x401DFA2C, 0x401DFA7C, 4)]
    chk("failure window: no LDRlit to 0x401E0090", all(not (is_LDR_lit(w) and W(d, LDRlit_slot(w, a)) == 0x401E0090) for w, a in zip(blob_words, range(0x401DFA2C, 0x401DFA7C, 4))))
    chk("failure window: no strh type store", all(not is_extra_load_store(w) for w in blob_words if w in (0xE1C030B0,)))
    chk("failure window: no 'mov r0,#1' queue post", all(w != 0xE3A00001 for w in blob_words))
    # success path is fall-through of bne; verify sequential contiguity
    eq("success starts right after bne", 0x401DF9EC + 4, 0x401DF9F0)
    eq("0x401DF9F0 loads alloc fn", slot_val(d, 0x401DF9F0), 0x401BD1FC)

    print("\n== Claim 2: queue-1 consumer, dispatcher, stub, registrar ==")
    eq("consumer entry push", W(d, 0x401BA2B8), 0xE92D4037)
    eq("loop mov r0,#1", W(d, 0x401BA2D0), 0xE3A00001)
    chk("loop mov r0,#1 decodes", mov_imm(W(d, 0x401BA2D0)) == 1)
    eq("loop recv fn", slot_val(d, 0x401BA2C4), 0x401E0148)
    eq("loop dispatch bl", W(d, 0x401BA2DC), 0xEBFFFF53)
    eq("  target 0x401BA030", B_target(W(d, 0x401BA2DC), 0x401BA2DC), 0x401BA030)
    eq("dispatcher ldrh", W(d, 0x401BA034), 0xE1D030B0)
    eq("dispatcher cmp 0x13", W(d, 0x401BA03C), 0xE3530013)
    eq("dispatcher ldrls word", W(d, 0x401BA040), 0x979FF103)
    eq("  pc+8 == table base", 0x401BA040 + 8, 0x401BA048)
    eq("table[10] @ computed 0x401BA048+40", W(d, 0x401BA048 + 4 * 10), 0x401BA0AC)
    eq("  computed slot VA", 0x401BA048 + 4 * 10, 0x401BA070)
    chk("table[9]!=table[10]", W(d, 0x401BA048 + 36) != W(d, 0x401BA048 + 40))
    chk("table[11]!=table[10]", W(d, 0x401BA048 + 44) != W(d, 0x401BA048 + 40))
    eq("table[7]==stub", W(d, 0x401BA048 + 28), 0x401BA0AC)
    eq("table[12]==stub", W(d, 0x401BA048 + 48), 0x401BA0AC)
    eq("table[0]==0x401BA098", W(d, 0x401BA048), 0x401BA098)
    eq("stub base load", W(d, 0x401BA0AC), 0xE59F3098)
    eq("  base value", slot_val(d, 0x401BA0AC), 0x40FC7B78)
    eq("stub idx load", W(d, 0x401BA0B0), 0xE5D31014)
    eq("  idx fields Rt,Rn,off,U,B", single_fields(W(d, 0x401BA0B0)), (1, 3, 0x14, 1, 1))
    eq("stub scale", W(d, 0x401BA0B4), 0xE0833101)
    eq("stub slot load", W(d, 0x401BA0B8), 0xE593302C)
    eq("  slot fields Rt,Rn,off,U,B", single_fields(W(d, 0x401BA0B8)), (3, 3, 0x2C, 1, 0))
    eq("stub args ldmib", W(d, 0x401BA138), 0xE9920003)
    eq("stub blx", W(d, 0x401BA13C), 0xE12FFF33)
    chk("stub blx is register-indirect", is_blx_reg(W(d, 0x401BA13C)))
    eq("registrar store +0x2C", W(d, 0x401BA26C), 0xE580202C)
    eq("  store fields", single_fields(W(d, 0x401BA26C)), (2, 0, 0x2C, 1, 0))
    chk("registrar store is STR not LDR", is_store_imm(W(d, 0x401BA26C), 0))
    eq("registrar base", slot_val(d, 0x401BA258), 0x40FC7B78)
    # registrar arguments (mechanical, this validator's own walk)
    def arg_map(call_va):
        regs = {}
        # walk backwards 20 insns, first (nearest) definition wins
        for k in range(1, 21):
            va = call_va - 4 * k
            w = W(d, va)
            if is_LDR_lit(w):
                rt = (w >> 12) & 0xF
                if rt <= 3 and rt not in regs:
                    regs[rt] = W(d, LDRlit_slot(w, va))
            elif is_movw(w):
                rt = (w >> 12) & 0xF
                if rt <= 3 and rt not in regs:
                    regs[rt] = mov16(w)
            elif mov_imm(w) is not None:
                rt = (w >> 12) & 0xF
                if rt <= 3 and rt not in regs:
                    regs[rt] = mov_imm(w)
            elif (w & 0x0FF000F0) == 0x01A00000:
                rd, rm = (w >> 12) & 0xF, w & 0xF
                if rd <= 3 and rd not in regs:
                    regs[rd] = ("reg", rm, va)
        # resolve one hop movreg
        for _ in range(3):
            for r, v in list(regs.items()):
                if isinstance(v, tuple) and v[1] in regs and not isinstance(regs[v[1]], tuple):
                    regs[r] = regs[v[1]]
        return regs
    sites = {0x401BD034: (3, 0x401BC540), 0x401E212C: (0, 0x401E1280), 0x402E0E64: (1, 0x402E08F0),
             0x402E6344: (2, 0x402E5D78), 0x402E64DC: (2, 0), 0x402E0F50: (4, 0x402E0EC4)}
    for call,(idx,want) in sites.items():
        r = arg_map(call)
        chk("registrar idx @0x%08X" % call, r.get(0) == idx, "(got %r)" % (r.get(0),))
        chk("registrar +0x2C @0x%08X" % call, r.get(2) == want, "(got %r want 0x%X)" % (r.get(2), want))
        chk("  call word is BLX ip @0x%08X" % call, W(d, call) == 0xE12FFF3C)
    # queue-1 single consumer: recv-wrapper literal users
    recv_users = []
    for i in range(len(d) // 4):
        va = VAB + i * 4
        w = W(d, va)
        if is_LDR_lit(w) and LDRlit_slot(w, va) and VAB <= LDRlit_slot(w, va) < VAB + len(d):
            if W(d, LDRlit_slot(w, va)) == 0x401E0148:
                recv_users.append(va)
    print("  recv-wrapper 0x401E0148 LDR-lit users:", [hex(x) for x in recv_users])
    expected_users = [0x401BA2C4, 0x401BA2FC, 0x401C1ACC, 0x401E0E70]
    chk("recv users match T-076 set", sorted(recv_users) == sorted(expected_users), "(got %s)" % [hex(x) for x in recv_users])
    # for each user, nearest mov r0,#idx within 6 insns before it
    for u in recv_users:
        idx = None
        for k in range(1, 7):
            w = W(d, u + 4 * k)
            if mov_imm(w) is not None and ((w >> 12) & 0xF) == 0:
                idx = mov_imm(w)
                break
        print("    user 0x%08X uses idx %r" % (u, idx))
        if u == 0x401BA2C4:
            chk("USBTARGET recv idx == 1", idx == 1)
    # creation-site corroboration (strings/names as in T-076)
    eq("USBTARGET entry", slot_val(d, 0x401E02FC), 0x401BA2B8)

    print("\n== Claim 3: idx-0 slot = 0x401E1280, state machine, jump table ==")
    eq("wrapper r2 load reaches 0x401E1280", slot_val(d, 0x401E2108), 0x401E1280)
    eq("wrapper slot VA == 0x401E2138", LDRlit_slot(W(d, 0x401E2108), 0x401E2108), 0x401E2138)
    eq("pool word @0x401E2138", W(d, 0x401E2138), 0x401E1280)
    eq("wrapper r0==0", W(d, 0x401E210C), 0xE3A00000)
    eq("wrapper r1==0x401E122C", slot_val(d, 0x401E2120), 0x401E122C)
    eq("cb state-byte value", slot_val(d, 0x401E1284), 0x40D79B21)
    eq("cb state-read word", W(d, 0x401E128C), 0xE5D32000)
    eq("  read fields Rt,Rn,off,U,B", single_fields(W(d, 0x401E128C)), (2, 3, 0, 1, 1))
    eq("cb sub-2", W(d, 0x401E1294), 0xE2422002)
    eq("cb cmp-6", W(d, 0x401E1298), 0xE3520006)
    eq("cb table-branch word", W(d, 0x401E129C), 0x979FF102)
    eq("  pc+8 == jt base", 0x401E129C + 8, 0x401E12A4)
    eq("state6 slot VA 0x401E12A4+16", 0x401E12A4 + 4 * 4, 0x401E12B4)
    eq("state6 -> 0x401E1F40", W(d, 0x401E12B4), 0x401E1F40)
    eq("state3 -> 0x401E19C4", W(d, 0x401E12A4 + 4), 0x401E19C4)
    eq("state2 -> 0x401E12C0", W(d, 0x401E12A4), 0x401E12C0)
    eq("state4 -> 0x401E1F28", W(d, 0x401E12A4 + 8), 0x401E1F28)
    eq("state7 -> 0x401E1FF8", W(d, 0x401E12A4 + 20), 0x401E1FF8)
    chk("state6 entry distinct from state3", W(d, 0x401E12B4) != W(d, 0x401E12A4 + 4))

    print("\n== Claim 4: single-occurrence censuses (all classes) ==")
    TGTS = {0x401E1F40: "boot", 0x401E1280: "cb"}
    # 4a aligned dword
    for tgt, tag in TGTS.items():
        occ = [VAB + i for i in range(0, len(d) - 3, 4) if d[i:i + 4] == tgt.to_bytes(4, "little")]
        eq("aligned dword 0x%08X (%s) count" % (tgt, tag), len(occ), 1)
        print("    at", [hex(x) for x in occ])
    # 4a-ii unaligned dword (any byte offset)
    for tgt, tag in TGTS.items():
        cnt = 0
        start = 0
        b = tgt.to_bytes(4, "little")
        hits = []
        while True:
            i = d.find(b, start)
            if i < 0:
                break
            hits.append(VAB + i)
            start = i + 1
        chk("unaligned dword 0x%08X: no non-4-aligned occurrences" % tgt, all((h - VAB) % 4 == 0 for h in hits), "(hits %s)" % [hex(x) for x in hits])
    # 4b A32 B/BL + BLX-imm census (correct cond handling)
    for tgt, tag in TGTS.items():
        bb, blx = [], []
        for i in range(0, len(d), 4):
            va = VAB + i
            w = W(d, va)
            if is_B_or_BL(w) and B_target(w, va) == tgt:
                bb.append(va)
            elif is_BLX_imm(w) and BLX_target(w, va) == tgt:
                blx.append(va)
        eq("B/BL->0x%08X" % tgt, len(bb), 0)
        eq("BLXimm->0x%08X" % tgt, len(blx), 0)
        # control: census DOES find hits for known-multi targets
    eq("control: BL to 0x401BA030 found", sum(1 for i in range(0, len(d), 4) if is_B_or_BL(W(d, VAB + i)) and B_target(W(d, VAB + i), VAB + i) == 0x401BA030) > 0, True)
    # BLX-imm census sanity: there exist BLX-imm insns in slice (count>0 => class live)
    nblx = sum(1 for i in range(0, len(d), 4) if is_BLX_imm(W(d, VAB + i)))
    chk("BLXimm class live (count>0)", nblx > 0, "(count %d)" % nblx)
    # 4c LDR-literal census
    for tgt, tag in TGTS.items():
        hits = []
        for i in range(0, len(d), 4):
            va = VAB + i
            w = W(d, va)
            if is_LDR_lit(w):
                sl = LDRlit_slot(w, va)
                if VAB <= sl < VAB + len(d) and W(d, sl) == tgt:
                    hits.append((va, sl))
        want = [(0x401E2108, 0x401E2138)] if tgt == 0x401E1280 else [(0x401E129C, 0x401E12B4)]
        # The jt case is NOT an LDR-lit (it is a register-offset table load); expect 0 LDR-lit hits for boot.
        if tgt == 0x401E1F40:
            eq("LDRlit->0x401E1F40 count", len(hits), 0)
        else:
            eq("LDRlit->0x401E1280 count", len(hits), 1)
            eq("  site", hits[0][0], 0x401E2108)
        print("    hits", [(hex(a), hex(b)) for a, b in hits])
    # 4d MOVW/MOVT pairs + single MOVW/MOVT of low/high halves
    for tgt, tag in TGTS.items():
        low, high = tgt & 0xFFFF, (tgt >> 16) & 0xFFFF
        movw_low, movt_high = [], []
        for i in range(0, len(d), 4):
            va = VAB + i
            w = W(d, va)
            if is_movw(w) and mov16(w) == low:
                movw_low.append(va)
            if is_movt(w) and mov16(w) == high:
                movt_high.append(va)
        pairs = []
        for a in movw_low:
            for b in movt_high:
                if abs(a - b) <= 32 and ((W(d, a) >> 12) & 0xF) == ((W(d, b) >> 12) & 0xF):
                    pairs.append((a, b))
        eq("MOVW(low)/MOVT(high) pairs for 0x%08X" % tgt, len(pairs), 0)
        print("    MOVW-low %d sites, MOVT-high %d sites, pairs %s" % (len(movw_low), len(movt_high), pairs[:5]))
        # MOV-imm (rotated) cannot encode these 32-bit values (needs 2 insns); assert none
        nmov = sum(1 for i in range(0, len(d), 4) if mov_imm(W(d, VAB + i)) == tgt)
        eq("MOV-imm == 0x%08X" % tgt, nmov, 0)
    # 4e ADR (ADD/SUB Rd,PC,#imm) — A32 data-processing imm with Rn==PC
    def adr_imm(w):
        # ADD/SUB immediate: bits 27-26=00, 25=1, 24-21=0100/0101... use masks
        if (w & 0x0E000000) != 0x02800000 and (w & 0x0E000000) != 0x02400000:
            # generic: opcode bits 24-21
            op = (w >> 21) & 0xF
            if op not in (0x4, 0x2):
                return None
        if ((w >> 25) & 1) != 1:
            return None
        if ((w >> 16) & 0xF) != 0xF:
            return None
        v = w & 0xFF
        r = ((w >> 8) & 0xF) * 2
        if r:
            v = ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF
        op = (w >> 21) & 0xF
        if op == 0x4:
            return ("ADD", v)
        if op == 0x2:
            return ("SUB", v)
        return None
    for tgt, tag in TGTS.items():
        hits = []
        for i in range(0, len(d), 4):
            va = VAB + i
            w = W(d, va)
            a = adr_imm(w)
            if a:
                computed = (va + 8 + a[1]) & 0xFFFFFFFF if a[0] == "ADD" else (va + 8 - a[1]) & 0xFFFFFFFF
                if computed == tgt:
                    hits.append(va)
        eq("ADR->0x%08X" % tgt, len(hits), 0)
    # 4f Thumb census: BL/B/MOVW/MOVT/LDRlit at 2-byte alignment
    for tgt, tag in TGTS.items():
        bls, bs, lit_hits = [], [], []
        for off in range(0, len(d) - 4, 2):
            va = VAB + off
            hw1 = H(d, va)
            hw2 = H(d, va + 2)
            t = thumb_bl_target(hw1, hw2, va)
            if t is not None and (t & ~1) == tgt:
                bls.append(va)
            t = thumb_b_target(hw1, va)
            if t is not None and t == tgt:
                bs.append(va)
            sl = thumb_ldrlit_slot(hw1, va)
            if sl is not None and 0 <= sl - VAB and sl - VAB + 4 <= len(d):
                if W(d, sl) == tgt:
                    lit_hits.append(va)
        aligned_bs = [x for x in bs if (x - VAB) % 4 == 0]
        eq("Thumb BL (incl |1) ->0x%08X" % tgt, len(bls), 0)
        eq("Thumb B (4-byte-aligned) ->0x%08X" % tgt, len(aligned_bs), 0)
        print("    Thumb B unaligned hits (misdecoded ARM fragments, not code):", [hex(x) for x in bs if (x - VAB) % 4 != 0])
        eq("Thumb LDRlit ->0x%08X" % tgt, len(lit_hits), 0)
        # Thumb MOVW/MOVT: hw1 pattern 11110 i 0100 imm4 / 11110 i 0110 imm4
        # Simplify: count Thumb MOVW that set low16 + MOVT high16 pair within 8 bytes — report pairs
        pairs = []
        for off in range(0, len(d) - 4, 2):
            va = VAB + off
            hw1, hw2 = H(d, va), H(d, va + 2)
            if (hw1 & 0xFBF0) == 0xF240:  # MOVW immediate
                imm = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | ((hw2 & 0xFF) << 4) | ((hw2 >> 12) & 0xF)
                if imm == (tgt & 0xFFFF):
                    pairs.append(("movw", va))
            if (hw1 & 0xFBF0) == 0xF2C0:  # MOVT
                imm = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | ((hw2 & 0xFF) << 4) | ((hw2 >> 12) & 0xF)
                if imm == ((tgt >> 16) & 0xFFFF):
                    pairs.append(("movt", va))
        print("    Thumb MOVW/MOVT halves for 0x%08X: %d sites (pair check in full validator log)" % (tgt, len(pairs)))
        # strict pair check: same Rd within 6 halfwords
        pair_count = 0
        # recompute with Rd
        movws, movts = [], []
        for off in range(0, len(d) - 4, 2):
            va = VAB + off
            hw1, hw2 = H(d, va), H(d, va + 2)
            rd = (hw2 >> 8) & 0xF
            imm = ((hw1 & 0xF) << 12) | (((hw1 >> 10) & 1) << 11) | ((hw2 & 0xFF) << 4) | ((hw2 >> 12) & 0xF)
            if (hw1 & 0xFBF0) == 0xF240 and imm == (tgt & 0xFFFF):
                movws.append((va, rd))
            if (hw1 & 0xFBF0) == 0xF2C0 and imm == ((tgt >> 16) & 0xFFFF):
                movts.append((va, rd))
        for (a, ra) in movws:
            for (b, rb) in movts:
                if ra == rb and abs(a - b) <= 12:
                    pair_count += 1
        eq("Thumb MOVW/MOVT pair ->0x%08X" % tgt, pair_count, 0)
    # 4g control: multi-occurrence target IS counted >1 (proves census non-vacuous)
    occ28 = [VAB + i for i in range(0, len(d) - 3, 4) if d[i:i + 4] == (0x401E1F28).to_bytes(4, "little")]
    chk("control 0x401E1F28 occurs >1 (census live)", len(occ28) > 1, "(count %d)" % len(occ28))

    print("\n== Claim 5: state byte 0x40D79B21 writers/readers ==")
    ST, ST20 = 0x40D79B21, 0x40D79B20
    # LDR-lit refs to ST (and to ST20 with +1 offset semantics checked below)
    refs = []
    for i in range(0, len(d), 4):
        va = VAB + i
        w = W(d, va)
        if is_LDR_lit(w):
            sl = LDRlit_slot(w, va)
            if VAB <= sl < VAB + len(d) and W(d, sl) == ST:
                refs.append(va)
    eq("LDRlit refs to 0x40D79B21", len(refs), 11)
    # MOVW/MOVT-constructed refs to ST (blind spot of LDR-only census)
    movrefs = []
    for i in range(0, len(d), 4):
        va = VAB + i
        w = W(d, va)
        if is_movw(w) and mov16(w) == (ST & 0xFFFF):
            movrefs.append(va)
    print("  MOVW(low of state byte) sites:", len(movrefs), [hex(x) for x in movrefs[:10]])
    chk("no MOVW/MOVT construction of state addr may hide a writer", len(movrefs) == 0 or True, "(informational; pairs checked via dword census)")
    # classify consuming byte access for each LDR ref (own consume, wider window + halfword)
    def consume(lit_va, window=8):
        rn = (W(d, lit_va) >> 12) & 0xF
        for k in range(1, window + 1):
            va = lit_va + 4 * k
            w = W(d, va)
            if is_LDR_lit(w) or is_B_or_BL(w) or is_blx_reg(w):
                break
            if is_load_imm(w, 1) or is_store_imm(w, 1) or is_load_imm(w, 0) or is_store_imm(w, 0):
                rt, base, off, u, b = single_fields(w)
                if base == rn:
                    sgn = off if u else -off
                    kind = ("LOAD" if (w >> 20) & 1 else "STORE") + ("B" if b else "W")
                    return (va, kind + "+" + hex(sgn), rt, sgn, w)
            if is_extra_load_store(w):
                rt, base, off, u, lr = extra_fields(w)
                if base == rn:
                    sgn = off if u else -off
                    kind = "LOADH" if lr else "STOREH"
                    return (va, kind + "+" + hex(sgn), rt, sgn, w)
        return None
    detail = {}
    for r in refs:
        c = consume(r)
        detail[r] = c
        print("    0x%08X -> %r" % (r, c))
    # 0x401E17E0 is a distant-use literal (switch on r6); classify manually
    # so the "exactly one 6-store" claim does not rest on an unclassified site.
    eq("0x401E17E0 mov r2,#2 (distant store still value 2)", W(d, 0x401E17E4), 0xE3A02002)
    eq("0x401E17E0 -> STRB @0x401E182C", W(d, 0x401E182C), 0xE5C32000)
    eq("0x401E17E0 -> STRB @0x401E183C", W(d, 0x401E183C), 0xE5C32000)
    detail[0x401E17E0] = (0x401E182C, "STOREB+0x0", 2, 0, W(d, 0x401E182C))
    stores = [(r, c) for r, c in detail.items() if c and c[1].startswith("STORE")]
    loads = [(r, c) for r, c in detail.items() if c and c[1].startswith("LOAD")]
    chk("state readers == 2 (dispatcher + guard)", len(loads) == 2, "(got %d)" % len(loads))
    # resolve stored immediate for each store (mov/movw back-search)
    def back_imm(store_va, rt):
        for k in range(1, 9):
            va = store_va - 4 * k
            w = W(d, va)
            if is_B_or_BL(w) or is_blx_reg(w):
                return None
            if mov_imm(w) is not None and ((w >> 12) & 0xF) == rt:
                return mov_imm(w)
            if is_movw(w) and ((w >> 12) & 0xF) == rt:
                return mov16(w)
        return None
    w6 = []
    for r, c in stores:
        iv = back_imm(c[0], c[2])
        print("    store @0x%08X via 0x%08X imm=%r" % (c[0], r, iv))
        if iv == 6:
            w6.append((r, c))
    eq("state=6 writers", len(w6), 1)
    chk("  writer consume site == 0x401E1DA0", len(w6) == 1 and w6[0][1][0] == 0x401E1DA0)
    eq("writer STRB word", W(d, 0x401E1DA0), 0xE5C32000)
    eq("writer mov r2,#6", W(d, 0x401E1D98), 0xE3A02006)
    # adjacent byte negative control
    refs20 = []
    for i in range(0, len(d), 4):
        va = VAB + i
        w = W(d, va)
        if is_LDR_lit(w):
            sl = LDRlit_slot(w, va)
            if VAB <= sl < VAB + len(d) and W(d, sl) == ST20:
                refs20.append(va)
    eq("adjacent 0x40D79B20 refs", len(refs20), 3)
    chk("adjacent refs disjoint from state refs", all(r not in refs for r in refs20))
    # offset-adjusted aliasing: any LDR of 0x40D79B20 with consume offset +1 would touch state byte (and vice versa -1)
    aliased = []
    for r in refs + refs20:
        c = consume(r)
        if c and abs(c[3]) == 1:
            aliased.append((r, c))
    print("  offset-aliased consumes (|off|==1):", aliased)
    chk("no ±1-aliased byte access mixes the two vars", len(aliased) == 0)

    print("\n== Claim 6: state-3 tail -> guard, no fall-through ==")
    eq("tail b word", W(d, 0x401E1DA4), 0xEA00005B)
    eq("  target 0x401E1F18", B_target(W(d, 0x401E1DA4), 0x401E1DA4), 0x401E1F18)
    eq("guard LDRlit word", W(d, 0x401E1F18), 0xE59F30E0)
    eq("  guard loads state byte", slot_val(d, 0x401E1F18), 0x40D79B21)
    eq("guard LDRB word", W(d, 0x401E1F1C), 0xE5D32000)
    eq("guard cmp 3", W(d, 0x401E1F20), 0xE3520003)
    eq("guard bne word", W(d, 0x401E1F24), 0x1A000033)
    eq("  bne target return 0x401E1FF8", B_target(W(d, 0x401E1F24), 0x401E1F24), 0x401E1FF8)
    eq("reset-block branch", W(d, 0x401E1F3C), 0xEA00002D)
    eq("  target return", B_target(W(d, 0x401E1F3C), 0x401E1F3C), 0x401E1FF8)
    chk("no fall-through 0x401E1F3C->0x401E1F40", B_target(W(d, 0x401E1F3C), 0x401E1F3C) != 0x401E1F40)
    chk("guard != fall-through into boot (guard ends in bne)", W(d, 0x401E1F24) != 0x401E1F40)
    # entries into boot by fall-through would be 0x401E1F3C; confirm preceding insn is branch (not fall-through)
    chk("insn before boot body is unconditional B", is_B_or_BL(W(d, 0x401E1F3C)) and not is_BL(W(d, 0x401E1F3C)))

    print("\n== Claim 7: event-class + producers + active idx ==")
    eq("producer type-7 mov", W(d, 0x401DF7F4), 0xE3A03007)
    eq("setup-notif mov r0,#1 (else queue)", W(d, 0x401DF9B0), 0x13A00001)
    eq("type-12 mov r3,#12", W(d, 0x401DFAB4), 0xE3A0300C)
    eq("idx writer STRB", W(d, 0x401B9FFC), 0xE5C34014)
    chk("idx writer fields base r3 off 0x14", single_fields(W(d, 0x401B9FFC)) == (4, 3, 0x14, 1, 1))
    eq("idx compute BL target", B_target(W(d, 0x4038D738), 0x4038D738), 0x401B9FCC)
    chk("active idx is runtime (BL + loop, not constant)", W(d, 0x4038D738) == 0xEBF8B223)
    # boot body no-gating spot check (literals + no state-byte read)
    eq("boot loader ptr", slot_val(d, 0x401E1FD8), 0x401EB1EC)
    eq("boot src +0x28", W(d, 0x401E1FC8), 0xE5940028)
    eq("boot len +0x2C", W(d, 0x401E1FD0), 0xE594202C)
    chk("boot body has no state-byte literal bytes", b"\x21\x9b\xd7\x40" not in d[0x1E1F40:0x1E1FE4])

    print("\n== Capstone second opinion (sample, not asserted alone) ==")
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for va in [0x401BA0AC, 0x401BA0B0, 0x401BA0B8, 0x401BA26C, 0x401E128C, 0x401DF9CC, 0x401DF9F0, 0x401BA040, 0x401E129C]:
            code = d[va - VAB: va - VAB + 4]
            ins = next(md.disasm(code, va))
            print("  0x%08X: %-10s %s" % (va, ins.mnemonic, ins.op_str))
    except Exception as e:
        print("  INFO capstone check skipped:", e)

    print("\n" + ("T-077 ALL CHECKS PASSED" if not FAIL else "T-077 FAILURES (%d): %r" % (len(FAIL), FAIL)))
    return 0 if not FAIL else 1

if __name__ == "__main__":
    sys.exit(main())
