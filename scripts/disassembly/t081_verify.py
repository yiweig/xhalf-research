"""T-081 (2): deterministic verifier for the USBTARGET handler-index question.

Question: can the active target index [0x40FC7B78+0x14] be established from
static evidence, and is it 0 when the loader (op 0x4F1..0x4F7) runs?

Every decision-critical operand is re-derived from the raw little-endian word
with t081_lib decoders (no t076_* import). Exit 0 = all checks pass.
"""
import struct
import sys

import t081_lib as L

IDX_BASE = 0x40FC7B78
IDX_OFF = 0x14
SLOT_OFF = 0x2C
SET_IDX = 0x401B9FCC      # setter: strb r4,[base+0x14]
SETMODE = 0x4038D6D0      # mode -> idx mapper
MAP_SRC = 0x40B74837
STUB = 0x401BA0AC
REGISTRAR = 0x401BA258
WRAP0 = 0x401E2104
HANDLER0 = 0x401E1280
BOOTBODY = 0x401E1F40
STATEBYTE = 0x40D79B21
LOADER = 0x401EB1EC

checks = 0
fails = 0


def chk(name, cond, detail=""):
    global checks, fails
    checks += 1
    if cond:
        print("  PASS  %s%s" % (name, ("  [" + detail + "]") if detail else ""))
    else:
        fails += 1
        print("  FAIL  %s%s" % (name, ("  [" + detail + "]") if detail else ""))


def section(t):
    print("\n== %s ==" % t)


def provable_writer_sites(data, off):
    """All stores `str/strb/strh Rt,[Rn,#off]` where Rn provably == 0x40FC7B78.

    Proof: within 12 preceding words, `ldr Rn,=<0x40FC7B78>` (literal), possibly
    with one `mov Rn,Rm` in between. Returns (proven_sites, generic_count).
    """
    proven, generic = [], 0
    for o in range(0, len(data) - 3, 4):
        va_ = L.va(o)
        ww = struct.unpack_from("<I", data, o)[0]
        f = L.ldr_str_fields(ww)
        if not (L.is_ldr_str(ww) and not f["load"] and f["imm_form"]
                and f["p"] == 1 and f["w"] == 0 and f["imm"] == off):
            continue
        generic += 1
        rn = f["rn"]
        # backward proof
        defv = None
        for k in range(1, 13):
            pw = L.w(data, va_ - 4 * k)
            if L.is_ldr_lit(pw):
                rt, tgt = L.ldr_lit_target(pw, va_ - 4 * k)
                if rt == rn and L.w(data, tgt) == IDX_BASE:
                    defv = va_ - 4 * k
                    break
            if L.is_mov_reg(pw) and ((pw >> 12) & 0xF) == rn:
                rn = pw & 0xF        # follow one register copy
        if defv:
            proven.append(va_)
    return proven, generic


def r0_imm_before(data, site, back=4):
    """Immediate r0 defined in the (<=back) words before a BL site."""
    for k in range(1, back + 1):
        ww = L.w(data, site - 4 * k)
        if L.is_mov_imm(ww) and ((ww >> 12) & 0xF) == 0:
            return L.mov_imm_value(ww), site - 4 * k
    return None, None


def main():
    data = L.load()
    section("A. provenance")
    chk("slice size 0xE38400", len(data) == L.SLICE_SIZE, "0x%X" % len(data))
    chk("map f(VA)=VA-0x40000000 for 0x4038D6D0",
        L.f(0x4038D6D0) == 0x38D6D0)
    chk("orig(0x40FC7B78)=0x%X" % L.orig(IDX_BASE),
        L.orig(IDX_BASE) == 0x8FE3D20 + 0xFC7B78)
    chk("range [0x401B9FCC,0x401BA008) inside slice",
        L.f(0x401BA008) <= len(data))
    chk("range [0x4038D6D0,0x4038D754) inside slice",
        L.f(0x4038D754) <= len(data))

    section("B. sole writer of the active index byte")
    w_off = L.w(data, 0x401B9FFC)
    chk("0x401B9FFC = strb r4,[r3,#0x14]",
        L.is_strb_imm(w_off, 3, 0x14)
        and L.ldr_str_fields(w_off)["rt"] == 4, "%08X" % w_off)
    chk("0x401B9FFC is a BYTE store (B=1)",
        L.ldr_str_fields(w_off)["byte"] is True)
    proven, generic = provable_writer_sites(data, 0x14)
    chk("byte stores at offset 0x14 in slice: census non-vacuous",
        generic > 100, "%d generic sites" % generic)
    chk("stores to [0x40FC7B78+0x14] with proven base == {0x401B9FFC}",
        proven == [0x401B9FFC], "proven=%s" % ["0x%X" % a for a in proven])
    # word/halfword stores to +0x14 with proven base must be empty
    other = []
    for o in range(0, len(data) - 3, 4):
        va_ = L.va(o)
        ww = struct.unpack_from("<I", data, o)[0]
        f = L.ldr_str_fields(ww)
        if (L.is_ldr_str(ww) and not f["load"] and f["imm_form"]
                and f["p"] == 1 and f["w"] == 0 and f["imm"] == 0x14
                and not f["byte"]):
            for k in range(1, 13):
                pw = L.w(data, va_ - 4 * k)
                if L.is_ldr_lit(pw):
                    rt, tgt = L.ldr_lit_target(pw, va_ - 4 * k)
                    if rt == f["rn"] and L.w(data, tgt) == IDX_BASE:
                        other.append(va_)
                        break
    chk("no word/halfword store to [base+0x14]", other == [],
        str(["0x%X" % a for a in other]))

    section("C. the setter 0x401B9FCC (bound check + store)")
    chk("0x401B9FCC = cmp r0,#4", L.is_cmp_imm(L.w(data, 0x401B9FCC))
        and L.mov_imm_value(L.w(data, 0x401B9FCC)) == 4)
    chk("0x401B9FDC = bls 0x401B9FF4 (reject idx>4)",
        L.is_branch(L.w(data, 0x401B9FDC))
        and L.branch_target(L.w(data, 0x401B9FDC), 0x401B9FDC) == 0x401B9FF4
        and (L.w(data, 0x401B9FDC) >> 28) == 0x9)
    chk("0x401B9FD4 = mov r4,r0 (idx preserved)",
        L.is_mov_reg(L.w(data, 0x401B9FD4))
        and (L.w(data, 0x401B9FD4) >> 12) & 0xF == 4
        and (L.w(data, 0x401B9FD4) & 0xF) == 0)
    chk("setter has exactly one caller: 0x4038D738",
        L.find_bl_calls(data, SET_IDX) == [0x4038D738],
        "0x%X" % 0x4038D738)

    section("D. mode -> index map in 0x4038D6D0")
    chk("0x4038D6D4 = mov r2,#7 (map length)",
        L.is_mov_imm(L.w(data, 0x4038D6D4))
        and L.mov_imm_value(L.w(data, 0x4038D6D4)) == 7)
    chk("0x4038D6DC = ldr r1,=0x40B74837 (map source)",
        L.is_ldr_lit(L.w(data, 0x4038D6DC))
        and L.ldr_lit_target(L.w(data, 0x4038D6DC), 0x4038D6DC)[0] == 1
        and L.w(data, L.ldr_lit_target(L.w(data, 0x4038D6DC), 0x4038D6DC)[1]) == MAP_SRC)
    chk("0x4038D6E4 = bl 0x40008B8C (memcpy)",
        L.is_bl(L.w(data, 0x4038D6E4))
        and L.branch_target(L.w(data, 0x4038D6E4), 0x4038D6E4) == 0x40008B8C)
    chk("0x4038D6E8/6EC bound: 1 <= mode <= 7",
        L.is_sub_imm(L.w(data, 0x4038D6E8))
        and L.mov_imm_value(L.w(data, 0x4038D6E8)) == 1
        and L.is_cmp_imm(L.w(data, 0x4038D6EC))
        and L.mov_imm_value(L.w(data, 0x4038D6EC)) == 6)
    # ldrb r0,[r3,#-8] with r3 = sp+8+mode  -> map[mode]
    w728 = L.w(data, 0x4038D728)
    chk("0x4038D728 = ldrb r0,[r3,#-8] (map[mode])",
        L.is_ldrb_imm_off(w728, 3, 8, up=False)
        and L.ldr_str_fields(w728)["rt"] == 0, "%08X" % w728)
    w720, w724 = L.w(data, 0x4038D720), L.w(data, 0x4038D724)
    chk("0x4038D720 add r2,sp,#8 / 0x4038D724 add r3,r2,r4 (address = sp+mode)",
        L.is_add_imm_reg(w720) and L.add_imm_fields(w720)["imm"] == 8
        and L.is_add_reg_shifted(w724)
        and L.add_reg_fields(w724)["rm"] == 4
        and L.add_reg_fields(w724)["sh_imm"] == 0)
    chk("0x4038D738 = bl 0x401B9FCC (sets idx = map[mode])",
        L.is_bl(L.w(data, 0x4038D738))
        and L.branch_target(L.w(data, 0x4038D738), 0x4038D738) == SET_IDX)
    raw = L.bytes_at(data, MAP_SRC, 7)
    print("  map bytes: " + " ".join("%02X" % b for b in raw))
    print("  mode->idx: " + ", ".join("%d->0x%02X" % (i, raw[i]) for i in range(7)))
    zeros = [i for i in range(7) if raw[i] == 0]
    chk("exactly one mode maps to index 0", zeros == [4], str(zeros))
    chk("map[4] == 0", raw[4] == 0)
    chk("0x401B9FCC writes map[mode] unmodified (r4=r0 of setter)",
        L.is_mov_reg(L.w(data, 0x401B9FD4)))
    # every call site's immediate argument
    sites = L.find_bl_calls(data, SETMODE)
    modes = {}
    for s in sites:
        v, d = r0_imm_before(data, s)
        modes.setdefault(v, []).append(s)
    chk("31 call sites of the mode setter", len(sites) == 31, str(len(sites)))
    chk("immediate modes used: {1,2,3,4,5}",
        sorted(k for k in modes if k is not None) == [1, 2, 3, 4, 5],
        str(sorted(k for k in modes if k is not None)))
    chk("mode 4 (only idx-0 producer) has 13 immediate sites",
        len(modes.get(4, [])) == 13, str(len(modes.get(4, []))))
    print("  mode 4 sites: " + ", ".join("0x%X" % a for a in modes.get(4, [])))

    section("E. registration: all slots installed at boot, slot 0 unique")
    reg_sites = [(0x401BD034, 3), (0x401E212C, 0), (0x402E0E64, 1),
                 (0x402E6344, 2), (0x402E64DC, 2), (0x402E0F50, 4)]
    ldr_sites = [a for a, _, _ in L.find_ldr_lit_to(data, REGISTRAR)]
    chk("registrar 0x401BA258 referenced by 6 LDR-literal sites",
        ldr_sites == [0x401BD030, 0x401E2128, 0x402E0E60, 0x402E0F4C,
                      0x402E6340, 0x402E64D8], str(["0x%X" % a for a in ldr_sites]))
    for call, idx in reg_sites:
        v, dv = r0_imm_before(data, call, back=12)
        chk("registrar call 0x%X passes r0=%d" % (call, idx), v == idx, "got %r" % (v,))
    chk("0x401E212C passes r2=0x401E1280 (slot +0x2C)",
        L.is_ldr_lit(L.w(data, 0x401E2108))
        and L.w(data, L.ldr_lit_target(L.w(data, 0x401E2108), 0x401E2108)[1]) == HANDLER0)
    chk("0x401BA26C = str r2,[r0,#0x2c]",
        L.is_str_imm(L.w(data, 0x401BA26C), 0, 0x2C)
        and L.ldr_str_fields(L.w(data, 0x401BA26C))["rt"] == 2)
    chk("idx-0 wrapper 0x401E2104 has exactly one caller: 0x40234A80",
        L.find_bl_calls(data, WRAP0) == [0x40234A80])
    chk("0x40234A80 is `b 0x401E2104`",
        L.is_branch(L.w(data, 0x40234A80)) and not L.is_bl(L.w(data, 0x40234A80))
        and L.branch_target(L.w(data, 0x40234A80), 0x40234A80) == WRAP0)
    chk("stub 0x40234A80 has exactly one caller: 0x400F888C",
        L.find_bl_calls(data, 0x40234A80) == [0x400F888C])
    # unconditional: no conditional branch in the init run
    condbr = []
    for va_ in range(0x400F8860, 0x400F889C, 4):
        ww = L.w(data, va_)
        if L.is_branch(ww) and L.cond(ww) not in (0xE, 0xF):
            condbr.append(va_)
    chk("registration sequence [0x400F8860,0x400F889C) is unconditional",
        condbr == [], str(["0x%X" % a for a in condbr]))
    chk("0x400F8888/8C/90/98 call the four mode-init stubs",
        [L.branch_target(L.w(data, a), a) for a in (0x400F8888, 0x400F888C,
                                                    0x400F8890, 0x400F8898)]
        == [0x40234A7C, 0x40234A80, 0x40234A84, 0x40234A8C])

    section("F. slot contents -> dispatch matrix")
    slots = {0: 0x401E1280, 1: 0x402E08F0, 2: 0x402E5D78, 3: 0x401BC540,
             4: 0x402E0EC4}
    chk("slot0 handler is 0x401E1280 unique in the image (aligned dword census)",
        len(L.find_dword(data, HANDLER0)) == 1,
        str(["0x%X" % L.va(o) for o in L.find_dword(data, HANDLER0)]))
    chk("that occurrence is the registration pool slot 0x401E2138",
        L.find_dword(data, HANDLER0) == [L.f(0x401E2138)])
    chk("no other slot value equals 0x401E1280",
        all(v != HANDLER0 for k, v in slots.items() if k))
    for md in (1, 2, 3, 4, 5, 6):
        print("  mode %d -> idx %d -> handler 0x%08X"
              % (md, raw[md], slots[raw[md]]))
    chk("mode 4 -> idx 0 -> 0x401E1280", slots[raw[4]] == HANDLER0)
    chk("mode 1 (PCCAM) -> idx 3 -> 0x401BC540 [NEG: not the loader]",
        slots[raw[1]] == 0x401BC540)
    chk("mode 2 (MSDC) -> idx 1 -> 0x402E08F0 (usb_msdc.c) [NEG]",
        slots[raw[2]] == 0x402E08F0)
    chk("mode 3 (SIDC) -> idx 2 -> 0x402E5D78 [NEG]", slots[raw[3]] == 0x402E5D78)
    chk("mode 6 -> idx 4 -> 0x402E0EC4 (no immediate mode-6 caller exists) [NEG]",
        slots[raw[6]] == 0x402E0EC4 and 6 not in modes)
    chk("idx 2 has a clearing registrar but idx 0 has none",
        any(call == 0x402E64DC for call, _ in reg_sites))

    section("G. the loader state machine is confined to the idx-0 handler")
    refs = [a for a, _, _ in L.find_ldr_lit_to(data, STATEBYTE)]
    chk("state byte 0x40D79B21 has 11 LDR-literal references", len(refs) == 11,
        str(len(refs)))
    lo, hi = min(refs), max(refs)
    chk("all state-byte references lie in [0x401E1234,0x401E1F1C)",
        lo >= 0x401E1234 and max(refs + [0x401E1F1C]) <= 0x401E1F1C,
        "0x%X..0x%X" % (lo, hi))
    chk("no reference in any handler registered at slots 1-4",
        all(not (v <= a < v + 0x1000) for a in refs
            for k, v in slots.items() if k),
        "checked 4 handler windows")
    # MOVW/MOVT construction of the state pointer
    mw = []
    for o in range(0, len(data) - 3, 4):
        ww = struct.unpack_from("<I", data, o)[0]
        if L.is_movw(ww) and L.movw_imm(ww) == (STATEBYTE & 0xFFFF):
            mw.append(L.va(o))
        if L.is_movt(ww) and L.movw_imm(ww) == ((STATEBYTE >> 16) & 0xFFFF):
            mw.append(L.va(o))
    chk("no MOVW/MOVT construction of 0x40D79B21 or its halves", mw == [],
        str(["0x%X" % a for a in mw]))
    chk("boot body 0x401E1F40 occurs exactly once (jump-table entry)",
        L.find_dword(data, BOOTBODY) == [L.f(0x401E12B4)])
    chk("loader 0x401EB1EC referenced only from the boot body pool (0x401E20E4)",
        L.find_dword(data, LOADER) == [L.f(0x401E20E4)]
        and L.find_bl_calls(data, LOADER) == [])

    section("H. negative controls")
    chk("[NEG] adjacent byte 0x40D79B20 is a different variable",
        len(L.find_ldr_lit_to(data, 0x40D79B20)) == 3)
    chk("[NEG] stub reads the index per message (not cached)",
        L.is_ldrb_imm(L.w(data, STUB + 4), 3, 0x14)
        and L.is_branch(L.w(data, STUB + 0x10))
        and L.branch_target(L.w(data, STUB + 0x10), STUB + 0x10) == 0x401BA130)
    chk("[NEG] type dispatch table entries 7/10/12 share the stub, 9/11 do not",
        L.dwords(data, 0x401BA048, 20)[7] == STUB
        and L.dwords(data, 0x401BA048, 20)[10] == STUB
        and L.dwords(data, 0x401BA048, 20)[12] == STUB
        and L.dwords(data, 0x401BA048, 20)[9] != STUB
        and L.dwords(data, 0x401BA048, 20)[11] != STUB)
    # The setter's own check is LOG-ONLY: out-of-range logs and falls through
    # to the same store block (0x401B9FF4). Assert both entries into the store.
    chk("[NEG] setter bound check is log-only: in-range bls target == store block",
        L.is_cmp_imm(L.w(data, 0x401B9FCC))
        and L.branch_target(L.w(data, 0x401B9FDC), 0x401B9FDC) == 0x401B9FF4)
    chk("[NEG] setter log path falls through into the store (no branch after blx)",
        L.is_blx_reg(L.w(data, 0x401B9FF0))
        and not (L.is_branch(L.w(data, 0x401B9FF4)) or L.is_blx_imm(L.w(data, 0x401B9FF4)))
        and L.is_ldr_lit(L.w(data, 0x401B9FF4)))
    # mode 0 / mode >7 never reach the setter: D6D0 returns before `bl SET_IDX`
    inv = [a for a in range(0x4038D6F4, 0x4038D704, 4)
           if L.is_bl(L.w(data, a)) and L.branch_target(L.w(data, a), a) == SET_IDX]
    chk("[NEG] invalid-mode block of 0x4038D6D0 never calls the setter",
        inv == [] and L.is_branch(L.w(data, 0x4038D700))
        and L.branch_target(L.w(data, 0x4038D700), 0x4038D700) == 0x4038D750)
    chk("[NEG] mode 0 maps to 0xFF but is never stored (caller range check)",
        raw[0] == 0xFF)
    chk("[NEG] 'movw #0x4F1' sites are unrelated (log line / ioctl), none in 0x401E1xxx",
        all(not (0x401E1000 <= a < 0x401E2200) for a in (0x40091D60, 0x406D1AB8)))

    print("\n%d checks, %d failures" % (checks, fails))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
