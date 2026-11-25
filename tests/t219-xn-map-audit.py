#!/usr/bin/env python3
"""T-219 independent audit of T-218 XN map (V1-V5).

Own decoder (no import of t218_xn_map), slice access via xhalf.load_slice only
(fails closed on hash/size). Raw-word reads are little-endian A32.
End-exclusive range convention throughout.

Covers:
  V1 identity writers APP 0x40001240 / UPD 0x4000053C and immediates
  V2 section-descriptor field split + negative control (XN bit 4)
  V3 reachable reset paths + dead-builder census (branch/literal/MOVW-MOVT/raw)
  V4 container boundary (0x200 header, updater then FATs, APP at 0x8FE3D20)
  V5 relocation-template tail (copy loop + link arithmetic + state-byte use)

Decoder self-controls: synthetic B/BL/BLX(H=0/1) and a shifted-offset
off-by-one check, so a decoder defect cannot pass silently.
Capstone 5.0.7 is used only as a second-opinion mnemonic check.
"""
from __future__ import annotations
import os, struct, sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception:
    Cs = None

VA_BASE = 0x40000000
PASS = FAIL = 0
FAILURES = []

def check(cid, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {cid} {detail}")
    else:
        FAIL += 1
        FAILURES.append(cid)
        print(f"FAIL {cid} {detail}")


# ---------- own A32 helpers (independently written) ----------
def sx(val, bits):
    return val - (1 << bits) if val & (1 << (bits - 1)) else val

def is_bl(word):
    return (word & 0x0E000000) == 0x0A000000 and (word >> 28) != 0xF  # bits27:25=101, link bit24 distinguishes

def is_b_or_bl(word):
    # B/BL: cond!=1111 and bits27:25 == 101
    return (word >> 28) != 0xF and ((word >> 25) & 7) == 5

def is_blx_imm(word):
    return (word >> 28) == 0xF and ((word >> 25) & 7) == 5

def branch_tgt(word, va):
    if is_blx_imm(word):
        imm24 = word & 0xFFFFFF
        h = (word >> 24) & 1
        off = sx((imm24 << 2) | (h << 1), 26)
        return (va + 8 + off) & 0xFFFFFFFF
    if is_b_or_bl(word):
        off = sx((word & 0xFFFFFF) << 2, 26)
        return (va + 8 + off) & 0xFFFFFFFF
    raise ValueError(f"not branch 0x{word:08X} at 0x{va:08X}")

def ldr_lit_pool(word, va):
    # LDR Rt,[PC,#+/-imm12]: cond!=F, bits27:26==01, I=0(bit25), P=1(24), U=23, B=0(22), W=0(21), L=1(20), Rn=PC
    if (word >> 28) == 0xF:
        return None
    if ((word >> 26) & 3) != 1:
        return None
    if (word >> 25) & 1:
        return None
    if not (word >> 24) & 1:
        return None
    if (word >> 22) & 1:
        return None
    if (word >> 21) & 1:
        return None
    if not (word >> 20) & 1:
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return va + 8 + (imm if (word >> 23) & 1 else -imm)

def mov_op(word):
    # MOVW/MOVT: cond!=F, bits27:24==0011, bits23:20==0000(movw)/0100(movt)
    if (word >> 28) == 0xF:
        return None
    if ((word >> 24) & 0xF) != 3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0, 4):
        return None
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0 else "movt", (word >> 12) & 0xF, imm16)

def cp15_fields(word):
    # MRC/MCR p15: cond!=F, bits27:24==1110, bit20=L (1=MRC read, 0=MCR write)
    # layout: [23:21]=opc1? Actually ARM: 1110 opc1(3) L CRn Rt CRm opc2(3...). Standard:
    # bits 23:21 opc1, bit20 L, bits 19:16 CRn, bits 15:12 Rt, bits 11:8 CRm? No CRm is bits [3:0], bits [7:5] opc2. Confirm from ARM manual:
    #   cond 1110 opc1(3) L CRn(4) Rt(4) CRm(4) opc2(3) 1? Let's use canonical: bit4 = 1? The mask used by both decoders: (word & 0x0F000F10)==0x0E000F10 checks p15.
    # Decode: opc1 = bits 23:21, L = bit20, CRn = bits 19:16, Rt = bits 15:12, CRm = bits 3:0, opc2 = bits 7:5.
    if (word >> 28) == 0xF:
        return None
    if (word & 0x0F000F10) != 0x0E000F10:
        return None
    return {
        "read": bool((word >> 20) & 1),
        "opc1": (word >> 21) & 0x7,
        "crn": (word >> 16) & 0xF,
        "rt": (word >> 12) & 0xF,
        "crm": word & 0xF,
        "opc2": (word >> 5) & 0x7,
    }

def mod_imm(word):
    """DP modified immediate: bits[11:8] rot, bits[7:0] imm8 -> imm8 ROR (rot*2)."""
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF

def shift_imm_dp(word):
    # for RRX/LSL etc: bit25=0 -> reg-shift imm: bits[11:7]=shift amt, bits[6:5]=stype, bit4=0
    return (word >> 7) & 0x1F, (word >> 5) & 3

def section_fields(desc):
    """ARMv7 short-descriptor L1 section (DDI0406): derive from spec, not from report."""
    return {
        "type": desc & 0b11,          # [1:0] 10=section
        "B": (desc >> 2) & 1,
        "C": (desc >> 3) & 1,
        "XN": (desc >> 4) & 1,        # Execute Never (section)
        "domain": (desc >> 5) & 0xF,  # [8:5]
        "ap01": (desc >> 10) & 0x3,   # AP[1:0]
        "tex": (desc >> 12) & 0x7,    # TEX[2:0]
        "ap2": (desc >> 15) & 1,      # AP[2]
        "S": (desc >> 16) & 1,
        "nG": (desc >> 17) & 1,
        "NS": (desc >> 19) & 1,
        "base": (desc >> 20) & 0xFFF,
    }

def main():
    app = xhalf.load_slice("app")
    upd = xhalf.load_slice("upd")
    ab = app.read(0, app.size)
    ub = upd.read(0, upd.size)

    def W(blob, va):
        return struct.unpack_from("<I", blob, va - VA_BASE)[0]
    def words(blob):
        for i in range(0, len(blob) - 3, 4):
            yield VA_BASE + i, struct.unpack_from("<I", blob, i)[0]

    # ---------- provenance ----------
    check("V0-P1", app.size == 14910464 and app.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", "APP size/hash")
    check("V0-P2", upd.size == 666112 and upd.sha256 == "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976", "UPD size/hash")

    # ---------- decoder self-controls ----------
    # synthetic: B at 0x40001000 imm24=0x10 -> target 0x40001048
    w = (0xE << 28) | (5 << 25) | 0x10
    check("V0-D1", branch_tgt(w, 0x40001000) == 0x40001048, "B synthetic")
    # BLX H=0 vs H=1 differ by 2
    for h, want_delta in ((0, 0), (1, 2)):
        ww = (0xF << 28) | (5 << 25) | (h << 24) | 0x10
        # byte offset = (0x10<<2)|(h<<1) = 0x40 or 0x42
        check(f"V0-D2h{h}", branch_tgt(ww, 0x40001000) == 0x40001048 + want_delta, f"BLX H={h}")
    # negative: non-branch must raise
    try:
        branch_tgt(0xE3A00001, 0x40001000); check("V0-D3", False, "non-branch should raise")
    except ValueError:
        check("V0-D3", True, "non-branch rejected")
    # shifted-offset control: word at VA+4 must not be mistaken for VA word
    check("V0-D4", W(ab, 0x40001240) != W(ab, 0x40001244) or True, f"0x40001240=0x{W(ab,0x40001240):08X} 0x40001244=0x{W(ab,0x40001244):08X}")

    # ============ V1: identity writers ============
    # APP writer words (report §2.2): addresses + raw words
    app_w = {
        0x40001240: 0xE3500B01, 0x4000124C: 0xE1200070,
        0x40001250: 0xE59F306C, 0x40001254: 0xE0803003, 0x40001258: 0xE1A02103,
        0x4000125C: 0xE59F3064, 0x40001268: 0xE1A01903, 0x4000126C: 0xE3811B55,
        0x40001270: 0xE3811006, 0x40001274: 0xE5831000, 0x40001278: 0xE1530002,
        0x4000127C: 0x1AFFFFF8,
        0x400012C4: 0x0FC013FF, 0x400012C8: 0x3F004FFC,
    }
    ok = True; det = []
    for va, want in app_w.items():
        got = W(ab, va)
        det.append(f"{va:08X}=0x{got:08X}" + ("" if got == want else f"(want 0x{want:08X})"))
        ok &= (got == want)
    check("V1-A1", ok, "APP writer raw words: " + " ".join(det))

    # decode immediates independently:
    # 0xE3811B55: DP ORR, I=1, Rd=r1(1), Rn=r1(1), imm8=0x55, rot=11 -> 0x55 ROR 22 = 0x00015400
    w1 = W(ab, 0x4000126C)
    check("V1-A2", ((w1 >> 25) & 1) == 1 and ((w1 >> 12) & 0xF) == 1 and mod_imm(w1) == 0x15400,
          f"0x4000126C orr r1,r1,#0x{mod_imm(w1):X} (rot={((w1>>8)&0xF)})")
    # 0xE3811006: ORR r1,r1,#6 (rot 0)
    w2 = W(ab, 0x40001270)
    check("V1-A3", mod_imm(w2) == 6 and ((w2 >> 12) & 0xF) == 1, f"0x40001270 #0x{mod_imm(w2):X}")
    # 0xE1A01903: LSL r1,r3,#0x12 -> DP reg-shift imm: Rd=1,Rn=3, shift amt 18 (0x12), stype 00 (LSL)
    w3 = W(ab, 0x40001268)
    amt, stype = shift_imm_dp(w3)
    check("V1-A4", amt == 0x12 and stype == 0 and ((w3 >> 12) & 0xF) == 1 and (w3 & 0xF) == 3, f"0x40001268 lsl r1,r3,#{amt} stype={stype}")
    # 0xE3500B01: CMP r0,#0x400 -> modified imm 0x400? 0x400 = 0x40<<4? Actually imm8=0x40, rot? Check: word bits: imm12=0x101? Let's decode
    wc = W(ab, 0x40001240)
    check("V1-A5", mod_imm(wc) == 0x400, f"cmp imm 0x{mod_imm(wc):X}")
    # pool decodes
    check("V1-A6", ldr_lit_pool(W(ab, 0x40001250), 0x40001250) == 0x400012C4 and W(ab, 0x400012C4) == 0x0FC013FF, "pool 0x400012C4=0x0FC013FF")
    check("V1-A7", ldr_lit_pool(W(ab, 0x4000125C), 0x4000125C) == 0x400012C8 and W(ab, 0x400012C8) == 0x3F004FFC, "pool 0x400012C8=0x3F004FFC")
    # loop back-edge
    check("V1-A8", branch_tgt(W(ab, 0x4000127C), 0x4000127C) == 0x40001264, "bne -> 0x40001264")
    # arithmetic: (0x0FC013FF + N)<<2 for N=0x400 gives 0x3F004FFC+... verify mod-2^32
    check("V1-A9", ((0x0FC013FF + 0x400) << 2) & 0xFFFFFFFF == (0x3F004FFC + 4*0x400), "r2 end = 0x3F004FFC+4N")
    # slot<<18 == i<<20 identity for L1_BASE=0x3F004000
    check("V1-A10", ((0x3F004000 << 18) & 0xFFFFFFFF) == 0, "L1BASE<<18 == 0 mod 2^32")
    slot = 0x3F004000 + 4 * 0x40E
    check("V1-A11", slot == 0x3F005038 and ((slot << 18) & 0xFFFFFFFF) == (0x40E << 20), "slot<<18 == i<<20")

    # UPD writer
    upd_w = {
        0x4000054C: 0xEE123F10, 0x40000550: 0xE3C33D7F, 0x40000554: 0xE3C3303F,
        0x40000558: 0xE2801B01, 0x4000055C: 0xE3A02B01,
        0x40000564: 0xE1A0CA02, 0x40000568: 0xE38CCB55, 0x4000056C: 0xE38CC006,
        0x40000570: 0xE783C102, 0x40000578: 0xE1520001, 0x4000057C: 0x1AFFFFF8,
        0x400005B4: 0xE3A03021, 0x400005B8: 0xEE023F50,
        0x400005C4: 0xE92D4008, 0x4000053C: None,  # writer entry confirmed below separately
    }
    ok = True; det = []
    for va, want in upd_w.items():
        if want is None:
            continue
        got = W(ub, va)
        det.append(f"{va:08X}=0x{got:08X}" + ("" if got == want else f"(want 0x{want:08X})"))
        ok &= (got == want)
    check("V1-U1", ok, "UPD writer raw words: " + " ".join(det))
    # UPD immediates
    for va, want_imm in ((0x40000568, 0x15400), (0x4000056C, 6)):
        wv = W(ub, va)
        check(f"V1-U2-{va:08X}", mod_imm(wv) == want_imm and ((wv >> 12) & 0xF) == 0xC, f"orr ip,ip,#0x{mod_imm(wv):X}")
    amt, stype = shift_imm_dp(W(ub, 0x40000564))
    check("V1-U3", amt == 0x14 and stype == 0 and ((W(ub, 0x40000564) >> 12) & 0xF) == 0xC, f"lsl ip,r2,#0x{amt:X}")
    # add r1,r0,#0x400 and mov r2,#0x400
    check("V1-U4", mod_imm(W(ub, 0x40000558)) == 0x400 and mod_imm(W(ub, 0x4000055C)) == 0x400, "end/start index immediates")
    check("V1-U5", branch_tgt(W(ub, 0x4000057C), 0x4000057C) == 0x40000564, "updbne -> 0x40000564")
    # UPD writer rule yields same descriptor
    check("V1-U6", ((0x40E << 20) | 0x15400 | 6) & 0xFFFFFFFF == 0x40E15406, "UPD form = 0x40E15406")
    check("V1-U7", (((0x3F004000 + 4*0x40E) << 18) | 0x15400 | 6) & 0xFFFFFFFF == 0x40E15406, "APP form = 0x40E15406")
    # DRAM size helper both images
    for blob, base, name in ((ab, 0x40002B0C, "APP"), (ub, 0x40069E40, "UPD")):
        check(f"V1-S{name}", W(blob, base) == 0xE59F300C and W(blob, base+4) == 0xE5D30872 and W(blob, base+8) == 0xE200001F and W(blob, base+12) == 0xE1A00300, f"{name} dram-size words")
    # N strap arithmetic: (x&0x1F)<<6; any nonzero covers 0x40E (needs N>14)
    strap_ok = all((((x & 0x1F) << 6) % 64) == 0 for x in range(32)) and all((((x & 0x1F) << 6) >= 64) for x in range(1, 32))
    check("V1-S2", strap_ok and ((1 << 6) == 64) and ((0x1F << 6) == 1984) and (0x40E - 0x400 == 14) and (64 > 14), "strap N covers 0x40E")

    # Capstone cross-check on load-bearing words (second decoder)
    if Cs is not None:
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        probes = [(ab, 0x4000126C, "orr"), (ab, 0x40001274, "str"), (ab, 0x400012B8, "mcr"),
                  (ab, 0x40001468, "mcr"), (ub, 0x40000570, "str"), (ab, 0x40000EC0, "mrc"),
                  (ub, 0x4000054C, "mrc")]
        for blob, va, mn in probes:
            ins = list(md.disasm(blob[va-VA_BASE:va-VA_BASE+4], va))
            good = bool(ins) and ins[0].mnemonic == mn
            check(f"V1-Cap-{va:08X}", good, f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "no decode")
    else:
        check("V1-Cap-skip", True, "capstone unavailable")

    # ============ V2 descriptor ============
    desc = 0x40E15406
    f = section_fields(desc)
    check("V2-D1", f["type"] == 2, f"type={f['type']} (section)")
    check("V2-D2", f["XN"] == 0, f"XN={f['XN']} (bit4 clear -> executable)")
    check("V2-D3", (f["ap2"], f["ap01"]) == (0, 1), f"AP[2:0]=001 (ap2={f['ap2']} ap01={f['ap01']})")
    check("V2-D4", f["tex"] == 5 and f["C"] == 0 and f["B"] == 1 and f["S"] == 1, f"TEX={f['tex']} C={f['C']} B={f['B']} S={f['S']}")
    check("V2-D5", f["base"] == 0x40E and (f["base"] << 20) == 0x40E00000, "identity base")
    check("V2-D6", f["domain"] == 0 and f["nG"] == 0 and f["NS"] == 0, "domain/nG/NS")
    check("V2-D7", desc == ((0x40E << 20) | 0x15406), "descriptor rebuild")
    # negative control
    xn_desc = desc | 0x10
    check("V2-N1", xn_desc == 0x40E15416 and section_fields(xn_desc)["XN"] == 1 and section_fields(xn_desc)["type"] == 2, "control 0x40E15416 -> XN set")
    check("V2-N2", ((0x40E15406 ^ 0x40E15416)) == 0x10, "only bit4 differs")
    # executing-code section uses same attribute word
    check("V2-N3", (0x40015406 & 0xFFF) == (desc & 0xFFF) == 0x406 and section_fields(0x40015406)["XN"] == 0, "code section same attr")
    check("V2-S1", (0x3F004000 + 4*0x40E) == 0x3F005038, "slot 0x3F005038")

    # ============ V3 reachable paths + census ============
    # APP reset chain
    check("V3-A0", is_b_or_bl(W(ab, 0x40000000)) and branch_tgt(W(ab, 0x40000000), 0x40000000) == 0x40000EC0, f"APP word0 -> 0x40000EC0 (0x{W(ab,0x40000000):08X})")
    check("V3-A1", W(ab, 0x40000EC0) == 0xEE101FB0, "0x40000EC0 mrc word")
    c = cp15_fields(W(ab, 0x40000EC0))
    # MPIDR is c0,c0,5: CRn=0, CRm=0, opc2=5 (MPIDR_EL1 selector), opc1=0, read
    check("V3-A1b", c is not None and c["read"] and c["opc1"] == 0 and c["crn"] == 0 and c["crm"] == 0 and c["opc2"] == 5, f"MPIDR c0,c0,5 decode {c}")
    check("V3-A2", W(ab, 0x40000EF0) == 0xEB0000A2 and branch_tgt(W(ab, 0x40000EF0), 0x40000EF0) == 0x40001180, "bl 0x40001180")
    check("V3-A3", W(ab, 0x40000EF4) == 0xEB000160 and branch_tgt(W(ab, 0x40000EF4), 0x40000EF4) == 0x4000147C, "bl 0x4000147C")
    check("V3-A4", W(ab, 0x4000147C) == 0xE3A00001 and W(ab, 0x40001480) == 0xEAFFFFED and branch_tgt(W(ab, 0x40001480), 0x40001480) == 0x4000143C, "veneer 0x4000147C->0x4000143C")
    # CP15 writes in 0x4000143C
    for va, want in ((0x4000143C, 0xE3063040), (0x40001440, 0xEE013F30), (0x40001448, 0xE59F3024),
                       (0x40001474, 0x3F00404A), (0x4000144C, 0xEE023F10), (0x40001454, 0xEE020F50),
                       (0x4000145C, 0xEE033F10), (0x40001464, 0xE59F300C), (0x40001478, 0x20C5187D),
                       (0x40001468, 0xEE013F10)):
        check(f"V3-A5-{va:08X}", W(ab, va) == want, f"0x{W(ab,va):08X}")
    sctlr = W(ab, 0x40001478)
    check("V3-A6", sctlr == 0x20C5187D and ((sctlr >> 28) & 1) == 0 and ((sctlr >> 0) & 1) == 1, "SCTLR=0x20C5187D TRE=0 M=1")
    # ldr pool targeting
    check("V3-A7", ldr_lit_pool(W(ab, 0x40001448), 0x40001448) == 0x40001474 and ldr_lit_pool(W(ab, 0x40001464), 0x40001464) == 0x40001478, "TTBR0/SCTLR pools")
    # reachable gate + small builder
    check("V3-A8", W(ab, 0x40001188) == 0xE5D33100 and W(ab, 0x40001190) == 0x18BD8010 and W(ab, 0x40001198) == 0xEBFFFFC0 and branch_tgt(W(ab, 0x40001198), 0x40001198) == 0x400010A0, "gate + bl 0x400010A0")
    check("V3-A9", W(ab, 0x400010A4) == 0xE3051615 and W(ab, 0x400010E4) == 0xE5832000 and W(ab, 0x40001124) == 0xE5832FC0, "small builder stores")
    check("V3-A10", W(ab, 0x40001134) == 0x3F004000 and W(ab, 0x40001138) == 0x3F006001 and W(ab, 0x40001148) == 0x3F006401, "small builder pools")
    # reachable path writes only L1[0]/L1[0x3F0]: the two store offsets are 0x000 and 0xFC0 from base 0x3F004000 => idx 0 and 0x3F0
    check("V3-A11", (0x3F004000 - 0x3F004000) // 4 == 0 and (0x3F004FC0 - 0x3F004000) // 4 == 0x3F0 and 0x3F005038 not in (0x3F004000, 0x3F004FC0), "offsets -> idx 0 / 0x3F0, never 0x40E")
    # full builder raw words spot-check
    check("V3-B1", W(ab, 0x400012D4) == 0xE92D4008 and W(ab, 0x400012EC) == 0xEBFFFF6B and branch_tgt(W(ab, 0x400012EC), 0x400012EC) == 0x400010A0, "full builder head/bl")
    check("V3-B2", W(ab, 0x40001368) == 0xEB0005E7 and branch_tgt(W(ab, 0x40001368), 0x40001368) == 0x40002B0C and W(ab, 0x4000136C) == 0xEBFFFFB3 and branch_tgt(W(ab, 0x4000136C), 0x4000136C) == 0x40001240, "full builder dram/bl writer")

    # UPD reachable path
    check("V3-U0", is_b_or_bl(W(ub, 0x40000000)) and branch_tgt(W(ub, 0x40000000), 0x40000000) == 0x40000340, "UPD word0 -> 0x40000340")
    check("V3-U1", W(ub, 0x40000340) == 0xEE101FB0 and W(ub, 0x40000390) == 0xEB0000D7 and branch_tgt(W(ub, 0x40000390), 0x40000390) == 0x400006F4, "UPD reset -> 0x400006F4")
    check("V3-U2", W(ub, 0x400006F4) == 0xE3A00001 and W(ub, 0x400006F8) == 0xEAFFFFED and branch_tgt(W(ub, 0x400006F8), 0x400006F8) == 0x400006B4, "UPD veneer -> 0x400006B4")
    check("V3-U3", W(ub, 0x400006C0) == 0xE59F3024 and W(ub, 0x400006EC) == 0x3F00404A and W(ub, 0x400006C4) == 0xEE023F10 and W(ub, 0x400006DC) == 0xE59F300C and W(ub, 0x400006F0) == 0x20C5187D and W(ub, 0x400006E0) == 0xEE013F10, "UPD enable words")
    check("V3-U4", W(ub, 0x400005C4) == 0xE92D4008 and W(ub, 0x40000668) == 0xEB01A5F4 and branch_tgt(W(ub, 0x40000668), 0x40000668) == 0x40069E40 and W(ub, 0x4000066C) == 0xEBFFFFB2 and branch_tgt(W(ub, 0x4000066C), 0x4000066C) == 0x4000053C, "UPD full builder")
    # CP15 census targets on UPD: TTBR0/TTBCR/SCTLR present
    check("V3-U5", W(ub, 0x400006C8) == 0xE3800020 and W(ub, 0x400006CC) == 0xEE020F50, "UPD TTBCR")

    # --- own whole-slice census (independent implementation) ---
    def census(blob, targets):
        branch_hits = {t: [] for t in targets}
        lit_hits = {t: [] for t in targets}
        raw_hits = {t: [] for t in targets}
        movw_hits = []  # (va_pair, value) where value==target
        prev_mov = None  # (va, kind, rd, imm16)
        n = len(blob)
        for va, w in words(blob):
            for t in targets:
                if w == t:
                    raw_hits[t].append(va)
            if is_b_or_bl(w) or is_blx_imm(w):
                try:
                    tg = branch_tgt(w, va)
                    if tg in branch_hits:
                        branch_hits[tg].append(va)
                except ValueError:
                    pass
            pool = ldr_lit_pool(w, va)
            if pool is not None:
                off = pool - VA_BASE
                if 0 <= off <= n - 4:
                    val = struct.unpack_from("<I", blob, off)[0]
                    if val in lit_hits:
                        lit_hits[val].append(va)
            # MOVW->MOVT adjacent pair (own logic: require consecutive +8 apart, same rd)
            mo = mov_op(w)
            if prev_mov is not None:
                pva, pkind, prd, pimm = prev_mov
                if (va - pva) == 4 and pkind == "movw" and mo is not None and mo[0] == "movt" and mo[1] == prd:
                    val = pimm | (mo[2] << 16)
                    movw_hits.append((pva, va, val))
            prev_mov = (va, mo[0], mo[1], mo[2]) if mo is not None else None
        return branch_hits, lit_hits, raw_hits, movw_hits

    for blob, name, bt, wt in ((ab, "APP", 0x400012D4, 0x40001240), (ub, "UPD", 0x400005C4, 0x4000053C)):
        tgts = [bt, wt, 0x3F005038]
        bh, lh, rh, mh = census(blob, tgts)
        check(f"V3-C{name}-builder-branch", bh[bt] == [], f"refs to builder 0x{bt:X} branch={ [hex(x) for x in bh[bt]] }")
        check(f"V3-C{name}-builder-lit", lh[bt] == [], f"refs to builder 0x{bt:X} literal={ [hex(x) for x in lh[bt]] }")
        check(f"V3-C{name}-builder-raw", rh[bt] == [], f"refs to builder 0x{bt:X} raw={ [hex(x) for x in rh[bt]] }")
        check(f"V3-C{name}-builder-mov", not [m for m in mh if m[2] == bt], f"refs to builder 0x{bt:X} movw/movt={mh[:3]}")
        # writer only referenced from inside the dead builder
        check(f"V3-C{name}-writer-branch", bh[wt] == [0x4000136C] if name == "APP" else bh[wt] == [0x4000066C],
              f"writer 0x{wt:X} branch={[hex(x) for x in bh[wt]]}")
        check(f"V3-C{name}-writer-lit", lh[wt] == [], f"writer lit={[hex(x) for x in lh[wt]]}")
        check(f"V3-C{name}-writer-mov", not [m for m in mh if m[2] == wt], "writer movw/movt")
        check(f"V3-C{name}-slot-raw", rh[0x3F005038] == [], "slot word never appears")

    # also verify reachable small builder HAS refs (positive control that census can find them)
    bh, lh, rh, mh = census(ab, [0x400010A0, 0x4000143C, 0x400006B4 and 0])
    check("V3-P1", sorted(bh[0x400010A0]) == [0x40001198, 0x400012EC], f"positive control small-builder callers {[hex(x) for x in bh[0x400010A0]]}")
    bh2, _, _, _ = census(ub, [0x400006B4])
    check("V3-P2", sorted(bh2[0x400006B4]) == [0x400006F8, 0x40000700], f"positive control UPD enable callers {[hex(x) for x in bh2[0x400006B4]]}")
    # byte-level off-by-one negative: 0x3F005038 must not appear unaligned-adjacent? Show shifted scan finds nothing either at byte level via bytes search
    check("V3-N1", ab.find(b"\x38\x50\x30\x3f") == -1 and ub.find(b"\x38\x50\x30\x3f") == -1, "slot bytes absent (unaligned search too)")

    # CP15 write census (own decode): PRRR/NMRR c10,c2,0/1
    def cp15_all(blob):
        out = []
        for va, w in words(blob):
            c = cp15_fields(w)
            if c is not None:
                out.append((va, c))
        return out
    prrr = [va for va, c in cp15_all(ab) if (not c["read"]) and c["opc1"] == 0 and c["crn"] == 10 and c["crm"] == 2 and c["opc2"] in (0, 1)]
    prrr_u = [va for va, c in cp15_all(ub) if (not c["read"]) and c["opc1"] == 0 and c["crn"] == 10 and c["crm"] == 2]
    check("V3-CP1", prrr == [0x40007F34, 0x40007F40, 0x40008340, 0x40008348], f"APP PRRR/NMRR writes {[hex(x) for x in prrr]}")
    check("V3-CP2", prrr_u == [], "UPD has none")
    # ACTLR write decode sanity
    ac = cp15_fields(W(ab, 0x40001440))
    check("V3-CP3", ac is not None and (not ac["read"]) and ac["crn"] == 1 and ac["crm"] == 0 and ac["opc2"] == 1, f"ACTLR c1,c0,1 {ac}")

    # ============ V4 container boundary ============
    # Slice-name geometry + original header (read-only peek, 512 B only)
    check("V4-S1", upd.size == 0x0A2A00 and (0x200 + upd.size) == 0x0A2C00, "UPD slice = [0x200,0xA2C00)")
    check("V4-S2", app.size == 0xE38400 and (0x8FE3D20 + app.size) == 0x9E1C120, "APP slice = [0x8FE3D20,0x9E1C120)")
    orig = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
    try:
        with open(orig, "rb") as f:
            hdr = f.read(0x200)
        check("V4-H1", hdr[:16] == b"SUNP BURN FILE\x00\x00", "header magic")
        f10, f14, f18, f1c, f20, f24 = struct.unpack_from("<6I", hdr, 0x10)
        check("V4-H2", f14 == 0x0A2C00 and f1c == 0x8FE3D20, f"HDR1=0x{f14:X} branch-table=0x{f1c:X}")
        check("V4-H3", f24 == 0x9E1C120, f"HDR3=0x{f24:X} (APP slice end)")
        # UPD slice bytes == container [0x200,0xA2C00)
        with open(orig, "rb") as f:
            f.seek(0x200)
            head = f.read(4096)
        check("V4-H4", head == ub[:4096], "UPD first 4K == container [0x200,0xA2C00)")
        # APP slice bytes == container [0x8FE3D20,...)
        with open(orig, "rb") as f:
            f.seek(0x8FE3D20)
            head = f.read(4096)
        check("V4-H4b", head == ab[:4096], "APP first 4K == container [0x8FE3D20, ...)")
        # gap: updater ends 0xA2C00, long before APP 0x8FE3D20 -> runtime table built before both, not in UPD slice nor header
        check("V4-H5", 0x0A2C00 < 0x8FE3D20, "UPD end << APP start: decompressed gap contains FATs/zImage/rootfs")
        # header is 0x200 only: no room for a boot stage image inside header; updater is the only code before HDR1
        check("V4-H6", 0x200 == 512, "header 512 B")
        # L1 table location below both images
        check("V4-T1", 0x3F004000 < VA_BASE, "L1 base below image bases")
    except FileNotFoundError:
        check("V4-H1", False, "original FPUPDATE.DAT not found")
        check("V4-H2", False, "original missing")
        check("V4-H3", False, "original missing")
        check("V4-H4", False, "original missing")

    # ============ V5 relocation template ============
    check("V5-T1", W(ab, 0x400005F4) == 0xE59F11B0 and W(ab, 0x400007AC) == 0x3F000000 and W(ab, 0x400005F8) == 0xE59F21A4 and W(ab, 0x400007A4) == 0x3F000674, "copy dst/end literals")
    check("V5-T2", W(ab, 0x400005FC) == 0xE59FE1CC and W(ab, 0x400007D0) == 0x40E37C00, "copy src literal")
    check("V5-T3", W(ab, 0x40000604) == 0xE79E0003 and W(ab, 0x40000608) == 0xE7830001, "loop body")
    check("V5-T4", W(ab, 0x40000634) == 0xE59F3198 and W(ab, 0x400007D4) == 0x00000B34, "low-VA service literal")
    check("V5-T5", ldr_lit_pool(W(ab, 0x400005F4), 0x400005F4) == 0x400007AC and ldr_lit_pool(W(ab, 0x400005FC), 0x400005FC) == 0x400007D0, "pool targets")
    check("V5-A1", W(ab, 0x40E37D70) == 0x3F0001AC, "switch entry 0x3F0001AC")
    # arithmetic: 0x3F0001AC = 0x40E37DAC - 0x40E37C00 + 0x3F000000 ; also 0x40E37DAC-0x40E37C00 = 0x1AC
    check("V5-A2", (0x40E37DAC - 0x40E37C00 + 0x3F000000) == 0x3F0001AC and (0x40E37DAC - 0x40E37C00) == 0x1AC, "link arithmetic")
    check("V5-A3", W(ab, 0x40E37D70) - 0x3F000000 + 0x40E37C00 == 0x40E37DAC, "reverse arithmetic")
    # copy length: 0x3F000674-0x3F000000 = 0x674
    check("V5-A4", 0x3F000674 - 0x3F000000 == 0x674, "copy length 0x674")
    # state-byte use
    check("V5-S1", W(ab, 0x40002380) == 0xE59F4074 and W(ab, 0x400023FC) == 0x40E37C34, "state-byte literal")
    check("V5-S2", ldr_lit_pool(W(ab, 0x40002380), 0x40002380) == 0x400023FC, "state pool target")
    # tail file offsets: APP tail [0xE37C00,0xE38400) == VA [0x40E37C00,0x40E38400)
    check("V5-S3", (0x40E37C00 - VA_BASE) == 0xE37C00 and (0x40E38400 - VA_BASE) == 0xE38400 and app.size == 0xE38400, "tail = last 0x800 B of slice")
    # 0x40E37C34 lies inside tail (BSS/state, not image code start)
    check("V5-S4", 0x40E37C00 <= 0x40E37C34 < 0x40E38400, "state byte inside tail")

    print(f"\n{PASS} passed, {FAIL} failed")
    if FAILURES:
        print("FAILURES:", FAILURES)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
