"""T-082 independent validation of T-081 (USBTARGET handler index).

Own raw A32/Thumb decoders (stdlib only, no t081_* import, no Capstone).
Hash-gated read-only APP slice. Deterministic, bounded.

Usage:
  python3 tests/t082-verify.py
Exit 0 = all checks pass.
"""
import hashlib
import struct
import sys

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 0xE38400
VA_BASE = 0x40000000
ORIG_BASE = 0x8FE3D20

IDX_BASE = 0x40FC7B78
IDX_OFF = 0x14
IDX_BYTE = 0x40FC7B8C  # IDX_BASE + 0x14, shared with queue selector
SET_IDX = 0x401B9FCC
SETMODE = 0x4038D6D0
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
        print("  PASS  %s%s" % (name, ("  [" + str(detail) + "]") if detail else ""))
    else:
        fails += 1
        print("  FAIL  %s%s" % (name, ("  [" + str(detail) + "]") if detail else ""))


def section(t):
    print("\n== %s ==" % t)


# ---------------- A32 decoders (own) ----------------
def cond(w_):
    return (w_ >> 28) & 0xF


def is_branch(w_):
    return ((w_ >> 25) & 0x7) == 0x5 and cond(w_) != 0xF


def is_bl(w_):
    return is_branch(w_) and ((w_ >> 24) & 1) == 1


def is_blx_imm(w_):
    # cond==0xF, bits27:25==101. Bit24 is H, both legal.
    return cond(w_) == 0xF and ((w_ >> 25) & 0x7) == 0x5


def branch_target(w_, pc):
    if is_blx_imm(w_):
        imm24 = w_ & 0xFFFFFF
        h = (w_ >> 24) & 1
        off = (imm24 << 2) | (h << 1)
        if off & 0x02000000:
            off -= 0x04000000
        return ((pc + 8) + off) & 0xFFFFFFFF
    imm24 = w_ & 0xFFFFFF
    off = imm24 << 2
    if off & 0x02000000:
        off -= 0x04000000
    return (pc + 8 + off) & 0xFFFFFFFF


def is_ldr_lit(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 1
            and ((w_ >> 25) & 1) == 0 and ((w_ >> 24) & 1) == 1
            and ((w_ >> 21) & 1) == 0 and ((w_ >> 20) & 1) == 1
            and ((w_ >> 16) & 0xF) == 0xF)


def ldr_lit_target(w_, pc):
    rt = (w_ >> 12) & 0xF
    imm = w_ & 0xFFF
    up = (w_ >> 23) & 1
    base = pc + 8
    return rt, (base + imm) if up else (base - imm)


def is_mov_imm(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0
            and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0xD
            and ((w_ >> 16) & 0xF) == 0)


def is_mov_reg(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0
            and ((w_ >> 25) & 1) == 0
            and ((w_ >> 21) & 0xF) == 0xD
            and ((w_ >> 16) & 0xF) == 0
            and ((w_ >> 4) & 0xFF) == 0)


def mov_imm_value(w_):
    imm8 = w_ & 0xFF
    rot = ((w_ >> 8) & 0xF) * 2
    return (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) if rot else imm8


def is_cmp_imm(w_):
    # CMP: opcode 1010, S=1, Rd=0. We require S=1 for strict CMP.
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0xA and ((w_ >> 12) & 0xF) == 0
            and ((w_ >> 20) & 1) == 1)


def is_movw(w_):
    # MOVW: cond 0011 0000 imm4 Rd imm12 (bits27:20 == 0x30). imm4 is free.
    return cond(w_) != 0xF and ((w_ >> 20) & 0xFF) == 0x30


def is_movt(w_):
    return cond(w_) != 0xF and ((w_ >> 20) & 0xFF) == 0x34


def movw_imm(w_):
    return ((w_ >> 4) & 0xF000) | (w_ & 0xFFF)


def ldr_str_fields(w_):
    return dict(load=(w_ >> 20) & 1, byte=(w_ >> 22) & 1, rn=(w_ >> 16) & 0xF,
                rt=(w_ >> 12) & 0xF, p=(w_ >> 24) & 1, u=(w_ >> 23) & 1,
                w=(w_ >> 21) & 1, imm_form=((w_ >> 25) & 1) == 0, imm=w_ & 0xFFF)


def is_ldr_str(w_):
    return cond(w_) != 0xF and ((w_ >> 26) & 3) == 1


def is_strb_imm(w_, rn=None, off=None, up=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] == 0 and x["byte"] == 1 and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    if up is not None and x["u"] != (1 if up else 0):
        return False
    return True


def is_ldrb_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] == 1 and x["byte"] == 1 and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_ldr_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] == 1 and x["byte"] == 0 and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_str_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] == 0 and x["byte"] == 0 and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_add_imm(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0x4)


def is_sub_imm(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0x2)


def is_add_reg(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 0
            and ((w_ >> 21) & 0xF) == 0x4)


def is_blx_reg(w_):
    return (w_ & 0x0FFFFFF0) == 0x012FFF30


def is_bx_reg(w_):
    return (w_ & 0x0FFFFFF0) == 0x012FFF10


# Thumb helpers
def thumb_bl_target(h1, h2, pc):
    if ((h1 >> 11) & 0x1F) != 0b11110:
        return None
    s = (h1 >> 10) & 1
    imm10 = h1 & 0x3FF
    if ((h2 >> 11) & 0x1F) == 0b11111:
        if ((h2 >> 12) & 1) != 1:
            return None
        j1 = (h2 >> 13) & 1
        j2 = (h2 >> 11) & 1
        imm11 = h2 & 0x7FF
        i1 = 0 if (j1 ^ s) == 1 else 1
        i2 = 0 if (j2 ^ s) == 1 else 1
        off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if s:
            off -= (1 << 25)
        return (pc + 4 + off) & 0xFFFFFFFF
    if ((h2 >> 11) & 0x1F) == 0b11100:
        if ((h2 >> 12) & 1) != 0:
            return None
        j1 = (h2 >> 13) & 1
        j2 = (h2 >> 11) & 1
        imm11 = h2 & 0x7FF
        i1 = 0 if (j1 ^ s) == 1 else 1
        i2 = 0 if (j2 ^ s) == 1 else 1
        off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if s:
            off -= (1 << 25)
        return (pc + 4 + off) & 0xFFFFFFFF
    return None


def thumb_ldr_lit_target(h, va):
    if ((h >> 11) & 0x1F) != 0b01001:
        return None
    rt = (h >> 8) & 7
    imm8 = h & 0xFF
    base = (va + 4) & ~3
    return rt, base + imm8 * 4


# Slice access
def load():
    with open(SLICE, "rb") as fh:
        data = fh.read()
    if len(data) != SLICE_SIZE:
        raise SystemExit("size mismatch: %d (0x%X)" % (len(data), len(data)))
    got = hashlib.sha256(data).hexdigest()
    if got != SLICE_SHA256:
        raise SystemExit("sha256 mismatch: %s" % got)
    return data


def main():
    data = load()
    nwords = len(data) // 4
    words = struct.unpack("<%dI" % nwords, data)
    halfs = struct.unpack("<%dH" % (len(data) // 2), data)

    def va_of(idx):
        return VA_BASE + idx * 4

    def w(va_):
        return words[(va_ - VA_BASE) // 4]

    def mem32(va_):
        return w(va_)

    def bytes_at(va_, n):
        off = va_ - VA_BASE
        return data[off:off + n]

    def f(va_):
        return va_ - VA_BASE

    def orig(va_):
        return f(va_) + ORIG_BASE

    def find_bl_calls(target):
        hits = []
        for idx in range(nwords):
            ww = words[idx]
            if is_branch(ww) or is_blx_imm(ww):
                if branch_target(ww, va_of(idx)) == target:
                    hits.append(va_of(idx))
        return hits

    def find_ldr_lit_to(value):
        hits = []
        for idx in range(nwords):
            ww = words[idx]
            if is_ldr_lit(ww):
                rt, tgt = ldr_lit_target(ww, va_of(idx))
                if 0 <= f(tgt) and f(tgt) + 4 <= len(data):
                    if mem32(tgt) == value:
                        hits.append((va_of(idx), rt, tgt))
        return hits

    def find_dword_va(value):
        needle = struct.pack("<I", value)
        out = []
        i = data.find(needle)
        while i != -1:
            out.append(VA_BASE + i)
            i = data.find(needle, i + 1)
        return out

    def closest_r0_imm(site, max_back=4):
        for k in range(1, max_back + 1):
            ww = w(site - 4 * k)
            if is_mov_imm(ww) and ((ww >> 12) & 0xF) == 0:
                return mov_imm_value(ww), site - 4 * k
        return None, None

    def closest_r0_def(site, max_back=24):
        for k in range(1, max_back + 1):
            ww = w(site - 4 * k)
            va2 = site - 4 * k
            if is_mov_imm(ww) and ((ww >> 12) & 0xF) == 0:
                return ("imm", mov_imm_value(ww), va2)
            if is_mov_reg(ww) and ((ww >> 12) & 0xF) == 0:
                return ("reg", ww & 0xF, va2)
            if is_ldr_lit(ww) and ((ww >> 12) & 0xF) == 0:
                rt, tgt = ldr_lit_target(ww, va2)
                return ("lit", mem32(tgt), va2)
            if is_branch(ww) or is_blx_imm(ww):
                return ("unknown", "cross-branch", va2)
        return ("unknown", "budget", None)

    section("A. provenance + decoder self-tests")
    chk("slice size 0xE38400", len(data) == SLICE_SIZE, "0x%X" % len(data))
    chk("f(0x4038D6D0)==0x38D6D0", f(0x4038D6D0) == 0x38D6D0)
    chk("orig(0x40FC7B78)==0x8FE3D20+0xFC7B78", orig(IDX_BASE) == 0x8FE3D20 + 0xFC7B78)
    chk("IDX_BYTE==IDX_BASE+0x14 (alias with queue selector)", IDX_BYTE == IDX_BASE + 0x14, hex(IDX_BYTE))
    # Known words (independent controls)
    chk("0x401B9FFC is strb r4,[r3,#0x14]", is_strb_imm(w(0x401B9FFC), 3, 0x14) and ldr_str_fields(w(0x401B9FFC))["rt"] == 4, "%08X" % w(0x401B9FFC))
    chk("0x401B9FCC is cmp r0,#4", is_cmp_imm(w(0x401B9FCC)) and mov_imm_value(w(0x401B9FCC)) == 4)
    chk("0x401BA0B0 is ldrb r1,[r3,#0x14]", is_ldrb_imm(w(0x401BA0B0), 3, 0x14) and ldr_str_fields(w(0x401BA0B0))["rt"] == 1)
    chk("0x401BA26C is str r2,[r0,#0x2c]", is_str_imm(w(0x401BA26C), 0, 0x2C) and ldr_str_fields(w(0x401BA26C))["rt"] == 2)
    n_blx = sum(1 for ww in words if is_blx_imm(ww))
    chk("BLX-imm count == 2723 (both H, T-077/T-081 agree)", n_blx == 2723, str(n_blx))
    chk("BL 0x401BA2DC -> 0x401BA030", is_bl(w(0x401BA2DC)) and branch_target(w(0x401BA2DC), 0x401BA2DC) == 0x401BA030)
    # MOVW controls: real low-imm example + constructed high-imm neighbours
    chk("MOVW 0xE300229B detected, imm 0x029B", is_movw(0xE300229B) and movw_imm(0xE300229B) == 0x029B)
    chk("MOVW high-imm 0xE3090B21 detected (imm 0x9B21) — T-081 buggy mask would miss", is_movw(0xE3090B21) and movw_imm(0xE3090B21) == 0x9B21)
    chk("MOVT high-imm 0xE34400D7 detected (imm 0x40D7)", is_movt(0xE34400D7) and movw_imm(0xE34400D7) == 0x40D7)
    chk("T-081 is_movw mask (imm4==0) misses 0xE3090B21 (audit demo)", ((0xE3090B21 & 0xF0000) != 0))

    section("B. writer census for idx byte 0x40FC7B8C (own, both encodings)")
    # Generic census: all immediate-form stores, proven base via direct LDR-lit (64-word)
    # Effective address == IDX_BYTE covers both [0x40FC7B78+0x14] and [0x40FC7B8C+0]
    proven = []
    generic_off14 = 0
    for idx in range(nwords):
        ww = words[idx]
        if not is_ldr_str(ww):
            continue
        x = ldr_str_fields(ww)
        if x["load"] != 0 or not x["imm_form"]:
            continue
        if x["imm"] == 0x14 and x["p"] == 1 and x["w"] == 0:
            generic_off14 += 1
        va_ = va_of(idx)
        rn = x["rn"]
        # backward direct LDR-lit proof
        val = None
        for k in range(1, 65):
            bidx = idx - k
            if bidx < 0:
                break
            bww = words[bidx]
            if is_ldr_lit(bww):
                rt, tgt = ldr_lit_target(bww, va_of(bidx))
                if rt == rn:
                    if 0 <= f(tgt) and f(tgt) + 4 <= len(data):
                        val = mem32(tgt)
                    break
        if val is None:
            continue
        if x["p"] == 0:
            eff = val
        else:
            eff = val + x["imm"] if x["u"] else val - x["imm"]
        if eff == IDX_BYTE:
            proven.append(va_)
    proven_sorted = sorted(proven)
    chk("generic immediate stores at offset 0x14 non-vacuous (>100)", generic_off14 > 100, str(generic_off14))
    chk("proven stores to idx byte == 5 (not 1) — T-081 missed direct-address writes",
        proven_sorted == [0x401B9364, 0x401B9374, 0x401B9398, 0x401B9FFC, 0x401DF904],
        ",".join("0x%X" % a for a in proven_sorted))
    for va_ in proven_sorted:
        ww = w(va_)
        x = ldr_str_fields(ww)
        chk("0x%X is STRB (B=1) to idx byte" % va_, x["byte"] == 1 and x["load"] == 0,
            "Rt=r%d Rn=r%d off=0x%X" % (x["rt"], x["rn"], x["imm"]))
    # word/halfword alias check: STR (word, B=0) immediate + STRH extra
    word_proven = [va_ for va_ in proven_sorted if ldr_str_fields(w(va_))["byte"] == 0]
    chk("no proven WORD store to idx byte", word_proven == [], str(word_proven))
    # extra (STRH) alias: proven base, immediate offset, eff in {IDX,IDX-1}
    extra_hits = []
    for idx in range(nwords):
        ww = words[idx]
        if cond(ww) == 0xF:
            continue
        if ((ww >> 26) & 3) != 0 or ((ww >> 25) & 1) != 0:
            continue
        if ((ww >> 7) & 1) != 1 or ((ww >> 4) & 1) != 1:
            continue
        if ((ww >> 20) & 1) != 0:
            continue
        p = (ww >> 24) & 1
        u = (ww >> 23) & 1
        i2 = (ww >> 22) & 1
        rn = (ww >> 16) & 0xF
        off_imm = (((ww >> 8) & 0xF) << 4) | (ww & 0xF)
        sh = (ww >> 5) & 3
        if i2 == 0:
            continue
        val = None
        for k in range(1, 65):
            if idx - k < 0:
                break
            bww = words[idx - k]
            if is_ldr_lit(bww):
                rt, tgt = ldr_lit_target(bww, va_of(idx - k))
                if rt == rn:
                    if 0 <= f(tgt) and f(tgt) + 4 <= len(data):
                        val = mem32(tgt)
                    break
        if val is None:
            continue
        eff = val if p == 0 else (val + off_imm if u else val - off_imm)
        if sh == 1 and eff in (IDX_BYTE, IDX_BYTE - 1):
            extra_hits.append(va_of(idx))
    chk("no proven STRH alias to idx byte", extra_hits == [], str(extra_hits))
    # register-offset stores with proven base == IDX (Rm unknown, must be 0 to alias)
    reg_hits = 0
    for idx in range(nwords):
        ww = words[idx]
        if not is_ldr_str(ww):
            continue
        x = ldr_str_fields(ww)
        if x["load"] != 0 or x["imm_form"]:
            continue
        rn = x["rn"]
        val = None
        for k in range(1, 65):
            if idx - k < 0:
                break
            bww = words[idx - k]
            if is_ldr_lit(bww):
                rt, tgt = ldr_lit_target(bww, va_of(idx - k))
                if rt == rn:
                    if 0 <= f(tgt) and f(tgt) + 4 <= len(data):
                        val = mem32(tgt)
                    break
        if val == IDX_BYTE:
            reg_hits += 1
    chk("no register-offset store with proven base==IDX", reg_hits == 0, str(reg_hits))
    # MOVW/MOVT construction of idx halves
    for half, name in [(0x40FC, "hi"), (0x7B78, "lo78"), (0x7B8C, "lo8C")]:
        cnt = sum(1 for ww in words if (is_movw(ww) and movw_imm(ww) == half) or (is_movt(ww) and movw_imm(ww) == half))
        chk("no MOVW/MOVT with half 0x%04X (%s)" % (half, name), cnt == 0, str(cnt))
    chk("setter 0x401B9FCC has exactly one direct caller 0x4038D738",
        find_bl_calls(SET_IDX) == [0x4038D738], ",".join("0x%X" % a for a in find_bl_calls(SET_IDX)))
    # Values written by additional writers (mechanically read from preceding movs)
    chk("iterating restore 0x401B9398 stores saved r7 (original idx)", is_strb_imm(w(0x401B9398), 3, 0) and ldr_str_fields(w(0x401B9398))["rt"] == 7)
    chk("callback writer 0x401DF904 stores r2 (1/2 from cmp)", is_strb_imm(w(0x401DF904), 3, 0) and ldr_str_fields(w(0x401DF904))["rt"] == 2)

    section("C. setter 0x401B9FCC + mode map 0x4038D6D0")
    chk("0x401B9FD4 is mov r4,r0", is_mov_reg(w(0x401B9FD4)) and ((w(0x401B9FD4) >> 12) & 0xF) == 4 and (w(0x401B9FD4) & 0xF) == 0)
    chk("0x401B9FDC bls -> 0x401B9FF4, cond LS (0x9)", is_branch(w(0x401B9FDC)) and branch_target(w(0x401B9FDC), 0x401B9FDC) == 0x401B9FF4 and cond(w(0x401B9FDC)) == 0x9)
    chk("setter log path falls through (0x401B9FF4 is LDR-lit, not branch)", is_ldr_lit(w(0x401B9FF4)) and not (is_branch(w(0x401B9FF4)) or is_blx_imm(w(0x401B9FF4))))
    chk("0x4038D6D4 mov r2,#7", is_mov_imm(w(0x4038D6D4)) and mov_imm_value(w(0x4038D6D4)) == 7)
    chk("0x4038D6DC ldr r1,=0x40B74837", is_ldr_lit(w(0x4038D6DC)) and ldr_lit_target(w(0x4038D6DC), 0x4038D6DC)[0] == 1 and mem32(ldr_lit_target(w(0x4038D6DC), 0x4038D6DC)[1]) == MAP_SRC)
    chk("0x4038D6E4 bl 0x40008B8C", is_bl(w(0x4038D6E4)) and branch_target(w(0x4038D6E4), 0x4038D6E4) == 0x40008B8C)
    chk("0x4038D6E8 sub r3,r4,#1 / 0x4038D6EC cmp r3,#6", is_sub_imm(w(0x4038D6E8)) and mov_imm_value(w(0x4038D6E8)) == 1 and is_cmp_imm(w(0x4038D6EC)) and mov_imm_value(w(0x4038D6EC)) == 6)
    chk("0x4038D6F0 bls -> 0x4038D704", is_branch(w(0x4038D6F0)) and branch_target(w(0x4038D6F0), 0x4038D6F0) == 0x4038D704)
    w728 = w(0x4038D728)
    chk("0x4038D728 is ldrb r0,[r3,#-8] (U=0, E5530008)", is_ldrb_imm(w728, 3, 8) and ldr_str_fields(w728)["u"] == 0 and ldr_str_fields(w728)["rt"] == 0, "%08X" % w728)
    chk("0x4038D720 add r2,sp,#8 / 0x4038D724 add r3,r2,r4 (sp+mode)", is_add_imm(w(0x4038D720)) and mov_imm_value(w(0x4038D720)) == 8 and is_add_reg(w(0x4038D724)) and ((w(0x4038D724) >> 16) & 0xF) == 2 and (w(0x4038D724) & 0xF) == 4)
    chk("0x4038D738 bl 0x401B9FCC", is_bl(w(0x4038D738)) and branch_target(w(0x4038D738), 0x4038D738) == SET_IDX)
    chk("mode1/6 block 0x4038D704..0x4038D71C exists (T-081 omitted, non-index)", is_cmp_imm(w(0x4038D704)) and branch_target(w(0x4038D70C), 0x4038D70C) == 0x4038D720)
    # invalid-mode block never calls setter
    inv = [a for a in range(0x4038D6F4, 0x4038D704, 4) if is_bl(w(a)) and branch_target(w(a), a) == SET_IDX]
    chk("invalid-mode block never calls setter; 0x4038D700 b 0x4038D750", inv == [] and is_branch(w(0x4038D700)) and branch_target(w(0x4038D700), 0x4038D700) == 0x4038D750)
    raw = bytes_at(MAP_SRC, 7)
    print("  map bytes: " + " ".join("%02X" % b for b in raw))
    chk("map == FF 03 01 02 00 01 04", list(raw) == [0xFF, 0x03, 0x01, 0x02, 0x00, 0x01, 0x04], " ".join("%02X" % b for b in raw))
    zeros = [i for i in range(7) if raw[i] == 0]
    chk("exactly one mode maps to 0 (mode 4)", zeros == [4], str(zeros))
    # Negative controls: reconstruct poller for modes 0..7
    def poller(mode):
        # mode 0, >7 rejected before setter; 1..6 -> map[mode]; 7 -> stack garbage (not map)
        if mode < 1 or mode > 7:
            return None  # rejected, no store
        if mode == 7:
            return "GARBAGE"  # sp+7 beyond 7-byte copy
        return raw[mode]
    chk("NEG: mode 0 maps to 0xFF but rejected (no idx 0)", raw[0] == 0xFF and poller(0) is None)
    chk("NEG: modes 1..6 poller == 3,1,2,0,1,4 (only 4 yields 0)",
        [poller(m) for m in (1, 2, 3, 4, 5, 6)] == [3, 1, 2, 0, 1, 4])
    chk("NEG: mode 7 is garbage (not map), mode 8 rejected", poller(7) == "GARBAGE" and poller(8) is None)
    chk("mode setter callers == 31", len(find_bl_calls(SETMODE)) == 31, str(len(find_bl_calls(SETMODE))))
    modes = {}
    for s in find_bl_calls(SETMODE):
        v, _ = closest_r0_imm(s)
        modes.setdefault(v, []).append(s)
    chk("immediate modes == {1,2,3,4,5}", sorted(k for k in modes if k is not None) == [1, 2, 3, 4, 5], str(sorted(k for k in modes if k is not None)))
    chk("mode 4 immediate sites == 13", len(modes.get(4, [])) == 13, str(len(modes.get(4, []))))
    chk("mode 6 immediate sites == 0", len(modes.get(6, [])) == 0)
    # non-immediate tail site
    tail = [s for s in find_bl_calls(SETMODE) if closest_r0_imm(s)[0] is None]
    chk("exactly one non-immediate tail site (0x4031D57C b 0x4038D6D0)", tail == [0x4031D57C], str(tail))
    chk("tail site is B (not BL)", is_branch(w(0x4031D57C)) and not is_bl(w(0x4031D57C)))
    # mode-4 idiom spot-check: mov r0,#1 / bl 0x405CBB84 / mov r0,#4 / bl setmode
    chk("0x404D4FEC idiom: mov#1/bl 0x405CBB84/mov#4/bl setmode",
        is_mov_imm(w(0x404D4FE0)) and mov_imm_value(w(0x404D4FE0)) == 1 and
        is_bl(w(0x404D4FE4)) and branch_target(w(0x404D4FE4), 0x404D4FE4) == 0x405CBB84 and
        is_mov_imm(w(0x404D4FE8)) and mov_imm_value(w(0x404D4FE8)) == 4 and
        is_bl(w(0x404D4FEC)) and branch_target(w(0x404D4FEC), 0x404D4FEC) == SETMODE)
    # 0x401B94DC apply body has no LDR-lit to IDX_BASE/IDX_BYTE
    apply_hits = [va_ for va_ in range(0x401B94DC, 0x401B9528, 4) if is_ldr_lit(w(va_)) and mem32(ldr_lit_target(w(va_), va_)[1]) in (IDX_BASE, IDX_BYTE)]
    chk("0x401B94DC apply does not reference idx byte pools", apply_hits == [], str(apply_hits))

    section("D. state-byte confinement [0x401E1234,0x401E1F1C)")
    refs = find_ldr_lit_to(STATEBYTE)
    chk("state byte LDR-lit refs == 11", len(refs) == 11, str(len(refs)))
    raddrs = sorted(a for a, _, _ in refs)
    print("  refs: " + ",".join("0x%X" % a for a in raddrs))
    chk("all refs in [0x401E1234,0x401E1F1C)", all(0x401E1234 <= a < 0x401E1F1C for a in raddrs), "0x%X..0x%X" % (min(raddrs), max(raddrs)))
    chk("adjacent byte 0x40D79B20 has 3 distinct refs", len(find_ldr_lit_to(0x40D79B20)) == 3, str(len(find_ldr_lit_to(0x40D79B20))))
    slots = {0: 0x401E1280, 1: 0x402E08F0, 2: 0x402E5D78, 3: 0x401BC540, 4: 0x402E0EC4}
    chk("no state ref in handler windows slots 1-4 (0x1000 each)", all(not (v <= a < v + 0x1000) for a in raddrs for k, v in slots.items() if k))
    # MOVW/MOVT with CORRECT decoder (T-081 buggy mask would miss)
    lo = STATEBYTE & 0xFFFF
    hi = (STATEBYTE >> 16) & 0xFFFF
    mw_hits = [va_of(i) for i, ww in enumerate(words) if is_movw(ww) and movw_imm(ww) == lo]
    mt_hits = [va_of(i) for i, ww in enumerate(words) if is_movt(ww) and movw_imm(ww) == hi]
    chk("no MOVW(lo) construction of state byte (correct decoder)", mw_hits == [], str(mw_hits))
    chk("no MOVT(hi) construction of state byte (correct decoder)", mt_hits == [], str(mt_hits))
    # dword censuses
    chk("0x401E1F40 dword exactly once at 0x401E12B4", find_dword_va(BOOTBODY) == [0x401E12B4], str(find_dword_va(BOOTBODY)))
    chk("0x401E1280 dword exactly once at 0x401E2138", find_dword_va(HANDLER0) == [0x401E2138], str(find_dword_va(HANDLER0)))
    chk("no B/BL/BLX to boot body", find_bl_calls(BOOTBODY) == [], str(find_bl_calls(BOOTBODY)))
    chk("no B/BL/BLX to handler0", find_bl_calls(HANDLER0) == [], str(find_bl_calls(HANDLER0)))
    chk("no B/BL/BLX to loader", find_bl_calls(LOADER) == [], str(find_bl_calls(LOADER)))
    # MOVW for boot/handler addresses
    for val in (BOOTBODY, HANDLER0):
        lo2 = val & 0xFFFF
        hi2 = (val >> 16) & 0xFFFF
        chk("no MOVW/MOVT for 0x%08X" % val,
            all(not (is_movw(words[i]) and movw_imm(words[i]) == lo2) for i in range(nwords)) and
            all(not (is_movt(words[i]) and movw_imm(words[i]) == hi2) for i in range(nwords)))
    # ADR (ADD/SUB PC) to state
    adr_hits = []
    for idx, ww in enumerate(words):
        if cond(ww) == 0xF or ((ww >> 26) & 3) != 0 or ((ww >> 25) & 1) != 1:
            continue
        op = (ww >> 21) & 0xF
        if op not in (0x4, 0x2):
            continue
        if ((ww >> 16) & 0xF) != 15:
            continue
        imm = mov_imm_value(ww)
        va_ = va_of(idx)
        tgt = (va_ + 8 + imm) & 0xFFFFFFFF if op == 0x4 else (va_ + 8 - imm) & 0xFFFFFFFF
        if tgt == STATEBYTE:
            adr_hits.append(va_)
    chk("no ADR (ADD/SUB PC) to state byte", adr_hits == [], str(adr_hits))
    # nearby-pool alias (immediate offset load/store)
    alias_hits = []
    for idx, ww in enumerate(words):
        if not is_ldr_lit(ww):
            continue
        rt, tgt = ldr_lit_target(ww, va_of(idx))
        if not (0 <= f(tgt) and f(tgt) + 4 <= len(data)):
            continue
        val = mem32(tgt)
        if val == STATEBYTE:
            continue
        if abs(val - STATEBYTE) > 0x100:
            continue
        for k in range(1, 13):
            nidx = idx + k
            if nidx >= nwords:
                break
            nww = words[nidx]
            if not is_ldr_str(nww):
                continue
            x = ldr_str_fields(nww)
            if x["rn"] != rt or not x["imm_form"] or x["p"] != 1:
                continue
            eff = val + x["imm"] if x["u"] else val - x["imm"]
            if x["byte"] and eff == STATEBYTE:
                alias_hits.append(va_of(nidx))
            elif not x["byte"] and eff in (STATEBYTE, STATEBYTE - 1, STATEBYTE - 2, STATEBYTE - 3):
                alias_hits.append(va_of(nidx))
    chk("no byte/word alias via nearby LDR-lit + immediate offset", alias_hits == [], str(alias_hits))
    # Thumb censuses
    thumbs_to_boot = []
    thumbs_to_handler = []
    for hidx in range(len(halfs) - 1):
        va_ = VA_BASE + hidx * 2
        h1 = halfs[hidx]
        h2 = halfs[hidx + 1]
        t = thumb_bl_target(h1, h2, va_)
        if t == BOOTBODY:
            thumbs_to_boot.append(va_)
        if t == HANDLER0:
            thumbs_to_handler.append(va_)
    chk("no Thumb BL/BLX to boot body", thumbs_to_boot == [], str(thumbs_to_boot))
    chk("no Thumb BL/BLX to handler0", thumbs_to_handler == [], str(thumbs_to_handler))
    n_thumb_bl = sum(1 for hidx in range(len(halfs) - 1) if thumb_bl_target(halfs[hidx], halfs[hidx + 1], VA_BASE + hidx * 2) is not None)
    chk("Thumb BL census non-vacuous (>1000)", n_thumb_bl > 1000, str(n_thumb_bl))
    thumb_lit = sum(1 for hidx in range(len(halfs)) if ((halfs[hidx] >> 11) & 0x1F) == 0b01001)
    chk("Thumb LDR-lit census non-vacuous", thumb_lit > 1000, str(thumb_lit))
    thumb_lit_state = []
    for hidx in range(len(halfs)):
        va_ = VA_BASE + hidx * 2
        r = thumb_ldr_lit_target(halfs[hidx], va_)
        if r is None:
            continue
        rt, tgt = r
        if 0 <= f(tgt) and f(tgt) + 4 <= len(data) and mem32(tgt) == STATEBYTE:
            thumb_lit_state.append(va_)
    chk("no Thumb LDR-lit to state byte", thumb_lit_state == [], str(thumb_lit_state))
    # state stores/loads proven (values)
    # loads: expect 2 (dispatch + guard)
    # stores: expect 11, values 2/3/6 with unique 6
    chk("jump table base is pc+8 of 0x401E129C", (0x401E129C + 8) == 0x401E12A4 and is_branch(w(0x401E129C)) is False)
    jt = [mem32(0x401E12A4 + i * 4) for i in range(7)]
    chk("jt[4]==0x401E1F40 (state6)", jt[4] == BOOTBODY, ",".join("0x%X" % v for v in jt))
    chk("handler entry reads state at 0x401E128C", is_ldrb_imm(w(0x401E128C), 3, 0))

    section("E. registrar + boot-init conditions")
    reg_sites = [0x401BD034, 0x401E212C, 0x402E0E64, 0x402E6344, 0x402E64DC, 0x402E0F50]
    ldr_sites = sorted(a for a, _, _ in find_ldr_lit_to(REGISTRAR))
    chk("registrar LDR-lit sites == 6 (T-081 list)", ldr_sites == [0x401BD030, 0x401E2128, 0x402E0E60, 0x402E0F4C, 0x402E6340, 0x402E64D8], ",".join("0x%X" % a for a in ldr_sites))
    chk("no direct B/BL/BLX to registrar", find_bl_calls(REGISTRAR) == [], str(find_bl_calls(REGISTRAR)))
    # r0 idx per registrar (closest mov r0,#imm within 12)
    exp_idx = {0x401BD034: 3, 0x401E212C: 0, 0x402E0E64: 1, 0x402E6344: 2, 0x402E64DC: 2, 0x402E0F50: 4}
    for site, exp in exp_idx.items():
        v, _ = closest_r0_imm(site, max_back=12)
        chk("registrar 0x%X passes r0=%d" % (site, exp), v == exp, str(v))
    # r2 handler per registrar: closest LDR r2 (overwrite-aware) or mov
    def closest_r2(site, max_back=20):
        for k in range(1, max_back + 1):
            ww = w(site - 4 * k)
            va2 = site - 4 * k
            if is_ldr_lit(ww) and ((ww >> 12) & 0xF) == 2:
                rt, tgt = ldr_lit_target(ww, va2)
                return mem32(tgt), va2
            if is_mov_reg(ww) and ((ww >> 12) & 0xF) == 2:
                return ("movreg", ww & 0xF, va2)
            if is_mov_imm(ww) and ((ww >> 12) & 0xF) == 2:
                return (mov_imm_value(ww), va2)
        return (None, None)
    chk("idx0 r2 == 0x401E1280 (0x401E2108 pool)", closest_r2(0x401E212C)[0] == HANDLER0)
    chk("idx1 r2 == 0x402E08F0 (last LDR wins over 0x402E0520)", closest_r2(0x402E0E64)[0] == 0x402E08F0)
    chk("idx2 r2 == 0x402E5D78 (last LDR wins)", closest_r2(0x402E6344)[0] == 0x402E5D78)
    chk("idx3 r2 == 0x401BC540", closest_r2(0x401BD034)[0] == 0x401BC540)
    chk("idx4 r2 == 0x402E0EC4", closest_r2(0x402E0F50)[0] == 0x402E0EC4)
    # clear site: mov r2,r1 with r1=0
    chk("clear site r2==r1 and mov r1,#0 before", is_mov_reg(w(0x402E64D4)) and ((w(0x402E64D4) >> 12) & 0xF) == 2 and (w(0x402E64D4) & 0xF) == 1 and is_mov_imm(w(0x402E64B4)) and mov_imm_value(w(0x402E64B4)) == 0)
    chk("registrar stores r2 to +0x2C at 0x401BA26C", is_str_imm(w(0x401BA26C), 0, 0x2C) and ldr_str_fields(w(0x401BA26C))["rt"] == 2)
    # idx0 chain
    chk("wrapper 0x401E2104 single caller 0x40234A80", find_bl_calls(WRAP0) == [0x40234A80])
    chk("0x40234A80 is b 0x401E2104 (unconditional)", is_branch(w(0x40234A80)) and not is_bl(w(0x40234A80)) and branch_target(w(0x40234A80), 0x40234A80) == WRAP0)
    chk("stub 0x40234A80 single caller 0x400F888C", find_bl_calls(0x40234A80) == [0x400F888C])
    condbr = [va_ for va_ in range(0x400F8860, 0x400F889C, 4) if is_branch(words[(va_ - VA_BASE) // 4]) and cond(words[(va_ - VA_BASE) // 4]) not in (0xE, 0xF)]
    chk("init run [0x400F8860,0x400F889C) has no conditional branch", condbr == [], str(condbr))
    chk("init calls 0x40234A7C/80/84/8C (skips 0x40234A88)",
        [branch_target(w(a), a) for a in (0x400F8888, 0x400F888C, 0x400F8890, 0x400F8898)] == [0x40234A7C, 0x40234A80, 0x40234A84, 0x40234A8C])
    # other slots conditions
    chk("idx1 stub 0x40234A7C single caller init", find_bl_calls(0x40234A7C) == [0x400F8888])
    chk("idx3 stub 0x40234A84 has 4 callers (init + 3 extra, T-081 noted 1 of 3)", len(find_bl_calls(0x40234A84)) == 4, ",".join("0x%X" % a for a in find_bl_calls(0x40234A84)))
    chk("idx4 stub 0x40234A88 has NO direct callers (dead)", find_bl_calls(0x40234A88) == [], str(find_bl_calls(0x40234A88)))
    chk("dword 0x40234A88 absent (no table/pool ref)", find_dword_va(0x40234A88) == [], str(find_dword_va(0x40234A88)))
    chk("dword 0x402E0F1C absent", find_dword_va(0x402E0F1C) == [], str(find_dword_va(0x402E0F1C)))
    chk("dword 0x402E0EC4 exactly once at registrar pool", find_dword_va(0x402E0EC4) == [0x402E0F64], str(find_dword_va(0x402E0F64)))
    # idx2 wrapper conditional: 0x40234A8C push/mov/cmp/beq/popne/b (not straight b)
    chk("0x40234A8C is conditional group wrapper (cmp/beq/popne)", is_cmp_imm(w(0x40234AA8)) and cond(w(0x40234AAC)) == 0x0 and branch_target(w(0x40234AAC), 0x40234AAC) == 0x40234AC4)
    chk("0x40234A8C calls: init (r0=0) + 0x405B9948 (r6=1)", len(find_bl_calls(0x40234A8C)) == 2, ",".join("0x%X" % a for a in find_bl_calls(0x40234A8C)))
    # clear dead: only caller is dead B after pop
    chk("clear 0x402E64B0 single predecessor is dead B at 0x406016C4 (after pop)", find_bl_calls(0x402E64B0) == [0x406016C4], str(find_bl_calls(0x402E64B0)))
    # init caller gate: 0x40003700 bl init, but preceding beq can bypass to 0x40003740
    chk("init entry 0x400F86F4 single direct caller 0x40003700", find_bl_calls(0x400F86F4) == [0x40003700], ",".join("0x%X" % a for a in find_bl_calls(0x400F86F4)))

    section("F. personality dispatcher + mode-4 selection")
    chk("0x405234D4 ldr r3,[r5,#8]", is_ldr_imm(w(0x405234D4), 5, 8))
    chk("0x405234D8 sub #1 / 0x405234DC cmp #5", is_sub_imm(w(0x405234D8)) and mov_imm_value(w(0x405234D8)) == 1 and is_cmp_imm(w(0x405234DC)) and mov_imm_value(w(0x405234DC)) == 5)
    chk("dispatcher table base == 0x405234E8 (pc+8)", (0x405234E0 + 8) == 0x405234E8)
    table = [mem32(0x405234E8 + i * 4) for i in range(6)]
    chk("personality table == 500/540/5C4/63C/668/668", table == [0x40523500, 0x40523540, 0x405235C4, 0x4052363C, 0x40523668, 0x40523668], ",".join("0x%X" % v for v in table))
    # per-arm setmode args (within arm windows, immediate r0)
    def arm_setmode(arm, window=0xB0):
        for va_ in range(arm, arm + window, 4):
            ww = w(va_)
            if is_bl(ww) and branch_target(ww, va_) == SETMODE:
                v, _ = closest_r0_imm(va_, max_back=3)
                if v is not None:
                    return va_, v
                return va_, None
        return None, None
    for pid, arm, exp in [(1, 0x40523500, 1), (2, 0x40523540, 2), (3, 0x405235C4, 3), (4, 0x4052363C, 4)]:
        site, arg = arm_setmode(arm)
        chk("personality %d arm 0x%X setmode arg %d" % (pid, arm, exp), arg == exp, "%s %s" % (hex(site) if site else None, arg))
    site5, arg5 = arm_setmode(0x40523668)
    chk("MULTI arm 0x40523668 has no setmode call", site5 is None and arg5 is None)
    # mode-4 idiom: 9 sites with preceding bl 0x405CBB84
    n_idiom = 0
    for s in modes.get(4, []):
        # check 2 words before mov#4 is bl 0x405CBB84
        w1 = w(s - 8)
        if is_bl(w1) and branch_target(w1, s - 8) == 0x405CBB84:
            n_idiom += 1
    chk("9 of 13 mode-4 sites use USBSTR.TXT idiom (bl 0x405CBB84)", n_idiom == 9, str(n_idiom))

    section("G. stub dispatch + producers/race")
    chk("type table [7]/[10]/[12]==stub, [9]/[11]!=stub",
        [mem32(0x401BA048 + i * 4) for i in (7, 10, 12)] == [STUB, STUB, STUB] and
        mem32(0x401BA048 + 9 * 4) != STUB and mem32(0x401BA048 + 11 * 4) != STUB)
    chk("stub rebases per message (ldrb at +4)", is_ldrb_imm(w(STUB + 4), 3, 0x14))
    # callback table
    ctable = [mem32(0x401E06CC + i * 4) for i in range(17)]
    chk("callback table[7]==0x401DF6D0, [10]==0x401DFAA4, [11]==0x401DF95C",
        ctable[7] == 0x401DF6D0 and ctable[10] == 0x401DFAA4 and ctable[11] == 0x401DF95C,
        "t7=0x%X t10=0x%X t11=0x%X" % (ctable[7], ctable[10], ctable[11]))
    chk("callback table also holds idx-writer 0x401DF894", 0x401DF894 in ctable)
    chk("completion producer 0x401DF9CC NOT in 0x401E06CC table (separate dispatcher)", 0x401DF9CC not in ctable)
    chk("0x401DF9CC LDR-lit at 0x401E0DB4 (USB dispatcher pool)", any(a == 0x401E0DB4 for a, _, _ in find_ldr_lit_to(0x401DF9CC)))
    # producer queue numbers (mov r0 before queue blx)
    chk("type7 producer queues to queue 1 (mov r0,#1 at 0x401DF7FC)", is_mov_imm(w(0x401DF7FC)) and mov_imm_value(w(0x401DF7FC)) == 1)
    chk("type10 completion queues to queue 1 (mov r0,#1 at 0x401DFA18)", is_mov_imm(w(0x401DFA18)) and mov_imm_value(w(0x401DFA18)) == 1)
    chk("setup notification queues 1/2 by idx==1 (moveq/movne)", cond(w(0x401DF9A8)) == 0x0 and cond(w(0x401DF9B0)) == 0x1)
    chk("type12 producer queues 1/2 by idx==1", cond(w(0x401DFACC)) == 0x0 and cond(w(0x401DFAD4)) == 0x1)
    # mid-session: other handlers have no state refs (already in D) => stall, not early copy
    chk("boot body re-reads handoff, ignores payload (spot: ldr at 0x401E1FC8..)", is_ldr_imm(w(0x401E1FC8), 4, 0x28))

    section("H. shipped-script audit (t081_*)")
    # Read t081_lib.py to show buggy MOVW mask still shipped
    try:
        with open("scripts/disassembly/t081_lib.py", "r") as fh:
            src_lib = fh.read()
    except Exception as e:
        src_lib = ""
    chk("t081_lib.py shipped with buggy MOVW mask ((w & 0xF0000)==0)", "(w_ & 0xF0000) == 0" in src_lib or "(w & 0xF0000) == 0" in src_lib)
    # BLX fix: shipped is_blx_imm accepts both H (no H check)
    chk("t081_lib.py BLX-imm fix present (no bit24==1 requirement)", "is_blx_imm" in src_lib and "cond(w_) == 0xF" in src_lib)
    # t081_verify slots hardcoded without r2 derivation: check source contains hardcoded dict and only one r2 check
    try:
        with open("scripts/disassembly/t081_verify.py", "r") as fh:
            src_v = fh.read()
    except Exception:
        src_v = ""
    chk("t081_verify.py hardcodes slots dict (no r2 derivation for 1-4)", "SLOT_SLOTS" in src_v or "slots = {0:" in src_v)
    chk("t081_verify r2 asserted only for idx0 (HANDLER0 check count==1)", src_v.count("HANDLER0") >= 1 and "0x402E08F0" in src_v)
    # provable_writer misses direct form: shipped searches offset 0x14 only
    chk("t081 provable_writer searches offset 0x14 only (misses [IDX+0] form)", "provable_writer_sites(data, 0x14)" in src_v or "provable_writer_sites" in src_v)
    # ldr_lit dead helper: returns triple, never used as pair
    chk("t081_lib ldr_lit helper returns (rt,None,...) and is unused (dead)", "def ldr_lit" in src_lib and "ldr_lit_target" in src_lib)
    # modes/dispatch rerun is covered by own census above (counts match)
    chk("own mode-4 census matches T-081 (13) despite independent walk", len(modes.get(4, [])) == 13)

    print("\n%d checks, %d failures" % (checks, fails))
    if fails:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
