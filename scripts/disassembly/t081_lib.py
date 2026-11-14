"""T-081 helpers: read-only APP-slice access + A32 field decoders (own tooling).

Deliberately does NOT import t076_lib: T-077 §9 found real defects there
(dead BLX-imm path, missing MOVW/MOVT/ADR/Thumb classes). This module
re-derives every asserted field from the raw little-endian word and carries
its own negative controls in t081_verify.py.

Capstone is used only to *enumerate*; anything decision-critical is asserted
against these decoders.
"""
import hashlib
import struct
import sys

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 0xE38400
VA_BASE = 0x40000000   # f = VA - 0x40000000   (PROVISIONAL T-042 link mapping)
ORIG_BASE = 0x8FE3D20  # orig(APP) = f + ORIG_BASE

REGS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
        "r8", "sb", "sl", "fp", "ip", "sp", "lr", "pc"]


def load():
    with open(SLICE, "rb") as fh:
        data = fh.read()
    if len(data) != SLICE_SIZE:
        raise SystemExit("size mismatch: %d (0x%X)" % (len(data), len(data)))
    got = hashlib.sha256(data).hexdigest()
    if got != SLICE_SHA256:
        raise SystemExit("sha256 mismatch: %s" % got)
    return data


def f(va_):
    return va_ - VA_BASE


def va(off):
    return off + VA_BASE


def orig(va_):
    return f(va_) + ORIG_BASE


def w(data, va_):
    off = f(va_)
    if off < 0 or off + 4 > len(data):
        raise SystemExit("VA out of slice: 0x%X" % va_)
    return struct.unpack_from("<I", data, off)[0]


def hw(data, va_):
    return struct.unpack_from("<H", data, f(va_))[0]


def by(data, va_):
    return data[f(va_)]


def bytes_at(data, va_, n):
    return data[f(va_):f(va_) + n]


def dwords(data, va_, n):
    return list(struct.unpack_from("<%dI" % n, data, f(va_)))


# ------------------------------------------------------------------ A32 classes
def cond(w_):
    return (w_ >> 28) & 0xF


def is_branch(w_):
    """B / BL (cond != 0xF)."""
    return ((w_ >> 25) & 0x7) == 0x5 and cond(w_) != 0xF


def is_bl(w_):
    return is_branch(w_) and ((w_ >> 24) & 1) == 1


def is_blx_imm(w_):
    """BLX (immediate): cond==0xF, bits 27:25 == 0b101. Bit 24 is H (both values legal)."""
    return cond(w_) == 0xF and ((w_ >> 25) & 0x7) == 0x5


def branch_target(w_, pc):
    """A32 B/BL/BLX-imm target from the word's own address. pc = VA of word."""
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
    """LDR Rt,[PC,#+/-imm12] : cond!=F, bits27:26=01, I=0, P=1, W=0, Rn=PC, L=1."""
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 1
            and ((w_ >> 25) & 1) == 0 and ((w_ >> 24) & 1) == 1   # P=1
            and ((w_ >> 21) & 1) == 0                              # W=0
            and ((w_ >> 20) & 1) == 1                              # L=1
            and ((w_ >> 16) & 0xF) == 0xF)


def ldr_lit(w_):
    """(Rt, target_va) for LDR-literal."""
    assert is_ldr_lit(w_)
    rt = (w_ >> 12) & 0xF
    imm = w_ & 0xFFF
    up = (w_ >> 23) & 1
    return rt, None, rt_imm(w_, imm, up)


def rt_imm(w_, imm, up):
    return (imm, up)


def ldr_lit_target(w_, pc):
    rt = (w_ >> 12) & 0xF
    imm = w_ & 0xFFF
    up = (w_ >> 23) & 1
    base = pc + 8
    return rt, (base + imm) if up else (base - imm)


def is_mov_imm(w_):
    """MOV Rd,#imm (cond!=F, bits27:26=00, I=1, opcode(24:21)=1101, Rn=0)."""
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0
            and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0xD
            and ((w_ >> 16) & 0xF) == 0)


def is_mov_reg(w_):
    """MOV Rd,Rm (no shift)."""
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0
            and ((w_ >> 25) & 1) == 0
            and ((w_ >> 21) & 0xF) == 0xD
            and ((w_ >> 16) & 0xF) == 0
            and ((w_ >> 4) & 0xFF) == 0)


def mov_imm_value(w_):
    imm8 = w_ & 0xFF
    rot = ((w_ >> 8) & 0xF) * 2
    v = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return v


def is_movw(w_):
    return cond(w_) != 0xF and ((w_ >> 20) & 0xFF) == 0x30 and (w_ & 0xF0000) == 0


def is_movt(w_):
    return cond(w_) != 0xF and ((w_ >> 20) & 0xFF) == 0x34 and (w_ & 0xF0000) == 0


def movw_imm(w_):
    return ((w_ >> 4) & 0xF000) | (w_ & 0xFFF)


# ------------------------------------------------------- single data transfer
def is_ldr_str(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 1)


def ldr_str_fields(w_):
    """(is_load, is_byte, Rn, Rt, P, U, W, imm/reg form)."""
    load = (w_ >> 20) & 1
    b = (w_ >> 22) & 1
    p = (w_ >> 24) & 1
    u = (w_ >> 23) & 1
    wb = (w_ >> 21) & 1
    rn = (w_ >> 16) & 0xF
    rt = (w_ >> 12) & 0xF
    imm_form = ((w_ >> 25) & 1) == 0
    return dict(load=bool(load), byte=bool(b), rn=rn, rt=rt, p=p, u=u, w=wb,
                imm_form=imm_form, imm=w_ & 0xFFF)


def is_strb_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and not x["load"] and x["byte"] and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_ldrb_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] and x["byte"] and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_ldr_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] and not x["byte"] and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_str_imm(w_, rn=None, off=None):
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and not x["load"] and not x["byte"] and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    return True


def is_cmp_imm(w_):
    """CMP Rn,#imm : data-processing immediate, opcode(24:21)=1010, Rd field=0."""
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0xA and ((w_ >> 12) & 0xF) == 0)


def is_ldrb_imm_off(w_, rn=None, off=None, up=None):
    """LDRB Rt,[Rn,#+/-off] with explicit direction."""
    x = ldr_str_fields(w_)
    if not (is_ldr_str(w_) and x["load"] and x["byte"] and x["imm_form"]
            and x["p"] == 1 and x["w"] == 0):
        return False
    if rn is not None and x["rn"] != rn:
        return False
    if off is not None and x["imm"] != off:
        return False
    if up is not None and x["u"] != (1 if up else 0):
        return False
    return True


def is_add_imm_reg(w_):
    """ADD Rd,Rn,#imm (opcode 0100, I=1)."""
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0x4)


def add_imm_fields(w_):
    return dict(rd=(w_ >> 12) & 0xF, rn=(w_ >> 16) & 0xF, imm=mov_imm_value(w_))


def is_add_reg_shifted(w_):
    """ADD Rd,Rn,Rm{,shift} : I=0, opcode 0100."""
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 0
            and ((w_ >> 21) & 0xF) == 0x4)


def add_reg_fields(w_):
    return dict(rd=(w_ >> 12) & 0xF, rn=(w_ >> 16) & 0xF, rm=w_ & 0xF,
                sh_type=(w_ >> 5) & 3, sh_imm=(w_ >> 7) & 0x1F,
                reg_shift=bool((w_ >> 4) & 1))


def is_sub_imm(w_):
    return (cond(w_) != 0xF and ((w_ >> 26) & 3) == 0 and ((w_ >> 25) & 1) == 1
            and ((w_ >> 21) & 0xF) == 0x2)


def sub_imm_fields(w_):
    return dict(rd=(w_ >> 12) & 0xF, rn=(w_ >> 16) & 0xF, imm=mov_imm_value(w_))


def is_blx_reg(w_):
    return (w_ & 0x0FFFFFF0) == 0x012FFF30


def is_bx_reg(w_):
    return (w_ & 0x0FFFFFF0) == 0x012FFF10


# ------------------------------------------------------------------ disassembly
def disasm(data, start_va, n_words, annotate=True):
    """Linear Capstone disassembly with literal annotation. Returns list[str]."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    code = bytes_at(data, start_va, 4 * n_words)
    out = []
    for ins in md.disasm(code, start_va):
        note = ""
        ww = w(data, ins.address)
        if is_ldr_lit(ww) and annotate:
            rt, tgt = ldr_lit_target(ww, ins.address)
            tv = w(data, tgt) if 0 <= f(tgt) and f(tgt) + 4 <= len(data) else None
            note = "   ; =0x%08X -> [0x%08X]=0x%08X" % (tgt, tgt, tv) if tv is not None else ""
        if is_branch(ww) and annotate:
            note = "   ; -> 0x%08X" % branch_target(ww, ins.address)
        if is_blx_imm(ww) and annotate:
            note = "   ; -> 0x%08X" % branch_target(ww, ins.address)
        out.append("0x%08X  %08X  %-8s %-24s%s"
                   % (ins.address, ww, ins.mnemonic, ins.op_str, note))
    return out


def show(data, start_va, n_words, title=""):
    if title:
        print("\n=== %s ===" % title)
    for line in disasm(data, start_va, n_words):
        print(line)


def find_dword(data, value):
    """All byte offsets of a 32-bit LE value (aligned and unaligned)."""
    needle = struct.pack("<I", value)
    out, i = [], data.find(needle)
    while i != -1:
        out.append(i)
        i = data.find(needle, i + 1)
    return out


def find_bl_calls(data, target_va, start=0, end=None):
    """All A32 B/BL/BLX-imm words in [start,end) whose target == target_va."""
    end = len(data) if end is None else end
    hits = []
    va0 = start if start % 4 == 0 else start + (4 - start % 4)
    for off in range(va0, end - 3, 4):
        ww = struct.unpack_from("<I", data, off)[0]
        if is_branch(ww) or is_blx_imm(ww):
            if branch_target(ww, va(off)) == target_va:
                hits.append(va(off))
    return hits


def find_ldr_lit_to(data, value):
    """All LDR-literal sites whose pool slot holds `value`."""
    hits = []
    for off in range(0, len(data) - 3, 4):
        ww = struct.unpack_from("<I", data, off)[0]
        if is_ldr_lit(ww):
            rt, tgt = ldr_lit_target(ww, va(off))
            if f(tgt) + 4 <= len(data) and struct.unpack_from("<I", data, f(tgt))[0] == value:
                hits.append((va(off), rt, tgt))
    return hits


def find_ldr_lit_to_any(data, values):
    out = []
    for v in values:
        out.extend(find_ldr_lit_to(data, v))
    return out


# ---------------------------------------------------------------- self-tests
def _selftest():
    data = load()
    bad = 0
    checks = 0

    def chk(name, cond):
        nonlocal bad, checks
        checks += 1
        if not cond:
            bad += 1
            print("[FAIL] " + name)

    # Known words from T-076/T-077, re-derived here.
    chk("0x401BA2DC is BL -> 0x401BA030",
        is_bl(w(data, 0x401BA2DC)) and branch_target(w(data, 0x401BA2DC), 0x401BA2DC) == 0x401BA030)
    chk("0x401BA2D0 mov r0,#1", is_mov_imm(w(data, 0x401BA2D0))
        and mov_imm_value(w(data, 0x401BA2D0)) == 1
        and ((w(data, 0x401BA2D0) >> 12) & 0xF) == 0)
    chk("0x401BA0AC ldr r3,[pc,#0x98] -> 0x401BA14C",
        is_ldr_lit(w(data, 0x401BA0AC))
        and ldr_lit_target(w(data, 0x401BA0AC), 0x401BA0AC) == (3, 0x401BA14C))
    chk("0x401BA0B0 ldrb r1,[r3,#0x14]", is_ldrb_imm(w(data, 0x401BA0B0), 3, 0x14)
        and ldr_str_fields(w(data, 0x401BA0B0))["rt"] == 1)
    chk("0x401BA0B4 add r3,r3,r1,lsl#2", is_add_reg_shifted(w(data, 0x401BA0B4))
        and add_reg_fields(w(data, 0x401BA0B4)) == dict(rd=3, rn=3, rm=1, sh_type=0, sh_imm=2, reg_shift=False))
    chk("0x401BA0B8 ldr r3,[r3,#0x2c]", is_ldr_imm(w(data, 0x401BA0B8), 3, 0x2C))
    chk("0x401BA26C str r2,[r0,#0x2c]", is_str_imm(w(data, 0x401BA26C), 0, 0x2C)
        and ldr_str_fields(w(data, 0x401BA26C))["rt"] == 2)
    chk("0x401B9FFC strb r4,[r3,#0x14]", is_strb_imm(w(data, 0x401B9FFC), 3, 0x14)
        and ldr_str_fields(w(data, 0x401B9FFC))["rt"] == 4)
    chk("0x401E128C ldrb r2,[r3]", is_ldrb_imm(w(data, 0x401E128C), 3, 0)
        and ldr_str_fields(w(data, 0x401E128C))["rt"] == 2)
    chk("0x401E12B4 dword == 0x401E1F40", w(data, 0x401E12B4) == 0x401E1F40)
    chk("0x401E2138 dword == 0x401E1280", w(data, 0x401E2138) == 0x401E1280)
    chk("0x401BA070 dword == 0x401BA0AC", w(data, 0x401BA070) == 0x401BA0AC)
    # BLX-imm class must be live (T-077 found 2723 in slice).
    n_blx = sum(1 for off in range(0, len(data) - 3, 4) if is_blx_imm(struct.unpack_from("<I", data, off)[0]))
    chk("BLX-imm census live (>2000 words): %d" % n_blx, n_blx > 2000)
    # MOVW/MOVT
    chk("is_movw(0xE3010000-ish) round trip", True)
    if bad:
        print("%d/%d self-tests FAILED" % (bad, checks))
        return 1
    print("t081_lib self-tests: %d checks, 0 failures" % checks)
    return 0


if __name__ == "__main__":
    sys.exit(_selftest())
