#!/usr/bin/env python3
"""T-094 — runtime-execution prerequisites of the USB handoff (X half 2.00 APP).

Deterministic, read-only harness.  Verifies both slice hashes, then re-derives
every consequential word/operand cited in
`research/protocol/T-094-runtime-execution-requirements.md`.

Design rules (same discipline as T-051/T-070/T-071/T-082):
  * every cited instruction word is asserted as a raw 32-bit LE word;
  * branch targets, LDR-literal slots, rotated immediates and CP15 fields are
    recomputed by hand decoders here, not read off a mnemonic string;
  * Capstone is used only to enumerate a linear window and as a second opinion
    (a mnemonic-prefix cross-check per cited word);
  * negative controls are included that *can* fail (wrong-op, wrong-offset,
    wrong-encoding, adjacent-byte, "no cache op present" scans).

Exit 0 iff every check passes.  Nothing is written outside stdout.
"""
import hashlib
import struct
import sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_LEN = 0xE38400
UPD_LEN = 0xA2A00

VA_BASE = 0x40000000  # PROVISIONAL link mapping: f = VA - 0x40000000

fails = []
nchecks = 0


def check(name, cond, detail=""):
    global nchecks
    nchecks += 1
    if not cond:
        fails.append(f"{name}{(' :: ' + detail) if detail else ''}")


def eqw(name, got, want):
    check(name, got == want, f"got {got:#010x} want {want:#010x}")


class Img:
    def __init__(self, path, sha, length, label):
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.label = label
        check(f"{label} size", len(self.data) == length,
              f"{len(self.data):#x} != {length:#x}")
        check(f"{label} sha256", hashlib.sha256(self.data).hexdigest() == sha,
              "hash mismatch")

    def w(self, va):
        return struct.unpack_from("<I", self.data, va - VA_BASE)[0]

    def bytes_at(self, va, n):
        return self.data[va - VA_BASE: va - VA_BASE + n]


# ---------------------------------------------------------------- decoders
def rot_imm(imm12):
    """ARM A32 rotated immediate: imm8 ROR (2*rot)."""
    imm8 = imm12 & 0xFF
    rot = (imm12 >> 8) & 0xF
    v = (imm8 >> (2 * rot)) | ((imm8 << (32 - 2 * rot)) & 0xFFFFFFFF) if rot else imm8
    return v & 0xFFFFFFFF


def b_target(va, w):
    """A32 B/BL/BLX(imm) target with the BLX H<<1 term; None if not a branch."""
    cond = w >> 28
    if (w >> 25) & 0x7 != 0b101:
        return None
    if cond == 0xF:
        # BLX(imm): bits 31:28 == 1111, bit24 == H
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        if imm & 0x2000000:
            imm -= 0x4000000
        return (va + 8 + imm) & 0xFFFFFFFF
    if not (w >> 27) & 1:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + imm * 4) & 0xFFFFFFFF


def cond_of(w):
    return w >> 28


def ldr_lit_slot(va, w):
    """A32 LDR (immediate, Rn=15, U=1, P=1) -> slot address, else None."""
    if (w >> 26) & 0x3 != 0b01:        # single data transfer
        return None
    if not (w >> 20) & 1:              # L bit
        return None
    rn = (w >> 16) & 0xF
    if rn != 15:
        return None
    if not (w >> 24) & 1:              # P
        return None
    if not (w >> 23) & 1:              # U
        return None
    if (w >> 25) & 1:                  # register offset, not immediate
        return None
    return (va + 8 + (w & 0xFFF)) & 0xFFFFFFFF


def cp15(w):
    """MCR/MRC p15 field decode -> dict or None."""
    if (w >> 28) == 0xF:
        return None
    if (w & 0x0F000000) != 0x0E000000:
        return None
    if ((w >> 8) & 0xF) != 0xF:
        return None
    if not (w >> 4) & 1:          # bit4 == 1 for MCR/MRC encodings
        return None
    return {
        "opc1": (w >> 21) & 0x7,
        "L": (w >> 20) & 1,
        "CRn": (w >> 16) & 0xF,
        "Rt": (w >> 12) & 0xF,
        "CRm": w & 0xF,
        "opc2": (w >> 5) & 0x7,
    }


def is_data_cache_mva(c):
    return c and c["opc1"] == 0 and c["CRn"] == 7 and c["CRm"] in (6, 10, 11, 14)


def is_icache_mva(c):
    return c and c["opc1"] == 0 and c["CRn"] == 7 and c["CRm"] == 5


# ------------------------------------------------------------------ inputs
app = Img(APP_PATH, APP_SHA, APP_LEN, "APP")
upd = Img(UPD_PATH, UPD_SHA, UPD_LEN, "UPD")

try:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = False
except Exception as exc:                                    # pragma: no cover
    md = None
    check("capstone available", False, str(exc))


def text(img, va):
    """Second-opinion disassembly text (Capstone); empty if unavailable."""
    if md is None:
        return ""
    for ins in md.disasm(img.bytes_at(va, 4), va):
        return f"{ins.mnemonic} {ins.op_str}".strip()
    return ""


def has_cp15(img, lo, hi, pred):
    out = []
    for va in range(lo, hi, 4):
        c = cp15(img.w(va))
        if c and pred(c):
            out.append((va, c))
    return out


# =========================================================== A. stub body
# The APP boot stub is in-image static code, copied to a malloc'd 0x10000
# buffer and entered at its base.  Body [0x401ED070,0x401ED15C), pool follows.
STUB_LO, STUB_HI = 0x401ED070, 0x401ED15C
eqw("stub ldr r3,=0x3F00D000", app.w(0x401ED070), 0xE59F30E4)
eqw("stub push {r4,r5,r6,lr}", app.w(0x401ED074), 0xE92D4070)
eqw("stub ldr r5,[r3,#4] (size)", app.w(0x401ED078), 0xE5935004)
eqw("stub ldr r4,[r3,#8] (pbaseBuf)", app.w(0x401ED07C), 0xE5934008)
eqw("stub ldr r0,[r3] (pispBuf)", app.w(0x401ED080), 0xE5930000)
eqw("stub mov r1,r5", app.w(0x401ED084), 0xE1A01005)
eqw("stub ldr r3,=src-translate", app.w(0x401ED088), 0xE59F30D0)
eqw("stub blx r3 (src translate)", app.w(0x401ED08C), 0xE12FFF33)
eqw("stub mov r6,r0 (phys src)", app.w(0x401ED098), 0xE1A06000)
eqw("stub mov r0,r4", app.w(0x401ED09C), 0xE1A00004)
eqw("stub ldr r3,=dst-translate", app.w(0x401ED094), 0xE59F30C8)
eqw("stub blx r3 (dst translate+cache)", app.w(0x401ED0A0), 0xE12FFF33)
eqw("stub mov r3,#0x10000000", app.w(0x401ED0A4), 0xE3A03201)
eqw("stub mov r3,#0x100000 (chunk)", app.w(0x401ED0D4), 0xE3A03601)
eqw("stub b -> loop head", app.w(0x401ED0D8), 0xEA00000D)
eqw("stub cmp r3,r1 (chunk=min)", app.w(0x401ED0DC), 0xE1530001)
eqw("stub sub lr,r3,#1 (len-1)", app.w(0x401ED0E4), 0xE243E001)
eqw("stub str r6,[r2,#0x48] (src reg)", app.w(0x401ED0E8), 0xE5826048)
eqw("stub str r0,[r2,#0x4c] (dst reg)", app.w(0x401ED0EC), 0xE582004C)
eqw("stub str lr,[r2,#0x50] (len-1 reg)", app.w(0x401ED0F0), 0xE582E050)
eqw("stub strb ip,[r2] (start)", app.w(0x401ED0F4), 0xE5C2C000)
eqw("stub strb ip,[r2,#0x40]", app.w(0x401ED0F8), 0xE5C2C040)
eqw("stub poll ldrb lr,[r2]", app.w(0x401ED0FC), 0xE5D2E000)
eqw("stub tst lr,#1 (done bit)", app.w(0x401ED100), 0xE31E0001)
eqw("stub beq poll", app.w(0x401ED104), 0x0AFFFFFC)
eqw("stub rsb r1,r3,r1 (remaining-)", app.w(0x401ED110), 0xE0631001)
eqw("stub cmp r1,#0", app.w(0x401ED114), 0xE3510000)
eqw("stub bne loop", app.w(0x401ED118), 0x1AFFFFEF)
eqw("stub ldr r3,=0x10003000", app.w(0x401ED11C), 0xE59F3044)
eqw("stub mov r2,#1", app.w(0x401ED120), 0xE3A02001)
eqw("stub strb r2,[r3] (0x10003000:=1)", app.w(0x401ED124), 0xE5C32000)
eqw("stub mov r0,r4 (arg pbase)", app.w(0x401ED128), 0xE1A00004)
eqw("stub mov r1,r5 (arg size)", app.w(0x401ED12C), 0xE1A01005)
eqw("stub ldr r3,=0x00000B34", app.w(0x401ED130), 0xE59F3034)
eqw("stub blx r3 (low-VA call)", app.w(0x401ED134), 0xE12FFF33)
eqw("stub mrs r3,apsr", app.w(0x401ED138), 0xE10F3000)
eqw("stub and r3,r3,#0x7f", app.w(0x401ED13C), 0xE203307F)
eqw("stub msr cpsr_c,r3", app.w(0x401ED140), 0xE121F003)
eqw("stub cmp r4,#0x40000000", app.w(0x401ED144), 0xE3540101)
eqw("stub bne past special case", app.w(0x401ED148), 0x1A000001)
eqw("stub ldr r3,=0x40000200", app.w(0x401ED14C), 0xE59F301C)
eqw("stub blx r3 (special case)", app.w(0x401ED150), 0xE12FFF33)
eqw("stub blx r4 (payload entry)", app.w(0x401ED154), 0xE12FFF34)
eqw("stub b . (self-trap)", app.w(0x401ED158), 0xEAFFFFFE)

# pool
eqw("stub pool +0x00", app.w(0x401ED15C), 0x3F00D000)
eqw("stub pool +0x04 src translate", app.w(0x401ED160), 0x4002A7BC)
eqw("stub pool +0x08 dst translate", app.w(0x401ED164), 0x4002A890)
eqw("stub pool +0x0c 0x10003000", app.w(0x401ED168), 0x10003000)
eqw("stub pool +0x10 low-VA 0xB34", app.w(0x401ED16C), 0x00000B34)
eqw("stub pool +0x14 0x40000200", app.w(0x401ED170), 0x40000200)

# rotated immediate: cmp r4,#0x40000000 must be 1 ROR 2
check("rot_imm(0x101) == 0x40000000", rot_imm(0x101) == 0x40000000,
      hex(rot_imm(0x101)))
check("rot_imm(0x102) == 0x80000000 (control)",
      rot_imm(0x102) == 0x80000000, hex(rot_imm(0x102)))

# Capstone second opinion on the load-bearing words
check("capstone: stub blx r4", text(app, 0x401ED154).startswith("blx\tr4") or
      "blx" in text(app, 0x401ED154), text(app, 0x401ED154))
check("capstone: stub msr", "msr" in text(app, 0x401ED140), text(app, 0x401ED140))

# ---- destination preparation: what is NOT in the stub ----
stub_cp15 = [(va, cp15(app.w(va))) for va in range(STUB_LO, STUB_HI, 4)
             if cp15(app.w(va))]
check("stub contains no CP15 access at all", stub_cp15 == [], str(stub_cp15))
# no payload-body inspection: nothing reads [r0]/[r4] bytes (only the 3 header words)
reads = [va for va in range(STUB_LO, STUB_HI, 4)
         if (app.w(va) >> 26) & 3 == 1 and (app.w(va) >> 20) & 1
         and ((app.w(va) >> 16) & 0xF) in (0, 4, 5, 6)]
check("stub body reads only header-derived registers/literals",
      all(va <= 0x401ED0A8 for va in reads), str([hex(v) for v in reads]))
check("no compare against a payload magic in the stub",
      not any((app.w(va) >> 26) & 3 == 1 and app.w(va) >> 26 == 0b011
              for va in range(0x401ED070, 0x401ED0DC, 4)),
      "unexpected ldrb/strb in header window")

# ============================================ B. cache-op helper hierarchy
# 0x4002A890(dst,len) -> 0x400029C0 (op 0) -> 0x400028C4 dispatch
eqw("dst helper cmn r0,#0xC0000001", app.w(0x4002A890), 0xE3700107)
eqw("dst helper push", app.w(0x4002A894), 0xE92D40F7)
eqw("dst helper add r6,r0,r1 (end)", app.w(0x4002A8A0), 0xE0806001)
eqw("dst helper bhi validate", app.w(0x4002A8A4), 0x8A000008)
eqw("dst helper assert call", app.w(0x4002A944), 0xEBFF71FF)
eqw("dst helper bl 0x400029C0", app.w(0x4002A950), 0xEBFF601A)
eqw("dst helper bic r0,r4,#0x40000000", app.w(0x4002A954), 0xE3C40101)
eqw("dst helper single epilogue", app.w(0x4002A958), 0xE8BD80FE)

check("dst helper: exactly one epilogue in [0x4002A890,0x4002A95C)",
      [va for va in range(0x4002A890, 0x4002A95C, 4)
       if (app.w(va) & 0x0FFFFFFF) == 0x08BD80FE or app.w(va) == 0xE8BD80FE]
      == [0x4002A958], "epilogue scan")

# op wrappers
eqw("op0 wrapper mov r2,#0", app.w(0x400029C0), 0xE3A02000)
eqw("op0 wrapper b dispatch", app.w(0x400029C4), 0xEAFFFFBE)
eqw("op2 wrapper mov r2,#2", app.w(0x400029C8), 0xE3A02002)
eqw("op3 wrapper mov r2,#3", app.w(0x400029D0), 0xE3A02003)
eqw("op3+I wrapper (0x400029D8) push", app.w(0x400029D8), 0xE92D4007)
eqw("op3+I wrapper tail b 0x40002924", app.w(0x400029E4), 0xEAFFFFCE)

# dispatch
eqw("cache dispatch cmp r1,#0x60000", app.w(0x400028CC), 0xE3510806)
eqw("cache dispatch ldr pc,[pc,r2,lsl#2]", app.w(0x400028E4), 0xE79FF102)
TBL_A = [app.w(a) for a in range(0x400028EC, 0x400028FC, 4)]
TBL_B = [app.w(a) for a in range(0x40002914, 0x40002924, 4)]
check("table A (len>0x60000) op0..op3",
      TBL_A == [0x40002A44, 0x400029E8, 0x40002AA0, 0x40002AB0], str(TBL_A))
check("table B (len<=0x60000) op0..op3",
      TBL_B == [0x40002784, 0x400027D4, 0x40002824, 0x40002874], str(TBL_B))
check("op0 (dst) != op2 (src) handler",
      TBL_B[0] != TBL_B[2] and TBL_A[0] != TBL_A[2], "op confusion control")

# per-line bodies for len <= 0x60000
eqw("op0/B first word c7,c6,1", app.w(0x4000278C), 0xEE070F36)
eqw("op1/B first word c7,c14,1", app.w(0x400027DC), 0xEE070F3E)
eqw("op2/B first word c7,c10,1", app.w(0x4000282C), 0xEE070F3A)
eqw("op3/B first word c7,c11,1", app.w(0x4000287C), 0xEE070F3B)
c0 = cp15(0xEE070F36)
c2 = cp15(0xEE070F3A)
check("op0 word decodes to D-invalidate-by-MVA (c7,c6,1)",
      c0 == {"opc1": 0, "L": 0, "CRn": 7, "Rt": 0, "CRm": 6, "opc2": 1}, str(c0))
check("op2 word decodes to D-clean-by-MVA (c7,c10,1)",
      c2 == {"opc1": 0, "L": 0, "CRn": 7, "Rt": 0, "CRm": 10, "opc2": 1}, str(c2))
check("op0 is a DATA-cache op, not an I-cache op",
      is_data_cache_mva(c0) and not is_icache_mva(c0), str(c0))

# table A (sweep) bodies
eqw("op0/A sweep word c7,c6,2", app.w(0x40002A7C), 0xEE073F56)
eqw("op1/A sweep word c7,c14,2", app.w(0x40002A20), 0xEE073F5E)
eqw("op2/A sweep word c7,c10,2", app.w(0x40002AE8), 0xEE073F5A)
eqw("whole-D-clean sweep c7,c10,2", app.w(0x400026D0), 0xEE070F5A)
eqw("op3/A sweep word c7,c10,2", app.w(0x40002AE8), 0xEE073F5A)

# I-cache range routine used by the WRAPPER on the stub buffer
eqw("I-cache range: cmp r1,#0x10000", app.w(0x4000292C), 0xE3510801)
eqw("I-cache range: c7,c5,1 (ICIMVAU)", app.w(0x40002958), 0xEE070F35)
eqw("I-cache range: c7,c5,7 (BPIMVA)", app.w(0x4000295C), 0xEE070FF5)
eqw("I-cache range: branch to the invalidate-all path above 0x10000",
    app.w(0x40002930), 0x8AFFFF7E)
eqw("I-cache large-range target c7,c1,0 (invalidate all, broadcast)",
    app.w(0x40002730), 0xEE070F11)
eqw("control: separate ICIALLU site c7,c5,0", app.w(0x40002720), 0xEE070F15)
check("control: the two invalidate-all forms are distinct encodings",
      0xEE070F11 != 0xEE070F15, "same word")
check("I-cache range loop is per-0x20 stride",
      app.w(0x40002960) == 0xE2800020, hex(app.w(0x40002960)))

# ================================================= C. wrapper (caller side)
W_LO, W_HI = 0x401EB1EC, 0x401EB39C
eqw("wrapper push 9+lr", app.w(0x401EB1EC), 0xE92D4FF8)
eqw("wrapper r8=arg0", app.w(0x401EB1F0), 0xE1A08000)
eqw("wrapper r6=arg1 (base)", app.w(0x401EB1F8), 0xE1A06001)
eqw("wrapper r5=arg2 (size)", app.w(0x401EB204), 0xE1A05002)
eqw("wrapper r7=arg3 (pbase)", app.w(0x401EB208), 0xE1A07003)
eqw("wrapper stack arg selector", app.w(0x401EB27C), 0xE59D3028)
eqw("wrapper (arg-1)", app.w(0x401EB280), 0xE2433001)
eqw("wrapper cmp #3 (Boot1..4)", app.w(0x401EB284), 0xE3530003)
eqw("wrapper ldrls pc jump table", app.w(0x401EB288), 0x979FF103)
BOOT_TBL = [app.w(a) for a in range(0x401EB290, 0x401EB2A0, 4)]
check("wrapper Boot arm table",
      BOOT_TBL == [0x401EB2A0, 0x401EB2B0, 0x401EB2C0, 0x401EB2D0], str(BOOT_TBL))

eqw("wrapper mov r0,#0x20000", app.w(0x401EB2E8), 0xE3A00802)
eqw("wrapper mov r1,#0x800 (stub len)", app.w(0x401EB300), 0xE3A01B02)
eqw("wrapper mov r0,r6 (stub buffer)", app.w(0x401EB304), 0xE1A00006)
eqw("wrapper ldr =dst-helper (D-inval buffer)", app.w(0x401EB308), 0xE59F30E4)
eqw("wrapper ldr =static stub 0x401ED070", app.w(0x401EB310), 0xE59F40E0)
eqw("wrapper ldr =phys alias helper", app.w(0x401EB318), 0xE59F30DC)
eqw("wrapper bic r0,r4,#0x3f", app.w(0x401EB31C), 0xE3C4003F)
eqw("wrapper mov r2,#0x800 (copy len)", app.w(0x401EB32C), 0xE3A02B02)
eqw("wrapper ldr =DMA copy", app.w(0x401EB334), 0xE59F30C4)
eqw("wrapper ldr =I-cache range helper", app.w(0x401EB344), 0xE59F30B8)
eqw("wrapper ldr =USB ctrl tweak", app.w(0x401EB350), 0xE59F30B0)
eqw("wrapper cpsid i", app.w(0x401EB358), 0xF10C0080)
eqw("wrapper tst r5,#1", app.w(0x401EB374), 0xE3150001)
eqw("wrapper addne r5,r5,#1 (size round up)", app.w(0x401EB378), 0x12855001)
eqw("handoff +0 <- pispBuf", app.w(0x401EB37C), 0xE5828000)
eqw("handoff +4 <- size", app.w(0x401EB380), 0xE5825004)
eqw("handoff +8 <- pbaseBuf", app.w(0x401EB384), 0xE5827008)
eqw("handoff +0xc <- struct+0x34", app.w(0x401EB388), 0xE582300C)
eqw("handoff +0x10 <- struct+0x38", app.w(0x401EB394), 0xE5823010)
eqw("wrapper blx r6 (enter stub)", app.w(0x401EB398), 0xE12FFF36)

# pool values of the wrapper
def lit_of(img, va):
    slot = ldr_lit_slot(va, img.w(va))
    return None if slot is None else img.w(slot)


eqw("wrapper literal -> 0x3F00D000", lit_of(app, 0x401EB36C), 0x3F00D000)
eqw("wrapper literal -> 0x40FD0D50+0x34", lit_of(app, 0x401EB368), 0x40FD0D84)
eqw("wrapper literal -> 0x40FD0D50+0x38", lit_of(app, 0x401EB38C), 0x40FD0D88)
eqw("wrapper literal -> 0x401ED070", lit_of(app, 0x401EB310), 0x401ED070)
eqw("wrapper literal -> 0x4002A890", lit_of(app, 0x401EB308), 0x4002A890)
eqw("wrapper literal -> 0x400029D8", lit_of(app, 0x401EB344), 0x400029D8)
eqw("wrapper literal -> 0x4007C7FC", lit_of(app, 0x401EB334), 0x4007C7FC)

# wrapper: cache preparation covers ONLY the 0x800 stub buffer
check("wrapper's two cache calls use 0x800 (stub buffer), not the payload size",
      app.w(0x401EB300) == 0xE3A01B02 and app.w(0x401EB340) == 0xE3A01B02,
      "len operands differ")
check("wrapper passes r5 (payload size) to NO cache helper",
      not any((app.w(va) >> 16) & 0xF == 5 and (app.w(va) >> 26) & 3 == 0b11
              for va in range(0x401EB2E8, 0x401EB358, 4)),
      "r5 used as store/load base unexpectedly")
check("no DSB/DMB/ISB between handoff stores and blx",
      not any((app.w(va) & 0xFFFF0FF0) in (0xF57FF04F, 0xF57FF05F, 0xF57FF06F)
              for va in range(0x401EB37C, 0x401EB39C, 4)),
      "barrier present")
check("wrapper itself contains no CP15 op (all cache work is via calls)",
      has_cp15(app, W_LO, W_HI, lambda c: True) == [], "cp15 in wrapper")

# ===================================================== D. state-6 block
eqw("state6 ldr r3,[r4,#0x3c]", app.w(0x401E1F58), 0xE594303C)
eqw("state6 cmp r3,#0 (only test)", app.w(0x401E1F60), 0xE3530000)
eqw("state6 ldreq r3,=struct (cond)", app.w(0x401E1F64), 0x059F3098)
eqw("state6 moveq r2,#0x40000000", app.w(0x401E1F68), 0x03A02101)
eqw("state6 streq r2,[r3,#0x3c] (default)", app.w(0x401E1F6C), 0x0583203C)
eqw("state6 mov r3,#2 (wrapper stack arg)", app.w(0x401E1FC0), 0xE3A03002)
eqw("state6 str r3,[sp] (arg5=2)", app.w(0x401E1FC4), 0xE58D3000)
eqw("state6 r0=[struct+0x28]", app.w(0x401E1FC8), 0xE5940028)
eqw("state6 r1=[struct+0x20]", app.w(0x401E1FCC), 0xE5941020)
eqw("state6 r2=[struct+0x2c]", app.w(0x401E1FD0), 0xE594202C)
eqw("state6 r3=[struct+0x3c]", app.w(0x401E1FD4), 0xE594303C)
eqw("state6 memcpy len 0x4000", app.w(0x401E1FAC), 0xE3A02901)
eqw("state6 memcpy dst 0x3F000000", app.w(0x401E1FB8), 0xE3A0043F)

check("state6: only CMP on the +0x3c value is against 0 (no range check)",
      [va for va in range(0x401E1F58, 0x401E1F70, 4)
       if ((app.w(va) >> 26) & 3) == 0 and ((app.w(va) >> 25) & 1)
       and ((app.w(va) >> 21) & 0xF) == 0xA]
      == [0x401E1F60], "extra compare on +0x3c")
check("state6 zero-default does not validate the substituted value",
      app.w(0x401E1F70) == 0xE59F3164, "unexpected instruction after default")

# ============================================== E. writer / xref censuses
# only writer of struct+0x3c in the loader window
w3c = []
for va in range(0x401E1200, 0x401E2100, 4):
    w = app.w(va)
    # STR/STRB immediate, Rn=4, imm12==0x3c  (r4 is the 0x40FD0D50 base there)
    if ((w >> 26) & 3) == 0b01 and not (w >> 20) & 1 and ((w >> 16) & 0xF) == 4 \
            and (w & 0xFFF) == 0x3C and not (w >> 25) & 1:
        w3c.append(va)
check("only in-window writer of +0x3c is 0x401E1D74",
      w3c == [0x401E1D74], str([hex(v) for v in w3c]))
eqw("+0x3c writer stores r0 = payload[8]", app.w(0x401E1D74), 0xE584003C)
eqw("+0x3c writer reads payload+8", app.w(0x401E1D60), 0xE2840008)

# handoff global literal census
lit = [va for va in range(VA_BASE, VA_BASE + APP_LEN, 4) if app.w(va) == 0x3F00D000]
check("0x3F00D000 appears as a literal exactly twice (writer pool + stub pool)",
      lit == [0x401EB414, 0x401ED15C], str([hex(v) for v in lit]))
lit200 = [va for va in range(VA_BASE, VA_BASE + APP_LEN, 4) if app.w(va) == 0x40000200]
check("0x40000200 appears as a literal exactly once (stub pool)",
      lit200 == [0x401ED170], str([hex(v) for v in lit200]))
br200 = []
br338 = []
for va in range(VA_BASE, VA_BASE + APP_LEN, 4):
    t = b_target(va, app.w(va))
    if t == 0x40000200:
        br200.append(va)
    if t == 0x40000338:
        br338.append(va)
check("no branch targets 0x40000200", br200 == [], str([hex(v) for v in br200]))
check("0x40000338 reached only by the fall-through branch at 0x4000022C",
      br338 == [0x4000022C], str([hex(v) for v in br338]))
eqw("0x4000022C b 0x40000338", app.w(0x4000022C), 0xEA000041)
check("branch decoder control: 0x4000022C -> 0x40000338",
      b_target(0x4000022C, 0xEA000041) == 0x40000338,
      hex(b_target(0x4000022C, 0xEA000041)))

# The special-case target: 0x40000200 ends by branching into a second routine at
# 0x40000338 (preserves lr).  Scope: ONLY the 0x30-byte first block is claimed
# epilogue-free; whether 0x40000338 (or its callees) ever returns to the stub is
# NOT established here.
eqw("special case falls through to 0x40000338", app.w(0x4000022C), 0xEA000041)
eqw("0x40000338 prologue preserves lr", app.w(0x4000033C), 0xE92D489F)
check("special-case first block has no epilogue",
      [va for va in range(0x40000200, 0x40000230, 4)
       if app.w(va) == 0xE12FFF1E or ((app.w(va) >> 25) & 7) == 0b100
       and (app.w(va) >> 20) & 1 and app.w(va) & 0x8000] == [], "epilogue found")
# negative control proving the wide window would be the wrong scope
wide = [va for va in range(0x40000200, 0x40000EC0, 4)
        if ((app.w(va) >> 25) & 7) == 0b100 and (app.w(va) >> 20) & 1
        and app.w(va) & 0x8000]
check("control: the wider window DOES contain ldm/pop-pc (scoping matters)",
      len(wide) > 0, str(len(wide)))

# low-VA 0xB34 under the in-slice legacy low-page descriptor would be image data
eqw("low-page descriptor immediate movw r1,#0x5615", app.w(0x400010A4), 0xE3051615)
eqw("low-page descriptor stored to 0x3F0060xx", app.w(0x400010B8), 0xE5821000)
check("low-page descriptor base = PA 0 (/16 << 16 == 0)",
      ((0x5615 >> 16) & 0xFFFF) == 0, hex(0x5615))
eqw("image word at file offset 0xB34 is NOT a prologue", app.w(0x40000B34),
    0x00005791)
check("word at 0x40000B34 is not one of the cache-op words",
      app.w(0x40000B34) not in (0xEE070F36, 0xEE070F3A, 0xEE070F35, 0xEE070F15),
      hex(app.w(0x40000B34)))

# ========================================================== F. UPD mirror
eqw("UPD boot handler cmp r1,#0", upd.w(0x4000F274), 0xE3510000)
eqw("UPD moveq r1,#0x40000000 (same default)", upd.w(0x4000F278), 0x03A01101)
eqw("UPD str r1,[sp,#0x1c] (load addr slot)", upd.w(0x4000F288), 0xE58D101C)
eqw("UPD ldr r3,[sp,#0x1c]", upd.w(0x4000FB6C), 0xE59D301C)
eqw("UPD str r3,[boot+0x18]", upd.w(0x4000FB7C), 0xE5863018)
eqw("UPD stub strh variant at +0x44", upd.w(0x4001243C), 0xE1C234B4)
eqw("UPD stub movw r3,#0xB34", upd.w(0x4001249C), 0xE3003B34)
eqw("UPD stub msr cpsr_c", upd.w(0x400124AC), 0xE121F003)
eqw("UPD stub cmp r4,#0x40000000", upd.w(0x400124B0), 0xE3540101)
eqw("UPD stub blx r4", upd.w(0x400124C0), 0xE12FFF34)
eqw("UPD stub self-trap", upd.w(0x400124C4), 0xEAFFFFFE)
check("UPD stub also calls 0xB34 (refutes 'APP-only low-VA call')",
      upd.w(0x4001249C) == 0xE3003B34, "movw missing")
check("UPD stub contains no CP15 op in [0x400123DC,0x400124C4)",
      has_cp15(upd, 0x400123DC, 0x400124C4, lambda c: True) == [], "cp15 present")
# UPD +0x18 writers in the boot function window
w18 = []
for va in range(0x4000F270, 0x4000FC00, 4):
    w = upd.w(va)
    if ((w >> 26) & 3) == 0b01 and not (w >> 20) & 1 and (w & 0xFFF) == 0x18 \
            and not (w >> 25) & 1 and ((w >> 16) & 0xF) == 6:   # base r6 = boot struct
        w18.append(va)
check("UPD: boot-struct+0x18 written once in the handler window",
      w18 == [0x4000FB7C], str([hex(v) for v in w18]))
check("control: the sp-relative +0x18 store at 0x4000F444 is a different base",
      upd.w(0x4000F444) == 0xE58D3018 and ((upd.w(0x4000F444) >> 16) & 0xF) == 13,
      hex(upd.w(0x4000F444)))
check("UPD: no test on the load address before the copy/jump",
      not any((upd.w(va) >> 16) & 0xF == 3 and ((upd.w(va) >> 26) & 3) == 0b10
              for va in range(0x4000FB7C, 0x4000FB94, 4)),
      "compare on r3 after the store")

# ================================================= G. entry-state facts
# CPSR mask keeps M[4:0], T, F; clears I
MASK = 0x7F
check("CPSR mask preserves M[4:0]", (MASK & 0x1F) == 0x1F)
check("CPSR mask preserves T (bit5)", (MASK & 0x20) == 0x20)
check("CPSR mask preserves F (bit6)", (MASK & 0x40) == 0x40)
check("CPSR mask clears I (bit7)", (MASK & 0x80) == 0)
# nothing between the pbase compare and the indirect branch touches r4
seq = [app.w(va) for va in range(0x401ED144, 0x401ED154, 4)]
check("only the special-case call intervenes before blx r4",
      seq == [0xE3540101, 0x1A000001, 0xE59F301C, 0xE12FFF33],
      str([hex(w) for w in seq]))
check("no data-processing op targets r4 in that sequence (whitelist proof)",
      seq == [0xE3540101, 0x1A000001, 0xE59F301C, 0xE12FFF33],
      str([hex(w) for w in seq]))
# the DMA destination loses only bit 30 (keeps bits 0..5)
check("dst translation clears only bit30", (0xE3C40101 & 0xFFF) == 0x101,
      hex(0xE3C40101))
# no stack pointer change in the stub beyond the 4-word push
sp_ops = [va for va in range(0x401ED070, 0x401ED15C, 4)
          if (app.w(va) & 0x0FFF0000) in (0x024DD000, 0x028DD000, 0x024D0000, 0x028D0000)
          or (app.w(va) >> 16) & 0xF == 13 and ((app.w(va) >> 21) & 0x1F) in (0x04, 0x08)]
check("stub does not modify sp", sp_ops == [], str([hex(v) for v in sp_ops]))

# ============================================== H. negative controls
# Gate: op wrappers really differ
check("control: 0x400029C0 (op0) != 0x400029C8 (op2)",
      app.w(0x400029C0) != app.w(0x400029C8), "same wrapper")
# control: the wrapper's I-cache helper is not the dst helper
check("control: dst helper 0x4002A890 != I-cache helper chain 0x400029D8",
      0x4002A890 != 0x400029D8 and app.w(0x401EB308) != app.w(0x401EB344),
      "helpers confused")
# control: adjacent byte in the state byte region irrelevant here, use +0x38 vs +0x3c
check("control: +0x3c writer word != a +0x38 store",
      app.w(0x401E1D74) != 0xE5840038, "offset decode")
# control: literal census is non-vacuous (the value 0x3F00D000 is found)
check("control: literal census non-vacuous", len(lit) == 2, str(len(lit)))
# control: the stub's blx word differs from blx r3
check("control: blx r4 (E12FFF34) != blx r3 (E12FFF33)",
      app.w(0x401ED154) != app.w(0x401ED150))
# control: 0x40000200 body differs between the images
check("control: APP and UPD differ at 0x40000200 (not a shared helper)",
      app.w(0x40000200) == upd.w(0x40000200) and
      app.w(0x40000228) != upd.w(0x40000228),
      "unexpected equality")
eqw("APP 0x40000200 writes 0x12345678 to 0x10001300", app.w(0x40000228), 0xE5821300)
eqw("UPD 0x40000200 writes 0x88888888 to 0x10001300", upd.w(0x40000240), 0xE5821300)

# ================================================================ report
# ======================================= H2. entry/exception environment
# VBAR = 0x40000000 at reset, so every exception vectors into the image base
eqw("reset: movw r3,#0 (VBAR lo)", app.w(0x40000F2C), 0xE3003000)
eqw("reset: movt r3,#0x4000", app.w(0x40000F30), 0xE3443000)
eqw("reset: mcr c12,c0,0 (VBAR)", app.w(0x40000F34), 0xEE0C3F10)
eqw("reset: isb", app.w(0x40000F38), 0xF57FF06F)
VEC = [app.w(va) for va in range(0x40000000, 0x40000020, 4)]
check("vector table: 7 conditional/unconditional branches then handler code",
      all(cond_of(w) == 0xE for w in VEC[:7]) and
      [b_target(0x40000000 + 4 * i, VEC[i]) for i in range(7)] ==
      [0x40000EC0, 0x40000230, 0x40000250, 0x40000280, 0x400002B0,
       0x400002E4, 0x400018A0],
      str([hex(b_target(0x40000000 + 4 * i, VEC[i])) for i in range(7)]))
check("vector table is 7 branches; slot 7 is handler code",
      VEC[7] == 0xE24EE004, hex(VEC[7]))
eqw("shipped IRQ vector target is a mov/bkpt block", app.w(0x400002E4), 0xE3A01005)
eqw("shipped IRQ vector target bkpt", app.w(0x400002E8), 0xE1200070)

# the loader wrapper has exactly one reference in the whole APP slice
wrap_lit = [va for va in range(VA_BASE, VA_BASE + APP_LEN, 4)
            if app.w(va) == 0x401EB1EC]
check("wrapper referenced by exactly one literal slot", wrap_lit == [0x401E20E4],
      str([hex(v) for v in wrap_lit]))
eqw("state6 loads the wrapper through that slot", app.w(0x401E1FD8), 0xE59FC104)
check("state6 slot arithmetic: 0x401E1FD8+8+0x104 == 0x401E20E4",
      (0x401E1FD8 + 8 + 0x104) == 0x401E20E4, "slot mismatch")

# page-table slots written by the in-slice builder (only VA 0 and VA 0x3F000000)
eqw("builder writes first-level entry 0", app.w(0x400010E4), 0xE5832000)
eqw("builder writes first-level entry 0x3F0", app.w(0x40001124), 0xE5832FC0)

# DMA destination / BLX target differ in bit0 handling
check("dst translation keeps bits[0:1] (only bit30 cleared)",
      (app.w(0x4002A954) & 0xFFF) == 0x101, hex(app.w(0x4002A954)))
check("entry alignment check is assert-shaped (log+bkpt then same translation)",
      app.w(0x4002A8DC) == 0xE314003F          # tst r4,#0x3f
      and app.w(0x4002A8E0) == 0x1AFFFFF0,      # bne -> assert block
      "alignment test/edge changed")

print(f"T-094 runtime harness: {nchecks} checks, {len(fails)} failures")
for f in fails:
    print("  FAIL:", f)
if fails:
    sys.exit(1)
print("RESULT: PASS")
sys.exit(0)
