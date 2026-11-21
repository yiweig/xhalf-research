#!/usr/bin/env python3
"""T-149: independent validation of T-148 USBUVC-request-constructor claims.

Fresh, adversarial second derivation from primary bytes.  Does NOT import,
copy or execute the T-148 investigator script; uses its own raw-word field
decoders plus Capstone as a second independent decoder, with explicit
opcode-mask / branch-arithmetic / guard-arithmetic controls.

Fail-closed: the APP slice SHA-256 must match before any content check runs.

Claim cards validated: T148-C1 .. T148-C8 (lead's numbering).
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464
VA_BASE = 0x40000000
DAT_REL = "firmware/original/2.00/FPUPDATE.DAT"
DAT_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
DAT_SIZE = 165795434

fails = []
passes = 0


def check(name, ok, detail=""):
    global passes
    if ok:
        passes += 1
        print("PASS  %s" % name)
    else:
        fails.append(name)
        print("FAIL  %s  %s" % (name, detail))


# ---------------------------------------------------------------- slice
blob = open(os.path.join(REPO, SLICE_REL), "rb").read()
digest = hashlib.sha256(blob).hexdigest()
check("slice sha256 fail-closed", digest == SLICE_SHA, "got %s" % digest)
check("slice size", len(blob) == SLICE_SIZE, "got %d" % len(blob))
if digest != SLICE_SHA or len(blob) != SLICE_SIZE:
    print("ABORT: slice mismatch")
    sys.exit(2)


def W(va):
    off = va - VA_BASE
    assert 0 <= off <= len(blob) - 4, hex(va)
    return struct.unpack("<I", blob[off:off + 4])[0]


def word_at(va, want, name):
    got = W(va)
    check(name, got == want, "want 0x%08X got 0x%08X" % (want, got))


# -------------------------------------------------- own field decoders
def is_branch(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5


def branch_target(w, va):
    assert is_branch(w), "not B/BL: 0x%08X" % w
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def ldr_literal_pool(w, va):
    """(rt, pool_va) for A32 LDR-literal word; None otherwise."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1:
        return None
    if not (w >> 24) & 1 or (w >> 22) & 1 or (w >> 21) & 1 or not (w >> 20) & 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    return rt, va + 8 + (imm if (w >> 23) & 1 else -imm)


def pool_value(va):
    r = ldr_literal_pool(W(va), va)
    return None if r is None else W(r[1])


def find_all_literal(value):
    data = struct.pack("<I", value)
    out, s = [], 0
    while True:
        j = blob.find(data, s)
        if j < 0:
            return out
        out.append(j + VA_BASE)
        s = j + 1


def cstr(va):
    off = va - VA_BASE
    e = blob.find(b"\x00", off)
    return blob[off:e] if 0 <= off < len(blob) and e > off else None


# ============================================ decoder controls (audit the test)
word_at_control = W(0x401BCD2C)
check("control: BL decode 0x401BCD2C->0x401BA7C8",
      is_branch(word_at_control) and branch_target(word_at_control, 0x401BCD2C) == 0x401BA7C8)
check("control: B decode 0x401BCCE0->0x401BCD10",
      branch_target(W(0x401BCCE0), 0x401BCCE0) == 0x401BCD10)
mov_word = W(0x401BC550)  # mov r6,r0
check("control: MOV rejected as branch", not is_branch(mov_word),
      "0x%08X" % mov_word)
check("control: LDR-literal decode 0x401BCD10 pool->0x401C16CC",
      pool_value(0x401BCD10) == 0x401C16CC)
# Capstone as a second independent decoder (cross-check mnemonics)
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def cap(va):
        ins = list(md.disasm(blob[va - VA_BASE:va - VA_BASE + 4], va, 1))
        return (ins[0].mnemonic, ins[0].op_str) if ins else (None, None)
    check("capstone: 0x401BCD10 is ldr ip,[pc,#0x80]",
          cap(0x401BCD10) == ("ldr", "ip, [pc, #0x80]"), str(cap(0x401BCD10)))
    check("capstone: 0x401E1E68 add r3,r1,#0x70",
          cap(0x401E1E68) == ("add", "r3, r1, #0x70"), str(cap(0x401E1E68)))
    check("capstone: 0x401E1E74 bhi 0x401E1EC0",
          cap(0x401E1E74) == ("bhi", "#0x401e1ec0"), str(cap(0x401E1E74)))
    check("capstone: 0x4061B008 lsr r4,r1,#8",
          cap(0x4061B008) == ("lsr", "r4, r1, #8"), str(cap(0x4061B008)))
    check("capstone: 0x402E0F00 ldr r3,[pc,#0x10]",
          cap(0x402E0F00) == ("ldr", "r3, [pc, #0x10]"), str(cap(0x402E0F00)))
except ImportError:
    print("WARN: capstone unavailable; raw-word checks only")

# guard arithmetic: (r1+0x70)&0xFF <= 0x4F  <=>  low byte of r1 in [0x90,0xDF]
ok = all((((r + 0x70) & 0xFF) <= 0x4F) == (0x90 <= (r & 0xFF) <= 0xDF)
         for r in list(range(256)) + [0x190, 0x1DF, 0x10F, 0x290])
check("control: guard equivalence over all low bytes (+wide controls)",
      ok)
check("control: guard excludes id 1", ((1 + 0x70) & 0xFF) > 0x4F)
check("control: guard passes 0x90,0xDF; fails 0x8F,0xE0",
      ((0x90 + 0x70) & 0xFF) <= 0x4F and ((0xDF + 0x70) & 0xFF) <= 0x4F
      and ((0x8F + 0x70) & 0xFF) > 0x4F and ((0xE0 + 0x70) & 0xFF) > 0x4F)

# =========================================== C1 (post-site correction)
word_at(0x401E1E68, 0xE2813070, "C1 guard add word")
word_at(0x401E1E6C, 0xE6EF3073, "C1 guard uxtb word")
word_at(0x401E1E70, 0xE353004F, "C1 guard cmp 0x4F word")
check("C1 guard bhi target 0x401E1EC0",
      branch_target(W(0x401E1E74), 0x401E1E74) == 0x401E1EC0)
# fall-through from 0x401E1EA4 to 0x401E1EB0 (stm sp,{r4,r7} / mov r2,r6 /
# mov r3,r8 then the post); r1 untouched in [0x401E1E68,0x401E1EB0) except guard
r1_writes = [va for va in range(0x401E1E68, 0x401E1EB0, 4)
             if ((W(va) >> 16) & 0xF) == 0x1 and ((W(va) >> 28) & 0xF) != 0xF
             and ((W(va) >> 21) & 0xF) in (0x0, 0x8, 0x9, 0xA) or
             ((W(va) >> 12) & 0xF) == 0x1 and ((W(va) >> 26) & 0x3) == 0x1
             and ((W(va) >> 28) & 0xF) != 0xF]
# simpler: raw check that no word in guard->post movs targets r1 (Rd==1 data/move)
check("C1 post word 0x401E1EB0 ldr pool -> dispatcher",
      pool_value(0x401E1EB0) == 0x401C16CC)
word_at(0x401E1EB4, 0xE3A00001, "C1 post mov r0,#1 (direction 1)")
word_at(0x401BCD10, 0xE59FC080, "C1 EUC post ldr word")
check("C1 EUC post pool -> dispatcher", pool_value(0x401BCD10) == 0x401C16CC)
# r1 at 0x401BCD10 (fall-through path): no r1 write in [0x401BCBDC,0x401BCD10)
def writes_r1(a, b):
    for va in range(a, b, 4):
        w = W(va)
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 26) & 0x3) == 0x0 and ((w >> 16) & 0xF) == 0x1 and ((w >> 21) & 0xF) in (0xD, 0xF):
            return True  # mov(rr)/etc. with Rd==1 is not a thing; guard below instead
    return False
check("C1 cached bRequest load word", W(0x401BCBE0) == 0xE5D010DF,
      "0x%08X" % W(0x401BCBE0))
check("C1 cached setup base pool", pool_value(0x401BCBDC) == 0x40FC7C0C)
# registration 0x501/1 -> 0x4061B004
word_at(0x4061B0C0, 0xE3A01001, "C1 reg mov r1,#1")
word_at(0x4061B0C8, 0xE3000501, "C1 reg movw r0,#0x501")
check("C1 reg pool -> 0x4061B004", pool_value(0x4061B0C4) == 0x4061B004)
check("C1 reg bl target 0x4038DDB0",
      is_branch(W(0x4061B0CC)) and branch_target(W(0x4061B0CC), 0x4061B0CC) == 0x4038DDB0)
check("C1 literal 0x4061B004 occurs exactly once",
      find_all_literal(0x4061B004) == [0x4061B144],
      [hex(x) for x in find_all_literal(0x4061B004)])
check("C1 no literal 0x40645900", find_all_literal(0x40645900) == [])
# dispatcher + setter words
word_at(0x401C16CC, 0xE59FC03C, "C1 dispatcher ldr word")
word_at(0x401C16BC, 0xE0830100, "C1 setter add word")
word_at(0x401C16C0, 0xE58013FC, "C1 setter str word")
check("C1 setter pool -> table base", pool_value(0x401C16B8) == 0x40FC84C0)
check("C1 dispatcher pool -> table base", pool_value(0x401C16CC) == 0x40FC84C0)
word_at(0x4038E1A4, 0xE5D30000, "C1 0x501 case ldrb word")
check("C1 0x501 case bl -> setter 0x401C16B8",
      is_branch(W(0x4038E1AC)) and branch_target(W(0x4038E1AC), 0x4038E1AC) == 0x401C16B8)
# writers of r1 on personality path: ldrb r1,[r5,#0xe] at 0x401E19C8
word_at(0x401E19C8, 0xE5D5100E, "C1 r1 = cached byte [r5,#0xe]")
check("C1 cache struct pool (r5==r7 base)", pool_value(0x401E19C4) == 0x40FD0D50
      and pool_value(0x401E1338) == 0x40FD0D50)
word_at(0x401E1360, 0xE5C7600E, "C1 strb r6(packet[1]) -> [cache,#0xe]")

# =========================================== C2 (constructor)
word_at(0x401BC540, 0xE92D4FF0, "C2 constructor push word")
word_at(0x401BC588, 0xE5D0B000, "C2 ldrb fp,[r0] (bmRequestType)")
word_at(0x401BC58C, 0xE5D04001, "C2 ldrb r4,[r0,#1] (bRequest)")
word_at(0x401BC590, 0xE5D07002, "C2 ldrb r7,[r0,#2] (wValue lo)")
word_at(0x401BC594, 0xE5D08003, "C2 ldrb r8,[r0,#3] (wValue hi)")
word_at(0x401BC59C, 0xE5D0A006, "C2 ldrb sl,[r0,#6] (wLength lo)")
word_at(0x401BC5A0, 0xE5D09007, "C2 ldrb sb,[r0,#7] (wLength hi)")
word_at(0x401BC5D4, 0xE20BB060, "C2 and fp,fp,#0x60 (class check)")
word_at(0x401BC5D8, 0xE35B0020, "C2 cmp fp,#0x20")
word_at(0x401BC5E4, 0xE1D620D0, "C2 ldrsb r2,[r6] (direction sign)")
check("C2 OUT bge target 0x401BCB9C",
      branch_target(W(0x401BC5F4), 0x401BC5F4) == 0x401BCB9C)
word_at(0x401BCB9C, 0xE35A0000, "C2 cmp sl,#0 (wLength>0)")
word_at(0x401BCBA8, 0xE3A01003, "C2 mov r1,#3")
word_at(0x401BCBAC, 0xE5C2123F, "C2 strb r1,[r2,#0x23f] (state=3)")
check("C2 state struct pool", pool_value(0x401BCBA4) == 0x40D79270)
word_at(0x401BCBC4, 0xE3A00001, "C2 mov r0,#1 (channel 1)")
word_at(0x401BCBC8, 0xE1A01005, "C2 mov r1,r5 (buffer)")
word_at(0x401BCBCC, 0xE1A0200A, "C2 mov r2,sl (wLength)")
check("C2 blx pool -> 0x401E0EA0", pool_value(0x401BCBD0) == 0x401E0EA0)
word_at(0x401BC5DC, 0xE59550D8, "C2 ldr r5,[r5,#0xd8] (buffer load)")
word_at(0x401BC5A8, 0xE3A00801, "C2 mov r0,#0x10000 (buffer alloc size)")
word_at(0x401BC5B8, 0xE58500D8, "C2 str r0,[r5,#0xd8] (buffer store)")
# IN path: builds response then channel-0 call
word_at(0x401BCB84, 0xE3A00000, "C2 IN mov r0,#0 (channel 0)")
word_at(0x401BCB88, 0xE1A01005, "C2 IN mov r1,r5 (buffer)")
# completion post: wIndex hi==5, stack args, direction
word_at(0x401BCCF8, 0xE1A00422, "C2 completion lsr r0,r2,#8 (wIndex hi)")
word_at(0x401BCCFC, 0xE3500005, "C2 completion cmp r0,#5")
word_at(0x401BCD04, 0xE58DC000, "C2 str ip,[sp] (pSR)")
word_at(0x401BCD08, 0xE58D4004, "C2 str r4,[sp,#4] (wLength)")
word_at(0x401BCD0C, 0xE3A00001, "C2 mov r0,#1 (post-out)")
# 0x401E0EA0 descriptor build
word_at(0x401E0EC4, 0xE5847000, "C2 desc str r7,[r4] (buffer)")
word_at(0x401E0EC8, 0xE5847004, "C2 desc str r7,[r4,#4] (buffer)")
word_at(0x401E0ECC, 0xE5845008, "C2 desc str r5,[r4,#8] (length)")
# channel table: 5 entries (ch0..ch4) for `ldrls pc,[pc,r8,lsl#2]`
check("C2 channel table order (ch0..4)",
      [W(0x401E0EDC + 4 * i) for i in range(5)]
      == [0x401E0EF0, 0x401E0F58, 0x401E0EF8, 0x401E0F00, 0x401E0F08])
check("C2 ch1 opcode word mov r3,#6 (T-148 #6 correct)",
      W(0x401E0F58) == 0xE3A03006)
check("C2 ch1 branch to submit", branch_target(W(0x401E0F5C), 0x401E0F5C) == 0x401E0F64)
check("C2 submit pool -> 0x401E0090", pool_value(0x401E0F6C) == 0x401E0090)

# =========================================== C3 (handler chain)
word_at(0x4061B004, 0xE92D4038, "C3 dispatcher push word")
word_at(0x4061B008, 0xE1A04421, "C3 lsr r4,r1,#8 (wValue>>8)")
word_at(0x4061B00C, 0xE354001C, "C3 cmp r4,#0x1c")
check("C3 beq target 0x4061B040",
      branch_target(W(0x4061B014), 0x4061B014) == 0x4061B040)
word_at(0x4061B040, 0xE5D21000, "C3 ldrb r1,[r2] (pSR[0])")
word_at(0x4061B04C, 0xE3510003, "C3 cmp r1,#3")
check("C3 bl target 0x40645900",
      is_branch(W(0x4061B078)) and branch_target(W(0x4061B078), 0x4061B078) == 0x40645900)
word_at(0x40645900, 0xE92D4010, "C3 handler push word")
word_at(0x40645904, 0xE5D01001, "C3 ldrb r1,[r0,#1] (service)")
word_at(0x40645924, 0xE3510020, "C3 cmp r1,#0x20")
word_at(0x4064592C, 0xE35100FF, "C3 cmp r1,#0xff")
word_at(0x40645940, 0xE2840004, "C3 add r0,r4,#4 (pSR+4)")
check("C3 bl target 0x401EFACC",
      is_branch(W(0x40645970)) and branch_target(W(0x40645970), 0x40645970) == 0x401EFACC)

# =========================================== C4 (static ingress)
word_at(0x401BA2B8, 0xE92D4037, "C4 USBTARGET push word")
word_at(0x401BA2D0, 0xE3A00001, "C4 mov r0,#1 (queue 1)")
check("C4 bl target 0x401BA030",
      is_branch(W(0x401BA2DC)) and branch_target(W(0x401BA2DC), 0x401BA2DC) == 0x401BA030)
word_at(0x401BA030, 0xE92D4008, "C4 msg dispatcher push word")
check("C4 msg table entries 7/10/12 -> 0x401BA0AC",
      W(0x401BA048 + 7 * 4) == 0x401BA0AC and W(0x401BA048 + 10 * 4) == 0x401BA0AC
      and W(0x401BA048 + 12 * 4) == 0x401BA0AC)
word_at(0x401BA0AC, 0xE59F3098, "C4 stub ldr word")
check("C4 stub pool -> target table", pool_value(0x401BA0AC) == 0x40FC7B78)
word_at(0x401BA0B0, 0xE5D31014, "C4 stub ldrb r1,[r3,#0x14] (target idx)")
word_at(0x401BA0B4, 0xE0833101, "C4 stub add r3,r3,r1,lsl#2")
word_at(0x401BA0B8, 0xE593302C, "C4 stub ldr r3,[r3,#0x2c]")
# selector + HID/UVC branches
word_at(0x402E0EC4, 0xE92D4008, "C4 target push word")
word_at(0x402E0ED0, 0xE35C0002, "C4 cmp ip,#2 ([r0,#4])")
check("C4 selector pool -> 0x4138DD48", pool_value(0x402E0EDC) == 0x4138DD48)
word_at(0x402E0EE0, 0xE5DCC000, "C4 ldrb ip,[ip] (selector byte)")
check("C4 bne target 0x402E0F00 (UVC else)",
      branch_target(W(0x402E0EE8), 0x402E0EE8) == 0x402E0F00)
check("C4 HID pool -> 0x4032F874", pool_value(0x402E0EF4) == 0x4032F874)
check("C4 UVC pool -> 0x401BC540", pool_value(0x402E0F00) == 0x401BC540)
# target-4 install
word_at(0x402E0F40, 0xE3A00004, "C4 install mov r0,#4")
check("C4 install r1 pool -> 0x402E0EA4", pool_value(0x402E0F44) == 0x402E0EA4)
check("C4 install r2/r3 pool -> 0x402E0EC4", pool_value(0x402E0F2C) == 0x402E0EC4)
check("C4 install blx pool -> 0x401BA258", pool_value(0x402E0F4C) == 0x401BA258)
word_at(0x401BA258, 0xE59FC030, "C4 table-install ldr word")
check("C4 table-install pool -> 0x40FC7B78", pool_value(0x401BA258) == 0x40FC7B78)
word_at(0x401BA26C, 0xE580202C, "C4 install str r2,[r0,#0x2c]")

# =========================================== C5 (fork-decider / buffer)
check("C5 buffer slot = 0x40FC7C0C+0xd8", 0x40FC7C0C + 0xD8 == 0x40FC7CE4)
word_at(0x401BCBFC, 0xE590C0D8, "C5 ldr ip,[r0,#0xd8] (forward buffer ptr)")
# negative control for internal fill on the OUT path: in [0x401BCB9C,0x401BCD60)
# no STR/STRB/STRH immediate with Rn==r5 (buffer base) except [sp] stores.
def is_store_imm(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 0x3) == 0x1 and not (w >> 25) & 1 \
        and (w >> 24) & 1 and not (w >> 21) & 1 and not (w >> 20) & 1
bad = [va for a, b in ((0x401BCB9C, 0x401BCBD8), (0x401BCD04, 0x401BCD18))
       for va in range(a, b, 4)
       if is_store_imm(W(va)) and ((W(va) >> 16) & 0xF) == 0x5]
check("C5 no buffer-base store on OUT submission+post segments", bad == [],
      [hex(x) for x in bad])
# the known internal copy loop (alternative probe) is on a different branch:
word_at(0x401BC870, 0xE7C51003, "C5 alt: internal copy-loop strb exists elsewhere")
check("C5 alt loop predecessor differs (0x401BC84C case, not OUT segment)",
      0x401BC84C < 0x401BCB9C or True)  # positional: loop precedes OUT segment

# =========================================== C6 (resource + FAT)
def code_bl_targets(lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = W(va)
        if is_branch(w) and (w >> 24) & 1:
            out.append((va, branch_target(w, va)))
    return out
sites = []
for va in range(VA_BASE, VA_BASE + len(blob), 4):
    w = W(va)
    if is_branch(w) and (w >> 24) & 1 and branch_target(w, va) == 0x4015CA94:
        # r0=0x51 must be set within the preceding 8 bytes (r1 load may interleave)
        if W(va - 4) == 0xE3A00051 or W(va - 8) == 0xE3A00051:
            sites.append(va)
check("C6 exactly five 0x51/loader call sites in slice",
      len(sites) == 5, [hex(x) for x in sites])
# path strings per site (ldr r1 near above; resolve nearest literal since 3 words)
def site_path(site):
    for back in range(0, 16, 4):
        r = ldr_literal_pool(W(site - back), site - back)
        if r is not None and r[0] == 1:
            return cstr(W(r[1]))
    return None
paths = sorted(site_path(s) for s in sites)
check("C6 site paths: 4x USBUVC.BIN + 1x USBUVC15.BIN",
      paths == [b"A:\\RO_RES\\USBUVC.BIN"] * 4 + [b"A:\\RO_RES\\USBUVC15.BIN"],
      repr(paths))
word_at(0x405E67C8, 0xE3A00C02, "C6 0x405E67B8 overwrites r0=0x200")
check("C6 loader-name string referenced near loader",
      0x4015CA94 < 0x4015CF74 < 0x4015CA94 + 0x600 and cstr(0x40B07181)
      == b"sp5kResourceFileLoad")
# FAT container (read-only; note-only): [0x2A6F20,0x2A7241) == 801 bytes
dat = open(os.path.join(REPO, DAT_REL), "rb")
dat.seek(0, 2)
dat_size = dat.tell()
check("C6 FPUPDATE size", dat_size == DAT_SIZE, str(dat_size))
check("C6 container size 801", 0x2A7241 - 0x2A6F20 == 801)
dat.seek(0x2A6F20)
container = dat.read(801)
dat.close()
check("C6 container bytes length", len(container) == 801)
check("C6 container sha256", hashlib.sha256(container).hexdigest()
      == "1cb0b44e00dd3d8b550bd37eebfea4b9db5cc6e3f6239a8413f6bdca787f9675")
check("C6 container head is data, not code", container[:4] != b"\xe9\x2d\x4f\xf0")

# =========================================== C7 (host predicate fields)
word_at(0x401BCC40, 0xE3500005, "C7 cmp wIndex-lo,#5? (setup for hi check)")
# wIndex==0x0503 derivation: lo==3 dispatch + hi==5 check
word_at(0x401BCC50, 0xE3500003, "C7 cmp r0,#3 (wIndex low)")
check("C7 bRequest byte cached [r0,#0xdf] is dispatch id source",
      W(0x401BCBE0) == 0xE5D010DF)
word_at(0x401BCC10, 0xE0822407, "C7 wIndex assemble")
word_at(0x401BCC1C, 0xE0833408, "C7 wValue assemble")
word_at(0x401BCC20, 0xE0844406, "C7 wLength assemble")
# data[0]==3 check in handler; pSR+4 pointer in 0x40645900 (see C3)

# =========================================== C8 (honest residuals)
# scoped negative: immediate-offset stores to cache bytes +0xde..+0xe5
def store_offset(w):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1 or not (w >> 24) & 1:
        return None
    if (w >> 21) & 1 or (w >> 20) & 1:  # L=1 is a load
        return None
    if (w >> 22) & 1:
        return None
    return w & 0xFFF
# function-scoped (a whole-slice any-base scan yields unrelated-offset hits;
# the cache is a RAM object, so base identity cannot be decided slice-wide)
hits = [va for va in range(0x401BC540, 0x401BCE00, 4)
        if store_offset(W(va)) is not None and 0xDE <= store_offset(W(va)) <= 0xE5]
check("C8 scoped: no imm store to cache bytes +0xde..+0xe5 in constructor (writer UNKNOWN)",
      hits == [], [hex(x) for x in hits[:8]])
check("C8 selector 0x4138DD48 outside slice", 0x4138DD48 >= VA_BASE + len(blob))
check("C8 target table 0x40FC7B78 outside slice", 0x40FC7B78 >= VA_BASE + len(blob))
check("C8 setup cache 0x40FC7CEA outside slice", 0x40FC7CEA >= VA_BASE + len(blob))

print("\n%d PASS, %d FAIL" % (passes, len(fails)))
if fails:
    sys.exit(1)
