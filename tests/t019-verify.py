#!/usr/bin/env python3
"""T-019 independent verification of T-018's H9c claims (W1-W6).

Independence statement
----------------------
Written for T-019.  Shares no code with `scripts/disassembly/t018_rtos_amp.py` or the
`t018_probe*.py` scripts.  Every decisive fact is re-derived here by:

  * reading the raw bytes of the extracted main-app and the original container
    (never importing T-018's listings);
  * a hand-written A32 field decoder for branches (B/BL/BLX-imm), LDR/STR immediate,
    LDR-literal (PC+8 rule), MOVW/MOVT and rotated-immediate constants;
  * Capstone 5.0.7 used only as a second opinion on mnemonics, and LLVM 21 used
    separately (tests/t019-llvm.sh) as a third decoder.

The virtual base 0x40000000 + file_offset is an ASSUMPTION under test (H9a,
PROVISIONAL).  It is used only to place the code in a linear address space; every
branch/pool target below is computed from the instruction fields, not copied.

Read-only.  Nothing is executed, extracted or written.  Exit 0 if no instruction-level
assertion FAILs; INCONCLUSIVE rows are reported but do not fail the run.
"""

from __future__ import annotations

import hashlib
import struct
import sys

import capstone

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
APP = f"{ROOT}/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
ORIG = f"{ROOT}/firmware/original/2.00/FPUPDATE.DAT"
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
APP_RANGE = (0x8FE3D20, 0x9E1C120)
BASE = 0x40000000

d = open(APP, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = True

fails: list[str] = []
checks = 0
inconclusive: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    global checks
    checks += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   [{detail}]" if detail else ""))
    if not ok:
        fails.append(name)
    return ok


def note(name: str, detail: str) -> None:
    print(f"NOTE  {name}   [{detail}]")


def inc(name: str, detail: str) -> None:
    print(f"INC   {name}   [{detail}]")
    inconclusive.append(name)


# ---------------------------------------------------------------- byte accessors
def w(va: int) -> int:
    off = va - BASE
    if off < 0 or off + 4 > len(d):
        raise ValueError(f"address {va:#x} outside image")
    return struct.unpack_from("<I", d, off)[0]


def wz(va: int):
    """Word or None if outside the image (BSS / unmapped)."""
    off = va - BASE
    if off < 0 or off + 4 > len(d):
        return None
    return struct.unpack_from("<I", d, off)[0]


def cstr(va: int, n: int = 96):
    off = va - BASE
    if off < 0 or off >= len(d):
        return None
    end = d.find(b"\0", off)
    if end < 0:
        return None
    return d[off:end][:n]


# ---------------------------------------------------------------- own decoder
def sx24(v: int) -> int:
    v &= 0xFFFFFF
    return v - (1 << 24) if v & 0x800000 else v


def is_b_bl(word: int) -> bool:
    """A32 B/BL: cond != 0b1111, bits[27:25] == 0b101."""
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0b101


def is_blx_imm(word: int) -> bool:
    """BLX (immediate): cond == 0b1111, bits[27:25] == 0b101."""
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0b101


def branch_target(addr: int, word: int):
    """B/BL/BLX-imm target.  B/BL: PC = addr+8, imm24<<2.  BLX: +H bit1."""
    pc = addr + 8
    if is_blx_imm(word):
        h = (word >> 24) & 1
        off = (sx24(word) << 2) | (h << 1)
        return pc + off
    return pc + (sx24(word) << 2)


def is_ldr_literal(word: int) -> bool:
    """LDR Rt,[pc,#imm12] : 01 0 1 U 0 0 1 Rn=1111 (bits 27:26=01, 25=0)."""
    return (
        ((word >> 26) & 0x3) == 0b01
        and ((word >> 25) & 1) == 0
        and ((word >> 24) & 1) == 1          # P
        and ((word >> 20) & 1) == 1          # L
        and ((word >> 16) & 0xF) == 0xF      # Rn = PC
    )


def ldr_literal(addr: int, word: int):
    return (addr + 8 + (word & 0xFFF)) if (word >> 23) & 1 else (addr + 8 - (word & 0xFFF))


def is_ldr_str_imm(word: int) -> bool:
    """LDR/STR/STRB/LDRB immediate, Rn != PC."""
    return ((word >> 26) & 0x3) == 0b01 and ((word >> 25) & 1) == 0


def store_fields(word: int):
    """For an immediate STR/STRB: (is_store, is_byte, Rn, Rt, imm)."""
    is_store = ((word >> 20) & 1) == 0
    is_byte = ((word >> 22) & 1) == 1
    imm = word & 0xFFF
    if ((word >> 23) & 1) == 0:
        imm = -imm
    return is_store, is_byte, (word >> 16) & 0xF, (word >> 12) & 0xF, imm


def is_mov_imm(word: int) -> bool:
    return ((word >> 26) & 0x3) == 0b00 and ((word >> 25) & 1) == 1 and ((word >> 16) & 0xF) == 0


def ror_imm12(imm12: int) -> int:
    rot = (imm12 >> 8) & 0xF
    val = imm12 & 0xFF
    if rot == 0:
        return val
    r = 32 - 2 * rot
    return ((val << r) | (val >> (32 - r))) & 0xFFFFFFFF


def movw_val(word: int) -> int:
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)


def is_movw(word: int) -> bool:
    return ((word >> 20) & 0xFF) == 0x30


def is_movt(word: int) -> bool:
    return ((word >> 20) & 0xFF) == 0x34


def next_insn(addr: int):
    """Decode one instruction (Capstone) at addr; return (word, mnemonic, op_str) or None."""
    off = addr - BASE
    if off < 0 or off + 4 > len(d):
        return None
    word = w(addr)
    for i in md.disasm(d[off:off + 4], addr):
        return word, i.mnemonic, i.op_str
    return word, "?", "?"


def expect_insn(addr: int, word_hex: int) -> None:
    got = w(addr)
    check(f"bytes at {addr:#x} == {word_hex:#010x}", got == word_hex, f"read {got:#010x}")


# ================================================================ provenance
print("\n=== provenance ===")
app_sha = hashlib.sha256(d).hexdigest()
check("main-app SHA-256 matches T-018 record", app_sha == APP_SHA, app_sha)
check("main-app size matches record", len(d) == APP_SIZE, f"{len(d)} bytes")
orig_sha = hashlib.sha256()
with open(ORIG, "rb") as fh:
    while True:
        b = fh.read(1 << 20)
        if not b:
            break
        orig_sha.update(b)
check("original FPUPDATE.DAT 2.00 SHA-256 unchanged", orig_sha.hexdigest() == ORIG_SHA,
      orig_sha.hexdigest())
# independent provenance: extracted bytes == container slice
with open(ORIG, "rb") as fh:
    fh.seek(APP_RANGE[0])
    sl = fh.read(APP_RANGE[1] - APP_RANGE[0])
check("extracted bytes == container slice [0x8FE3D20,0x9E1C120)", sl == d,
      f"{len(sl)} bytes compared")

# ================================================================ W1a: ThreadX TCB instructions
print("\n=== W1a: create-routine bytes/instructions ===")
expect_insn(0x4001F9DC, 0xE59F30DC)
expect_insn(0x4001F9E0, 0xE5843000)
w_magic = w(0x4001F9DC)
tgt = ldr_literal(0x4001F9DC, w_magic)
check("0x4001F9DC ldr r3,[pc,#0xdc] resolves to 0x4001FAC0 via my PC+8 rule",
      tgt == 0x4001FAC0, f"target {tgt:#x}")
check("literal at 0x4001FAC0 == TX_THREAD_ID 0x54485244", w(0x4001FAC0) == 0x54485244,
      f"{w(0x4001FAC0):#010x}")
st, byt, rn, rt, imm = store_fields(w(0x4001F9E0))
check("0x4001F9E0 is STR r3,[r4,#0] (TCB+0 = magic)",
      st and not byt and rn == 4 and rt == 3 and imm == 0,
      f"store={st} byte={byt} Rn=r{rn} Rt=r{rt} imm={imm:#x}")

# TCB field stores: (offset, insn addr, expected Rt)
tcb_fields = [
    (0x00, 0x4001F9E0, 3),
    (0x0C, 0x4001F990, 0),
    (0x10, 0x4001F99C, 0),
    (0x14, 0x4001F980, 14),   # lr = stack size (5th arg)
    (0x18, 0x4001F9AC, 6),
    (0x1C, 0x4001F9B0, 6),
    (0x28, 0x4001F998, 1),    # name (2nd arg)
    (0x2C, 0x4001F9A4, 7),    # priority (7th arg, from [sp+0x28])
    (0x30, 0x4001F984, 3),    # state, r3 = 3
    (0x3C, 0x4001F9B4, 5),    # preempt threshold (8th arg)
    (0x44, 0x4001F9A0, 2),    # entry (3rd arg)
    (0x48, 0x4001F970, 3),    # entry arg (4th arg)
    (0x88, 0x4001FA0C, 3),
    (0x8C, 0x4001FA14, 1),
]
ok = True
for off, addr, want_rt in tcb_fields:
    st, byt, rn, rt, imm = store_fields(w(addr))
    good = st and not byt and rn == 4 and imm == off and rt == want_rt
    ok &= good
    if not good:
        print(f"   field +{off:#04x} @ {addr:#x}: got Rn=r{rn} Rt=r{rt} imm={imm:#x} "
              f"(store={st} byte={byt})")
check("all 14 claimed TCB field stores are STR Rn=r4 at the claimed offsets", ok)

# argument mapping: 5th..9th args from [sp+0x20..0x34] (after the 8-register push)
ok = True
for addr, want_rt, want_off in ((0x4001F910, 0, 0x20), (0x4001F914, 14, 0x24),
                                (0x4001F92C, 7, 0x28), (0x4001F930, 5, 0x2C),
                                (0x4001F934, 6, 0x30)):
    wd = w(addr)
    rt = (wd >> 12) & 0xF
    rn = (wd >> 16) & 0xF
    imm = wd & 0xFFF
    good = rn == 13 and rt == want_rt and imm == want_off and ((wd >> 20) & 1) == 1
    ok &= good
    if not good:
        print(f"   arg load @ {addr:#x}: Rn=r{rn} Rt=r{rt} imm={imm:#x}")
check("5th..9th arguments loaded from [sp+0x20..0x30] (stack_start,size,priority,"
      "threshold,time_slice order)", ok)
check("10th argument (auto_start) read from [sp+0x34] at 0x4001FA28",
      w(0x4001FA28) == 0xE59D1034 and ((w(0x4001FA28) >> 16) & 0xF) == 13
      and (w(0x4001FA28) & 0xFFF) == 0x34)

# TCB size 0x1B4 confirmed from independent callers that advance by 0x1B4
check("two other create call sites allocate the TCB by advancing a pointer 0x1B4",
      w(0x4000C3C8) == 0xE2853F6D and w(0x4000C3CC) == 0xE283303F
      and w(0x401D8558) == 0xE2855F6D,
      "0x4000C3C8 add r3,r5,#0x1b4 / 0x401D8558 add r5,r5,#0x1b4")
cc = [BASE + off for off in range(0, len(d) - 4, 4)
      if (is_b_bl(struct.unpack_from("<I", d, off)[0])
          or is_blx_imm(struct.unpack_from("<I", d, off)[0]))
      and branch_target(BASE + off, struct.unpack_from("<I", d, off)[0]) == 0x4001F908]
check("0x4001F908 is called from 5 distinct sites (a single copied constant would need 1-2)",
      cc == [0x40003C74, 0x4000C3F8, 0x4001C4C0, 0x401D8588, 0x40302CC0],
      f"{[hex(s) for s in cc]}")

# TCB zero loop 0..0x1B4
check("TCB zero loop bound is 0x1B4 (str r8,[r4,ip] / cmp ip,#0x1b4)",
      w(0x4001F960) == 0xE784800C and w(0x4001F968) == 0xE35C0F6D,
      f"{w(0x4001F960):#010x} {w(0x4001F968):#010x}")
# stack end = start + size - 1
check("stack_end computed as start + size - 1 (sub lr,lr,#1 / add r0,r0,lr / str +0x10)",
      w(0x4001F988) == 0xE24EE001 and w(0x4001F994) == 0xE080000E and w(0x4001F99C) == 0xE5840010)
# stack fill with 0xEFEFEFEF
check("stack fill constant 0xEFEFEFEF loaded from pool 0x4001FAB0",
      ldr_literal(0x4001F938, w(0x4001F938)) == 0x4001FAB0 and w(0x4001FAB0) == 0xEFEFEFEF,
      f"pool {ldr_literal(0x4001F938, w(0x4001F938)):#x} = {w(0x4001FAB0):#010x}")

# initial stack frame builder
frame = {
    0x40049DE4: 0xE590C010,   # ldr ip,[r0,#0x10]  (stack end)
    0x40049DF0: 0xE28CC001,   # add ip,ip,#1
    0x40049DF4: 0xE3CCC007,   # bic ip,ip,#7
    0x40049DF8: 0xE52C1004,   # str r1,[ip,#-4]!  (entry PC = 0x4004A06C)
    0x40049DFC: 0xE590100C,   # ldr r1,[r0,#0xC]  (stack start)
    0x40049E00: 0xE92C000E,   # stmdb ip!,{r1,r2,r3}
    0x40049E10: 0xE3A0301F,   # mov r3,#0x1F (SVC)
    0x40049E14: 0xE92C000C,   # stmdb ip!,{r2,r3}
    0x40049E18: 0xE580C008,   # str ip,[r0,#8]    (stack pointer)
}
ok = all(w(a) == v for a, v in frame.items())
check("0x40049DE4 builds a thread frame using TCB+0xC/+0x10 and writes TCB+0x8", ok)
check("frame PC value passed to builder is 0x4004A06C",
      ldr_literal(0x4001F9C8, w(0x4001F9C8)) == 0x4001FAB8 and w(0x4001FAB8) == 0x4004A06C,
      f"{w(0x4001FAB8):#x}")
check("0x40049E20 (resume/insert) begins push {r3,r4,r5,lr}; mrs r5,apsr; cpsid i",
      w(0x40049E20) == 0xE92D4038 and w(0x40049E28) == 0xE10F5000 and w(0x40049E2C) == 0xF10C0080)

# ================================================================ W1b: shell entry / banner
print("\n=== W1b: identity corroborators (my own read) ===")
shell = {
    0x4004A06C: 0xE59F306C,   # ldr r3,[pc,#0x6c]
    0x4004A070: 0xE92D4010,
    0x4004A074: 0xE5934000,   # ldr r4,[r3]      -> current/last TCB
    0x4004A078: 0xE5943044,   # ldr r3,[r4,#0x44] -> entry
    0x4004A07C: 0xE5940048,   # ldr r0,[r4,#0x48] -> entry parameter
    0x4004A080: 0xE12FFF33,   # blx r3
}
check("0x4004A06C is a shell that blx's TCB+0x44 with r0 = TCB+0x48",
      all(w(a) == v for a, v in shell.items()))
banner = cstr(0x40D5DC5C)
note("rodata banner at 0x40D5DC5C", repr(banner))
check("banner contains 'ThreadX Cortex-A7/GNU Version G5.7.5.2'",
      banner is not None and b"ThreadX Cortex-A7/GNU Version G5.7.5.2" in banner)
note("0x4154494D is the timer-thread entry parameter", f"{w(0x40003C98):#010x}")
note("0x40E38110/0x40E38114 used by create as created-list head/count",
      f"{w(0x4001FA00):#010x} / {w(0x4001F9E4):#010x}")

# ================================================================ W2
print("\n=== W2: scheduler init / start ===")
check("0x40003B84 loads base 0x40E3807C from its literal pool",
      ldr_literal(0x40003B84, w(0x40003B84)) == 0x40003BE8 and w(0x40003BE8) == 0x40E3807C)
check("0x40003B84 writes 0x20 at +0x10 and zeroes 0x80 bytes from +0x14",
      w(0x40003BA0) == 0xE5831010 and w(0x40003BBC) == 0xE3520080 and w(0x40003BB0) == 0xE2830014)
rmw = ror_imm12(w(0x40003BCC) & 0xFFF) | ror_imm12(w(0x40003BD0) & 0xFFF)
check("0x40003B84 read-modify-writes [base+0xA4] OR 0x01020000 (bits 24 and 17)",
      w(0x40003BC4) == 0xE59320A4 and w(0x40003BE0) == 0xE58320A4 and rmw == 0x01020000,
      f"OR mask {rmw:#010x}")
inc("W2-structure: '32-entry priority list + bitmap' is a structural inference",
    "the OR mask 0x01020000 into base+0xA4 is not an all-ready/all-empty bitmap init; "
    "structure identity is not demonstrated by these bytes")

# 0x40049D88
check("0x40049D88 loads 0x40D5DC58 from its pool",
      ldr_literal(0x40049D8C, w(0x40049D8C)) == 0x40049DD8 and w(0x40049DD8) == 0x40D5DC58)
check("0x40049D90 loads the compare constant 0xF0F0F0F1 from 0x40049DDC",
      ldr_literal(0x40049D90, w(0x40049D90)) == 0x40049DDC and w(0x40049DDC) == 0xF0F0F0F1)
check("file value of 0x40D5DC58 is 0xF0F0F0F0 (so the cold-start compare is NOT equal)",
      w(0x40D5DC58) == 0xF0F0F0F0)
check("0x40049DA8 beq skips 0x40071DF0 + 0x40021784 (bne-free fall-through runs OS init)",
      w(0x40049DA8) == 0x0A000001 and branch_target(0x40049DA8, w(0x40049DA8)) == 0x40049DB4,
      "taken only when [0x40D5DC58] == 0xF0F0F0F1")
check("0x40049DB0 bl 0x40021784 (my branch math)",
      branch_target(0x40049DB0, w(0x40049DB0)) == 0x40021784)
check("0x40049DBC bl 0x4001F8DC (my branch math)",
      branch_target(0x40049DBC, w(0x40049DBC)) == 0x4001F8DC)
check("0x40049DD4 b 0x40001A10 (my branch math)",
      branch_target(0x40049DD4, w(0x40049DD4)) == 0x40001A10)
check("0x40049DC4..D4 stores 0 to 0x40D5DC58 after the two calls",
      w(0x40049DC0) == 0xE59F3010 and w(0x40049DC4) == 0xE3A02000 and w(0x40049DC8) == 0xE5832000
      and ldr_literal(0x40049DC0, w(0x40049DC0)) == 0x40049DD8)
check("0x40021784 calls 0x40003B84 then 0x40003BEC",
      branch_target(0x40021788, w(0x40021788)) == 0x40003B84
      and branch_target(0x4002178C, w(0x4002178C)) == 0x40003BEC)
# scheduler loop at 0x40001A10
code = d[0x1A10:0x1A10 + 0xA0]
mn = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(code, 0x40001A10)]
loop_txt = " ; ".join(f"{a:#x}:{m} {o}" for a, m, o in mn[:14])
note("0x40001A10 dispatch loop", loop_txt)
check("0x40001A10 reads 0x40E38080 and wfi's when null (scheduler idle loop)",
      w(0x40001A14) == 0xE3089080 and w(0x40001A18) == 0xE34490E3 and w(0x40001A2C) == 0xE320F003
      and w(0x40001A38) == 0xF57FF01F and w(0x40001A44) == 0xE5810000)

# vendor debug print independently names the same globals
dbg_pool = {0x40001C60: 0x40E3807C, 0x40001C64: 0x40E38080, 0x40001C70: 0x40E38110,
            0x40001C74: 0x40E38114, 0x40001C78: 0x40E38084, 0x40001C7C: 0x40E38118}
ok = all(w(a) == v for a, v in dbg_pool.items())
ok &= cstr(0x40ADA32D) == b"sys_sp%08x cur_thr%08x exe_thr%08x sys_sts%08x\n"
ok &= cstr(0x40ADA35D) == b"crt_thr%08x thr_cnt%08x pri_map%08x prm_map%08x\n"
check("iCatch debug print names 0x40E3807C/0x40E38080 cur_thr/exe_thr and "
      "0x40E38110/0x40E38114/0x40E38084/0x40E38118 crt_thr/thr_cnt/pri_map/prm_map", ok)
note("implication", "the scheduler-block identification is corroborated by the vendor's own "
     "debug vocabulary, but that vocabulary is a string, not proof")
note("W2-label discrepancy", "the vendor calls [0x40E38084] 'pri_map'; T-018 labels the word at "
     "base+0xA4 (0x40E38120) 'bitmap bits'. The byte fact is verified; the 'bitmap' label at "
     "+0xA4 is unsupported and should not be promoted")

# ================================================================ W3
print("\n=== W3: initial threads ===")
timer = {
    (0x40003C60, 0x40E385D4),   # TCB
    (0x40003C64, 0x40ADA838),   # name
    (0x40003C68, 0x4001FAD8),   # entry
    (0x40003C6C, 0x4154494D),   # entry arg
}
ok = True
for addr, want in timer:
    got = w(ldr_literal(addr, w(addr)))
    ok &= got == want
    if got != want:
        print(f"   pool load @ {addr:#x} = {got:#010x}, wanted {want:#010x}")
check("timer-thread pool loads: TCB 0x40E385D4 / name / entry 0x4001FAD8 / arg 0x4154494D", ok)
check("timer-thread name string is 'System Timer Thread'",
      cstr(0x40ADA838) == b"System Timer Thread")
check("timer stack_start = r4+0xA4 where r4 = 0x40E38128  => 0x40E381CC; size 0x400",
      w(0x40003C14) and ldr_literal(0x40003C14, w(0x40003C14)) == 0x40003C88
      and w(0x40003C88) == 0x40E38128 and w(0x40003C1C) == 0xE2842014
      and w(0x40003C44) == 0xE3A03B01 and w(0x40003C18) == 0xE3A05000
      and w(0x40003C48) == 0xE88D002C)
check("0x40003C74 bl 0x4001F908 (my branch math)",
      branch_target(0x40003C74, w(0x40003C74)) == 0x4001F908)
# stack-arg block: [sp]=start, [sp+4]=size, [sp+8]=priority(0), [sp+0xC]=thr, [sp+0x10]=ts, [sp+0x14]=auto_start
check("timer thread created with priority 0, preempt 0, time_slice 0, auto_start 0",
      w(0x40003C54) == 0xE58D500C and w(0x40003C58) == 0xE58D5010
      and w(0x40003C5C) == 0xE58D5014 and w(0x40003C18) == 0xE3A05000)
check("0x4001FAD8 is a real entry (push {r4-r11,lr} prologue, e92d4ff0)",
      w(0x4001FAD8) == 0xE92D4FF0, f"{w(0x4001FAD8):#010x}")

# BK thread
check("BK create loads name 'BK_JOB' / 'BK' / entry 0x4001C40C from 0x4001C4D8..E0",
      w(0x4001C4D8) == 0x40ADD5C7 and w(0x4001C4DC) == 0x40ADD5CE and w(0x4001C4E0) == 0x4001C40C
      and cstr(0x40ADD5C7) == b"BK_JOB" and cstr(0x40ADD5CE) == b"BK")
check("BK TCB = r4+0xB8, stack = r4+0x26C / 0x1000, auto_start = 1 stored at [sp+0x14]",
      w(0x4001C4A0) == 0xE28400B8 and w(0x4001C488) == 0xE2843F9B
      and w(0x4001C490) == 0xE3A03A01 and w(0x4001C498) == 0xE3A02001
      and w(0x4001C4A4) == 0xE58D2014 and w(0x4001C4C0) == 0xEB000D10)
check("0x4001C4C0 bl 0x4001F908 (my branch math)",
      branch_target(0x4001C4C0, w(0x4001C4C0)) == 0x4001F908)
check("app entry 0x40003498 is stored by the 0x4001F8CC veneer at 0x40E4AEB4",
      w(0x4001F8CC) == 0xE59F3004 and ldr_literal(0x4001F8CC, w(0x4001F8CC)) == 0x4001F8D8
      and w(0x4001F8D8) == 0x40E4AEB4 and w(0x4001F8D0) == 0xE5830000)
check("0x4001F8DC loads [0x40E4AEB4] then calls 0x4001C544 (post job)",
      ldr_literal(0x4001F8E4, w(0x4001F8E4)) == 0x4001F904 and w(0x4001F904) == 0x40E4AEB4
      and branch_target(0x4001F8F4, w(0x4001F8F4)) == 0x4001C544)
check("0x4001C544 tail-branches to 0x4001C504 which calls 0x4002A3A4 (queue post)",
      w(0x4001C544) == 0xE3A02000 and branch_target(0x4001C548, w(0x4001C548)) == 0x4001C504
      and branch_target(0x4001C534, w(0x4001C534)) == 0x4002A3A4)
check("BK loop 0x4001C40C receives a job then blx r3 (indirect call of the queued entry)",
      w(0x4001C420) == 0xEB0037E9 and w(0x4001C42C) == 0xE59D0004
      and w(0x4001C430) == 0xE59D3000 and w(0x4001C434) == 0xE12FFF33)
inc("W3-bkbase: BK TCB/stack base r4 is [0x40E4AF04], which is past the end of the image",
    "0x40E4AF04 lies 0x12B04 beyond the file end, so its static value is unknown and the "
    "absolute TCB/stack addresses cannot be derived from this image")

# ================================================================ W4
print("\n=== W4: AMP boot ===")
check("0x40001494 reads MIDR (mrc p15,0,r3,c0,c0,5) and 0x40001498 tests bits[1:0]",
      w(0x40001494) == 0xEE103FB0 and w(0x40001498) == 0xE3130003)
check("0x4000149C bne 0x400014AC (only MIDR[1:0] != 0 reaches the AMP body)",
      branch_target(0x4000149C, w(0x4000149C)) == 0x400014AC)
check("0x400014AC pool -> '[CPU1]amp_boot_main' string",
      cstr(w(0x40001774)) == b"[CPU1]amp_boot_main\n")
check("amp descriptor at 0x40D5DC40 holds 0xFC and 0x100",
      w(0x40D5DC40) == 0xFC and w(0x40D5DC44) == 0x100)
# mailbox arithmetic: ((0xFC+0x100)<<20)+0x40000000+0x4000 = 0x5FC04000
mailbox = ((w(0x40D5DC40) + w(0x40D5DC44)) << 20) + 0x40000000 + 0x4000
check("mailbox arithmetic ((r1+r3)<<20)+0x40004000 == 0x5FC04000", mailbox == 0x5FC04000,
      f"{mailbox:#x}")
check("0x400014B8/B/C set status codes 0x20B / 0x201; 0x40001508 compares with 0x200",
      w(0x400014B8) == 0xE300620B and w(0x400014BC) == 0xE3005201 and w(0x40001508) == 0xE3530C02)
check("ATAG_CORE constant 0x54410001 loaded at 0x400015F4 and stored with size 5 by stm",
      ldr_literal(0x400015F4, w(0x400015F4)) == 0x40001798 and w(0x40001798) == 0x54410001
      and w(0x400015FC) == 0xE3A03005 and w(0x40001600) == 0xE8841008)
check("ATAG_CMDLINE constant 0x54410009 stored at [r4+0x18]; size at [r4+0x14]",
      ldr_literal(0x40001638, w(0x40001638)) == 0x4000179C and w(0x4000179C) == 0x54410009
      and w(0x40001640) == 0xE5843018 and w(0x40001650) == 0xE5840014)
check("cmdline size = (strlen+13)>>2 (ATAG size words)",
      w(0x40001648) == 0xE280000D and w(0x4000164C) == 0xE1A00120)
check("cmdline strings at 0x40ADA5BE / 0x40ADA5D3 / 0x40ADA593",
      cstr(0x40ADA5BE) == b"console=ttyS0,115200"
      and cstr(0x40ADA5D3) == b"no_console_suspend=1"
      and cstr(0x40ADA593) == b"%s %s %s mem=%dM icatmem=%dM  sharemem=%dM")
check("format string loaded at 0x400015E4 into r2 before the builder call",
      ldr_literal(0x400015E4, w(0x400015E4)) == 0x40001794 and w(0x40001794) == 0x40ADA593)
check("0x400015BC bl <copy> with len 0x15 and dest sp+0x18 (writes 'no_console_suspend=1')",
      w(0x400015B0) == 0xE3A02015 and w(0x40001594) == 0xE28D7018
      and branch_target(0x400015BC, w(0x400015BC)) == 0x40008B8C)
check("0x40008D10 is a byte-copy loop (ldrb/strb/bne), used for the cmdline ATAG payload",
      w(0x40008D10) == 0xE1A03000 and w(0x40008D14) == 0xE4D12001
      and w(0x40008D18) == 0xE4C32001 and w(0x40008D20) == 0x1AFFFFFB)
check("0x40001644 bl strlen-like 0x40008CAC",
      branch_target(0x40001644, w(0x40001644)) == 0x40008CAC)
check("SCTLR read/modify/write clears bits 0 and 2 (bic #5) with dsb/isb",
      w(0x4000170C) == 0xEE110F10 and w(0x40001710) == 0xE3C00005
      and w(0x40001714) == 0xEE010F10 and w(0x40001718) == 0xF57FF04F
      and w(0x4000171C) == 0xF57FF06F)
check("r6 = [0x40E37C5C] + 0x8000 and blx r6",
      w(0x4000167C) == 0xE59F2104 and ldr_literal(0x4000167C, w(0x4000167C)) == 0x40001788
      and w(0x40001788) == 0x40E37C5C and w(0x400016B4) == 0xE5926000
      and w(0x400016C8) == 0xE2866902 and ror_imm12(0x902) == 0x8000
      and w(0x40001758) == 0xE12FFF36)
static_target = w(0x40E37C5C)
note("static file value of [0x40E37C5C]", f"{static_target:#010x} (A32 'ldr r3,[pc,#12]')")
inc("W4-path: whether the boot manager runs (state/hook gates) is not established statically",
    "the writer FUN_40002FEC is gated on [0x40E38064] != 1 and [0x40000060] != 0; that the "
    "camera takes this path (T018-16) remains open")
note("W4-level3 resolution", "the numeric base is statically derivable after all: "
     "0x40E37C5C := ([0x40D5DC44]<<20)+0x40000000 = 0x50000000 at 0x40003064, so "
     "amp_boot_main's blx target is 0x50008000 (T018-10 superseded, see writer scan)")

# --- region character around the base word
print("\n   region character check around 0x40E37C5C / 0x40E3807C:")
for label, addr in (("AUTXFER.MRK", 0x40E37BE0), ("PAR3DRAM", 0x40E38084)):
    print(f"     {label} marker at {addr:#x}: {d[addr-BASE:addr-BASE+12]!r}")
dups = []
for off in (0xE37C00, 0xE37C50, 0xE38090, 0xE38250):
    win = d[off:off + 16]
    hits = []
    i = 0
    while True:
        j = d.find(win, i)
        if j < 0:
            break
        hits.append(j)
        i = j + 1
    dups.append((off, [hex(h) for h in hits if h != off]))
print(f"     payload byte-window duplicates elsewhere in image: {dups}")
check("0x40E37C00 region is code that duplicates boot routines (payload blob, not data)",
      d.find(d[0xE37C50:0xE37C60]) not in (-1, 0xE37C50) and
      d.find(d[0xE37C00:0xE37C10]) not in (-1, 0xE37C00),
      "windows found at " + ", ".join(f"{a}->{[b for b in h]}" for a, h in
                                      ((hex(o), hh) for o, hh in dups)))
inc("W4-region: scheduler/timer data addresses overlap the AUTXFER payload range",
    "0x40E3807C..0x40E38280 (scheduler tables / timer block / timer stack) is inside the "
    "marker-delimited payload; the file bytes there are code, not initialised data")

# --- ipc_power
check("ipc_power literals: 0x4000148C and 0x3F004000",
      ldr_literal(0x40301188, w(0x40301188)) == 0x4030129C and w(0x4030129C) == 0x4000148C
      and ldr_literal(0x4030118C, w(0x4030118C)) == 0x403012A0 and w(0x403012A0) == 0x3F004000)
check("ipc_power writes entry to [0x3F004002], sets byte0=1, byte1=0",
      w(0x4030119C) == 0xE5841002 and w(0x403011A0) == 0xE5C46000
      and w(0x403011A4) == 0xE5C45001)
check("ipc_power clears both flags, then sev / dsb",
      w(0x40301274) == 0xE5C65000 and w(0x40301278) == 0xE5C65001
      and w(0x4030127C) == 0xE320F004 and w(0x40301280) == 0xF57FF04F)
check("dispatch-table name 'ipc_power' at 0x40B4FB5D, pointer 0x40301184 at 0x40DF9238",
      cstr(0x40B4FB5D) == b"ipc_power" and w(0x40DF9234) == 0x40B4FB5D
      and w(0x40DF9238) == 0x40301184)
inc("W4-level2: 'releases a core' is an inference",
    "the handler writes 0x4000148C into a descriptor at 0x3F004000 and raises a flag with "
    "sev/dsb; the image does not establish that 0x3F004000 is a reset/power register")

# --- writer scan for 0x40E37C5C (own scan, pool indirection aware)
print("\n   writer scan for 0x40E37C5C (own scan incl. literal-pool indirection):")


def find_writers_cfg(target: int, window: int = 0x600, cap: int = 400_000):
    """CFG walk with per-path register constant tracking.

    Seeds: every `ldr rX,=pool` whose pool word equals `target`.  Then walks the control
    flow (fall-through, both edges of every conditional branch, unconditional branches,
    stepping *over* BL calls because r4-r11 are callee-saved) and reports every
    STR/STRB [rB,#imm] whose computed address equals `target`.

    Deliberately stronger than a linear scan: it follows the fall-through of early-exit
    error branches, which is exactly where a naive linear scan loses the trail.
    """
    seeds = []
    pools = [BASE + off for off in range(0, len(d) - 4, 4)
             if struct.unpack_from("<I", d, off)[0] == target]
    for pool in pools:
        for a in range(max(BASE, pool - 0x800), pool + 4, 4):
            wd = w(a)
            if is_ldr_literal(wd) and ldr_literal(a, wd) == pool:
                seeds.append(a)

    sites = []
    seen = set()
    for seed in seeds:
        lo, hi = seed - 0x40, seed + window
        work = [(seed, {i: None for i in range(16)})]
        steps = 0
        while work and steps < cap:
            pc, regs = work.pop()
            key = (pc, tuple(sorted((k, v) for k, v in regs.items() if v is not None)))
            if key in seen or pc < lo or pc > hi or pc < BASE or pc + 4 > BASE + len(d):
                continue
            seen.add(key)
            steps += 1
            wd = w(pc)
            regs = dict(regs)
            succ = [pc + 4]

            if is_ldr_str_imm(wd):
                st, byt, rn, rt, imm = store_fields(wd)
                if st:
                    base = regs.get(rn)
                    if base is not None and (base + imm) == target:
                        sites.append((hex(seed), hex(pc), "byte" if byt else "word"))
                    regs[rt] = None
                else:
                    if ((wd >> 16) & 0xF) == 0xF and is_ldr_literal(wd):
                        regs[rt] = wz(ldr_literal(pc, wd))
                    else:
                        regs[rt] = None
            elif ((wd >> 26) & 3) == 0 and ((wd >> 25) & 1 or (wd >> 24) & 1
                                            or (wd >> 21) & 1 or (wd >> 20) & 1):
                rd = (wd >> 12) & 0xF
                rn = (wd >> 16) & 0xF
                opc = (wd >> 21) & 0xF
                if is_mov_imm(wd):
                    regs[rd] = ror_imm12(wd & 0xFFF)
                elif is_movw(wd):
                    regs[rd] = movw_val(wd)
                elif is_movt(wd):
                    lo16 = regs.get(rd)
                    regs[rd] = (((movw_val(wd) << 16) | (lo16 & 0xFFFF))
                                if lo16 is not None else None)
                elif ((wd >> 25) & 1) and ((wd >> 24) & 1) and ((wd >> 21) & 1) \
                        and not ((wd >> 20) & 1):
                    src = regs.get(rn)
                    imm = ror_imm12(wd & 0xFFF)
                    if opc == 0x4 and src is not None:
                        regs[rd] = (src + imm) & 0xFFFFFFFF
                    elif opc == 0x2 and src is not None:
                        regs[rd] = (src - imm) & 0xFFFFFFFF
                    else:
                        regs[rd] = None
                else:
                    regs[rd] = None
            elif ((wd >> 25) & 7) == 0b100:          # LDM/STM/push/pop
                rl = wd & 0xFFFF
                if ((wd >> 20) & 1):                 # LDM: loaded registers unknown
                    for r in range(16):
                        if (rl >> r) & 1:
                            regs[r] = None

            if is_b_bl(wd):
                tgt = branch_target(pc, wd)
                cond = (wd >> 28) & 0xF
                if (wd >> 24) & 1:                   # BL: call; r4-r11 preserved
                    for r in (0, 1, 2, 3, 12, 14):
                        regs[r] = None
                    succ = [pc + 4]
                elif cond == 0xE:
                    succ = [tgt]
                elif cond == 0xF:
                    succ = [pc + 4]
                else:
                    succ = [pc + 4, tgt]
            elif (wd & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30):   # BX / BLX(reg)
                succ = []
            elif ((wd >> 16) & 0xFF) == 0x8B and ((wd >> 15) & 1):  # pop {...,pc}
                succ = []
            elif wd == 0xE1A0F00E:                   # mov pc,lr
                succ = []
            for s2 in succ:
                work.append((s2, regs))
    return sorted(set(sites))


sites = find_writers_cfg(0x40E37C5C)
print(f"     writer sites (CFG walk): {sites}")
check("exactly one static writer of 0x40E37C5C exists: 0x40003064 (contradicts T018-10)",
      sites == [("0x40002ff0", "0x40003064", "word")], f"{sites}")

# value chain of that writer, instruction by instruction
chain = {
    0x40002FEC: 0xE92D4073,   # push {r0,r1,r4,r5,r6,lr}
    0x40002FF0: 0xE59F4108,   # ldr r4,[pc,#0x108] -> 0x40003100
    0x40002FF4: 0xE5943408,   # ldr r3,[r4,#0x408]   (state guard)
    0x40002FF8: 0xE3530001,   # cmp r3,#1
    0x40002FFC: 0x0A00003D,   # beq return (already booted)
    0x40003000: 0xE59F30FC,   # ldr r3,[pc,#0xfc] -> 0x40003104 = 0x40000060
    0x40003004: 0xE5933000,   # ldr r3,[r3]          (AMP hook present?)
    0x40003008: 0xE3530000,   # cmp r3,#0
    0x4000300C: 0x1A000003,   # bne continue
    0x40003028: 0xE59F50DC,   # ldr r5,[pc,#0xdc] -> 0x4000310C = 0x40D5DC40
    0x40003050: 0xE5953004,   # ldr r3,[r5,#4]      -> 0x100
    0x40003058: 0xE1A03A03,   # lsl r3,r3,#0x14     -> 0x10000000
    0x4000305C: 0xE2833101,   # add r3,r3,#0x40000000
    0x40003064: 0xE5843000,   # str r3,[r4]         -> [0x40E37C5C] = 0x50000000
    0x40003068: 0xEBFFFE56,   # bl 0x400029C8       (cache op on the shared word)
}
check("writer chain bytes match (ldr r4,=0x40E37C5C / ldr r5,=0x40D5DC40 / lsl 20 / add / str)",
      all(w(a) == v for a, v in chain.items()))
check("pool word 0x40003100 == 0x40E37C5C and 0x40003104 == 0x40000060 and "
      "0x4000310C == 0x40D5DC40",
      w(0x40003100) == 0x40E37C5C and w(0x40003104) == 0x40000060
      and w(0x4000310C) == 0x40D5DC40)
check("descriptor multiplier [0x40D5DC44] == 0x100",
      w(0x40D5DC44) == 0x100)
base_val = ((w(0x40D5DC44) << 20) + 0x40000000) & 0xFFFFFFFF
entry_val = (base_val + 0x8000) & 0xFFFFFFFF
check("derived Linux load base == 0x50000000 and entry == 0x50008000",
      base_val == 0x50000000 and entry_val == 0x50008000,
      f"base {base_val:#x}, entry {entry_val:#x}")
check("0x40003068 bl 0x400029C8 and 0x400029C8 selects cache op r2=2",
      branch_target(0x40003068, w(0x40003068)) == 0x400029C8
      and w(0x400029C8) == 0xE3A02002 and branch_target(0x400029CC, w(0x400029CC)) == 0x400028C4,
      "write is followed by a cache clean/flush over the shared word")
note("consequence", "T018-10's 'no static writer' is falsified; amp_boot_main's blx target is "
     "0x50008000 when [0x40D5DC44] keeps its file value 0x100")
note("caveat", "[0x40D5DC44] has a setter at 0x40002B54 (str r0,[r3,#4]) with no static caller "
     "found by REA xrefs; the multiplier is therefore file-default, not proven immutable")
check("FUN_40002B38/68 return [0x40D5DC40]=0xFC / [0x40D5DC44]=0x100 (mailbox operands resolved)",
      w(0x40002B50) == 0x40D5DC40 and w(0x40002B80) == 0x40D5DC40
      and w(0x40002B38) == 0xE59F3010 and w(0x40002B48) == 0xE5930000
      and w(0x40002B68) == 0xE59F3010 and w(0x40002B78) == 0xE5930004)

# --- CPU0-side boot manager: publish -> mailbox handshake -> signal
print("\n   CPU0 boot manager (linuxboot/boot_arm.c) handshake:")
check("boot-manager strings 'ampPMCore' / 'linuxboot/boot_arm.c' / 'not support ampLinux mode'",
      cstr(0x40ADA629) == b"ampPMCore" and cstr(0x40ADA633) == b"linuxboot/boot_arm.c"
      and cstr(0x40ADA60E) == b"not support ampLinux mode\n")
check("0x400033AC..0x400033C8: store 0x200 to the mailbox, dsb/sev/dsb",
      w(0x400033AC) == 0xE3A02C02 and w(0x400033B0) == 0xE1A03A03
      and w(0x400033B4) == 0xE2833101 and w(0x400033B8) == 0xE2833901
      and w(0x400033BC) == 0xE5832000 and w(0x400033C0) == 0xF57FF04F
      and w(0x400033C4) == 0xE320F004 and w(0x400033C8) == 0xF57FF04F)
check("0x400033EC..0x400033F4 polls the mailbox until it reads 0x300 (CPU1 ack)",
      w(0x400033EC) == 0xE5923000 and w(0x400033F0) == 0xE3530C03
      and w(0x400033F4) == 0x1AFFFFFC)
check("boot manager call sites of FUN_40002FEC are in the 0x40008xxx boot-code range",
      [BASE + o for o in range(0, len(d) - 4, 4)
       if is_b_bl(struct.unpack_from("<I", d, o)[0])
       and branch_target(BASE + o, struct.unpack_from("<I", d, o)[0]) == 0x40002FEC]
      == [0x40008088, 0x400083FC, 0x40008420, 0x400084A8])

# --- zImage header corroboration (read-only, original container)
print("\n   zImage header (original container [0x82C3D20,0x84C0D90)):")
with open(ORIG, "rb") as fh:
    fh.seek(0x82C3D20 + 0x24)
    zh = fh.read(0x10)
zvals = struct.unpack("<4I", zh)
print(f"     +0x24..+0x30 = {[hex(v) for v in zvals]}")
check("zImage magic 0x016F2818 and no load/entry field at +0x28 (0) / +0x2C (length)",
      zvals[0] == 0x016F2818 and zvals[1] == 0 and zvals[2] == 0x1FD070)

# ================================================================ W5
print("\n=== W5: address identities ===")
check("0x400037E8 prologue push {r3,r4,r5,r6,r7,r8,sb,sl,fp,lr} (e92d4ff8)",
      w(0x400037E8) == 0xE92D4FF8)
check("0x40003B44 matching epilogue pop {...,lr} (e8bd4ff8)",
      w(0x40003B44) == 0xE8BD4FF8)
check("0x40003B48 b 0x4001F8CC (my branch math)",
      branch_target(0x40003B48, w(0x40003B48)) == 0x4001F8CC)
check("0x40003B40 ldr r0,[pc,#0x38] -> pool 0x40003B80 == 0x40003498",
      w(0x40003B40) == 0xE59F0038 and ldr_literal(0x40003B40, w(0x40003B40)) == 0x40003B80
      and w(0x40003B80) == 0x40003498)
pool_after = [w(0x40003B4C + i) for i in range(0, 0x38, 4)]
pool_tgts = set()
for a in range(0x400037E8, 0x40003B48, 4):
    wd = w(a)
    if is_ldr_literal(wd):
        pool_tgts.add(ldr_literal(a, wd))
in_pool = sorted(t for t in pool_tgts if 0x40003B4C <= t < 0x40003B84)
check("0x400037E8's ldr-literal targets land in the literal pool [0x40003B4C,0x40003B84)",
      len(in_pool) >= 4 and 0x40003B80 in in_pool,
      f"{len(in_pool)} pool targets, e.g. {[hex(t) for t in in_pool[:6]]}")
check("the pool holds MMIO bases, the 0x40E38074 state block and 0x40003498",
      0x10001000 in pool_after and 0x40E38074 in pool_after and 0x40003498 in pool_after
      and 0x40003498 == w(0x40003B80))
no_into_pool = [BASE + off for off in range(0, len(d) - 4, 4)
                if (is_b_bl(struct.unpack_from("<I", d, off)[0])
                    or is_blx_imm(struct.unpack_from("<I", d, off)[0]))
                and 0x40003B4C <= branch_target(BASE + off,
                                                struct.unpack_from("<I", d, off)[0]) < 0x40003B84]
check("no branch targets into the literal pool (it is data, not code)", no_into_pool == [],
      f"{[hex(s) for s in no_into_pool]}")
# MMIO literal loads inside the body => board/hardware init character
mmio = 0
for a in range(0x400037E8, 0x40003B4C, 4):
    wd = w(a)
    if is_ldr_literal(wd):
        v = wz(ldr_literal(a, wd))
        if v is not None and 0x10000000 <= v <= 0x1040FFFF:
            mmio += 1
check("0x400037E8 body loads >= 5 MMIO-base literals in 0x10000000..0x1040FFFF", mmio >= 5,
      f"{mmio} literal loads")
# 0x4001F8CC veneer
check("0x4001F8CC is exactly ldr/str/b (3 instructions) with no prologue",
      w(0x4001F8CC) == 0xE59F3004 and w(0x4001F8D0) == 0xE5830000
      and w(0x4001F8D4) == 0xEA00A92B
      and branch_target(0x4001F8D4, w(0x4001F8D4)) == 0x40049D88)
check("0x4001F8C8 is a preceding b 0x40049924 (separate stub, not a fall-through into veneer)",
      branch_target(0x4001F8C8, w(0x4001F8C8)) == 0x40049924)
check("0x40003498 prologue push {r3,r4,lr} (e92d4038)",
      w(0x40003498) == 0xE92D4038)
check("0x40003498 loads 'sysAppInit: %x' and 'main.c'",
      cstr(w(ldr_literal(0x400034B0, w(0x400034B0)))) == b"sysAppInit: %x"
      and cstr(w(ldr_literal(0x400034E0, w(0x400034E0)))) == b"main.c")

# ================================================================ W6
print("\n=== W6: reset-path bifurcation ===")
check("reset 0x40000EC0 reads MIDR",
      w(0x40000EC0) == 0xEE101FB0)
check("0x40000F3C re-reads MIDR, 0x40000F40 ands #3, 0x40000F44 bne 0x40000F4C, "
      "0x40000F48 b 0x40000F7C",
      w(0x40000F3C) == 0xEE100FB0 and w(0x40000F40) == 0xE2100003
      and branch_target(0x40000F44, w(0x40000F44)) == 0x40000F4C
      and branch_target(0x40000F48, w(0x40000F48)) == 0x40000F7C)
check("MIDR!=0 path loads hook word 0x40000060 then bxne r0; [0x40000060] == 0x4000148C",
      ldr_literal(0x40000F4C, w(0x40000F4C)) == 0x40000F78 and w(0x40000F78) == 0x40000060
      and w(0x40000F58) == 0x112FFF10 and w(0x40000060) == 0x4000148C)
check("MIDR==0 path reaches 0x40000F7C and 0x40001034 b 0x400037E8",
      branch_target(0x40001034, w(0x40001034)) == 0x400037E8
      and ldr_literal(0x40001028, w(0x40001028)) == 0x40001038
      and w(0x40001038) == 0x4000103C and w(0x4000102C) == 0xE12FFF33,
      "0x40001028 ldr r3,[pc,#8] -> 0x4000103C; 0x4000102C blx r3; 0x40001034 b 0x400037E8")
check("0x40001030 sets r0=0xF immediately before the b 0x400037E8",
      w(0x40001030) == 0xE3A0000F)

# edge census: every B/BL/BLX-imm in the image whose target is one of the four addresses
print("\n   static branch census (all aligned words, cond B/BL + BLX-imm):")
targets = {0x4000148C: [], 0x400037E8: [], 0x40003498: [], 0x4001F8CC: [], 0x40049D88: [],
           0x4001F908: []}
for off in range(0, len(d) - 4, 4):
    wd = struct.unpack_from("<I", d, off)[0]
    if is_b_bl(wd) or is_blx_imm(wd):
        t = branch_target(BASE + off, wd)
        if t in targets:
            targets[t].append(BASE + off)
for t, sites in targets.items():
    print(f"     {t:#x}: {len(sites)} site(s) {[hex(s) for s in sites]}")
check("no direct B/BL to 0x40003498 anywhere in the image", len(targets[0x40003498]) == 0)
check("only incoming direct branch to 0x4001F8CC is 0x40003B48",
      targets[0x4001F8CC] == [0x40003B48])
check("no direct branch between 0x4000148C and 0x400037E8",
      0x400037E8 not in targets[0x4000148C] and 0x4000148C not in targets[0x400037E8])
check("0x400037E8 reached only from 0x40001034", targets[0x400037E8] == [0x40001034])
check("0x40049D88 reached only from the 0x4001F8CC veneer",
      targets[0x40049D88] == [0x4001F8D4])
check("0x4000148C has no direct branch into it (only the 0x40000060 hook)",
      len(targets[0x4000148C]) == 0, f"{[hex(s) for s in targets[0x4000148C]]}")

# word (literal) occurrences of the four addresses
print("\n   literal-word occurrences:")
for t in (0x4000148C, 0x400037E8, 0x40003498, 0x4001F8CC):
    occ = [BASE + off for off in range(0, len(d) - 4, 4)
           if struct.unpack_from("<I", d, off)[0] == t]
    print(f"     {t:#x}: {[hex(o) for o in occ]}")
occ_03498 = [BASE + off for off in range(0, len(d) - 4, 4)
             if struct.unpack_from("<I", d, off)[0] == 0x40003498]
check("0x40003498 has exactly one word reference, the pool word 0x40003B80",
      occ_03498 == [0x40003B80], f"{[hex(o) for o in occ_03498]}")

# ================================================================ negative controls
print("\n=== negative controls ===")
# NC1: TCB base shifted by +4 breaks the field story
#   create writes stack_start to r4+0xC and the frame builder writes the stack pointer to r4+0x8.
#   With base' = r4+4 those two become base'+0x8 (start) and base'+0x4 (ptr) -- but the frame
#   builder also reads base'+0x8 as stack *end*; the same address can then not be both start and end.
shift_ok = w(0x4001F990) == 0xE584000C and w(0x40049E18) == 0xE580C008 \
    and w(0x40049DE4) == 0xE590C010 and w(0x40049DFC) == 0xE590100C
check("NC1: TCB base hard-codes +0xC/+0x10/+0x8 (start/end/ptr); a +4 shift makes the "
      "frame builder read stack 'end' from the field create wrote as 'start'", shift_ok)
# NC2: misaligned decode of the magic-load is not a literal load
bad = 0
for delta in (-2, 2, 4):
    wd = w(0x4001F9DC + delta)
    if is_ldr_literal(wd) and ldr_literal(0x4001F9DC + delta, wd) == 0x4001FAC0:
        bad += 1
check("NC2: the magic load only resolves at 0x4001F9DC (neighbours do not)", bad == 0,
      f"{bad} neighbour(s) also resolve")
# NC2b: the magic word is not part of a run of the same value (not a fill pattern)
run = sum(1 for i in range(-4, 5) if w(0x4001FAC0 + 4 * i) == 0x54485244)
check("NC2b: 0x54485244 occurs once in its neighbourhood (not a fill/table constant)", run == 1,
      f"{run} occurrences in +/-16 bytes")
# NC3: ATAG constants are not a coincidental table
core = [BASE + off for off in range(0, len(d) - 4, 4)
        if struct.unpack_from("<I", d, off)[0] == 0x54410001]
cmd = [BASE + off for off in range(0, len(d) - 4, 4)
       if struct.unpack_from("<I", d, off)[0] == 0x54410009]
print(f"     0x54410001 occurrences: {[hex(a) for a in core]}")
print(f"     0x54410009 occurrences: {[hex(a) for a in cmd]}")
check("NC3: ATAG tag words occur only as this function's literal-pool constants",
      core == [0x40001798] and cmd == [0x4000179C],
      "neighbours of the pool are string pointers, not a tag table")
# NC4: the cell read as a base is an instruction word, not a plausible pointer
v = w(0x40E37C5C)
check("NC4: [0x40E37C5C] is an A32 instruction encoding (ldr r3,[pc,#12]), not an address",
      v == 0xE59F300C and (v & 0xF0000000) == 0xE0000000)
# NC5: shifted load base for the image (+/-0x1000) breaks the reset-vector branch target
for delta in (-0x1000, 0x1000):
    t = branch_target(0x40000EC0 + delta, w(0x40000EC0))
    print(f"     base shift {delta:+#x}: reset-vector branch would target {t:#x}")

# ================================================================ summary
print("\n=== summary ===")
print(f"checks: {checks}, failed: {len(fails)}, inconclusive: {len(inconclusive)}")
for f in fails:
    print(f"  FAIL: {f}")
for i in inconclusive:
    print(f"  INC : {i}")
sys.exit(1 if fails else 0)
