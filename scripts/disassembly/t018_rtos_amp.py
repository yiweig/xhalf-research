#!/usr/bin/env python3
"""T-018 reproduction: ThreadX scheduler, initial app job, AMP Linux boot.

Read-only. Verifies the main-app SHA-256, then prints the exact instruction
and data evidence for the T-018 claims. Exits 2 on any mismatch.

Usage: python3 scripts/disassembly/t018_rtos_amp.py
"""
from __future__ import annotations
import hashlib
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs

MAIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
MAIN_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ORIG = "firmware/original/2.00/FPUPDATE.DAT"
ZIMAGE = 0x82C3D20
BASE = 0x40000000

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

blob = open(MAIN, "rb").read()
if len(blob) != 14_910_464 or hashlib.sha256(blob).hexdigest() != MAIN_SHA:
    print("STOP: input size/SHA-256 mismatch")
    raise SystemExit(2)


def u32(va: int) -> int:
    return struct.unpack_from("<I", blob, va - BASE)[0]


def cstr(va: int, maxlen: int = 160) -> str | None:
    off = va - BASE
    if not (0 <= off < len(blob)):
        return None
    end = blob.find(b"\0", off, min(off + maxlen, len(blob)))
    raw = blob[off:end if end >= 0 else off + maxlen]
    return raw.decode("ascii", "replace") if all(32 <= c < 127 or c in (9, 10, 13) for c in raw) else None


def insn(va: int):
    return next(md.disasm(blob[va - BASE:va - BASE + 4], va), None)


def show(va: int, note: str = ""):
    i = insn(va)
    if i is None:
        print(f"  {va:#010x} f={va-BASE:#08x} {u32(va):08x}  <UNDECODED> {note}")
        return
    print(f"  {va:#010x} f={va-BASE:#08x} {u32(va):08x}  {i.mnemonic:<8} {i.op_str:<30} {note}")


def section(title: str):
    print(f"\n===== {title} =====")


def assert_eq(actual, expected, label):
    if actual != expected:
        print(f"FAIL {label}: {actual!r} != {expected!r}")
        raise SystemExit(2)
    print(f"PASS {label}")


# ---------------------------------------------------------------- A. boundaries
section("A. target boundaries (VA / file offset)")
show(0x4000148C, "prologue; Ghidra body [0x4000148C,0x40001733)+[0x4000175C,0x4000176F)")
show(0x40001768, "return path")
show(0x40003498, "prologue; Ghidra body [0x40003498,0x4000374B)")
show(0x40003744, "epilogue part 1")
show(0x40003748, "tail to 0x4000F51C")
show(0x400037E8, "prologue; branch target of 0x40001034")
show(0x40003B44, "matching epilogue pop of the same 10 registers")
show(0x40003B48, "tail to 0x4001F8CC")
show(0x4001F8C8, "preceding veneer tail (different stub)")
show(0x4001F8CC, "3-insn handoff veneer: store r0, jump to scheduler start")
show(0x4001F8D0)
show(0x4001F8D4)

assert_eq(u32(0x4000148C), 0xE92D45F0, "0x4000148C prologue word")
assert_eq(u32(0x400037E8), 0xE92D4FF8, "0x400037E8 prologue word")
assert_eq(u32(0x40003B44), 0xE8BD4FF8, "0x40003B44 epilogue word")
assert_eq(u32(0x4001F8CC), 0xE59F3004, "0x4001F8CC first veneer word")
assert_eq(u32(0x4001F8D4), 0xEA00A92B, "0x4001F8CC tail-branch word")

# ---------------------------------------------------------------- B. AMP entry
section("B. 0x4000148C = CPU1 amp_boot_main")
for va in (0x40001494, 0x4000149C, 0x400014A0, 0x400014AC,
           0x400014B4, 0x400014C0, 0x400014C8, 0x400014CC, 0x400014D0,
           0x400014D4, 0x400014D8, 0x400014E0, 0x400014F4, 0x40001508,
           0x40001510, 0x40001528, 0x4000153C, 0x40001550,
           0x40001568, 0x40001570, 0x40001578, 0x40001588,
           0x400015AC, 0x400015C0, 0x400015E4, 0x400015F4,
           0x40001600, 0x40001608, 0x40001638, 0x40001640,
           0x400016E4, 0x40001704, 0x4000170C, 0x40001710, 0x40001714,
           0x40001718, 0x4000171C, 0x40001724, 0x40001758):
    show(va)

section("B2. literal pool used by 0x4000148C")
for pool, note in [
    (0x40001770, "0x40ADA52B 'Enter error func'"),
    (0x40001774, "0x40ADA53D '[CPU1]amp_boot_main'"),
    (0x40001778, "0x40D5DC40 shared AMP descriptor"),
    (0x40001788, "0x40E37C5C shared kernel base word"),
    (0x4000178C, "0x40ADA5D3 'no_console_suspend=1'"),
    (0x40001790, "0x40ADA5BE 'console=ttyS0,115200'"),
    (0x40001794, "0x40ADA593 '... mem=%dM icatmem=%dM sharemem=%dM'"),
    (0x40001798, "0x54410001 ATAG_CORE"),
    (0x4000179C, "0x54410009 ATAG_CMDLINE"),
]:
    print(f"  {pool:#010x} = {u32(pool):#010x}  {note}")

assert_eq(u32(0x40001798), 0x54410001, "ATAG_CORE magic literal")
assert_eq(u32(0x4000179C), 0x54410009, "ATAG_CMDLINE magic literal")
assert_eq(u32(0x40001788), 0x40E37C5C, "shared kernel base word")
assert_eq(cstr(u32(0x40001790)).rstrip("\r\n"), "console=ttyS0,115200", "Linux console string")
assert_eq(cstr(u32(0x40001774)).rstrip("\r\n"), "[CPU1]amp_boot_main", "CPU1 boot banner")

# ---------------------------------------------------------------- C. app init
section("C. 0x40003498 = sysAppInit / initial application job")
for va in (0x40003498, 0x4000349C, 0x400034A0, 0x400034A4,
           0x400034B0, 0x400034B4, 0x400034BC,
           0x400034D4, 0x400034E0, 0x40003514, 0x40003518,
           0x40003554, 0x40003558, 0x40003560,
           0x400035C0, 0x400035C8, 0x400035D0,
           0x400036B8, 0x400036D8, 0x400036F0,
           0x40003744, 0x40003748):
    show(va)

print("  literal pool:")
for pool, note in [
    (0x4000374C, "0x40E38074 app init state block"),
    (0x40003750, "0x40ADA718 'sysAppInit: %x'"),
    (0x40003758, "0x40ADA727 'main.c'"),
    (0x40003760, "0x40ADA752 'devInit'"),
    (0x4000376C, "0x40ADA75A 'devInit1'"),
    (0x40003770, "0x40ADA763 'devInit1 OK'"),
    (0x40003778, "0x40ADA76F 'devInit2'"),
    (0x40003780, "0x40ADA784 'modeswInit'"),
    (0x40003784, "0x40ADA78F 'sysgRes'"),
    (0x40003788, "0x40ADA797 'cdspBootInit'"),
    (0x4000378C, "0x40ADA7A4 'resDone'"),
    (0x40003790, "0x40ADA7AC 'appInit'"),
    (0x40003794, "0x40ADA7B4 'appInit OK'"),
    (0x40003798, "0x40ADA7BF 'appInit 2 OK'"),
]:
    print(f"  {pool:#010x} = {u32(pool):#010x}  {note}")

assert_eq(cstr(u32(0x40003750)), "sysAppInit: %x", "sysAppInit banner")
assert_eq(cstr(u32(0x40003788)), "cdspBootInit", "CDSP boot init string")
assert_eq(u32(0x40003B80), 0x40003498, "0x40003B80 literal = app init entry")

# ---------------------------------------------------------------- D. ThreadX
section("D. ThreadX TCB identity and scheduler start")
for va in (0x4001F908, 0x4001F914, 0x4001F958, 0x4001F960,
           0x4001F970, 0x4001F974, 0x4001F978, 0x4001F980, 0x4001F984,
           0x4001F98C, 0x4001F990, 0x4001F998, 0x4001F99C,
           0x4001F9A0, 0x4001F9A4, 0x4001F9AC, 0x4001F9B4,
           0x4001F9BC, 0x4001F9C0, 0x4001F9C8, 0x4001F9CC,
           0x4001F9D4, 0x4001F9DC, 0x4001F9E0, 0x4001F9E4,
           0x4001FA00, 0x4001FA04, 0x4001FA08, 0x4001FA0C,
           0x4001FA10, 0x4001FA18, 0x4001FA70, 0x4001FA74, 0x4001FA78):
    show(va)

print("  TCB magic literal at 0x4001FAC0 pool:")
show(0x4001F9DC, "r3 = 0x54485244")
print(f"  0x4001FAC0 (pool) = {u32(0x4001FAC0):#010x}")
assert_eq(u32(0x4001FAC0), 0x54485244, "TX_THREAD_ID magic literal in TCB-create routine")

section("D2. stack-frame builder and scheduler start")
for va in (0x40049DE4, 0x40049DE8, 0x40049DF8, 0x40049DFC,
           0x40049E00, 0x40049E10, 0x40049E14, 0x40049E18,
           0x40049D88, 0x40049D8C, 0x40049DB0, 0x40049DB4,
           0x40049DB8, 0x40049DBC, 0x40049DD4):
    show(va)

section("D3. OS init, System Timer Thread, BK worker, initial app job")
for va in (0x40021784, 0x40021788, 0x4002178C,
           0x40003B84, 0x40003B90, 0x40003BA0, 0x40003BB4, 0x40003BC4, 0x40003BCC,
           0x40003BEC, 0x40003C40, 0x40003C48, 0x40003C60, 0x40003C64,
           0x40003C68, 0x40003C6C, 0x40003C74,
           0x4001F8DC, 0x4001F8E0, 0x4001F8E4, 0x4001F8F0, 0x4001F8F4,
           0x4001C45C, 0x4001C468, 0x4001C46C, 0x4001C474, 0x4001C480,
           0x4001C494, 0x4001C498, 0x4001C4A0, 0x4001C4A4, 0x4001C4B4,
           0x4001C4B8, 0x4001C4C0,
           0x4001C504, 0x4001C50C, 0x4001C514, 0x4001C524, 0x4001C530, 0x4001C534,
           0x4001C544, 0x4001C548,
           0x4001C40C, 0x4001C410, 0x4001C418, 0x4001C420, 0x4001C42C,
           0x4001C430, 0x4001C434):
    show(va)

print("  names (resolved through each ldr's effective pool address):")
print(f"  0x4001C4D8 pool = {u32(0x4001C4D8):#010x} '{cstr(u32(0x4001C4D8))}'")
print(f"  0x4001C4DC pool = {u32(0x4001C4DC):#010x} '{cstr(u32(0x4001C4DC))}'")
print(f"  0x4001C4E0 pool = {u32(0x4001C4E0):#010x}")
print(f"  0x40003C90 pool = {u32(0x40003C90):#010x} '{cstr(u32(0x40003C90))}'")
assert_eq(cstr(u32(0x40003C90)), "System Timer Thread", "System Timer Thread name")
assert_eq(cstr(u32(0x4001C4DC)), "BK", "BK thread name")
assert_eq(u32(0x4001C4E0), 0x4001C40C, "BK thread entry")
assert_eq(u32(0x40003B80), 0x40003498, "app init job entry")

# ---------------------------------------------------------------- E. AMP release
section("E. ipc_power: writes CPU1 entry 0x4000148C to control block 0x3F004000")
for va in (0x40301184, 0x40301188, 0x4030118C, 0x4030119C,
           0x403011A0, 0x403011A4, 0x403011A8, 0x40301250,
           0x40301254, 0x40301258, 0x40301260, 0x4030126C,
           0x40301274, 0x40301278, 0x4030127C, 0x40301280):
    show(va)

# Resolve the two pool words explicitly.
_ins = insn(0x40301188)
_imm = int(_ins.op_str.split("#")[-1].rstrip("]"), 0)
_pool = 0x40301188 + 8 + _imm
print(f"  0x40301188 effective pool address = {_pool:#x} -> {u32(_pool):#010x}")
assert_eq(u32(_pool), 0x4000148C, "ipc_power writes CPU1 entry 0x4000148C")
_ins2 = insn(0x4030118C)
_imm2 = int(_ins2.op_str.split("#")[-1].rstrip("]"), 0)
_pool2 = 0x4030118C + 8 + _imm2
print(f"  0x4030118C effective pool address = {_pool2:#x} -> {u32(_pool2):#010x}")
assert_eq(u32(_pool2), 0x3F004000, "ipc_power control block 0x3F004000")

section("E2. CPU0 bootm_linux mailbox and base")
for va in (0x40003220, 0x40003224, 0x400032E0, 0x4000335C, 0x4000336C,
           0x40007760, 0x40007764, 0x40007774):
    show(va)
print(f"  0x40003408 pool = {u32(0x40003408):#010x} (0x40E37C5C shared base)")
print(f"  [0x40E37C5C] file value = {u32(0x40E37C5C):#010x} (not a plausible base; no writer found)")
assert_eq(u32(0x40003408), 0x40E37C5C, "bootm_linux uses 0x40E37C5C")

# ---------------------------------------------------------------- F. zImage
section("F. zImage header (original FPUPDATE.DAT, read-only)")
with open(ORIG, "rb") as f:
    f.seek(ZIMAGE + 0x20)
    head = f.read(0x20)
for off in range(0, 0x20, 4):
    print(f"  z+{0x20+off:#04x} = {struct.unpack_from('<I', head, off)[0]:#010x}")
magic = struct.unpack_from("<I", head, 0x04)[0]
start = struct.unpack_from("<I", head, 0x08)[0]
end = struct.unpack_from("<I", head, 0x0C)[0]
assert_eq(magic, 0x016F2818, "zImage magic")
assert_eq(start, 0, "zImage start field")
assert_eq(end, 0x001FD070, "zImage end field")
print(f"  end-start = {end-start:#x} = {end-start} (range length; no load/entry address in header)")

# ---------------------------------------------------------------- G. negative edges
section("G. positive/negative static references")
for target in (0x4000148C, 0x40003498, 0x400037E8, 0x4001F8CC, 0x40E37C5C):
    hits = [BASE + o for o in range(0, len(blob) - 3, 4)
            if struct.unpack_from("<I", blob, o)[0] == target]
    print(f"  word refs to {target:#010x}: {len(hits)} {[hex(h) for h in hits[:10]]}")

# Direct-branch scan for the two non-procedure targets.
def branches_to(target, lo=0x40000000, hi=0x40040000):
    out = []
    for va in range(lo, hi, 4):
        i = insn(va)
        if i and i.mnemonic in ("b", "bl") and i.op_str.startswith("#"):
            try:
                t = int(i.op_str[1:], 0)
            except ValueError:
                continue
            if t == target:
                out.append((va, i.mnemonic))
    return out

print(f"  direct branches to 0x400037E8 in first 256 KB: {[(hex(a),k) for a,k in branches_to(0x400037E8)]}")
print(f"  direct branches to 0x4001F8CC in first 256 KB: {[(hex(a),k) for a,k in branches_to(0x4001F8CC)]}")
print(f"  direct branches to 0x40003498 in first 256 KB: {[(hex(a),k) for a,k in branches_to(0x40003498)]}")
print(f"  direct branches to 0x4000148C in first 256 KB: {[(hex(a),k) for a,k in branches_to(0x4000148C)]}")

print("\nRESULT: all T-018 reproducibility assertions passed.")
