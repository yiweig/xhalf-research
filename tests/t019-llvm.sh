#!/bin/sh
# T-019 third-decoder cross-check: decode decisive instruction windows with LLVM 21
# (Xcode llvm-objdump) instead of Capstone, by wrapping the raw window in a minimal
# ELF32 little-endian ARM object with the correct virtual address.
#
# Read-only: the only files written are temporary windows/ELF wrappers in $TMPDIR.
# Exit 0 iff every expected instruction line is produced by LLVM.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$ROOT/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
LLVM=/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-objdump
[ -x "$LLVM" ] || { echo "SKIP: llvm-objdump not found"; exit 3; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$APP" "$TMP" <<'PY'
import struct, sys, os
app, out = sys.argv[1], sys.argv[2]
d = open(app, "rb").read()
BASE = 0x40000000

WINDOWS = {
    "w1_tcb":  (0x4001F9D4, 0x4001F9E8),   # cpsid i; ldr r3,[pc,#0xdc]; str r3,[r4]
    "w4_atag": (0x400015F0, 0x40001604),   # atag core writes
    "w4_mmu":  (0x4000170C, 0x40001720),   # sctlr bic #5 + barriers
    "w5_vene": (0x4001F8CC, 0x4001F8D8),   # 3-instruction veneer
    "w1_frame": (0x40049DE4, 0x40049E1C),  # thread frame builder
    "w6_gate": (0x40000F3C, 0x40000F4C),   # MIDR gate
}

def elf32(code: bytes, vaddr: int) -> bytes:
    """Minimal ELF32 LE ARM with .text + .shstrtab and a section header table."""
    text_off = 0x100
    shstr = b"\0.text\0.shstrtab\0"
    shstr_off = text_off + len(code)
    shstr_off = (shstr_off + 3) & ~3
    shoff = (shstr_off + len(shstr) + 3) & ~3

    ehdr = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
    ehdr += struct.pack("<HHIIIIIHHHHHH",
                        2,            # e_type ET_EXEC
                        40,           # e_machine EM_ARM
                        1,            # e_version
                        vaddr,        # e_entry
                        0,            # e_phoff
                        shoff,        # e_shoff
                        0x05000000,   # e_flags: EABI v5
                        52, 0, 0,
                        40, 3, 2)     # ehsize, phentsize, phnum, shentsize, shnum, shstrndx
    body = bytearray(ehdr)
    body += b"\0" * (text_off - len(body))
    body += code
    body += b"\0" * (shstr_off - len(body))
    body += shstr
    body += b"\0" * (shoff - len(body))

    def sh(name, typ, flags, addr, off, size, link=0, info=0, align=4, entsize=0):
        return struct.pack("<IIIIIIIIII", name, typ, flags, addr, off, size,
                           link, info, align, entsize)

    body += sh(0, 0, 0, 0, 0, 0)
    body += sh(1, 1, 0x6, vaddr, text_off, len(code))              # .text  ALLOC|EXEC
    body += sh(7, 3, 0, 0, shstr_off, len(shstr))                  # .shstrtab
    return bytes(body)

for name, (a, b) in WINDOWS.items():
    code = d[a - BASE:b - BASE]
    open(os.path.join(out, name + ".elf"), "wb").write(elf32(code, a))
print("wrapped", len(WINDOWS), "windows")
PY

fail=0
expect() {  # expect <elf> <addr> <regex>
    if "$LLVM" -d --triple=armv7-none-eabi "$TMP/$1.elf" \
        | grep -E "^[[:space:]]*$2:" | grep -Eq "$3"; then
        echo "PASS  $1 @ $2 matches /$3/"
    else
        echo "FAIL  $1 @ $2 does not match /$3/"
        "$LLVM" -d --triple=armv7-none-eabi "$TMP/$1.elf" | sed -n '1,20p'
        fail=1
    fi
}

expect w1_tcb   4001f9d4 'cpsid[[:space:]]+i'
expect w1_tcb   4001f9dc 'ldr[[:space:]]+r3,.*0xdc'
expect w1_tcb   4001f9e0 'str[[:space:]]+r3,.*r4'
expect w4_atag  400015f4 'ldr[[:space:]]+(ip|r12).*0x19c'
expect w4_atag  400015fc 'mov[[:space:]]+r3,.*5'
expect w4_atag  40001600 'stm[[:space:]]+r4,.*r3.*(ip|r12)'
expect w4_mmu   4000170c 'mrc[[:space:]]+p15.*c1, c0, #0'
expect w4_mmu   40001710 'bic[[:space:]]+r0, r0, #5'
expect w4_mmu   40001714 'mcr[[:space:]]+p15.*c1, c0, #0'
expect w4_mmu   40001718 'dsb'
expect w5_vene  4001f8cc 'ldr[[:space:]]+r3,.*0x4'
expect w5_vene  4001f8d0 'str[[:space:]]+r0,.*r3'
expect w5_vene  4001f8d4 'b[[:space:]]+0x40049d88'
expect w1_frame 40049de4 'ldr[[:space:]]+(ip|r12),.*r0, #0x10'
expect w1_frame 40049df8 'str[[:space:]]+r1,.*(ip|r12)'
expect w1_frame 40049e10 'mov[[:space:]]+r3, #(0x1f|31)'
expect w1_frame 40049e18 'str[[:space:]]+(ip|r12),.*r0, #0x8'
expect w6_gate  40000f3c 'mrc[[:space:]]+p15.*c0, c0, #0x5'
expect w6_gate  40000f40 'ands[[:space:]]+r0, r0, #3'
expect w6_gate  40000f44 'bne[[:space:]]+0x40000f4c'

echo "llvm cross-check failed=$fail"
exit $fail
