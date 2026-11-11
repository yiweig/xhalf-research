#!/usr/bin/env python3
"""T-016 independent re-verification of T-015's provenance, reset-window, pointer-chain and
base-sensitivity claims (candidate B of the 2.00 image).

Independence statement
----------------------
This script was written for T-016 and shares no code with
`scripts/disassembly/decode_reset_window.py` or `tests/t014-verify.py`:

* provenance is re-derived by slicing the ORIGINAL container in Python and comparing bytes
  (`==` on the slice), then cross-checked in `tests/t016-provenance.sh` with `cmp` against a
  `tail|head` stream — a different mechanism from T-015's extraction script;
* branch targets are recomputed by a hand-written A32 branch decoder with an explicit
  sign-extension step (T-015 relied on Capstone's operands);
* LDR-literal pool addresses are recomputed from the PC+8 rule and the pool word is read
  directly out of the original container bytes, not from a decoder's annotation;
* the base-sensitivity question is answered by *enumerating* every 4-byte-aligned candidate
  base that makes the pointer chain coherent, instead of sampling three bases;
* the Capstone listing is used only as one decoder among several (Ghidra 12.1.4 per-word
  decode in tests/t016-ghidra/, LLVM 21 assembler/disassembler in tests/t016-arch.sh), and
  the four banked-MSR words are reported whatever they decode to.

Read-only. Nothing is executed, written or extracted. Exit 0 iff every check PASSes.
"""

from __future__ import annotations

import hashlib
import struct
import sys

import capstone

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
ORIG = f"{ROOT}/firmware/original/2.00/FPUPDATE.DAT"
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
ORIG_SIZE = 165_795_434
A_FILE = f"{ROOT}/firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
A_RANGE = (0x000200, 0x0A2C00, 666_112,
           "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
B_FILE = f"{ROOT}/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
B_RANGE = (0x8FE3D20, 0x9E1C120, 14_910_464,
           "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")

BASE = 0x40000000          # ASSUMPTION under test (H9a)
ENTRY_OFF = 0x0EC0         # reset entry, file offset in B
WIN_WORDS = 64

fails: list[str] = []
checks = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global checks
    checks += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
    if not ok:
        fails.append(name)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def is_arm_branch(w: int) -> bool:
    """cond != 0xF and bits[27:25] == 0b101 covers B and BL."""
    if (w >> 28) == 0xF:
        return False
    return ((w >> 25) & 0b111) == 0b101


def arm_branch_target(w: int, addr: int) -> int:
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (addr + 8 + (imm24 << 2)) & 0xFFFFFFFF


def is_ldr_literal(w: int) -> bool:
    """LDR (immediate), A1 word form, with Rn = PC (bits[19:16] == 0b1111).

    bit27:26 = 0b01 (single data transfer), bit25 = 0 (immediate offset),
    bit22 = 0 (word, not byte), bit20 = 1 (load). P/U come from bits 24/23.
    """
    if (w >> 28) == 0xF:
        return False
    return (((w >> 26) & 0b11) == 0b01
            and ((w >> 25) & 1) == 0
            and ((w >> 22) & 1) == 0
            and ((w >> 20) & 1) == 1
            and ((w >> 16) & 0xF) == 0xF)


def ldr_literal_target(w: int, addr: int) -> int:
    imm12 = w & 0xFFF
    return (addr + 8 + imm12) if (w >> 23) & 1 else (addr + 8 - imm12)


def u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def main() -> int:
    print("== tools")
    print(f"python {sys.version.split()[0]}  capstone {capstone.__version__}")

    print("\n== A. provenance")
    orig = open(ORIG, "rb").read()
    check("original size", len(orig) == ORIG_SIZE, f"{len(orig)} vs {ORIG_SIZE}")
    check("original sha256", sha(orig) == ORIG_SHA, sha(orig))

    for tag, path, (start, end, length, want) in (("A", A_FILE, A_RANGE),
                                                  ("B", B_FILE, B_RANGE)):
        blobbytes = open(path, "rb").read()
        check(f"{tag} size", len(blobbytes) == length, f"{len(blobbytes)} vs {length}")
        check(f"{tag} sha256", sha(blobbytes) == want, sha(blobbytes))
        check(f"{tag} range length arithmetic", end - start == length,
              f"0x{end - start:x}")
        check(f"{tag} byte-identical to original[{start:#x},{end:#x})",
              orig[start:end] == blobbytes)
        # spot-check the two edges independently of the slice comparison
        check(f"{tag} first byte", blobbytes[0] == orig[start],
              f"{blobbytes[0]:#04x} vs {orig[start]:#04x}")
        check(f"{tag} last byte", blobbytes[-1] == orig[end - 1],
              f"{blobbytes[-1]:#04x} vs {orig[end - 1]:#04x}")

    # negative controls: shifted starts / wrong lengths must NOT match
    a = A_RANGE
    check("control: A shifted +4 differs",
          sha(orig[a[0] + 4: a[0] + 4 + a[2]]) != a[3])
    check("control: A shifted +1 differs",
          sha(orig[a[0] + 1: a[0] + 1 + a[2]]) != a[3])
    check("control: A length-1 differs",
          sha(orig[a[0]: a[0] + a[2] - 1]) != a[3])
    b = B_RANGE
    check("control: B shifted +4 differs",
          sha(orig[b[0] + 4: b[0] + 4 + b[2]]) != b[3])
    check("control: B shifted -4 differs",
          sha(orig[b[0] - 4: b[0] - 4 + b[2]]) != b[3])

    print("\n== B. reset window 0x40000EC0 (file 0x%04x) in B" % ENTRY_OFF)
    bb = open(B_FILE, "rb").read()
    win = bb[ENTRY_OFF: ENTRY_OFF + 4 * WIN_WORDS]
    check("window is 256 bytes", len(win) == 256)

    md = capstone.Cs(capstone.CS_ARCH_ARM,
                     capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    dec = {ins.address: ins for ins in md.disasm(win, BASE + ENTRY_OFF)}
    check("capstone decoded every 4-byte word of the window",
          len(dec) == WIN_WORDS, f"{len(dec)}/{WIN_WORDS}")

    # hand-decoded transfers, compared with Capstone text
    want_bl = {0x40000EF0: 0x40001180, 0x40000EF4: 0x4000147C, 0x40000F28: 0x400017C0}
    for site, target in want_bl.items():
        w = u32(win, site - (BASE + ENTRY_OFF))
        mine = arm_branch_target(w, site)
        ins = dec.get(site)
        cap = None
        if ins is not None:
            for op in ins.operands:
                if op.type == capstone.arm.ARM_OP_IMM:
                    cap = op.imm
        check(f"BL target at {site:#x} is {target:#x} (own decoder)",
              is_arm_branch(w) and mine == target,
              f"word {w:08x} -> {mine:#x}")
        check(f"capstone agrees at {site:#x}", cap == target, f"{cap}")
        check(f"BL target {target:#x} is in-image",
              BASE <= target < BASE + len(bb),
              f"file {target - BASE:#x}")
        off = target - BASE
        check(f"BL target file offset {off:#x} matches the original container",
              bb[off: off + 16] == orig[B_RANGE[0] + off: B_RANGE[0] + off + 16],
              f"orig {B_RANGE[0] + off:#x}")

    # the two conditional/unconditional in-window branches and the spin loop
    for site, target in ((0x40000F24, 0x40000F1C), (0x40000F44, 0x40000F4C),
                         (0x40000F48, 0x40000F7C), (0x40000F6C, 0x40000F60),
                         (0x40000F94, 0x40000FB0), (0x40000FA0, 0x40000FB0),
                         (0x40000FAC, 0x40000FA4)):
        w = u32(win, site - (BASE + ENTRY_OFF))
        check(f"branch at {site:#x} -> {target:#x}", arm_branch_target(w, site) == target,
              f"word {w:08x}")

    # literal pool: recompute the pool address from PC+8 and read the value from bytes
    lit_sites = []
    for i in range(WIN_WORDS):
        site = BASE + ENTRY_OFF + 4 * i
        w = u32(win, 4 * i)
        if is_ldr_literal(w):
            lit_sites.append((site, w))
    print("   LDR-literal sites in window:",
          ", ".join(f"{s:#x}->pool {ldr_literal_target(w, s):#x}" for s, w in lit_sites))
    check("exactly one LDR-literal in the window", len(lit_sites) == 1,
          f"{len(lit_sites)}")
    site, w = lit_sites[0]
    pool = ldr_literal_target(w, site)
    check("LDR-literal is at 0x40000F4C and its pool word is at 0x40000F78",
          site == 0x40000F4C and pool == 0x40000F78, f"{site:#x} -> {pool:#x}")
    pool_val = u32(bb, pool - BASE)
    check("pool word [0x40000F78] == 0x40000060", pool_val == 0x40000060,
          f"{pool_val:#010x}")
    slot_off = pool_val - BASE
    slot_val = u32(bb, slot_off)
    check("dereferenced slot [0x40000060] (file 0x60) == 0x4000148C",
          slot_val == 0x4000148C, f"{slot_val:#010x}")
    check("branch target 0x4000148C is in-image", slot_val < BASE + len(bb),
          f"file {slot_val - BASE:#x}")
    check("0x4000148C begins a push/STMDB prologue",
          u32(bb, slot_val - BASE) == 0xE92D45F0,
          f"{u32(bb, slot_val - BASE):08x}")

    # the two instructions that consume the chain
    ins4c = dec.get(0x40000F4C)
    ins50 = dec.get(0x40000F50)
    ins58 = dec.get(0x40000F58)
    check("0x40000F4C is ldr r0,[pc,#0x24]", ins4c is not None and "ldr" in ins4c.mnemonic,
          ins4c.mnemonic if ins4c else "?")
    check("0x40000F50 is ldr r0,[r0]",
          ins50 is not None and ins50.mnemonic.startswith("ldr")
          and "r0, [r0" in ins50.op_str, ins50.op_str if ins50 else "?")
    check("0x40000F58 is bxne r0",
          ins58 is not None and ins58.mnemonic.startswith("bx") and "ne" in ins58.mnemonic
          and ins58.op_str == "r0",
          f"{ins58.mnemonic} {ins58.op_str}" if ins58 else "?")

    # VBAR constant: movw/movt build 0x40000000, written to c12,c0,0 then ISB
    w2c, w30, w34, w38 = (u32(win, 0xF2C - ENTRY_OFF),
                          u32(win, 0xF30 - ENTRY_OFF),
                          u32(win, 0xF34 - ENTRY_OFF),
                          u32(win, 0xF38 - ENTRY_OFF))
    check("0x40000F2C movw r3,#0 ; 0x40000F30 movt r3,#0x4000",
          w2c == 0xE3003000 and w30 == 0xE3443000, f"{w2c:08x} {w30:08x}")
    check("0x40000F34 is MCR p15,0,r3,c12,c0,0 (VBAR)", w34 == 0xEE0C3F10,
          f"{w34:08x}")
    check("0x40000F38 is ISB", w38 == 0xF57FF06F, f"{w38:08x}")
    check("image word 0 is 'b 0x40000EC0' (vector table at image base)",
          u32(bb, 0) == 0xEA0003AE and arm_branch_target(u32(bb, 0), BASE) == 0x40000EC0,
          f"{u32(bb, 0):08x}")

    print("\n== C. base sensitivity of the pointer chain")
    print("   constraint: u32(0x40000060 - base) = v and base <= v < base + len")
    cands = []
    for off in range(0, len(bb) - 3, 4):
        v = u32(bb, off)
        base = 0x40000060 - off
        if base & 3:
            continue
        if base <= v < base + len(bb):
            cands.append((base, off, v))
    print(f"   bases (4-aligned, any offset in the image) making the chain coherent: {len(cands)}")
    for base, off, v in cands[:12]:
        print(f"     base {base:#010x}  slot file {off:#x} = {v:#010x}  target file {v - base:#x}")
    if len(cands) > 12:
        print(f"     ... {len(cands) - 12} more")
    bases = {c[0] for c in cands}
    print(f"   coherent-base span: {min(bases):#010x} .. {max(bases):#010x}"
          f"  ({max(bases) - min(bases) + 4} bytes wide)")
    near = sorted(b for b in bases if abs(b - 0x40000000) <= 0x1000)
    print(f"   coherent bases within +/-0x1000 of 0x40000000: {len(near)}")
    check("0x40000000 is one coherent base", 0x40000000 in bases)
    check("0x3F000000 (nearest T-012 competitor) is NOT coherent", 0x3F000000 not in bases)
    check("0x3FF00000 (+/-1 MiB control) is NOT coherent", 0x3FF00000 not in bases)
    check("0x40100000 is NOT coherent", 0x40100000 not in bases)
    check("0x40000004 is NOT coherent", 0x40000004 not in bases)
    # 0x3F000000 arithmetic shown explicitly
    o = 0x40000060 - 0x3F000000
    check("0x3F000000 puts the slot outside the image", o >= len(bb),
          f"slot would be file {o:#x} > image length {len(bb):#x}")
    o2 = 0x40000060 - 0x3FF00000
    check("0x3FF00000 puts the slot inside the image but at a non-pointer word",
          o2 < len(bb) and u32(bb, o2) != 0x4000148C,
          f"file {o2:#x} = {u32(bb, o2):#010x}")

    print("\n== D. banked-MSR words (reported, whatever they decode to)")
    for i in range(4):
        off = 0xEE0 - ENTRY_OFF + 4 * i
        w = u32(win, off)
        ins = dec.get(BASE + 0xEE0 + 4 * i)
        print(f"   0x{BASE + 0xEE0 + 4 * i:08x} file 0x{0xEE0 + 4 * i:03x} word {w:08x}"
              f"  capstone: {ins.mnemonic} {ins.op_str}" if ins else f"   {w:08x} ?")
    print("   NOTE: Capstone 5.0.7 does not gate on ARMv7-A vs v7VE/v8; its acceptance is not")
    print("         evidence about the core version. The gating evidence is tests/t016-arch.sh")

    print(f"\n== summary: {checks - len(fails)}/{checks} checks PASS")
    if fails:
        print("FAILED:", ", ".join(fails))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
