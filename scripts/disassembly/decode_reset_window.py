#!/usr/bin/env python3
"""T-015: decode the vector tables and candidate B reset-routine window.

Deterministic, read-only. Uses Capstone 5.0.7 ARM mode (A32) little-endian as the
v8-superset A32 decoder (Ghidra's bundled ARM:LE:32:v7 language cannot decode the
banked-MSR block at 0x40000EE0; see research/disassembly/rea-first-pass.md).

Outputs, for candidate B (main application):
  * the 64-instruction linear decode starting at the reset entry 0x40000EC0,
  * every direct BL/BLX-immediate callee with runtime address and file offset,
  * every LDR-literal load with its computed pool value and in-image test,
  * the basic-block boundaries in the window.

Also prints the first 8 words of each image head as a decoder smoke test.

No byte of firmware is executed. Input files must match the recorded SHA-256.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BASE = 0x40000000
ENTRY = 0x40000EC0
WINDOW_INSNS = 64

IMAGES = {
    "A": {
        "path": os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"),
        "sha256": "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    },
    "B": {
        "path": os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"),
        "sha256": "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    },
}


def load(image: dict) -> bytes:
    with open(image["path"], "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != image["sha256"]:
        print(f"FAIL {image['path']}: sha256 {got}")
        sys.exit(1)
    return data


def in_image(addr: int, length: int) -> bool:
    return BASE <= addr < BASE + length


def fmt_addr(addr: int) -> str:
    return f"0x{addr:08X}"


def file_off(addr: int) -> int:
    return addr - BASE


def main() -> int:
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    images = {k: load(v) for k, v in IMAGES.items()}

    # ---------------------------------------------------------------- heads --
    print("== decoder setting ==")
    print(f"capstone {__import__('capstone').__version__} CS_ARCH_ARM CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN")
    print("(A32 v8-superset decoder; not a core-version claim)")
    for key in ("A", "B"):
        data = images[key]
        print(f"\n== candidate {key}: first 8 words, file offsets 0..0x1C ==")
        for i in range(8):
            off = i * 4
            (word,) = struct.unpack_from("<I", data, off)
            insns = list(md.disasm(data[off:off + 4], BASE + off))
            text = f"{insns[0].mnemonic} {insns[0].op_str}" if insns else "<undecodable>"
            tgt = ""
            if insns and insns[0].mnemonic in ("b", "bl") and insns[0].operands and insns[0].operands[0].type == ARM_OP_IMM:
                t = insns[0].operands[0].imm & 0xFFFFFFFF
                tgt = f" -> {fmt_addr(t)} file 0x{file_off(t):X} in-image={in_image(t, len(data))}"
            print(f"  +0x{off:02X} {fmt_addr(BASE + off)}  {word:08X}  {text}{tgt}")

    # ------------------------------------------------------- B reset window --
    data = images["B"]
    start = file_off(ENTRY)
    code = data[start:start + WINDOW_INSNS * 4]
    insns = list(md.disasm(code, ENTRY))
    print(f"\n== candidate B reset window ==")
    print(f"entry {fmt_addr(ENTRY)} = file offset 0x{start:X}; decoded {len(insns)} of {WINDOW_INSNS} requested instructions")

    block_start = ENTRY
    blocks: list[tuple[int, int, str]] = []
    calls: list[dict] = []
    branches: list[dict] = []
    literals: list[dict] = []

    BRANCHES = {
        "b", "bl", "bx", "blx",
        "beq", "bne", "bcs", "bcc", "bmi", "bpl", "bvs", "bvc",
        "bhi", "bls", "bge", "blt", "bgt", "ble", "bal",
    }

    # pass 1: literal-pool loads (so pool words can be marked as data below)
    for ins in insns:
        if ins.mnemonic == "ldr" and len(ins.operands) >= 2 and ins.operands[1].type == ARM_OP_MEM:
            mem = ins.operands[1].mem
            if mem.base == ARM_REG_PC:
                pool = ins.address + 8 + mem.disp
                value = struct.unpack_from("<I", data, pool - BASE)[0] if in_image(pool, len(data)) else None
                literals.append({"site": ins.address, "pool": pool, "value": value})
    pool_addrs = {l["pool"] for l in literals}
    lit_by_site = {l["site"]: l for l in literals}

    # pass 2: listing, call/branch inventory, block boundaries
    for ins in insns:
        off = ins.address - BASE
        text = f"{ins.mnemonic:8s} {ins.op_str}"
        extra = ""

        if ins.address in pool_addrs:
            (word,) = struct.unpack_from("<I", data, off)
            if block_start < ins.address:
                blocks.append((block_start, ins.address - 4, "literal-pool boundary"))
            blocks.append((ins.address, ins.address, "DATA word (literal pool)"))
            block_start = ins.address + 4
            print(f"  {fmt_addr(ins.address)}  file 0x{off:05X}  {word:08x}  <DATA word, literal pool; not executed>")
            continue

        if ins.address in lit_by_site:
            l = lit_by_site[ins.address]
            vtxt = f"{l['value']:#010x}" if l["value"] is not None else "OOB"
            extra = f"   ; literal @ {fmt_addr(l['pool'])} (file 0x{l['pool'] - BASE:X}) = {vtxt} in-image={l['value'] is not None and in_image(l['value'], len(data))}"

        ops = ins.operands
        is_terminal = False
        if ins.mnemonic in ("b", "bl", "blx") and ops and ops[0].type == ARM_OP_IMM:
            t = ops[0].imm & 0xFFFFFFFF
            inside = in_image(t, len(data))
            rec = {
                "site": ins.address,
                "site_file": off,
                "target": t,
                "target_file": t - BASE,
                "in_image": inside,
                "kind": "call" if ins.mnemonic in ("bl", "blx") else "branch",
            }
            (calls if rec["kind"] == "call" else branches).append(rec)
            extra = f"   ; -> {fmt_addr(t)} file 0x{t - BASE:X} in-image={inside}"
            is_terminal = True
        elif ins.mnemonic in BRANCHES or ins.mnemonic.startswith("bx") or ins.mnemonic.startswith("blx"):
            is_terminal = True  # bx/blx register (incl. conditional aliases), branch aliases
        elif ins.mnemonic.startswith("pop") and "pc" in ins.op_str:
            is_terminal = True  # return

        print(f"  {fmt_addr(ins.address)}  file 0x{off:05X}  {ins.bytes.hex()}  {text}{extra}")

        if is_terminal:
            blocks.append((block_start, ins.address, ins.mnemonic))
            block_start = ins.address + ins.size

    if block_start < ENTRY + len(insns) * 4:
        blocks.append((block_start, insns[-1].address, "falls through past window"))

    print("\n-- direct call sites in window (BL / BLX-immediate) --")
    if not calls:
        print("  none")
    for c in calls:
        print(f"  {fmt_addr(c['site'])} (file 0x{c['site_file']:X}) -> {fmt_addr(c['target'])} (file 0x{c['target_file']:X}) in-image={c['in_image']}")

    print("\n-- direct branches in window (B) --")
    for b in branches:
        print(f"  {fmt_addr(b['site'])} (file 0x{b['site_file']:X}) -> {fmt_addr(b['target'])} (file 0x{b['target_file']:X}) in-image={b['in_image']}")

    print("\n-- literal-pool loads in window --")
    if not literals:
        print("  none")
    for l in literals:
        v = f"{l['value']:#010x}" if l["value"] is not None else "OOB"
        inside = l["value"] is not None and in_image(l["value"], len(data))
        note = ""
        if l["value"] is not None and inside:
            off_v = l["value"] - BASE
            note = f"  bytes@pool_value={data[off_v:off_v+8].hex()}"
        print(f"  {fmt_addr(l['site'])} -> pool {fmt_addr(l['pool'])} (file 0x{l['pool'] - BASE:X}) value {v} in-image={inside}{note}")

    print("\n-- basic blocks in window --")
    for s, e, how in blocks:
        print(f"  [{fmt_addr(s)}, {fmt_addr(e)}] ends with {how}  (file 0x{file_off(s):X}..0x{file_off(e):X})")

    # ------------------------------------------------- callee first blocks --
    print("\n== direct callee first blocks (linear, caller-relative targets) ==")
    for target, n in ((0x40001180, 16), (0x4000147C, 6), (0x4000143C, 18), (0x400017C0, 18)):
        off = target - BASE
        inside = in_image(target, len(data))
        print(f"\n-- {fmt_addr(target)} file 0x{off:X} in-image={inside} --")
        if not inside:
            print("  outside image")
            continue
        for ins in list(md.disasm(data[off:off + n * 4], target)):
            print(f"  {fmt_addr(ins.address)}  file 0x{ins.address - BASE:05X}  {ins.bytes.hex()}  {ins.mnemonic:8s} {ins.op_str}")

    # ------------------------------------------- H9a pointer-chain check --
    print("\n== H9a dereference chain at 0x40000F4C ==")
    # ldr r0,[pc,#0x24] -> pool 0x40000F78 = 0x40000060 ; ldr r0,[r0] -> 0x4000148C ; bxne r0
    pool = 0x40000F4C + 8 + 0x24
    p1 = struct.unpack_from("<I", data, pool - BASE)[0]
    print(f"  literal pool {fmt_addr(pool)} file 0x{pool - BASE:X} = {p1:#010x}")
    print(f"  first-level value {p1:#010x}: file offset under base {fmt_addr(BASE)} = 0x{p1 - BASE:X} "
          f"in-image={in_image(p1, len(data))}")
    if in_image(p1, len(data)):
        p2 = struct.unpack_from("<I", data, p1 - BASE)[0]
        print(f"  dereference at {fmt_addr(p1)} -> {p2:#010x}")
        print(f"  second-level value {p2:#010x}: file offset 0x{p2 - BASE:X} in-image={in_image(p2, len(data))}")
        if in_image(p2, len(data)):
            insns2 = list(md.disasm(data[p2 - BASE:p2 - BASE + 8], p2))
            first = f"{insns2[0].mnemonic} {insns2[0].op_str}" if insns2 else "<undecodable>"
            print(f"  decode at {fmt_addr(p2)}: {first}")

    print("\n  base sensitivity (same two constants, different assumed base):")
    print("  base        p1 file off   p1 in-img   p2 file off   p2 in-img   word@(p1-base)   coherent?")
    for cand in (0x40000000, 0x3F000000, 0x3FF00000, 0x40100000):
        o1 = p1 - cand
        in1 = 0 <= o1 < len(data)
        p2c = struct.unpack_from("<I", data, o1)[0] if in1 else None
        o2 = (p2c - cand) if p2c is not None else None
        in2 = o2 is not None and 0 <= o2 < len(data)
        w = f"{p2c:#010x}" if p2c is not None else "n/a"
        print(f"  {fmt_addr(cand)}  0x{o1 & 0xFFFFFFFF:08X}   {str(in1):5s}       0x{(o2 or 0) & 0xFFFFFFFF:08X}   {str(in2):5s}      {w}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
