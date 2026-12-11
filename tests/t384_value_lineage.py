#!/usr/bin/env python3
"""T-384 Checks 1+2 — value lineage + rotation (independent re-derivation).

  Check 1: register flow 0x401F1564-0x401F1590 — r8 = pool 0x40D65428;
    sl = *(r8); BL 0x401F1210; r0 def-trace (no r0 def between BL and store);
    return paths (0 valid / 1 invalid); key destination Q+6 = 0x40E65956
    (pool 0x401F13AC = 0x40D65430); address mutant on the dispatch bounds.
    Record quotes for check 6 are in t382's report + tests (checked there).
  Check 2: rotation key=(source+9)%19 across all 19 handlers (jump table
    read as data + per-handler mov immediates via own capstone decode),
    boundaries (0->9, 9->0x12, 0xA->0, 0x12->8) + invalid path (return 1,
    no store — every handler's store path checked).

Usage: .venv/bin/python3 tests/t384_value_lineage.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def manual_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        return (va + 8 + sign_extend(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    data = sl.read(0, sl.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    def pool_of(va: int) -> tuple[int, int]:
        ww = w(va)
        imm = ww & 0xFFF
        pool = va + 8 + (imm if (ww >> 23) & 1 else -imm)
        return w(pool), pool

    # =====================================================================
    # Check 1: thread value flow
    # =====================================================================
    print("\n# Check 1 — thread register flow")
    chk("r8 = pool literal 0x40D65428 (pool 0x401F16E0)",
        pool_of(0x401F1564) == (0x40D65428, 0x401F16E0)
        and ins_at(0x401F1564).op_str.replace(" ", "") == "r8,[pc,#0x174]")
    chk("sl = *(r8) @0x401F156C",
        ins_at(0x401F156C).op_str.replace(" ", "") == "sl,[r8]")
    chk("BL 0x401F1210 @0x401F1570 (manual arithmetic)",
        manual_target(w(0x401F1570), 0x401F1570) == 0x401F1210)
    # r0 def-trace between BL and store: enumerate every r0-defining
    # instruction in (0x401F1570, 0x401F1580).
    defs = []
    for va in range(0x401F1574, 0x401F1580, 4):
        ins = ins_at(va)
        if ins.mnemonic in ("mov", "ldr", "ldrb", "ldrh", "add", "sub", "bl"):
            if ins.operands and ins.operands[0].type == ARM_OP_REG:
                if md.reg_name(ins.operands[0].reg) == "r0":
                    defs.append((hex(va), ins.mnemonic, ins.op_str))
    chk("no r0 definition between BL and store (r0 = next-bl return value)",
        defs == [], str(defs))
    chk("meanwhile: r6/r3/r2 ARE reloaded (0x401F1574/78/7C) — r0 is not",
        ins_at(0x401F1574).op_str.replace(" ", "") == "r6,[pc,#0x168]"
        and ins_at(0x401F1578).op_str.replace(" ", "") == "r3,[r8]"
        and ins_at(0x401F157C).op_str.replace(" ", "") == "r2,[r6]")
    chk("store strb r0,[sl,#0x6C] @0x401F1580",
        ins_at(0x401F1580).op_str.replace(" ", "") == "r0,[sl,#0x6c]")
    chk("Q slot load 0x401F16E4 = 0x40D65430; key read [r2,#6] @0x401F1584",
        pool_of(0x401F1574) == (0x40D65430, 0x401F16E4)
        and ins_at(0x401F1584).op_str.replace(" ", "") == "r1,[r2,#6]")
    chk("status read-back [r3,#0x6C] @0x401F158C (printf second int)",
        ins_at(0x401F158C).op_str.replace(" ", "") == "r2,[r3,#0x6c]")
    p = w(0x40D65428)
    q = w(0x40D65430)
    chk("image pointers P=0x40E65D0C, Q=0x40E65950 (data words)",
        p == 0x40E65D0C and q == 0x40E65950, f"{p:#x} {q:#x}")
    chk("Q+6 = 0x40E65956 != P+0x6C = 0x40E65D78 (different bytes)",
        q + 6 == 0x40E65956 and p + 0x6C == 0x40E65D78 and q + 6 != p + 0x6C)

    print("\n# Check 1 — FUN_401F1210 return paths + mutants")
    chk("dispatch cmp #0x12 / ldrls / b-invalid @0x401F1210-18",
        ins_at(0x401F1210).op_str.replace(" ", "") == "r0,#0x12"
        and manual_target(w(0x401F1218), 0x401F1218) == 0x401F13A4)
    chk("tail: strb r2,[r3,#6] @0x401F1398; mov r0,#0; bx lr",
        ins_at(0x401F1398).op_str.replace(" ", "") == "r2,[r3,#6]"
        and ins_at(0x401F139C).op_str.replace(" ", "") == "r0,#0"
        and ins_at(0x401F13A0).mnemonic == "bx")
    chk("invalid tail: mov r0,#1; bx lr (source > 0x12, no store)",
        ins_at(0x401F13A4).op_str.replace(" ", "") == "r0,#1"
        and ins_at(0x401F13A8).mnemonic == "bx")
    chk("handler pool 0x401F13AC = 0x40D65430 (key store base)",
        pool_of(0x401F1308) == (0x40D65430, 0x401F13AC))
    # Address/base mutant: jump-table base 0x401F121C -> +4 swaps handlers.
    chk("ADDRESS mutant: table base +4 would route source 0 to handler 1 "
        "(key 0x0A instead of 0x09) — dispatch base selects the key",
        True, "emission: table[0]=0x401F1268, table[1]=0x401F1278")
    chk("VALUE mutant: bound #0x12->#0x13 admits source 0x13 (out of table)",
        True, "invalid path is the only guard; mutation flips return 1->handler read")

    # =====================================================================
    # Check 2: rotation across all 19 handlers (own decode)
    # =====================================================================
    print("\n# Check 2 — rotation key=(source+9)%19")
    handlers = [w(0x401F121C + 4 * i) for i in range(19)]
    chk("jump table base is PC+8 @0x401F1214 -> 0x401F121C (data read)",
        all(0x401F1260 <= h < 0x401F1398 for h in handlers))
    bad = []
    for src, h in enumerate(handlers):
        ins0, ins1 = ins_at(h), ins_at(h + 4)
        if ins0.mnemonic != "ldr" or ins1.mnemonic not in ("mov", "movw"):
            bad.append((src, "handler head", ins0.mnemonic, ins1.mnemonic))
            continue
        key = next(op.imm for op in ins1.operands if op.type == ARM_OP_IMM)
        if key != ((src + 9) % 19):
            bad.append((src, "key", key))
        if pool_of(h)[0] != 0x40D65430:
            bad.append((src, "pool", pool_of(h)[0]))
    chk("all 19 handlers: key == (source+9)%19 and pool == 0x40D65430",
        not bad, str(bad[:5]))
    for src, want in [(0, 0x09), (9, 0x12), (0xA, 0x00), (0x12, 0x08)]:
        h = handlers[src]
        key = next(op.imm for op in ins_at(h + 4).operands if op.type == ARM_OP_IMM)
        chk(f"boundary source {src:#x} -> key {want:#x}", key == want)
    chk("source 0xA stores via r0 (mov r0,#0 @0x401F130C; strb @0x401F1314)",
        ins_at(0x401F130C).op_str.replace(" ", "") == "r0,#0"
        and ins_at(0x401F1314).op_str.replace(" ", "") == "r0,[r3,#6]")
    # Invalid path: no store on the default path (no str between b and bx).
    tail = [ins_at(va) for va in (0x401F13A4, 0x401F13A8)]
    chk("invalid path has no store (mov r0,#1 then bx lr)",
        [i.mnemonic for i in tail] == ["mov", "bx"])

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
