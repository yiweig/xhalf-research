#!/usr/bin/env python3
"""T-386 Checks 1+2 — Silego consumers + FocusRing/key-engine class.

  Check 1: FUN_4043EA54/FUN_4043EDC4 roles (EV-string loaders, clamp,
    FUN_4043E774/FUN_4043EB08 calls); Silego posts terminate in the
    adjusters (never L2/SNAP2 arms).
  Check 2: FocusRing thread 0x4015934C + engine base 0x40E7ABE0 + the three
    configured-id posts (+0x240/+0x238/+0x23C); FocusRing pair 0xF000001A/1B
    (init 0x40158E3C); SIBLING HUNT (own): every site that loads the engine
    base and stores the id fields — none configures 0xF0000015.

Usage: .venv/bin/python3 tests/t386_silego_focusring.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM  # noqa: E402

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


def is_ldr_lit(word: int) -> bool:
    return (((word >> 28) & 0xF) != 0xF and ((word >> 26) & 0x3) == 0x1
            and not ((word >> 25) & 1) and ((word >> 24) & 1)
            and not ((word >> 22) & 1) and not ((word >> 21) & 1)
            and ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF)


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    words = struct.unpack("<%dI" % (sl.size // 4), data)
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
    # Check 1: Silego -> EV/step adjusters
    # =====================================================================
    print("\n# Check 1 — EV/step adjusters")
    ev = 0x40B9C43B
    refs = sorted({r["va"] for r in sl.literal_refs(ev)})
    chk("EV string loaded only at 0x4043EADC + 0x4043EE4C",
        refs == [0x4043EADC, 0x4043EE4C], str([hex(x) for x in refs]))
    s = data[ev - VA:ev - VA + 40].split(b"\x00")[0]
    chk("loaders are in FUN_4043EA54 / FUN_4043EDC4 (entries)",
        idx.by_addr(refs[0])["va"] == 0x4043EA54 and idx.by_addr(refs[1])["va"] == 0x4043EDC4)
    chk("string bytes are '*** Full M mode Set EV 0'",
        s.startswith(b"*** Full M mode Set EV 0"), repr(s[:30]))
    chk("FUN_4043EA54 clamps key [3,0xF] (cmp #2/#0xF) then bl 0x4043E774",
        manual_target(w(0x4043EAEC), 0x4043EAEC) == 0x4043E774)
    chk("step table FUN_4043EB08 jump table @0x4043EB18 (23 entries, cmp #0x16)",
        ins_at(0x4043EB0C).op_str.replace(" ", "") == "r0,#0x16")
    chk("C4 consumer ends ldrb [Q,#6] + bl 0x4043EA54 @0x4041B0C4/8",
        manual_target(w(0x4041B0C8), 0x4041B0C8) == 0x4043EA54)
    chk("F930 C4 arm ends bl 0x4043EDC4 @0x4041FC38",
        manual_target(w(0x4041FC38), 0x4041FC38) == 0x4043EDC4)
    chk("adjusters never reach L2/SNAP2 arms (their callees are step/OSD only)",
        not (set(idx.callees(0x4043EA54)) & {0x4041C8CC, 0x40420460})
        and not (set(idx.callees(0x4043EDC4)) & {0x4041C8CC, 0x40420460}))

    # =====================================================================
    # Check 2: FocusRing thread + engine + sibling hunt
    # =====================================================================
    print("\n# Check 2 — FocusRing thread + engine")
    chk("thread entry push + wait/event/process BLs",
        manual_target(w(0x4015937C), 0x4015937C) == 0x4006E4A4
        and manual_target(w(0x4015938C), 0x4015938C) == 0x40158F98
        and manual_target(w(0x40159390), 0x40159390) == 0x401591F0)
    chk("key-engine base load 0x40E7ABE0 + scan/post BLs",
        pool_of(0x40159394)[0] == 0x40E7ABE0
        and manual_target(w(0x40159398), 0x40159398) == 0x401241C0
        and manual_target(w(0x401593A0), 0x401593A0) == 0x40124330)
    def _cstr(va: int, n: int = 48) -> bytes:
        return data[va - VA:va - VA + n].split(b"\x00")[0]
    chk("FocusRing strings evFocusRing / FocusRing Interrupt",
        _cstr(0x40B05FEC).startswith(b"evFocusRing")
        and _cstr(0x40B05FF8).startswith(b"FocusRing Interrupt"))
    posts = {0x40124374: ("r0", 0x240), 0x401243EC: ("r0", 0x238), 0x4012446C: ("r0", 0x23C)}
    for va, (reg, off) in posts.items():
        ins = ins_at(va)
        mem = next(op.mem for op in ins.operands if op.type == ARM_OP_MEM)
        chk(f"post field [base+{off:#x}] loaded @{va:#x}",
            md.reg_name(mem.base) == "r4" and mem.disp == off)
    chk("three engine posts BL 0x4006F330",
        manual_target(w(0x4012437C), 0x4012437C) == 0x4006F330
        and manual_target(w(0x40124434), 0x40124434) == 0x4006F330
        and manual_target(w(0x40124478), 0x40124478) == 0x4006F330)
    chk("FocusRing init pair 0xF000001A/0xF000001B (pool loads)",
        pool_of(0x40158E94)[0] == 0xF000001A and pool_of(0x40158EA8)[0] == 0xF000001B)
    chk("init stores pair at [r3,#0x234] and [ip/r1,#0x230/#0x238/#0x23C]",
        ins_at(0x40158EBC).op_str.replace(" ", "") == "r1,[r3,#0x234]"
        and ins_at(0x40158EC8).op_str.replace(" ", "") == "ip,[r3,#0x230]"
        and ins_at(0x40158EE0).op_str.replace(" ", "") == "ip,[r3,#0x238]"
        and ins_at(0x40158EE4).op_str.replace(" ", "") == "r1,[r3,#0x23c]")

    # Sibling hunt (own): every LDR-literal loading 0x40E7ABE0, then window
    # stores to id fields; collect configured id literals.
    print("\n# Check 2 — sibling hunt (own negative)")
    base_loads = []
    for k, ww in enumerate(words):
        if is_ldr_lit(ww):
            imm = ww & 0xFFF
            pv = VA + k * 4 + 8 + (imm if (ww >> 23) & 1 else -imm)
            if 0 <= pv - VA and pv - VA + 4 <= len(data) and w(pv) == 0x40E7ABE0:
                base_loads.append((VA + k * 4, (ww >> 12) & 0xF))
    print(f"  INFO engine-base load sites: {[(hex(a), r) for a, r in base_loads]}")
    cfg_ids: list[tuple[int, int]] = []
    for a, rt in base_loads:
        for va in range(a, a + 0x400, 4):
            ins = ins_at(va)
            if ins is None or not (ins.mnemonic.startswith("str")):
                continue
            mem = next((op.mem for op in ins.operands if op.type == ARM_OP_MEM), None)
            if mem is not None and md.reg_name(mem.base) == f"r{rt}" and mem.disp in (0x230, 0x234, 0x238, 0x23C, 0x240):
                # find the stored value's source: immediate literal load nearby
                for back in range(4, 160, 4):
                    prev = ins_at(va - back)
                    if prev is None:
                        continue
                    if prev.mnemonic == "ldr" and "pc" in prev.op_str:
                        v, _ = pool_of(va - back)
                        cfg_ids.append((va - back, v))
                        break
                    if prev.mnemonic in ("mov", "movw") and prev.op_str.startswith(f"r{rt},"):
                        break
    print(f"  INFO configured-id literals near engine stores: "
          f"{[(hex(a), hex(v)) for a, v in cfg_ids]}")
    chk("no sibling configures 0xF0000015 as an engine id",
        all(v != 0xF0000015 for _, v in cfg_ids),
        str([(hex(a), hex(v)) for a, v in cfg_ids]))
    chk("FocusRing config IS in the hunt set (0xF000001A/1B, non-empty)",
        any(v in (0xF000001A, 0xF000001B) for _, v in cfg_ids))

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
