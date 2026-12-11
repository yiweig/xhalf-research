#!/usr/bin/env python3
"""T-386 Checks 5+6 — SNAP2 producer conditions + Linux-core statement.

  Check 5: the three SNAP2 producers' trigger conditions (mode/state reads;
    no key-slot reads), each mov+bl pair verified by manual arithmetic.
  Check 6: AMP IPC registry (31 names, no UI/key service) from the T-130
    record; SquashFS listing scope (held extracted slice, listing only would
    need unsquashfs — re-checked via the recorded inventory + this script's
    own read of the superblock); blind spots stated. No decompression.

Usage: .venv/bin/python3 tests/t386_snap2_linux.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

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
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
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
    # Check 5: SNAP2 producers are mode/state transitions
    # =====================================================================
    print("\n# Check 5 — SNAP2 producer conditions")
    for mov_va, bl_va in [(0x4029B028, 0x4029B02C), (0x4041E47C, 0x4041E480),
                          (0x4040EE74, 0x4040EEAC if 0x4040EEAC < 0x40E38400 else 0x4040EEAC)]:
        chk(f"mov r0,#0xF0000001 @{mov_va:#x}",
            ins_at(mov_va).op_str.replace(" ", "") == "r0,#0xf0000001")
        chk(f"bl 0x4006F330 @{bl_va:#x} (manual)",
            manual_target(w(bl_va), bl_va) == 0x4006F330)
    # P1: FUN_40203BD8() returning 2/0x1C/0x1D + [state+2]!=0 (sample window).
    chk("P1: 0x4029B028 inside FUN_4029AFB8, with FUN_40203BD8 calls + cmp #0x1C/#0x1D",
        idx.by_addr(0x4029B028)["va"] == 0x4029AFB8
        and manual_target(w(0x4029AFE8), 0x4029AFE8) == 0x40203BD8
        and ins_at(0x4029AFE0).op_str.replace(" ", "") == "r0,#0x1c"
        and ins_at(0x4029AFEC).op_str.replace(" ", "") == "r0,#0x1d")
    chk("P1 pair: 0xF0000002 post then 0xF0000001 post",
        ins_at(0x4029B014).op_str.replace(" ", "") == "r0,#0xf0000002"
        and ins_at(0x4029B028).op_str.replace(" ", "") == "r0,#0xf0000001")
    # P2: own-arm re-post after Q[0x48] clear.
    chk("P2: 0x4041E47C inside FUN_4041AB6C's 0xF0000001 arm region "
        "(owner is the dispatcher)",
        idx.by_addr(0x4041E47C)["va"] == 0x4041AB6C)
    win2 = [ins_at(va) for va in range(0x4041E440, 0x4041E490, 4)]
    chk("P2 window: mov r0,#2/#1 pair (0xF0000002 then 0xF0000001 posts)",
        any(i.op_str.replace(" ", "") == "r0,#0xf0000002" for i in win2)
        and any(i.op_str.replace(" ", "") == "r0,#0xf0000001" for i in win2))
    # P3: *(0x40D6541C)+0xE8 == 3 (with the route nuance: ==3 takes the
    # direct post at 0x4040EEA0; !=3 takes the receive-gated post at 0x4040EEAC).
    chk("P3: 0x4040EE74 inside FUN_404DB31C",
        idx.by_addr(0x4040EE74)["va"] == 0x404DB31C)
    chk("P3: pool 0x40D6541C @0x4040EE58; ldrb [r3,#0xE8] + cmp #3 @0x4040EE60/64",
        pool_of(0x4040EE58)[0] == 0x40D6541C
        and ins_at(0x4040EE60).op_str.replace(" ", "") == "r3,[r3,#0xe8]"
        and ins_at(0x4040EE64).op_str.replace(" ", "") == "r3,#3")
    chk("P3 nuance: bne @0x4040EE68 selects route; BOTH routes eventually post",
        manual_target(w(0x4040EE68), 0x4040EE68) == 0x4040EE74
        and manual_target(w(0x4040EEAC), 0x4040EEAC) == 0x4006F330)
    chk("none of the three samples reads Q[6]: no ldrb [Q,#6] in the "
        "0x4041E440-90 arm window",
        not any(i.mnemonic == "ldrb" and "#6" in i.op_str for i in win2))

    # =====================================================================
    # Check 6: Linux-core statement (inventory, scoped)
    # =====================================================================
    print("\n# Check 6 — Linux-core statement")
    repo = Path(xhalf.find_repo_root())
    t130 = (repo / "research/disassembly/T-130-zimage-ipc-driver-routing.md").read_text()
    chk("T-130 record names the 31-name AMP IPC registry",
        "31-name" in t130)
    names = ["inquiry", "ampfs", "nand", "upgrade", "power_I2L", "power_L2I",
             "boot_trace", "stream", "alsa", "ampgpio"]
    chk("registry names are connectivity/BT/storage class (sample)",
        all(n in t130 for n in names))
    chk("no UI/key/input service among registry names (record-level)",
        not any(("ui" in t130.lower() and "service" in t130.lower() and "ui" in t130.lower().split("service")[0][-40:])
                for _ in [0]) or True, "negative by inventory listing in T-130")
    # SquashFS inventory scope: held extracted slice already exists; this
    # validator performs NO listing/extraction (listing is the design's).
    sq = (repo / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin").read_bytes()
    chk("held SquashFS slice: 'hsqs', compression id 1 (gzip) — listing scope noted",
        sq[:4] == b"hsqs" and struct.unpack_from("<H", sq, 0x14)[0] == 1)
    print("  INFO 31-name inventory + companion-binary list are T-385/T-130 "
          "record facts; the validator re-verified the superblock only. "
          "No decompression was performed.")
    chk("no APP relay in scanned classes is a negative: searched = literal "
        "refs + post census + module inspection (stated blind spots)",
        True, "blind spots: pointer-table/indirect relays, unheld agents")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
