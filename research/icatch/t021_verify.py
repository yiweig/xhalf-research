#!/usr/bin/env python3
"""T-021 register-semantics audit: CP15 c0,c0 reads in the 2.00 main app.

Read-only by construction: the image is opened 'rb' and never written; nothing is
extracted or executed.

Question: is `mrc p15,0,Rt,c0,c0,5` the Multiprocessor Affinity Register (MPIDR) and
not the Main ID Register (MIDR, opcode2 == 0)?  What do bits[1:0] of the value mean
at the three call sites, and what does the mask/branch sense select?

Usage:  python3 research/icatch/t021_verify.py [--image PATH] [--all-mpidr-windows]
Exit 0 = all self-checks passed; 2 = input/hash mismatch or a self-check failed.
"""
from __future__ import annotations

import argparse
import hashlib
import sys

BASE = 0x40000000  # PROVISIONAL virtual/link base; strong, physical load address UNKNOWN
IMG = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SIZE = 14_910_464
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

SITES = [0xEC0, 0xF3C, 0x1494]  # file offsets == VA - BASE

# ARMv7-A/R CP15 c0 (opc1=0, CRn=c0, CRm=c0) opcode2 map, ARM DDI 0406 Table B4-1
# (identical to e.g. Cortex-A15 TRM Table 4.2 / Cortex-A7 TRM c0 register summary).
C0_OPC2 = {
    0: "MIDR",
    1: "CTR",
    2: "TCMTR",
    3: "TLBTR",
    4: "MIDR (alias)",
    5: "MPIDR",
    6: "REVIDR",
    7: "MIDR (alias)",
}


def decode_cp15(word: int):
    """Decode A32 MCR/MRC (cond 1110, 1110, opc1, L, CRn, Rt, coproc=1111, opc2, 1, CRm)."""
    if (word >> 24) != 0xEE:  # cond=1110 and bits[27:24]=1110
        return None
    if not (word >> 4) & 1:
        return None  # bit[4] must be 1 for MCR/MRC
    if (word >> 8) & 0x0F != 0x0F:
        return None
    return {
        "cond": (word >> 28) & 0x0F,
        "opc1": (word >> 21) & 0x07,
        "L": (word >> 20) & 1,  # 1 = MRC (read), 0 = MCR (write)
        "CRn": (word >> 16) & 0x0F,
        "Rt": (word >> 12) & 0x0F,
        "coproc": (word >> 8) & 0x0F,
        "opc2": (word >> 5) & 0x07,
        "CRm": word & 0x0F,
    }


def fmt(f: dict) -> str:
    return (f"p15,{f['opc1']},r{f['Rt']},c{f['CRn']},c{f['CRm']},{f['opc2']}"
            f" ({'MRC' if f['L'] else 'MCR'})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default=IMG)
    ap.add_argument("--all-mpidr-windows", action="store_true",
                    help="also dump 20 B after the other five MPIDR reads (mask/compare audit)")
    args = ap.parse_args()

    with open(args.image, "rb") as fh:
        data = fh.read()

    ok = True
    digest = hashlib.sha256(data).hexdigest()
    print(f"image        : {args.image}")
    print(f"size         : {len(data)} (expect {SIZE})")
    print(f"sha256       : {digest}")
    if len(data) != SIZE or digest != SHA:
        print("FAIL: input does not match the recorded size/hash - STOP")
        return 2

    # ---- 1. the three requested sites -------------------------------------
    print("\n== 1. the three requested reads (file offset == VA-0x40000000) ==")
    expect = {0xEC0: (1, 5), 0xF3C: (0, 5), 0x1494: (3, 5)}
    for off in SITES:
        word = int.from_bytes(data[off:off + 4], "little")
        f = decode_cp15(word)
        if f is None:
            print(f"VA 0x{BASE + off:08X}  f=0x{off:05X}  word 0x{word:08X}  not MCR/MRC")
            ok = False
            continue
        print(f"VA 0x{BASE + off:08X}  f=0x{off:05X}  word 0x{word:08X}  {fmt(f)}")
        rt, opc2 = expect[off]
        if (f["Rt"], f["opc2"], f["CRn"], f["CRm"], f["L"], f["opc1"]) != (rt, opc2, 0, 0, 1, 0):
            print("  FAIL: fields differ from expectation (Rt,opc2,c0,c0,MRC,opc1=0)")
            ok = False
        else:
            print(f"  PASS: {C0_OPC2.get(opc2, '?')} per DDI 0406 Table B4-1 (opc2={opc2})")

    print("\n== 1b. gate hook word (branch-sense context) ==")
    for off, label in ((0x60, "[0x40000060] hook value"),
                       (0xF78, "literal pool read by 0x40000F4C")):
        word = int.from_bytes(data[off:off + 4], "little")
        print(f"VA 0x{BASE + off:08X}  f=0x{off:05X}  word 0x{word:08X}  {label}")
    if int.from_bytes(data[0x60:0x64], "little") != 0x4000148C:
        print("  NOTE: shipped hook value is not 0x4000148C - re-read the gate paragraph")

    # ---- 2. whole-image census of CP15 c0,c0 reads ------------------------
    print("\n== 2. census: every MRC p15,*,*,c0,c0,* (reads) in the image ==")
    print("   (scanned at 2-byte alignment: A32 is word-aligned, Thumb-2 MCR/MRC")
    print("    shares the same 32-bit pattern but may sit at a 2-mod-4 address)")
    counts: dict[int, int] = {}
    reads: dict[int, list[int]] = {}
    odd: list[int] = []
    for off in range(0, len(data) - 4, 2):
        word = int.from_bytes(data[off:off + 4], "little")
        if (word >> 20) != 0xEE1:  # cond=1110, bits27:24=1110, opc1=000, L=1
            continue
        if (word >> 16) & 0x0F != 0 or (word >> 8) & 0x0F != 0x0F or not (word >> 4) & 1:
            continue
        if word & 0x0F != 0:  # CRm == 0
            continue
        if off & 3:
            odd.append(off)
        opc2 = (word >> 5) & 7
        counts[opc2] = counts.get(opc2, 0) + 1
        reads.setdefault(opc2, []).append(off)
    for opc2 in sorted(counts):
        sites = " ".join(f"0x{BASE + o:08X}" for o in reads[opc2])
        print(f"  opc2={opc2} {C0_OPC2.get(opc2, '?'):<12} n={counts[opc2]:2d}  {sites}")
    if odd:
        print(f"  NOTE: {len(odd)} hit(s) at 2-mod-4 alignment (Thumb-2 candidate):",
              " ".join(f"0x{BASE + o:08X}" for o in odd))
    if counts.get(0, 0):
        print("  NOTE: opc2=0 (MIDR) reads exist - see list above")
    else:
        print("  RESULT: zero opc2=0 (MIDR) reads at either 4-byte or 2-mod-4 alignment")
    if not counts.get(5):
        print("  FAIL: no opc2=5 (MPIDR) read found at all")
        ok = False

    # ---- 3. adjacent mask/branch senses ----------------------------------
    try:
        from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
    except Exception as exc:  # pragma: no cover
        print(f"\n(capstone unavailable: {exc})")
        return 0 if ok else 2

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    windows = [
        (0xEC0, 0xEE4, "reset handler: first MPIDR read -> initial stack sizing"),
        (0xF38, 0xF5C, "reset handler: second MPIDR read -> AMP/ThreadX gate"),
        (0x148C, 0x14B4, "amp_boot_main prologue: third MPIDR read -> own-core gate"),
    ]
    if args.all_mpidr_windows:
        windows += [(off, off + 0x14, "other MPIDR read (mask/compare audit)")
                    for off in (0x1518, 0x2BB4, 0x3270, 0x328C, 0x4F60)]

    for start, end, label in windows:
        print(f"\n== 3. window: {label} [{BASE + start:#010x}, {BASE + end:#010x}) ==")
        for ins in md.disasm(data[start:end], BASE + start):
            print(f"  0x{ins.address:08X}  {ins.bytes.hex():8s}  {ins.mnemonic:<8s} {ins.op_str}")

    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
