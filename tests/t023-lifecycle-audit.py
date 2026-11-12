#!/usr/bin/env python3
"""T-023: bounded, read-only audit of T-020's AUTXFER/PAR3DRAM lifecycle map.

Independently re-derives from raw bytes:
  V1  block layout, marker/callback, code-like runs, duplicate runs;
  V2  string consumers at 0x409371A4/0x40937668 -> 0x4001019C;
      callback slot 0x40E37BEC read/bx-called, file target 0x4093DAA8;
  V3  explicit stores over the block: 0x40E37C00, 0x40E37C34,
      0x40E37C5C, 0x40E3807C/84/88/8C/90, 0x40E381CC;
  V4  bounded literal census and direct B/BL census (scope only);
  V5  same-VA file-code vs runtime-store evidence.

Also checks the T-018/T-019 vs T-020 contradiction at 0x40E37C5C:
T-020 line 164 says the file word is 0xEE013F10; the bytes say 0xE59F300C
(0xEE013F10 is the next word at 0x40E37C60). The T-018/T-019 value is correct.

Read-only: opens B and A 'rb', never writes, executes or emulates firmware.
Capstone (if present) is informational only; all assertions use the local
word/branch/PC-relative decoder.

Run:  python3 tests/t023-lifecycle-audit.py
Exit: 0 = every assertion true; 1 = at least one assertion false.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

B_PATH = Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
A_PATH = Path("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
B_SIZE, B_SHA = 14_910_464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
A_SIZE, A_SHA = 666_112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ORIG_B, BASE = 0x8FE3D20, 0x40000000
RLO, RHI = 0x40E37BE0, 0x40E38400        # block VAs
FLO, FHI = RLO - BASE, RHI - BASE        # block file offsets

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


def w(buf: bytes, f: int) -> int:
    return struct.unpack_from("<I", buf, f)[0]


def va(f: int) -> int:
    return BASE + f


def orig(f: int) -> int:
    return ORIG_B + f


def ldr_literal(x: int, at: int):
    """LDR Rt,[pc,#+/-imm12] -> (rt, literal_va)."""
    if (x >> 28) != 0xE or ((x >> 25) & 7) != 0b010:
        return None
    if not (((x >> 24) & 1) and ((x >> 20) & 1)):  # P=1, L=1
        return None
    if ((x >> 22) & 1) or ((x >> 21) & 1):         # B=0, W=0
        return None
    if ((x >> 16) & 0xF) != 0xF:
        return None
    imm = x & 0xFFF
    target = at + 8 + (imm if ((x >> 23) & 1) else -imm)
    return (x >> 12) & 0xF, target


def lit_value(buf: bytes, ldr_f: int):
    """Return (rt, slot_va, value_at_slot) for an LDR-literal."""
    lit = ldr_literal(w(buf, ldr_f), va(ldr_f))
    if lit is None:
        return None
    return lit[0], lit[1], w(buf, lit[1] - BASE)


def b_target(x: int, at: int):
    """B/BL target (any cond except 1111); returns (target, link)."""
    if (x >> 28) == 0xF or ((x >> 25) & 7) != 0b101:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return at + 8 + (imm << 2), bool((x >> 24) & 1)


def eq_run(buf: bytes, a: int, b: int, n: int) -> bool:
    return buf[a : a + n] == buf[b : b + n]


def main() -> int:
    B = B_PATH.read_bytes()
    A = A_PATH.read_bytes()
    hb = hashlib.sha256(B).hexdigest()
    ha = hashlib.sha256(A).hexdigest()
    print("T-023 lifecycle audit (read-only, no execution)")
    print(f"B {B_PATH} size={len(B)} sha256={hb}")
    print(f"A {A_PATH} size={len(A)} sha256={ha}")
    check("B size/hash", len(B) == B_SIZE and hb == B_SHA, hb)
    check("A size/hash", len(A) == A_SIZE and ha == A_SHA, ha)

    # ------------------------------------------------------------- V1 layout
    print("\n== V1 layout ==")
    marker = B[0xE37BE0 : 0xE37BEC]
    callback = w(B, 0xE37BEC)
    zeros16 = B[0xE37BF0 : 0xE37C00]
    print(f"  marker {marker!r}; callback=0x{callback:08X}; zeros16={zeros16.hex()}")
    check("V1 marker AUTXFER.MRK\\0", marker == b"AUTXFER.MRK\x00", repr(marker))
    check("V1 callback word 0x4093DAA8", callback == 0x4093DAA8, f"0x{callback:08X}")
    check("V1 16 zero bytes after callback", zeros16 == b"\x00" * 16, zeros16.hex())

    words = {
        0xE37C00: 0xEE113F10,  # mrc p15,0,r3,c1,c0,0 (SCTLR read)
        0xE37C30: 0xE12FFF1E,  # bx lr (end of 52 B run)
        0xE37C34: 0xE3063040,  # movw r3,#0x6040 (start of 20 B run)
        0xE37C5C: 0xE59F300C,  # <-- disputed word: T-018/T-019 value
        0xE37C60: 0xEE013F10,  # T-020 mistakenly assigned this to 0xE37C5C
        0xE37C68: 0xE12FFF1E,
        0xE37C6C: 0x3F00404A,
        0xE37C70: 0x20C5187D,
        0xE3808C: 0xE59F3164,
        0xE38270: 0xE12FFF1E,  # actual last non-zero word
        0xE38274: 0x00000000,
    }
    for f, exp in words.items():
        got = w(B, f)
        print(f"  f=0x{f:07X} VA=0x{va(f):08X} orig=0x{orig(f):08X} word=0x{got:08X}")
        check(f"V1 word f=0x{f:X}", got == exp, f"0x{got:08X} != 0x{exp:08X}")
    check(
        "V1 PAR3DRAM string",
        B[0xE38084 : 0xE3808C] == b"PAR3DRAM",
        repr(B[0xE38084 : 0xE3808C]),
    )
    check(
        "V1 zero fill [0xE38274,0xE38400)",
        all(x == 0 for x in B[0xE38274 : 0xE38400]),
        "",
    )
    check(
        "V1 last non-zero word is 0xE38270 (T-020 said 0xE38274)",
        w(B, 0xE38270) == 0xE12FFF1E and w(B, 0xE38274) == 0,
        "",
    )

    # Duplicate runs claimed by T020-10.
    print("\n== V1 duplicate runs ==")
    for name, a, b, n in (
        ("52 B C00<->11C8", 0xE37C00, 0x11C8, 52),
        ("20 B C34<->143C", 0xE37C34, 0x143C, 20),
        ("24 B C5C<->1464", 0xE37C5C, 0x1464, 24),
    ):
        ok = eq_run(B, a, b, n)
        print(f"  {name}: {'equal' if ok else 'DIFFER'}  first={B[a:a+4].hex()} / {B[b:b+4].hex()}")
        check(f"V1 duplicate {name}", ok and w(B, a) == w(B, b), "")
    check(
        "V1 duplicate 24 B ends at C74 (C74 != 147C)",
        w(B, 0xE37C74) != w(B, 0x147C),
        f"0x{w(B,0xE37C74):08X} vs 0x{w(B,0x147C):08X}",
    )

    # ------------------------------------------------------------- V2 consumers
    print("\n== V2 string consumers / callback ==")
    for ldr_f, pool_f, bl_f in ((0x9371A4, 0x93727C, 0x9371A8), (0x937668, 0x9376E4, 0x937674)):
        rt, slot, val = lit_value(B, ldr_f)
        bt = b_target(w(B, bl_f), va(bl_f))
        pool = w(B, pool_f)
        print(
            f"  f=0x{ldr_f:X} {w(B,ldr_f):08X} ldr->0x{slot:08X} value=0x{val:08X}; "
            f"BL 0x{bt[0]:08X}"
        )
        check(f"V2 f=0x{ldr_f:X} literal==0x40E37BE0", slot == va(pool_f) and val == 0x40E37BE0, f"0x{val:08X}")
        check(f"V2 f=0x{bl_f:X} BL==0x4001019C", bt[0] == 0x4001019C, f"0x{bt[0]:08X}")

    slot = w(B, 0xE37BEC)
    for ldr_f, pool_f, load_f, bx_f, reg in (
        (0x93DA00, 0x93DA78, 0x93DA14, 0x93DA54, 7),
        (0x93DADC, 0x93DB18, 0x93DAEC, 0x93DB0C, 4),
    ):
        rt, slot_va, val = lit_value(B, ldr_f)
        word_ldr = w(B, load_f)
        word_bx = w(B, bx_f)
        print(
            f"  wrapper f=0x{ldr_f:X} ldr->0x{slot_va:08X} value=0x{val:08X}; "
            f"{load_f:X}=0x{word_ldr:08X} {bx_f:X}=0x{word_bx:08X}; slot=0x{slot:08X}"
        )
        check(f"V2 wrapper 0x{ldr_f:X} loads slot 0x40E37BEC", slot_va == va(pool_f) and val == 0x40E37BEC, f"0x{val:08X}")
        check(f"V2 wrapper 0x{load_f:X} ldr r{reg},[r3]", word_ldr == 0xE5930000 | (reg << 12), f"0x{word_ldr:08X}")
        check(
            f"V2 wrapper 0x{bx_f:X} bx r{reg}",
            word_bx == 0xE12FFF10 | reg,
            f"0x{word_bx:08X}",
        )
    check("V2 callback target 0x4093DAA8 outside block", slot == 0x4093DAA8 and not (RLO <= slot < RHI), f"0x{slot:08X}")

    # ------------------------------------------------------------- V3 stores
    print("\n== V3 stores over the block ==")

    # 0x40E37C00 settings structure
    rt, slot, val = lit_value(B, 0x1D9C)
    print(f"  setter f=0x1D9C ldr->0x{slot:08X} value=0x{val:08X}; 0x1DA0=0x{w(B,0x1DA0):08X} stm")
    check("V3 setter base 0x40E37C00", slot == va(0x1DA8) and val == 0x40E37C00, f"0x{val:08X}")
    check("V3 setter stm r3,{r0,r1,r2} at 0x40001DA0", w(B, 0x1DA0) == 0xE8830007, "")

    # 0x40E37C34 byte flag and 0x40E37C54 (+0x20) flag
    rt1, slot1, val1 = lit_value(B, 0x2410)
    rt2, slot2, val2 = lit_value(B, 0x24EC)
    print(
        f"  flag setter1 f=0x2410 ldr->0x{slot1:08X} value=0x{val1:08X}; 0x2440=0x{w(B,0x2440):08X}\n"
        f"  flag setter2 f=0x24EC ldr->0x{slot2:08X} value=0x{val2:08X}; 0x24F0=0x{w(B,0x24F0):08X}; "
        f"0x2514=0x{w(B,0x2514):08X}"
    )
    check("V3 flag base 0x40E37C34 (setter 0x40002410)", slot1 == va(0x2464) and val1 == 0x40E37C34 and w(B, 0x2464) == 0x40E37C34, f"0x{val1:08X}")
    check("V3 strb r3,[r4] at 0x40002440 targets 0x40E37C34", w(B, 0x2440) == 0xE5C43000, "")
    check("V3 flag base 0x40E37C34 (setter 0x400024EC)", slot2 == va(0x252C) and val2 == 0x40E37C34 and w(B, 0x252C) == 0x40E37C34, f"0x{val2:08X}")
    check(
        "V3 0x40002514 strb +0x20 targets 0x40E37C54, not 0x40E37C34",
        w(B, 0x2514) == 0xE5C43020 and val2 + 0x20 == 0x40E37C54,
        f"0x{val2+0x20:08X}",
    )

    # AMP base store
    rt, slot, val = lit_value(B, 0x2FF0)
    print(f"  AMP f=0x2FF0 ldr->0x{slot:08X} value=0x{val:08X}; 0x3064=0x{w(B,0x3064):08X}")
    check("V3 AMP base 0x40E37C5C", slot == va(0x3100) and val == 0x40E37C5C and w(B, 0x3100) == 0x40E37C5C, f"0x{val:08X}")
    check("V3 store r3 to 0x40E37C5C at 0x40003064", w(B, 0x3064) == 0xE5843000, "")

    # ThreadX scheduler block at 0x40E3807C
    rt, slot, val = lit_value(B, 0x3B84)
    print(f"  sched f=0x3B84 ldr->0x{slot:08X} value=0x{val:08X}; stores 0x3B98=0x{w(B,0x3B98):08X} 0x3BA0=0x{w(B,0x3BA0):08X}")
    check("V3 scheduler base 0x40E3807C", slot == va(0x3BE8) and val == 0x40E3807C and w(B, 0x3BE8) == 0x40E3807C, f"0x{val:08X}")
    check("V3 zero stores at +8/+0xC (0x40E38084/88)", w(B, 0x3B98) == 0xE5832008 and w(B, 0x3B9C) == 0xE583200C, "")
    check("V3 0x20 store at +0x10 (0x40E3808C)", w(B, 0x3BA0) == 0xE5831010, "")
    check("V3 zero loop base +0x14 (0x40E38090), length 0x80", w(B, 0x3BB0) == 0xE2830014 and w(B, 0x3BBC) == 0xE3520080, "")
    check("V3 scheduler word store at +0xA4 (0x40E38120)", w(B, 0x3BE0) == 0xE58320A4, "")

    # Timer stack fill at 0x40E381CC
    print(
        f"  timer base pool 0x3C88=0x{w(B,0x3C88):08X}; 0x3C40=0x{w(B,0x3C40):08X}; "
        f"0x3C44=0x{w(B,0x3C44):08X}; fill const 0x{w(B,0x1FAB0):08X}"
    )
    check("V3 timer base 0x40E38128", w(B, 0x3C88) == 0x40E38128, "")
    check("V3 timer stack start = base+0xA4 = 0x40E381CC", w(B, 0x3C40) == 0xE28420A4 and 0x40E38128 + 0xA4 == 0x40E381CC, "")
    check("V3 timer stack size 0x400", w(B, 0x3C44) == 0xE3A03B01, "")
    check("V3 fill constant 0xEFEFEFEF", w(B, 0x1FAB0) == 0xEFEFEFEF, "")
    check(
        "V3 fill loop uses min(size,0x80) and stores EF.. at stack start",
        w(B, 0x1F93C) == 0xE35E0080 and w(B, 0x1F940) == 0x9080800E and w(B, 0x1F94C) == 0xE48CA004,
        "",
    )
    for addr in (0xE37C00, 0xE37C34, 0xE37C54, 0xE37C5C, 0xE3807C, 0xE38084, 0xE38088,
                 0xE3808C, 0xE38090, 0xE38120, 0xE381CC):
        check(f"V3 0x{addr:08X} inside block", FLO <= addr < FHI, "")

    # ------------------------------------------------------------- V4 scope
    print("\n== V4 bounded reference/direct-branch census ==")
    refs = [(o, w(B, o)) for o in range(0, len(B) - 3, 4) if RLO <= w(B, o) < RHI]
    ar = sum(1 for o in range(0, len(A) - 3, 4) if RLO <= w(A, o) < RHI)
    print(f"  B literal refs into block: {len(refs)}; A: {ar}; A markers: "
          f"{A.find(b'AUTXFER.MRK')}/{A.find(b'PAR3DRAM')}")
    check("V4 B literal refs == 173", len(refs) == 173, str(len(refs)))
    check("V4 A literal refs == 0", ar == 0, str(ar))
    check("V4 A has no marker strings", A.find(b"AUTXFER.MRK") < 0 and A.find(b"PAR3DRAM") < 0, "")

    outside = []
    for o in range(0, len(B) - 3, 4):
        bt = b_target(w(B, o), va(o))
        if bt and RLO <= bt[0] < RHI and not (FLO <= o < FHI):
            outside.append((va(o), bt[0], bt[1]))
    print(f"  direct B/BL from outside into block: {len(outside)}")
    for s, t, link in outside:
        print(f"    {s:08X} -> {t:08X} {'BL' if link else 'B'} ctx={B[s-BASE-4:s-BASE+8].hex()}")
    zfill = [t for _, t, _ in outside if t >= 0x40E38274]
    check("V4 exactly 7 direct B/BL sites outside block", len(outside) == 7, str(len(outside)))
    check("V4 four of those targets are in zero fill", len(zfill) == 4, str([hex(t) for t in zfill]))

    # ------------------------------------------------------------- V5 two views
    print("\n== V5 same-VA file code vs runtime store ==")
    rt, slot, val = lit_value(B, 0x2FF0)
    print(f"  file 0x40E37C5C=0x{w(B,0xE37C5C):08X}; store at 0x40003064 targets 0x{val:08X}")
    check(
        "V5 same VA holds file code word and is runtime store target",
        w(B, 0xE37C5C) == 0xE59F300C and val == 0x40E37C5C and w(B, 0x3064) == 0xE5843000,
        f"val=0x{val:08X}",
    )
    check(
        "V5 file word at 0x40E37C5C is not the T-020 0xEE013F10 value",
        w(B, 0xE37C5C) != 0xEE013F10 and w(B, 0xE37C60) == 0xEE013F10,
        "",
    )

    # ------------------------------------------------------------- summary
    failed = [(n, d) for n, ok, d in CHECKS if not ok]
    print("\n== assertion summary ==")
    print(f"  {len(CHECKS) - len(failed)}/{len(CHECKS)} assertions passed")
    for n, d in failed:
        print(f"  FAIL: {n} ({d})")
    if failed:
        print("\nRESULT: FAIL")
        return 1
    print("\nRESULT: PASS (all scripted assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
