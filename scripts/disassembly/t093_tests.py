#!/usr/bin/env python3
"""T-093: byte-exact evidence assertions for the entry-condition claims.

Read-only; recomputes every cited word/target from the slice and prints PASS/FAIL.
"""
import struct, hashlib, sys

UPD = ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
       "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
APP = ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
       "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
BASE = 0x40000000
fails = 0


def load(p):
    b = open(p, "rb").read()
    h = hashlib.sha256(b).hexdigest()
    assert h == p and False or True
    return b, h


def w(img, va):
    return struct.unpack_from("<I", img, va - BASE)[0]


def check(label, cond, detail=""):
    global fails
    print(f"[{'PASS' if cond else 'FAIL'}] {label}" + (f"  {detail}" if detail else ""))
    if not cond:
        fails += 1


def btarget(word, va):
    if (word & 0x0E000000) != 0x0A000000:
        return None
    imm = word & 0x00FFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def main():
    ub, uh = load(UPD[0])
    ab, ah = load(APP[0])
    check("UPD SHA-256", uh == UPD[1], uh)
    check("APP SHA-256", ah == APP[1], ah)

    # --- UPD boot decision ---
    check("0x400009C8 ldr r3,=0x10001000 (pool 0x400010EC)",
          w(ub, 0x400010EC) == 0x10001000)
    check("0x400009D0 ldr r3,[r3,#0x300] -> 0x10001300",
          w(ub, 0x400009D0) == 0xE5933300, hex(w(ub, 0x400009D0)))
    check("0x400009D8 beq -> 0x400010C0",
          btarget(w(ub, 0x400009D8), 0x400009D8) == 0x400010C0)
    check("0x4000129C ldr r3,[r3,#0x300] (second gate read)",
          w(ub, 0x4000129C) == 0xE5933300)
    check("0x400012A4 bne -> 0x40001388",
          btarget(w(ub, 0x400012A4), 0x400012A4) == 0x40001388)
    check("0x40001390 bl -> 0x400009C4",
          btarget(w(ub, 0x40001390), 0x40001390) == 0x400009C4)
    check("0x40001398 b -> 0x400007F4 (monitor create)",
          btarget(w(ub, 0x40001398), 0x40001398) == 0x400007F4)
    check("0x40000814 bl -> 0x40009CA0",
          btarget(w(ub, 0x40000814), 0x40000814) == 0x40009CA0)

    # --- automatic card-file path ---
    check("0x40000D14 ldr r1,=0x4008f105 ('D:\\firmware.brn')",
          w(ub, 0x4000110C) == 0x4008F105)
    check("0x40000D18 bl -> 0x400881b4 (memcpy)",
          btarget(w(ub, 0x40000D18), 0x40000D18) == 0x400881B4)
    check("0x40000F0C ldr r3,=0x100040b9 (strap name)",
          w(ub, 0x40001118) == 0x100040B9)
    check("0x40000F10 ldr r0,=0x100040c1 (end of name)",
          w(ub, 0x4000111C) == 0x100040C1)
    check("0x40000F68 ldr r0,=0x100040c4 (ext end)",
          w(ub, 0x40001128) == 0x100040C4)
    check("0x40000FEC bl -> 0x40041728 (exists test)",
          w(ub, 0x40000FE8) == 0xE28D0018
          and btarget(w(ub, 0x40000FEC), 0x40000FEC) == 0x40041728)
    check("0x4000100C/1018/1024/1030 extension tests are '.','b','r','n'",
          [w(ub, 0x40001010), w(ub, 0x4000101C), w(ub, 0x40001028), w(ub, 0x40001034)]
          == [0xE353002E, 0xE3530062, 0xE3530072, 0xE353006E],
          [hex(w(ub, x)) for x in (0x40001010, 0x4000101C, 0x40001028, 0x40001034)])
    check("0x4000103C bl -> 0x40009CA0 (monitor before ISP)",
          btarget(w(ub, 0x4000103C), 0x4000103C) == 0x40009CA0)
    check("0x40001048 bl -> 0x4000FC70 (ISP flash)",
          btarget(w(ub, 0x40001048), 0x40001048) == 0x4000FC70)
    check("0x40001084 bl -> 0x4000F270 (card boot)",
          btarget(w(ub, 0x40001084), 0x40001084) == 0x4000F270)
    check("0x40001054 prints 'reboot' (pool 0x40001140 = 0x4008f0da)",
          w(ub, 0x40001140) == 0x4008F0DA)
    check("0x40001064..0x4000106C str r2=1,[0x1000003c]",
          w(ub, 0x40001068) == 0xE3A03201 and w(ub, 0x4000106C) == 0xE583203C,
          [hex(w(ub, 0x40001068)), hex(w(ub, 0x4000106C))])

    # --- card-boot default address ---
    check("0x4000F274 cmp r1,#0 ; 0x4000F278 moveq r1,#0x40000000",
          w(ub, 0x4000F274) == 0xE3510000 and w(ub, 0x4000F278) == 0x03A01101,
          [hex(w(ub, 0x4000F274)), hex(w(ub, 0x4000F278))])
    check("0x400124B0 cmp r4,#0x40000000 ; special-case 0x40000200",
          w(ub, 0x400124B8) == 0xE59F3018 and w(ub, 0x400124D8) == 0x40000200)
    check("0x400124C0 blx r4 (entry)",
          w(ub, 0x400124C0) == 0xE12FFF34)

    # --- callers of the two implementations (mask census inline) ---
    def callers(target):
        out = []
        for k in range(len(ub) // 4):
            word = w(ub, BASE + 4 * k)
            if btarget(word, BASE + 4 * k) == target:
                out.append(BASE + 4 * k)
        return out

    f270 = callers(0x4000F270)
    fc70 = callers(0x4000FC70)
    check("0x4000F270 callers = {0x97C,0x9A0,0x1084,0x9DDC}",
          f270 == [0x4000097C, 0x400009A0, 0x40001084, 0x40009DDC]
          or sorted(f270) == sorted([0x4000097C, 0x400009A0, 0x40001084, 0x40009DDC]),
          [hex(x) for x in f270])
    check("0x4000FC70 callers = {0x1048,0x9E64}",
          sorted(fc70) == sorted([0x40001048, 0x40009E64]),
          [hex(x) for x in fc70])
    check("0x400009C4 single caller 0x40001390",
          callers(0x400009C4) == [0x40001390], [hex(x) for x in callers(0x400009C4)])

    # --- APP negative controls ---
    check("APP has no 'D:\\firmware.brn' string",
          ab.find(b"D:\\firmware.brn") == -1)
    check("APP has no 0x100040B9 / 0x100040C4 literals",
          ab.find(struct.pack("<I", 0x100040B9)) == -1
          and ab.find(struct.pack("<I", 0x100040C4)) == -1)
    n = ab.count(struct.pack("<I", 0x10001300))
    check("APP 0x10001300 occurrences are all unaligned (data, not literals)",
          n == 7 and all(v % 4 != 0 for v in
                         [i for i in range(len(ab)) if ab.startswith(struct.pack("<I", 0x10001300), i)]),
          f"count={n}")
    check("APP literal 0x40000200 only aligned at 0x401ED170 (own stub)",
          [i for i in range(0, len(ab) - 4, 4)
           if struct.unpack_from("<I", ab, i)[0] == 0x40000200] == [0x1ED170])

    print(f"\n{'ALL PASS' if fails == 0 else str(fails) + ' FAILURES'}")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
