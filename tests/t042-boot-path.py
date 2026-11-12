#!/usr/bin/env python3
"""T-042 independent check of the vendor-dispatcher state-6 boot path (read-only).

This path was not covered by T-040.  It is the concrete counter-example to the
report's "no I-cache invalidate / no site found" wording:

  dispatcher [0x401E1280,0x401E2000) registered as the USB vendor handler
    state switch at 0x401E129C (states 2..8); state 6 -> 0x401E1F40
    0x4F7 request block at 0x401E1D20 sets state 6 at 0x401E1DA0
  state-6 body 0x401E1F40:
    0x401E1F70  blx 0x40021C7C            ; get device object id 1
    0x401E1F90  blx [obj+0x60]            ; op 0xa read, -1 length, buf+0x800
    0x401E1FB8  memcpy(0x3F000000, buf+0x800, 0x4000)
    0x401E1FDC  blx 0x401EB1EC            ; args from [0x40FD0D50+...]
  FUN_401EB1EC:
    0x401EB300/348  blx 0x4002A890 / 0x400029D8
    0x400029D8 -> 0x40002924: CP15 c7,c5,1 / c7,c5,7 over [r6, r6+0x800)
    0x401EB398  blx r6                    ; r6 = arg1 = [0x40FD0D50+0x20]

Exit 0 iff the asserted words/table entries hold.
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
A = APP.read_bytes()
B = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

fails = []
checks = 0


def ck(c, m):
    global checks
    checks += 1
    if not c:
        fails.append(m)
        print("FAIL", m)


def w(va):
    return struct.unpack_from("<I", A, va - B)[0]


def pool(va):
    i = list(md.disasm(A[va - B:va - B + 4], va))[0]
    for op in i.operands:
        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
            return (va + 8 + op.mem.disp) & 0xFFFFFFFF
    return None


def main():
    # dispatcher extent and registration (T040-10)
    ck(w(0x401E1280) == 0xE92D4FF0, "dispatcher prologue")
    ck(w(0x401E1FFC) == 0xE8BD8FF0, "dispatcher epilogue")
    # state switch: ldrls pc,[pc,r2,lsl#2] at 0x401E129C, table 0x401E12A4
    ck(w(0x401E129C) == 0x979FF102, "state switch ldrls pc")
    table = [w(0x401E12A4 + 4 * k) for k in range(7)]
    print("state table 2..8:", [hex(x) for x in table])
    ck(table[4] == 0x401E1F40, f"state 6 -> boot body (got 0x{table[4]:08X})")
    # 0x4F7 case -> 0x401E1D20; state 6 write at 0x401E1DA0
    req_tbl = [w(0x401E1B60 + 4 * k) for k in range(7)]
    print("req table 0x4F1..0x4F7:", [hex(x) for x in req_tbl])
    ck(req_tbl[0] == 0x401E1B7C and req_tbl[2] == 0x401E1BB4
       and req_tbl[6] == 0x401E1D20, "request table entries")
    ck(w(0x401E1DA0) == 0xE5C32000, "state 6 store strb r2,[r3]")
    # 0x4F3 upload path calls halusbBulkDataRx at 0x401E1C10 and copies to 0x3F000200
    ck(w(0x401E1C10) == 0xE59F3490, "0x4F3 path ldr halusbBulkDataRx slot")
    ck(struct.unpack_from("<I", A, 0x401E20A8 - B)[0] == 0x40056798,
       "0x401E20A8 = halusbBulkDataRx")
    ck(w(0x401E1FB8) == 0xE3A0043F, "memcpy dest 0x3F000000")
    # boot body pieces
    ck(w(0x401E1F40) == 0xE59F20BC, "boot body start")
    ck(pool(0x401E1F78) == 0x401E2004, "0x401E1F78 -> state/session global")
    ck(struct.unpack_from("<I", A, 0x401E2004 - B)[0] == 0x40FD0D50,
       "0x40FD0D50 session global")
    ck(struct.unpack_from("<I", A, 0x401E20E4 - B)[0] == 0x401EB1EC,
       "0x401E20E4 = FUN_401EB1EC")
    ck(pool(0x401E1FD8) == 0x401E20E4, "0x401E1FD8 loads FUN_401EB1EC")
    ck(w(0x401E1FDC) == 0xE12FFF3C, "0x401E1FDC blx ip")
    # FUN_401EB1EC
    ck(w(0x401EB1EC) == 0xE92D4FF8, "FUN_401EB1EC prologue")
    ck(w(0x401EB344) == 0xE59F30B8, "0x401EB344 ldr I-cache helper")
    ck(struct.unpack_from("<I", A, 0x401EB404 - B)[0] == 0x400029D8,
       "0x401EB404 = 0x400029D8")
    ck(w(0x401EB348) == 0xE12FFF33, "0x401EB348 blx r3")
    ck(w(0x401EB398) == 0xE12FFF36, "0x401EB398 blx r6")
    # I-cache op
    ck(w(0x400029D8) == 0xE92D4007, "0x400029D8 push")
    ck(w(0x40002924) == 0xE3510000, "0x40002924 cmp r1,#0")
    ck(w(0x40002958) == 0xEE070F35, "0x40002958 mcr p15,0,r0,c7,c5,1 (ICIMVAU)")
    ck(w(0x4000295C) == 0xEE070FF5, "0x4000295C mcr p15,0,r0,c7,c5,7")

    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("RESULT FAIL")
        return 1
    print("RESULT PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
