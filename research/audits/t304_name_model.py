"""T-304: hand transcription (NOT emulation) of the UPD card-file name builder and '.brn' test,
UPD 0x40000d0c..0x40001048 (slice offsets [0xd0c, 0x104c)), base 0x40000000.
The model is pinned to the bytes: every instruction word it relies on is asserted against the slice.
Inputs: the 11 runtime bytes at MMIO/param addresses 0x100040b9..0x100040c3 (unknown at runtime).
Output: final name string and whether the ISP call at 0x40001048 (bl 0x4000fc70) is reached
(ignoring the file-exists test at 0x40000fec, which must also pass)."""
import sys
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_common import *
PIN = {  # address: expected 32-bit word (from the slice) and what the model assumes it means
 0x40000d0c: (0xe3a02010, "mov r2,#0x10"), 0x40000d10: (0xe28d0018, "add r0,sp,#0x18  (name buf = sp+0x18)"),
 0x40000d14: (0xe59f13f0, "ldr r1,=0x4008f105 'D:\\firmware.brn'"), 0x40000d18: (0xeb021d25, "bl 0x400881b4 memcpy(16)"),
 0x4000110c: (0x4008f105, "literal"), 0x40000f0c: (0xe59f3204, "ldr r3,=0x100040b9"), 0x40001118: (0x100040b9, "literal"),
 0x40000f10: (0xe59f0204, "ldr r0,=0x100040c1"), 0x4000111c: (0x100040c1, "literal"),
 0x40000f14: (0xe5d31000, "ldrb r1,[r3]"), 0x40000f18: (0xe59f4200, "ldr r4,=0xefffbf47"), 0x40001120: (0xefffbf47, "literal (= -0x100040b9)"),
 0x40000f1c: (0xe3510000, "cmp r1,#0"), 0x40000f20: (0xe0834004, "add r4,r3,r4  (r4 = index)"), 0x40000f24: (0x0a000009, "beq 0x40000f50"),
 0x40000f30: (0xe59f21ec, "ldr r2,=0xefffbf4a"), 0x40001124: (0xefffbf4a, "literal (= -0x100040b6 -> name[3+i])"),
 0x40000f40: (0xe5c21000, "strb r1,[r2]"), 0x40000f44: (0x1afffff2, "bne 0x40000f14"), 0x40000f48: (0xe3a04008, "mov r4,#8"),
 0x40000f50: (0xe3540000, "cmp r4,#0"), 0x40000f54: (0x0a000020, "beq 0x40000fdc  (no override -> keep default, r4=0)"),
 0x40000f64: (0xe543200d, "strb '.',[sp+0x28+r4-0xd] = name[3+r4]"),
 0x40000f98: (0xe543200c, "strb 'b' name[4+r4]"), 0x40000fa0: (0xe543200b, "strb 'r' name[5+r4]"), 0x40000fa8: (0xe543200a, "strb 'n' name[6+r4]"),
 0x40000fd8: (0xe5432009, "strb 0 name[7+r4]"),
 0x40000f84: (0xe1912002, "orrs r2,r1,r2 (exit only if first ext byte==0 at r3==0x100040c1)"), 0x40001128: (0x100040c4, "literal ext end"),
 0x4000112c: (0xefffbf3f, "literal (= -0x100040c1)"), 0x40001130: (0xefffbf43, "literal (= -0x100040bd -> name[4+r4+j])"),
 0x40001008: (0xe0834004, "add r4,r3,r4 (r3=sp+0x28)"), 0x4000100c: (0xe554300d, "ldrb name[3+r4]"), 0x40001010: (0xe353002e, "cmp '.'"),
 0x40001018: (0xe554300c, "ldrb name[4+r4]"), 0x4000101c: (0xe3530062, "cmp 'b'"), 0x40001024: (0xe554300b, "ldrb name[5+r4]"),
 0x40001028: (0xe3530072, "cmp 'r'"), 0x40001030: (0xe554300a, "ldrb name[6+r4]"), 0x40001034: (0xe353006e, "cmp 'n'"),
 0x40001048: (0xeb003b08, "bl 0x4000fc70 (ISP)"), 0x40001084: (0xeb003879, "bl 0x4000f270 (generic boot)"),
}
def pin_check(b):
    bad = [(hex(a), hex(w32(b, a - 0x40000000)), hex(v)) for a, (v, _) in PIN.items() if w32(b, a - 0x40000000) != v]
    if bad: sys.exit("PIN MISMATCH %r" % bad)
    # branch arithmetic controls: B/BL imm24 -> target
    for a, t in ((0x40000f24, 0x40000f50), (0x40000f54, 0x40000fdc), (0x40001048, 0x4000fc70), (0x40001084, 0x4000f270), (0x40000f44, 0x40000f14)):
        w = w32(b, a - 0x40000000); off = (w & 0xffffff); off = off - (1 << 24) if off & 0x800000 else off
        assert a + 8 + 4 * off == t, (hex(a), hex(t))
    assert (0x100040b9 + 0xefffbf47) & 0xffffffff == 0 and (0x100040b9 + 0xefffbf4a) & 0xffffffff == 3
def build(p):  # p: dict addr->byte for 0x100040b9..0x100040c3
    name = bytearray(b"D:\\firmware.brn\0")
    r3 = 0x100040b9; r4 = 0
    while True:                                   # 0x40000f14 loop
        r1 = p.get(r3, 0); r4 = r3 - 0x100040b9
        if r1 == 0:
            if r4 == 0: break                       # 0x40000f54 -> 0x40000fdc, default name, r4 = 0
            r4 = r4; goto_ext = True; break
        name[3 + (r3 - 0x100040b9)] = r1; r3 += 1
        if r3 == 0x100040c1: r4 = 8; break
    if not (r4 == 0 and p.get(0x100040b9, 0) == 0):
        name[3 + r4] = 0x2e                            # 0x40000f64
        r3 = 0x100040c1
        if p.get(0x100040c1, 0) == 0:
            name[4 + r4:7 + r4] = b"brn"            # 0x40000f8c..0x40000fa8
        else:
            while True:                               # 0x40000f78 loop: orrs r1,(r3-0x100040c1) only exits on the FIRST byte;
                r1 = p.get(r3, 0)                     # once started it copies exactly 3 bytes, NULs included
                name[4 + r4 + (r3 - 0x100040c1)] = r1; r3 += 1
                if r3 == 0x100040c4: break
        name[7 + r4] = 0                               # 0x40000fd8
    s = bytes(name[:name.index(0)])
    isp = name[3 + r4:7 + r4] == b".brn"
    return s.decode("latin1"), r4, isp
if __name__ == "__main__":
    b = load(UPD, UPD_SHA, 666112); pin_check(b)
    print("pins OK (%d words) and branch arithmetic OK" % len(PIN))
    cases = {"all-zero param bytes": {},
             "override name 'firmware', ext 0": {0x100040b9 + i: c for i, c in enumerate(b"firmware")},
             "override name 'FW', ext 0": {0x100040b9: ord("F"), 0x100040ba: ord("W")},
             "override 'UPD', ext 'BRN'": {0x100040b9: 85, 0x100040ba: 80, 0x100040bb: 68, 0x100040c1: 66, 0x100040c2: 82, 0x100040c3: 78},
             "override 'X', ext 'bin'": {0x100040b9: 88, 0x100040c1: 98, 0x100040c2: 105, 0x100040c3: 110},
             "override 'X', ext 'b' then NULs": {0x100040b9: 88, 0x100040c1: 98}}
    for k, p in cases.items():
        print("%-36s -> name=%-18r idx=%d  ISP(0x4000fc70) branch=%s" % (k, *build(p)))
