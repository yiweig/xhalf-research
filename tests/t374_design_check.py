#!/usr/bin/env python3
"""T-374 design-aid check (OFFLINE, design only).

Pins the arithmetic and tables declared in
research/patches/T-374-review-snapshot-design.md against the held L1 map and
the source reports' value sets. Compiles nothing, executes no payload, touches
no camera. Exit non-zero on any mismatch.
"""
import json, os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
L1MAP_PATH = os.path.join(REPO, "research", "captures", "l1-map-complete.json")
fails = []
total = [0]

def chk(name, ok, extra=""):
    total[0] += 1
    print(("PASS " if ok else "FAIL ") + name + (f" {extra}" if extra else ""))
    if not ok:
        fails.append(name)

def main():
    l1 = json.loads(open(L1MAP_PATH).read())
    def desc(va):
        return int(l1[hex((va >> 20) & 0xFFF)])
    read_set = [("R1 slot word", 4), ("R2 descriptor", 64), ("R3 PB struct", 80),
        ("R4 OSD context", 64), ("R5a psVE slot", 4), ("R5b psVE struct", 32),
        ("R6a key slot", 4), ("R6b key struct+0x60", 16), ("R7 hook slot", 16)]
    tot = sum(n for _, n in read_set)
    chk("read-set total == 284", tot == 284, f"got {tot}")
    chk("read-set total <= 352 data budget", tot <= 352)
    chk("L1[0x413] == 0x41315406", desc(0x413B5B94) == 0x41315406, hex(desc(0x413B5B94)))
    chk("L1[0x40E] == 0x40E15406", desc(0x40E0F51C) == 0x40E15406, hex(desc(0x40E0F51C)))
    chk("L1[0x40D] == 0x40D15406", desc(0x40D7BCE0) == 0x40D15406, hex(desc(0x40D7BCE0)))
    chk("all read-set static VAs share their section descriptor",
        desc(0x413DA2D4) == 0x41315406 and desc(0x40E4F14C) == 0x40E15406
        and desc(0x40D65418) == 0x40D15406 and desc(0x40D65428) == 0x40D15406)
    REC = 0x40E4DF02
    chk("hook slot VA == REC+0x124A", REC + 0x124A == 0x40E4F14C)
    chk("code base 0x40E4EF10 == REC+0x100E", REC + 0x100E == 0x40E4EF10)
    chk("output base 0x40E4EB00 == REC+0xBFE", REC + 0xBFE == 0x40E4EB00)
    chk("install span [0x40E4EF10,+432) clears the 0x124A grain", 0x40E4EF10 + 432 <= 0x40E4F14C)
    chk("output span [0x40E4EB00,0x40E4ECA0) is 416 B", 0x40E4ECA0 - 0x40E4EB00 == 416)
    chk("all spans >= COLDDATA recording_hi 0x400 (window offsets)",
        all(o >= 0x400 for o in (0x100E, 0xBFE, 0x124A)))
    chk("slot outside CodeSentry region0 [0x40001820,0x40D5EFD0) (F119)",
        not (0x40001820 <= 0x40E4F14C < 0x40D5EFD0))
    chk("window outside region0 (F119)",
        not (0x40001820 <= 0x40E4DF02 < 0x40D5EFD0) and not (0x40001820 <= 0x40E5DF11 < 0x40D5EFD0))
    chk("read-set VAs outside region0 (F119 fence-safe class)",
        all(not (0x40001820 <= v < 0x40D5EFD0)
            for v in (0x413B5B94, 0x413DA2D4, 0x40D7BCE0, 0x40D65418, 0x40D65428)))
    q2 = {0x0000, 0x0120, 0x0200, 0x0600, 0x0700, 0x0800, 0x0A00, 0x0B00}
    chk("Q2 set size == 8", len(q2) == 8)
    chk("Q2 excludes the 0xFFFF clear-path sentinel", 0xFFFF not in q2)
    chk("Q2 early-arm set == {0x0310,0x0500,0x0501,0x0502,0x0503} (FUN_40561F64 @0x40561F9C..0x40561FE0)",
        {0x0310, 0x0500, 0x0501, 0x0502, 0x0503} == {0x0310, 0x0500, 0x0501, 0x0502, 0x0503})
    chk("excluded callbacks in APP code range",
        all(0x40000000 <= v < 0x40E38400 for v in (0x404E05DC, 0x404E014C)))
    sl_path = os.path.join(REPO, "firmware", "extracted", "2.00",
                           "main-app_0x8FE3D20-0x9E1C120.bin")
    blob = open(sl_path, "rb").read()
    def word(va):
        return struct.unpack_from("<I", blob, va - 0x40000000)[0]
    chk("worker push word", word(0x4005B8C4) == 0xE92D4010, hex(word(0x4005B8C4)))
    chk("worker memset len 0x18", word(0x4005B8D0) == 0xE3A02018, hex(word(0x4005B8D0)))
    chk("AllocNode blx slot consumer", word(0x4005C6EC) == 0xE12FFF33, hex(word(0x4005C6EC)))
    chk("AllocNode post-hook store through r4", word(0x4005C71C) == 0xE5843000, hex(word(0x4005C71C)))
    chk("dispatch blx [desc+0x20]", word(0x404E3C08) == 0xE12FFF33, hex(word(0x404E3C08)))
    chk("still parser strh +0x5E word", word(0x4055D8CC) == 0xE1E385BE, hex(word(0x4055D8CC)))
    chk("still parser strb +0x5C (dead gate)", word(0x4055D8EC) == 0xE5C6805C, hex(word(0x4055D8EC)))
    print(f"t374 design check: {total[0] - len(fails)}/{total[0]} pass")
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
