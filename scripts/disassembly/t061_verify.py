#!/usr/bin/env python3
"""T-061 independent verification of consequential instruction words.

Read-only. Re-implements B/BL target arithmetic and the small ARM flag idiom
used at 0x4051d918 *without* Capstone, then compares against bytes and against
deliberately wrong expectations (negative controls).

Exit 0 only if every positive check passes AND every negative control fails as
expected.
"""
import sys, struct, hashlib

BIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

pos = neg = 0
fails = []


def load():
    d = open(BIN, "rb").read()
    h = hashlib.sha256(d).hexdigest()
    if h != SHA:
        print(f"FATAL hash {h}", file=sys.stderr)
        sys.exit(2)
    return d


def w(d, va):
    f = va - BASE
    return struct.unpack_from("<I", d, f)[0]


def branch_target(va, word):
    imm = word & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def fmt(v):
    return f"{v:#x}" if isinstance(v, int) else repr(v)


def check(name, got, want):
    global pos
    if got == want:
        pos += 1
        print(f"PASS {name}: {fmt(got)}")
    else:
        fails.append(name)
        print(f"FAIL {name}: got {fmt(got)} want {fmt(want)}")


def negcheck(name, got, must_not_equal):
    global neg
    if got != must_not_equal:
        neg += 1
        print(f"PASS(neg) {name}: {got:#x} != {must_not_equal:#x}")
    else:
        fails.append(name)
        print(f"FAIL(neg) {name}: unexpectedly equal {got:#x}")


def arm_sub_flags(a, b):
    r = (a - b) & 0xFFFFFFFF
    c = 1 if a >= b else 0
    return r, c


def gate(d, x):
    """Emulate 0x4051d918 for a given masked nibble x (0..15).

    ldrh r0,[r3,#0x6c] ; and r0,r0,#0xf ; subs r3,r0,#8 ;
    rsbs r0,r3,#0 ; adcs r0,r0,r3 ; bx lr
    """
    r0 = x
    r3, c = arm_sub_flags(r0, 8)          # subs r3, r0, #8
    r0, c = arm_sub_flags(0, r3)          # rsbs r0, r3, #0
    r0 = (r0 + r3 + c) & 0xFFFFFFFF       # adcs r0, r0, r3
    return r0


def main():
    d = load()

    # --- 1. named-window instruction words and recomputed targets ---
    # (address, expected raw word, expected branch target)
    branches = [
        (0x405DD668, 0x0A000005, 0x405DD684),   # beq over the early exit
        (0x405DD680, 0xEAEA472A, 0x4006F330),   # b  event post, skips init
        (0x405DD6AC, 0x0A000003, 0x405DD6C0),   # beq -> mode-4 selection
        (0x405DD6BC, 0xEA000006, 0x405DD6DC),   # b  -> join, skips mode 4
        (0x405DD718, 0xEBF0A229, 0x40205FC4),
        (0x405DD724, 0xEBFFF4C0, 0x405DAA2C),   # bl InitClbtData
        (0x405DAAA8, 0x0A00000B, 0x405DAADC),
        (0x405DAABC, 0x0A000006, 0x405DAADC),
        (0x405DAAD8, 0x0A000005, 0x405DAAF4),
        (0x405DAAE4, 0x0A000002, 0x405DAAF4),
        (0x405DAD44, 0xEBFCF7B1, 0x40518C10),   # bl save wrapper
        (0x40518C2C, 0xEAF03486, 0x40125E4C),   # tail b to checksum+write
        (0x4051D918, 0xE59F3014, 0x4051D918),   # not a branch: word identity
    ]
    for va, word, tgt in branches:
        got_word = w(d, va)
        check(f"word@{va:#x}", got_word, word)
        if (word >> 24) in (0xEA, 0xEB, 0x0A) or (word & 0x0F000000) == 0x0A000000:
            check(f"target@{va:#x}", branch_target(va, word), tgt)
    # negative control on branch arithmetic: shift the same word by one word
    negcheck("target@0x405DD668+4 (control)", branch_target(0x405DD66C, w(d, 0x405DD668)), 0x405DD684)

    # --- 2. save wrapper: 3 halfword stores + path/length literals ---
    check("save store1", w(d, 0x40518C14), 0xE1C300B4)  # strh r0,[r3,#4]
    check("save store2", w(d, 0x40518C1C), 0xE1C310B6)  # strh r1,[r3,#6]
    check("save store3", w(d, 0x40518C20), 0xE1C320B8)  # strh r2,[r3,#8]
    check("save len", w(d, 0x40518C28), 0xE3A02B01)     # mov r2,#0x400
    check("save off", w(d, 0x40518C24), 0xE3A01000)     # mov r1,#0
    check("save buf literal", w(d, 0x40518C30), 0x40E4DF02)
    check("save path literal", w(d, 0x40518C34), 0x40C0366E)
    # path text at both literals must be the COLDDATA.BIN path
    def cstr(va):
        f = va - BASE
        e = d.index(b"\0", f)
        return d[f:e].decode("latin-1")
    check("save path text", cstr(0x40C0366E), "A:\\RO_RES\\COLDDATA.BIN")
    check("checksum-compare path text", cstr(0x40B000B5), "A:\\RO_RES\\COLDDATA.BIN")

    # --- 3. version constants 2/0/6 ---
    check("ver f1", w(d, 0x400DE164), 0xE3A00002)
    check("ver f2", w(d, 0x400DE16C), 0xE3A00000)
    check("ver f3", w(d, 0x400DE174), 0xE3A00006)

    # --- 4. gate semantics: (x == 8) vs alternative (x <= 8) ---
    print("\nnibble -> gate(0x4051d918)")
    tbl = {}
    for x in range(16):
        tbl[x] = gate(d, x)
        print(f"  x={x:2d} -> {tbl[x]}")
    for x in range(16):
        check(f"gate[{x}]==(x==8)", tbl[x], 1 if x == 8 else 0)
    # negative controls: the "<= 8" reading must be falsified at x=0 and x=6
    negcheck("(+8): gate[0] != (0<=8)", tbl[0], 1 if 0 <= 8 else 0)
    negcheck("(+8): gate[7] != (7<=8)", tbl[7], 1 if 7 <= 8 else 0)
    check("gate[9]==0", tbl[9], 0)

    # --- 5. range/end-exclusivity sanity of the windows actually used ---
    wins = [(0x405DD4F0, 0x405DD748), (0x405DAA2C, 0x405DAD90), (0x40518C10, 0x40518C38)]
    for s, e in wins:
        n = (e - s) // 4
        check(f"window {s:#x} words*4==size", n * 4, e - s)

    print(f"\npositive checks: {pos}, negative controls: {neg}, failures: {len(fails)}")
    if fails:
        print("FAILURES: " + ", ".join(fails))
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
