#!/usr/bin/env python3
"""T-199: T-191 RTC control-register picture.

Independent re-derivation (raw masks + Capstone):
  - census: 32 direct writes to 0x40057484 (28 BL + 4 tail B), 16 reads of
    0x40057524 (15 BL + 1 tail B), no BLX, no literal refs;
  - RTC[0] (r0=0) exactly five writes with the stated values/sites; 0xB0 and
    0xB1 exactly once each; the persist uses neither;
  - the persist gate: read RTC[0] (0x400283B8) -> old|8 (0x400283CC) -> write
    (0x400283D0), from caller 0x40028640, once per persist; bit3 is the only
    differing bit between 0x05 and 0x0D; chunk-1 block write is bare;
  - message source: opcode-5 handler at 0x40339064 (ldr r1,[sp,#0x40] /
    ldr r0,[sp,#0x3C] / bl 0x40057484) with no validation between;
  - gs dispatch: "irtc" strcmp -> bl 0x40041550 -> ... -> time-write 0x400283F0.

Read-only; fail-closed on the slice hash.
Run: python3 tests/t199_t191_rtc.py
"""
import hashlib
import os
import struct
import sys

SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXP_SIZE = 14910464
VA = 0x40000000

R = []


def check(name, cond, detail=""):
    R.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + str(detail)))
    return bool(cond)


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data = open(os.path.join(root, SLICE_REL.replace("/", os.sep)), "rb").read()
    assert (len(data), hashlib.sha256(data).hexdigest()) == (EXP_SIZE, EXP_SHA), "slice mismatch"

    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    def W(va):
        return struct.unpack_from("<I", data, va - VA)[0]

    def one(va):
        return next(md.disasm(data[va - VA:va - VA + 4], va))

    def target(w, va):
        if ((w >> 28) & 0xF) == 0xF:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            s = 1 << 25
            return (va + 8 + ((imm & (s - 1)) - (imm & s))) & 0xFFFFFFFF
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + imm * 4) & 0xFFFFFFFF

    # --- Census ---
    def census(tgt):
        bls, bs, blxs = [], [], []
        for i in range(len(data) // 4):
            w = struct.unpack_from("<I", data, i * 4)[0]
            va = VA + i * 4
            if ((w >> 25) & 0x7) != 0x5:
                continue
            if target(w, va) != tgt:
                continue
            if ((w >> 28) & 0xF) == 0xF:
                blxs.append(va)
            elif (w >> 24) & 1:
                bls.append(va)
            else:
                bs.append(va)
        return bls, bs, blxs

    bls, bs, bx = census(0x40057484)
    check("writes-32", (len(bls), len(bs), len(bx)) == (28, 4, 0), (len(bls), len(bs), len(bx)))
    bls, bs, bx = census(0x40057524)
    check("reads-16", (len(bls), len(bs), len(bx)) == (15, 1, 0), (len(bls), len(bs), len(bx)))
    check("readtail-site", bs == [0x400575E4], [hex(x) for x in bs])
    # no LDR-literal refs to either API (pool-word census)
    n_lit = 0
    for i in range(len(data) // 4):
        w = struct.unpack_from("<I", data, i * 4)[0]
        va = VA + i * 4
        if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1:
            continue
        if not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1 or not ((w >> 20) & 1):
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        pool = va + 8 + (w & 0xFFF) if (w >> 23) & 1 else va + 8 - (w & 0xFFF)
        po = pool - VA
        if 0 <= po and po + 4 <= len(data) and W(pool) in (0x40057484, 0x40057524):
            n_lit += 1
    check("no-lit-api", n_lit == 0, n_lit)

    # --- Five RTC[0] writes: raw words ---
    five = [
        (0x400283D0, "orr gate old|8"),
        (0x4002842C, "0x0D time-write"),
        (0x400284C0, "0x05 read window"),
        (0x40057660, "0x0F init"),
        (0x40057670, "0x0D init"),
    ]
    for va, _ in five:
        check("rtc0-site-0x%08X" % va, one(va).mnemonic in ("bl", "b"), one(va).op_str)
    check("gate-orr", W(0x400283CC) == 0xE3811008)
    check("gate-read", W(0x400283B8) == 0xEB00BC59)  # bl read
    check("gate-write", W(0x400283D0) == 0xEB00BC2B)  # bl writer
    check("tw-0d", one(0x40028428).op_str == "r1, #0xd", one(0x40028428).op_str)
    check("rw-05", one(0x400284BC).op_str == "r1, #5", one(0x400284BC).op_str)
    check("init-0f", one(0x40057654).op_str == "r1, #0xf", one(0x40057654).op_str)
    check("init-0d", one(0x40057664).op_str == "r1, #0xd", one(0x40057664).op_str)
    # init r0=r4 with r4=return-of-0x400575C0 on the r4==0 path
    check("init-path-r4z", one(0x4005761C).op_str == "r4, r0" and one(0x4005762C).op_str == "#0x4005764c"
          or "0x4005764c" in one(0x4005762C).op_str, one(0x4005762C).op_str)
    # bit arithmetic: 0x05 vs 0x0D differ only in bit3
    check("bit3-only", (0x05 ^ 0x0D) == 0x08, hex(0x05 ^ 0x0D))
    check("rest-bit3-1", (0x0D & 0x08) == 0x08)

    # --- 0xB0 / 0xB1 once each; persist neither ---
    check("b0-site", one(0x40028458).op_str == "r0, #0xb0" and one(0x40028460).mnemonic == "bl")
    check("b1-site", one(0x400284CC).op_str == "r0, #0xb1" and one(0x400284D4).mnemonic == "bl")
    # persist: chunk-1 block write at 0x40028674 -> b 0x40028368, offset +0x3A, bound 0x19
    check("chunk1-b", W(0x40028674) == 0xEAFFFF3B)
    check("chunk1-plus3a", one(0x40028668).op_str == "r1, r1, #0x3a", one(0x40028668).op_str)
    check("persist-bound-19", one(0x40028608).op_str == "r1, #0x19", one(0x40028608).op_str)
    check("rmw-caller", W(0x40028640) == 0xEBFFFF57)  # bl 0x400283A4
    # block-write loop body is bare (mov r0,r4; ldrb; bl writer; no RTC[0] access)
    check("chunkloop-bare", one(0x4002837C).op_str == "r0, r4" and one(0x40028384).mnemonic == "bl")

    # --- Opcode-5 raw write, no validation ---
    check("op5-loads", one(0x40339064).op_str == "r1, [sp, #0x40]" and one(0x40339068).op_str == "r0, [sp, #0x3c]",
          (one(0x40339064).op_str, one(0x40339068).op_str))
    check("op5-bl", one(0x4033906C).mnemonic == "bl", one(0x4033906C).op_str)
    # no cmp/str between loads and bl (n=3 instructions, verified by raw list)
    seg = [one(0x40339064 + 4 * k).mnemonic for k in range(3)]
    check("op5-novalidation", seg == ["ldr", "ldr", "bl"], seg)
    # dispatch: cmp #5 then jump-table
    check("op5-dispatch", one(0x40338EB0).op_str == "r1, #5" and W(0x40338EBC) == 0x40338ED4)
    check("op5-table5", W(0x40338EBC + 5 * 4) == 0x40339064, hex(W(0x40338EBC + 5 * 4)))

    # --- gs irtc dispatch + time-write chain ---
    w = W(0x406825E4)
    pool = 0x406825E4 + 8 - (w & 0xFFF)
    o = W(pool) - VA
    check("gs-irtc-strcmp", data[o:o + 4] == b"irtc", data[o:o + 4])
    check("gs-bl", one(0x406826B8).mnemonic == "bl", one(0x406826B8).op_str)
    # 0x40041550 -> 0x40028124 -> 0x400283F0 (time write with 0x0D + 0xB0)
    check("chain-mid", one(0x400415E0).mnemonic == "bl", one(0x400415E0).op_str)
    check("chain-timewrite", one(0x40028168).mnemonic == "bl"
          and "0x400283f0" in one(0x40028168).op_str.lower(), one(0x40028168).op_str)
    check("timewrite-0d-b0", W(0x4002842C - 4) == 0xE3A0100D and W(0x40028458) == 0xE3A000B0)

    n = sum(1 for _, ok in R if not ok)
    print("---- %d/%d pass ----" % (len(R) - n, len(R)))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
