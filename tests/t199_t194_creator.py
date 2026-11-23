#!/usr/bin/env python3
"""T-199: T-194 rtc-channel creator census.

Independent re-derivation (raw masks + Capstone controls):
  - initResInfo 0x4005202C(table,count) has one BL caller (ampIpcInit 0x40022778,
    via one call site 0x400227C8); ampIpcInit is reached only via the 8-entry
    TB thunk 0x402F38D8 (B-count: 1 BL?B where actually 0 BL + the thunk B);
  - the thunk has exactly two BL call sites (0x402957EC-family / 0x40644D9C)
    passing count=0x1F from tables 0x40B30868 / 0x40C13640;
  - 31 slots / 30 distinct names; "rtc" absent (case-insensitive); "upgrade"
    present (positive control);
  - the tables' RAW bytes are NOT identical (my check `tables-bytes-differ`
    documents the narrowing vs T-194's "byte-for-byte identical" wording);
  - lookup exhausts to MVN r6,#6 (-6) at 0x40022F04; receiver back-edge
    0x4033909C -> 0x40338E7C; dispatch site 0x40338EB4;
  - no third call site / no function-pointer alias / no MOVW-MOVT build for
    the create chain (negative censuses).

Read-only; fail-closed on the slice hash.
Run: python3 tests/t199_t194_creator.py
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

    def census(tgt):
        bls, bs = [], []
        for i in range(len(data) // 4):
            w = struct.unpack_from("<I", data, i * 4)[0]
            va = VA + i * 4
            if ((w >> 25) & 0x7) != 0x5:
                continue
            if target(w, va) != tgt:
                continue
            if ((w >> 28) & 0xF) == 0xF:
                continue
            (bls if (w >> 24) & 1 else bs).append(va)
        return bls, bs

    # --- Create chain callers ---
    bl, bs = census(0x4005202C)
    check("builder-one-bl", bl == [0x400227C8] and not bs, (bl, bs))
    bl, bs = census(0x40022778)
    check("ampinit-only-thunk-b", bl == [] and bs == [0x402F38D8], (bl, bs))
    bl, bs = census(0x402F38D8)
    check("thunk-two-bl", sorted(bl) == [0x4029580C, 0x40644DD0] and bs == [], (bl, bs))
    # The 8-entry thunk: 0x402F38D8..0x402F38F4 all B.
    thunk_ok = True
    for k in range(8):
        w = W(0x402F38D8 + 4 * k)
        if ((w >> 25) & 0x7) != 0x5 or (w >> 24) & 1:
            thunk_ok = False
    check("thunk-8xB", thunk_ok, "not all B")
    # Once-only guard on [0x40E4AFC4]: ampIpcInit loads it via pool and beqs.
    w = W(0x4002277C)
    pool = 0x4002277C + 8 + (w & 0xFFF)
    check("guard-dword", W(pool) == 0x40E4AFC4, hex(W(pool)))

    # --- Tables: 31 name pointers each; names identical; bytes differ.
    def table_names(base):
        names = []
        for k in range(31):
            ptr = W(base + 4 * k)
            o = ptr - VA
            b = data[o:o + 64]
            n = b.find(b"\x00")
            names.append(b[:n].decode("ascii"))
        return names

    n1, n2 = table_names(0x40B30868), table_names(0x40C13640)
    check("names-equal", n1 == n2, n1)
    check("names-31-30distinct", len(n1) == 31 and len(set(n1)) == 30, (len(n1), len(set(n1))))
    check("nand-twice", n1.count("nand") == 2, n1.count("nand"))
    check("rtc-absent", all(x.lower() != "rtc" for x in n1), [x for x in n1 if "rtc" in x.lower()])
    check("upgrade-present", "upgrade" in n1)
    b1 = data[0x40B30868 - VA:0x40B30868 - VA + 124]
    b2 = data[0x40C13640 - VA:0x40C13640 - VA + 124]
    check("tables-bytes-differ", b1 != b2)
    check("tables-source-vals", W(0x402957FC + 8 + (W(0x402957FC) & 0xFFF)) == 0x40B30868
          and W(0x40644DAC + 8 + (W(0x40644DAC) & 0xFFF)) == 0x40C13640)
    # count = 0x1F at both sites
    check("count-1f", one(0x40295808).op_str == "r1, #0x1f" and one(0x40644DC8).op_str == "r1, #0x1f",
          (one(0x40295808).op_str, one(0x40644DC8).op_str))

    # --- Negatives: no alias / no MOVW-MOVT build ---
    for tgt in (0x4005202C, 0x40022778, 0x402F38D8):
        hits = [VA + i * 4 for i in range(len(data) // 4)
                if struct.unpack_from("<I", data, i * 4)[0] == tgt]
        check("no-raw-alias-0x%08X" % tgt, hits == [], hits)
    movt_4005 = []
    for i in range(len(data) // 4):
        w = struct.unpack_from("<I", data, i * 4)[0]
        va = VA + i * 4
        if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
            continue
        op = (w >> 20) & 0xF
        if op != 0x4:
            continue
        imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        if imm16 == 0x4005:
            movt_4005.append(va)
    check("no-movt-4005", movt_4005 == [], [hex(x) for x in movt_4005])

    # --- -6 exhaust + receiver loop + dispatch ---
    check("mvn-minus6", W(0x40022F04) == 0xE3E06006 and one(0x40022F04).op_str == "r6, #6")
    check("recv-back", W(0x4033909C) == 0xEAFFFF76
          and (0x4033909C + 8 + ((0xEAFFFF76 & 0xFFFFFF) << 2) - (1 << 26)) == 0x40338E7C)
    check("dispatch-op", one(0x40338EB4).mnemonic == "ldrls", one(0x40338EB4).op_str)
    check("dispatch-cmp5", one(0x40338EB0).op_str == "r1, #5", one(0x40338EB0).op_str)
    # "rtc" literal: single LDR-literal site into the receiver.
    rtc_va = 0x40B5A198
    # find the string bytes first
    io = data.find(b"rtc\x00")
    check("rtc-str-exists", io >= 0)
    s_va = VA + io if io >= 0 else None
    # T-194 says the string VA is 0x40B5A198; verify bytes there.
    o = 0x40B5A198 - VA
    check("rtc-at-stated-va", data[o:o + 4] == b"rtc\x00", data[o:o + 4])

    n = sum(1 for _, ok in R if not ok)
    print("---- %d/%d pass ----" % (len(R) - n, len(R)))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
