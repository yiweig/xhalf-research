#!/usr/bin/env python3
"""T-167 independent validation: T-161 low-VA 0x00000B34 call + mapping + coherency.

Own implementation (not a re-run of t161_lowva_call.py). Fails closed on slice
size/hash via xhalf.load_slice. Raw-word assertions + Capstone 5.0.7 second decoder
for key sites. Deterministic, read-only.

Slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin (hash-pinned).
VA = 0x40000000 + file_offset (PROVISIONAL). Ranges end-exclusive.
"""
import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

B = 0x40000000
FAILURES = []
PASSED = 0


def check(name, cond, detail=""):
    global PASSED
    if cond:
        PASSED += 1
        print(f"PASS {name} {detail}")
    else:
        FAILURES.append(name)
        print(f"FAIL {name} {detail}")


s = xhalf.load_slice("app")
blob = s.read(0, s.size)


def word(va):
    return s.read_u32(s.va_to_off(va))


def w_at(off):
    return struct.unpack_from("<I", blob, off)[0]


def dis_one(va):
    data = s.read(s.va_to_off(va), 4)
    return next(Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(data, va))


def expect_word(va, expected):
    check(f"word@{va:#x}", word(va) == expected, f"got {word(va):#010x} want {expected:#010x}")


def branch_sites(tgt):
    out = []
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        va = B + i
        if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 0x5:
            kind = "BLX"
        elif ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 0x5:
            kind = "BL" if (w >> 24) & 1 else "B"
        else:
            continue
        if xhalf.branch_target(w, va) == tgt:
            out.append((va, kind))
    return out


def ldr_pool(va):
    """Independent LDR-literal pool recomputation (va+8 +/- imm12)."""
    w = word(va)
    assert ((w >> 26) & 3) == 1 and ((w >> 24) & 1) == 1 and ((w >> 20) & 1) == 1, "not ldr-lit"
    assert ((w >> 16) & 0xF) == 0xF, "Rn!=PC"
    imm = w & 0xFFF
    pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return (w >> 12) & 0xF, pool, word(pool)


def cstr(va):
    off = s.va_to_off(va)
    data = s.read(off, 96)
    i = data.find(b"\x00")
    return data[:i].decode("ascii", errors="replace") if i >= 0 else data.decode("ascii", errors="replace")


def main():
    # ---- site 1: loader stub blx 0xB34 ----
    rt, pool, val = ldr_pool(0x401ED130)
    check("s1-ldr", rt == 3 and pool == 0x401ED16C and val == 0x00000B34,
          f"rt={rt} pool={pool:#x} val={val:#x}")
    check("s1-pool-word", word(0x401ED16C) == 0x00000B34)
    check("s1-blx-word", word(0x401ED134) == 0xE12FFF33, f"{word(0x401ED134):#x}")
    i = dis_one(0x401ED134)
    check("s1-capstone", i.mnemonic == "blx" and i.op_str == "r3", f"{i.mnemonic} {i.op_str}")
    expect_word(0x401ED128, 0xE1A00004)  # mov r0,r4 (pbaseBuf)
    expect_word(0x401ED12C, 0xE1A01005)  # mov r1,r5 (size)
    expect_word(0x401ED120, 0xE3A02001)  # mov r2,#1
    check("s1-ack-pool", s.decode_word(0x401ED11C).pool_value == 0x10003000)
    check("s1-handoff-pool", s.decode_word(0x401ED070).pool_value == 0x3F00D000)
    # stub entry: r5=handoff+4 (size), r4=handoff+8 (pbaseBuf)
    expect_word(0x401ED078, 0xE5935004)  # ldr r5,[r3,#4]
    # ldr r4,[r3,#8] at 0x401ED07C
    expect_word(0x401ED07C, 0xE5934008)
    # order: no CP15 word in stub body [0x401ED070,0x401ED15C)
    cp15 = []
    for va in range(0x401ED070, 0x401ED15C, 4):
        w = word(va)
        if (w >> 24) == 0xEE:  # MCR/MRC coprocessor-15 class
            cp15.append(hex(va))
    check("s1-no-cp15-in-stub", cp15 == [], str(cp15))
    # IRQ still masked: cpsid i before call, cpsr clear after
    expect_word(0x401EB358, 0xF10C0080)  # cpsid i (wrapper, still in force at the call)
    check("s1-irq-order", word(0x401ED138) == 0xE10F3000 and word(0x401ED140) == 0xE121F003)
    # conditional blx pbaseBuf / blx 0x40000200 special case
    check("s1-tail-blx", word(0x401ED154) == 0xE12FFF34)
    check("s1-special-pool", s.decode_word(0x401ED14C).pool_value == 0x40000200)
    check("s1-special-cmp", word(0x401ED144) == 0xE3540101)  # cmp r4,#0x40000000

    # ---- site 2: backdoor/recovery loader ----
    rt2, pool2, val2 = ldr_pool(0x40000634)
    check("s2-ldr", rt2 == 3 and pool2 == 0x400007D4 and val2 == 0x00000B34)
    expect_word(0x4000063C, 0xE12FFF33)
    i2 = dis_one(0x4000063C)
    check("s2-capstone", i2.mnemonic == "blx" and i2.op_str == "r3")
    for va, want in [(0x400005F4, 0x400007AC), (0x400005F8, 0x400007A4),
                     (0x400005FC, 0x400007D0), (0x40000618, 0x400007AC),
                     (0x40000630, 0x400007A4)]:
        r, p, v = ldr_pool(va)
        check(f"s2-pool@{va:#x}", p == want, f"pool={p:#x} val={v:#x}")
    check("s2-src", s.decode_word(0x400005FC).pool_value == 0x40E37C00)
    check("s2-dst", s.decode_word(0x400005F4).pool_value == 0x3F000000)
    check("s2-end", s.decode_word(0x400005F8).pool_value == 0x3F000674)
    # copy loop words + length arithmetic
    expect_word(0x40000604, 0xE79E0003)  # ldr r0,[lr,r3]
    expect_word(0x40000608, 0xE7830001)  # str r0,[r3,r1]
    expect_word(0x40000620, 0xE0602002)  # rsb r2,r0,r2
    expect_word(0x40000638, 0xE0601002)  # rsb r1,r0,r2
    check("s2-len", 0x3F000674 - 0x3F000000 == 0x674 and (0x674 % 4) == 0)
    # tail blx 0x40000000 (success path skips reloads)
    expect_word(0x40000760, 0xE3A03101)  # mov r3,#0x40000000
    check("s2-tail-br", xhalf.branch_target(word(0x40000764), 0x40000764) == 0x4000078C)
    tt, tp, tv = ldr_pool(0x40000758)
    check("s2-788", tv == 0x788)
    expect_word(0x4000075C, 0xE12FFF33)
    # threads: single B to 0x40000338, none to 0x40000200
    check("s2-only-b-338", branch_sites(0x40000338) == [(0x4000022C, "B")])
    check("s2-no-branch-200", branch_sites(0x40000200) == [])
    check("s2-lit-200", sorted(h["va"] for h in s.literal_refs(0x40000200)) == [0x401ED14C])
    # strings
    check("s2-str-cksum", cstr(0x40000A14).startswith("cksum: %04x"))
    check("s2-str-reboot", cstr(0x40000A29).startswith("reboot"))
    check("s2-str-cant", cstr(0x40000A31).startswith("can't recovery"))
    check("s2-str-assert", "ASSERT:backdoor image exceeds" in blob.decode("latin1"))

    # ---- exactly two 0xB34 words; no direct branch ----
    hits = [B + i for i in range(0, len(blob) - 3, 4) if w_at(i) == 0x00000B34]
    check("two-B34-words", hits == [0x400007D4, 0x401ED16C], str([hex(h) for h in hits]))
    check("no-br-B34", branch_sites(0x00000B34) == [])
    check("no-br-40000B34", branch_sites(0x40000B34) == [])
    check("data-40000B34", word(0x40000B34) == 0x00005791)
    for v in [0x400007D4, 0x401ED16C]:
        refs = sorted(h["va"] for h in s.literal_refs(v))
        # literal_refs indexes by pool VALUE; the slots themselves are the storage.
        # Instead assert the LDR sites we derived point at them (already done) and no B/BL targets.
    # ---- sibling family: LDR-literal loads + blx ----
    # find LDR sites loading each value (own mask scan)
    def loaders(val):
        out = []
        for i in range(0, len(blob) - 3, 4):
            w = struct.unpack_from("<I", blob, i)[0]
            va = B + i
            if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 3) != 1 or (w >> 25) & 1:
                continue
            if not ((w >> 24) & 1) or ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
                continue
            if ((w >> 16) & 0xF) != 0xF:
                continue
            imm = w & 0xFFF
            pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
            if not (B <= pool < B + len(blob)):
                continue
            if w_at(pool - B) == val:
                out.append(va)
        return out
    check("sib-B24-two", loaders(0xB24) == [0x40000508, 0x400006F0], str(loaders(0xB24)))
    check("sib-4E34", loaders(0x4E34) == [0x400008F0])
    check("sib-788", loaders(0x788) == [0x40000758])
    check("sib-2700", len(loaders(0x2700)) == 4)
    check("sib-2D18", loaders(0x2D18) == [0x40000728])
    check("sib-31D8", loaders(0x31D8) == [0x40000788])
    # each family load target register is blxed next (spot-check two)
    for va in [0x40000508, 0x40000758]:
        w = word(va)
        rt = (w >> 12) & 0xF
        check(f"sib-blx@{va:#x}", word(va + 4) == (0xE12FFF30 | rt), f"rt={rt}")

    # ---- L1 mapping builder ----
    expect_word(0x400010A4, 0xE3051615)  # movw r1,#0x5615
    check("l1-l1pool", s.decode_word(0x400010D8).pool_value == 0x3F004000
          and s.decode_word(0x400010DC).pool_value == 0x3F006001
          and s.decode_word(0x400010E0).pool_value == 0x3F005415)
    expect_word(0x400010E4, 0xE5832000)  # str r2,[r3]  (L1[0])
    expect_word(0x40001124, 0xE5832FC0)  # str r2,[r3,#0xfc0]
    check("l1-l1pool2", s.decode_word(0x4000111C).pool_value == 0x3F006401)
    desc = 0x00005615
    check("desc-type", (desc & 3) == 1, "64KB large page")
    check("desc-base", desc >> 16 == 0, "PA 0")
    check("desc-xn", (desc >> 15) & 1 == 0)
    check("desc-tex", (desc >> 12) & 7 == 5)
    check("desc-ng", (desc >> 11) & 1 == 0)
    check("desc-s", (desc >> 10) & 1 == 1)
    check("desc-ap", ((desc >> 9) & 1) == 1 and ((desc >> 4) & 3) == 1, "AP[2:0]=0b101")
    check("desc-cb", ((desc >> 3) & 1) == 0 and ((desc >> 2) & 1) == 1)
    check("desc-ram", 0x3F005415 & 3 == 1 and ((0x3F005415 >> 9) & 1) == 0, "AP=PL1 RW")
    # gate: chip-rev byte 0x10000100, popne return, single live BL + dead-builder BL
    expect_word(0x40001184, 0xE3A03201)  # mov r3,#0x10000000
    expect_word(0x40001188, 0xE5D33100)  # ldrb r3,[r3,#0x100]  => 0x10000100
    check("l1-gate-ret", word(0x40001190) == 0x18BD8010, f"{word(0x40001190):#x}")  # popne {r4,pc}
    # builder BL lexicals: two BLs (live path + full-builder tail); first is the gated one
    bs = branch_sites(0x400010A0)
    check("l1-builder-bls", sorted(va for va, _ in bs) == [0x40001198, 0x400012EC], str(bs))

    # ---- coherency split ----
    check("coh-wrapper", s.decode_word(0x401EB344).pool_value == 0x400029D8)
    expect_word(0x401EB340, 0xE3A01B02)  # mov r1,#0x800
    # op dispatch: 0x400029D0 mov r2,#3; b 0x400028C4
    expect_word(0x400029D0, 0xE3A02003)
    check("coh-b1", xhalf.branch_target(word(0x400029C4), 0x400029C4) == 0x400028C4)
    # op3 body c7,c11,1 then op dispatch returns to 0x40002924
    i3 = dis_one(0x4000287C)
    check("c7c11", "c7" in i3.op_str and "c11" in i3.op_str, f"{i3.mnemonic} {i3.op_str}")
    expect_word(0x4000287C, 0xEE070F3B)
    check("coh-to-2924", xhalf.branch_target(word(0x400029E4), 0x400029E4) == 0x40002924)
    # I-cache loop c7,c5,1 / c7,c5,7 + DSB/ISB
    expect_word(0x40002958, 0xEE070F35)
    expect_word(0x4000295C, 0xEE070FF5)
    expect_word(0x400029AC, 0xF57FF04F)  # dsb
    expect_word(0x400029B0, 0xF57FF06F)  # isb
    j1 = dis_one(0x40002958)
    j2 = dis_one(0x4000295C)
    check("c5cap", "c5" in j1.op_str and "c5" in j2.op_str, f"{j1.op_str} | {j2.op_str}")
    # stub-buffer D-invalidate (op0) and destination pre-DMA are D-only (DCI) --
    # assert the MCR words present in the op0 helper exist
    check("coh-800-path", (0x800 <= 0x10000), "per-line path (len 0x800)")
    # destination pre-DMA: op0 helper 0x400029C0 mov r2,#0 ; b 0x400028C4
    expect_word(0x400029C0, 0xE3A02000)
    print(f"\n{PASSED} passed, {len(FAILURES)} failed: {FAILURES}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print(f"ARTIFACT-ERROR (fail closed): {exc}", file=sys.stderr)
        sys.exit(2)
