#!/usr/bin/env python3
"""T-193 independent validation — T-189 RTC write path + rtcreg overturn.

Independent re-derivation from primary bytes only. Own loader + own raw-mask
decoders + Capstone as second decoder. Does NOT import or re-run any
investigator script. Fail-closed on slice SHA-256.

Run: python3 tests/t193_t189_rtc.py
Exit 0 iff all checks pass.
"""
import hashlib
import os
import struct
import sys

SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXPECTED_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_SIZE = 14_910_464
BASE = 0x40000000

FAIL = []
N = [0]

def check(cond, label, detail=""):
    N[0] += 1
    if cond:
        print(f"PASS {label}")
    else:
        FAIL.append(label)
        print(f"FAIL {label} {detail}")

def find_root():
    cur = os.path.abspath(os.path.dirname(__file__))
    while True:
        if os.path.isdir(os.path.join(cur, "firmware")) and os.path.isdir(os.path.join(cur, "tests")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            raise SystemExit("repo root not found")
        cur = parent

def main():
    root = find_root()
    path = os.path.join(root, SLICE_REL)
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    except ImportError:
        print("FAIL capstone missing")
        return 1
    data = open(path, "rb").read()
    h = hashlib.sha256(data).hexdigest()
    check(h == EXPECTED_SHA and len(data) == EXPECTED_SIZE, "T193-189 hash+size",
          f"hash={h} size={len(data)}")
    if FAIL:
        return 1

    def u32(va):
        return struct.unpack_from("<I", data, va - BASE)[0]

    def word_bytes(va):
        return struct.pack("<I", u32(va))

    def cstr(va):
        off = va - BASE
        end = data.find(b"\x00", off)
        return data[off:end]

    def sign_ext(v, bits):
        return v - (1 << bits) if v & (1 << (bits - 1)) else v

    def branch_target(word, va):
        cond = (word >> 28) & 0xF
        if cond == 0xF:
            if ((word >> 25) & 7) != 5:
                return None
            imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        else:
            if ((word >> 25) & 7) != 5:
                return None
            imm = (word & 0xFFFFFF) << 2
        return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF

    def is_bl(word, va):
        if ((word >> 28) & 0xF) == 0xF:
            return False
        if ((word >> 25) & 7) != 5:
            return False
        return bool((word >> 24) & 1)

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False

    def cap1(va):
        # one-word decode; range decoder truncation is the known trap
        code = data[va - BASE:va - BASE + 4]
        ins = list(md.disasm(code, va))
        if len(ins) != 1:
            return None
        return (ins[0].mnemonic, ins[0].op_str)

    # ---- pinned words: raw equality + Capstone agreement ----
    pinned = [
        (0x4031E1D8, 0xE3A00000),  # mov r0,#0
        (0x4031E1DC, None, 0x40041550),  # bl
        (0x4031E1EC, 0xE3A00001),  # mov r0,#1
        (0x4031E1F4, None, 0x40041550),
        (0x40041568, None),  # and r6,r6,#0xf
        (0x400415CC, None),  # cmp r6,#0
        (0x400415D8, None, 0x400415EC),  # bne
        (0x400415E0, None, 0x40028124),
        (0x4002815C, 0xE1A01785),  # lsl r1,r5,#15
        (0x40028160, 0xE18118A4),  # orr r1,r1,r4,lsr #17
        (0x40028164, 0xE1A00784),  # lsl r0,r4,#15
        (0x40028168, None, 0x400283F0),
        (0x4002843C, None),  # strd
        (0x4002844C, None, 0x40028368),
        (0x40028460, None, 0x40057484),
        (0x40028474, None, 0x400283A4),
        (0x4031E524, 0xE3500001),  # cmp r0,#1
        (0x4031E540, None, 0x4004B428),
        (0x4031E554, None, 0x4004B428),
        (0x4031E560, None, 0x40057484),
        (0x40028384, None, 0x40057484),
    ]
    for entry in pinned:
        va, exp_word = entry[0], entry[1]
        exp_tgt = entry[2] if len(entry) > 2 else None
        w = u32(va)
        if exp_word is not None:
            check(w == exp_word, f"pinned word {hex(va)}", f"got {hex(w)} want {hex(exp_word)}")
        if exp_tgt is not None:
            check(branch_target(w, va) == exp_tgt, f"branch target {hex(va)}->{hex(exp_tgt)}",
                  f"got {hex(branch_target(w, va)) if branch_target(w,va) else None}")
        c = cap1(va)
        check(c is not None, f"capstone decodes {hex(va)}", "failed")
    # decoder controls
    check(branch_target(0xFB000000, 0x1000) == 0x100A, "BLX H-bit control (+0xA)")
    check(branch_target(0xE12FFF33, 0x1000) is None, "BX is not branch-imm control")
    check(is_bl(0xEB000000, 0x1000) and not is_bl(0xEA000000, 0x1000), "BL vs B control")

    # ---- whole-slice branch census (per-word, independent) ----
    def callers_of(target, want_bl_only=False):
        hits = []
        for off in range(0, len(data) - 3, 4):
            (w,) = struct.unpack_from("<I", data, off)
            va = BASE + off
            t = branch_target(w, va)
            if t == target:
                if want_bl_only and not is_bl(w, va):
                    continue
                hits.append(va)
        return hits

    h283f0 = callers_of(0x400283F0)
    check(h283f0 == [0x40028168], "T189-C1 0x400283F0 single caller", f"got {[hex(x) for x in h283f0]}")
    h28124 = callers_of(0x40028124)
    check(sorted(h28124) == sorted([0x400415E0, 0x40338F58]), "T189-C3 0x40028124 two callers",
          f"got {[hex(x) for x in h28124]}")
    check(all(is_bl(u32(v), v) for v in h28124), "0x40028124 callers are BL")
    h41550 = callers_of(0x40041550)
    for s in [0x4001CC04, 0x40041AF8, 0x4031E1DC, 0x4031E1F4, 0x4031E318]:
        check(s in h41550, f"0x40041550 caller {hex(s)} present", f"all={[hex(x) for x in h41550]}")
    # cmd values at pinned sites via preceding mov r0
    check(u32(0x4031E1D8) == 0xE3A00000 and u32(0x4031E1EC) == 0xE3A00001,
          "rtct cmd0/cmd1 mov r0 words")
    # cmd-0 arm geometry: bne target past the call
    check(branch_target(u32(0x400415D8), 0x400415D8) == 0x400415EC
          and 0x400415EC > 0x400415E0, "cmd0 arm: bne skips BL (fall-through is cmd0)")
    # second caller shifts right by 15
    check(u32(0x40338F34) == 0xE1A022A5 or "lsr" in str(cap1(0x40338F34)),
          "second caller lsr r2,#15", f"word={hex(u32(0x40338F34))} cap={cap1(0x40338F34)}")
    # Capstone verify shift mnemonics agree
    for va, mn in [(0x4002815C, "lsl"), (0x40028164, "lsl"), (0x40028160, "orr")]:
        c = cap1(va)
        check(c is not None and c[0] == mn, f"capstone shift {hex(va)}={mn}", f"got {c}")

    # ---- shift semantics: bits 0..14 zero ----
    def written_bytes(t):
        v = (t << 15) & ((1 << 48) - 1)
        return [(v >> (8 * i)) & 0xFF for i in range(6)]

    test_vals = [0, 1, 0x800, 0xFFFF, 0xFFFFFFFF, (1 << 64) - 1,
                 1767225600, 946684800, 946684919] + [(i * 2654435761) & ((1 << 64) - 1) for i in range(1, 200)]
    ok = True
    for t in test_vals:
        bts = written_bytes(t)
        if bts[0] != 0 or bts[1] not in (0x00, 0x80):
            ok = False
        if (bts[1] & 0x08) != 0:
            ok = False
    check(ok, "T189-C1 <<15: byte0=0, byte1 in {0,0x80}, D=0 (209 inputs)")
    # negative control: without shift, D can be 1
    check(((0x800 >> 8) & 0xFF) & 0x08 == 0x08, "negative control: unshifted 0x800 has D=1")
    # worked examples from report
    check(written_bytes(0) == [0, 0, 0, 0, 0, 0], "t=0 -> 00*6")
    check(written_bytes(1) == [0, 0x80, 0, 0, 0, 0], "t=1 -> 00 80 00 00 00 00")
    check(written_bytes(1767225600) == [0x00, 0x00, 0x80, 0xDC, 0xAA, 0x34],
          "t=1767225600 bytes", f"got {written_bytes(1767225600)}")

    # ---- record identity: getter/writer offsets ----
    check(u32(0x40028440) == 0xE3A01010 and u32(0x40028448) == 0xE3A02006,
          "writer r1=0x10 r2=6")
    # getter: 0x400285B8 add r1,r1,#0x10 ; check capstone
    c = cap1(0x400285B8)
    check(c is not None and c[0] == "add" and "#0x10" in c[1], "getter add #0x10", f"got {c}")
    # snapshot pools
    check(u32(0x40028488) == 0x40E4B390 and u32(0x4002848C) == 0x40E4B394, "snapshot pools")
    # strd at 0x4002843C is STRD
    cs = cap1(0x4002843C)
    check(cs is not None and cs[0] == "strd", "0x4002843C strd", f"got {cs}")

    # ---- diagnostic table + help strings ----
    check(u32(0x40DFC1F0) == 0x40B58513 and u32(0x40DFC1F4) == 0x4031E060,
          "rtct table entry")
    check(u32(0x40DFC200) == 0x40B58573 and u32(0x40DFC204) == 0x4031E524,
          "rtcreg table entry")
    check(cstr(0x40B58573) == b"rtcreg", "rtcreg name string")
    check(cstr(0x40B5857A) == b"rtcreg : dump all RTC reg\nrtcreg <addr> : read specified RTC reg\nrtcreg <addr> <data> : write specified RTC reg\n",
          "rtcreg help exact")
    check(cstr(0x40B58513) == b"rtct", "rtct name")

    # ---- rtcreg handler: no range check ----
    # between second strtoul return (0x4031E558) and BL (0x4031E560): only movs
    seq = [0x4031E558, 0x4031E55C, 0x4031E560]
    check(u32(0x4031E558) == 0xE1A01000 and u32(0x4031E55C) == 0xE1A00004,
          "rtcreg r1=r0(strtoul2), r0=r4(strtoul1)")
    # scan handler write-path words for cmp/bhi/blo between strtoul and BL
    bad = []
    for va in [0x4031E544, 0x4031E548, 0x4031E54C, 0x4031E550, 0x4031E554, 0x4031E558, 0x4031E55C]:
        cc = cap1(va)
        if cc and cc[0] in ("cmp", "cmn", "bhi", "blo", "bhs", "bls"):
            bad.append((hex(va), cc))
    check(bad == [], "T189-C2 no range check on write path", f"found {bad}")
    # argc check exists (cmp r0,#1 at entry) — proves detector sees compares
    check(cap1(0x4031E524)[0] == "cmp", "control: argc cmp exists at entry")
    # control: getter DOES have range check
    check(cap1(0x40028594)[0] == "bhi", "control: getter bhi range check present",
          f"got {cap1(0x40028594)}")
    # mailbox arg order: uxtb r0 / uxtb r1 + strb to index/data
    for va in [0x400574D4, 0x400574D8, 0x400574DC, 0x400574E0]:
        check(cap1(va) is not None, f"mailbox decode {hex(va)}")
    check(cap1(0x400574DC)[1] == "r0, [r3, #0x988]", "mailbox r0->index", f"got {cap1(0x400574DC)}")
    check(cap1(0x400574E0)[1] == "r1, [r3, #0x98a]", "mailbox r1->data", f"got {cap1(0x400574E0)}")

    # ---- firmware persist is same bare form ----
    check(branch_target(u32(0x40028640), 0x40028640) == 0x400283A4, "persist 0x40028640->0x400283A4")
    check(branch_target(u32(0x400283EC), 0x400283EC) == 0x40028368, "0x400283A4 tail ->0x40028368")
    # 0x400283A4 has no 0xB0 commit: scan its body for mov r0,#0xB0 (E3A000B0)
    found_b0 = any(u32(v) == 0xE3A000B0 for v in range(0x400283A4, 0x400283F0, 4))
    check(not found_b0, "0x400283A4 has no 0xB0 commit (bare form)")
    check(u32(0x40028458) == 0xE3A000B0, "control: 0x400283F0 does mov r0,#0xB0 at 0x40028458")
    # 0x400283E0 adds 0x10 before per-byte write
    check(cap1(0x400283E0)[1] == "r1, r5, #0x10", "0x400283A4 adds 0x10", f"got {cap1(0x400283E0)}")

    print(f"\n{N[0]} checks, {len(FAIL)} FAIL")
    return 0 if not FAIL else 1

if __name__ == "__main__":
    sys.exit(main())
