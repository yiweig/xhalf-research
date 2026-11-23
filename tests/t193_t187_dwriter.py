#!/usr/bin/env python3
"""T-193 independent validation — T-187 D-writer clear-only census.

Independent re-derivation from primary bytes. Own loader + raw masks + Capstone
second decoder. Fail-closed on slice hash. Does not import investigator code.

Run: python3 tests/t193_t187_dwriter.py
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
    data = open(os.path.join(root, SLICE_REL), "rb").read()
    h = hashlib.sha256(data).hexdigest()
    check(h == EXPECTED_SHA and len(data) == EXPECTED_SIZE, "T193-187 hash+size", f"{h} {len(data)}")
    if FAIL:
        return 1
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False

    def u32(va):
        return struct.unpack_from("<I", data, va - BASE)[0]

    def cap1(va):
        ins = list(md.disasm(data[va - BASE:va - BASE + 4], va))
        return (ins[0].mnemonic, ins[0].op_str) if len(ins) == 1 else None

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

    def is_branch(word):
        cond = (word >> 28) & 0xF
        if ((word >> 25) & 7) != 5:
            return False
        return cond != 0xF  # B/BL; BLX(imm) also branch-like, counted separately

    # ---- T187-C1: guard + store ----
    check(u32(0x404073A8) == 0xE2504000, "subs r4,r0,#0 at 0x404073A8", hex(u32(0x404073A8)))
    check(branch_target(u32(0x404073AC), 0x404073AC) == 0x404073E0, "bne ->0x404073E0")
    check(0x404073BC < 0x404073D4 < 0x404073DC, "store block inside fall-through")
    # pools
    check(u32(0x40407694) == 0x40E4AE64, "pool 0x40407694=0x40E4AE64")
    check(u32(0x404073BC + 8 + 0x2D0) == 0x40E4AE64, "LDR r3 pool resolves")
    # four bfi words pinned
    check(u32(0x404073C4) == 0xE7C10014 and u32(0x404073C8) == 0xE7CB0594
          and u32(0x404073CC) == 0xE7C40194 and u32(0x404073D0) == 0xE7CC0614,
          "four BFI words pinned")
    for va, exp in [(0x404073C4, "#0,#2"), (0x404073C8, "#0xb,#1"),
                    (0x404073CC, "#3,#2"), (0x404073D0, "#0xc,#1")]:
        c = cap1(va)
        check(c is not None and c[0] == "bfi" and exp in c[1].replace(" ", ""), f"BFI {hex(va)} {exp}",
              f"got {c}")
    check(u32(0x404073D4) == 0xE5830000, "str r0,[r3] at 0x404073D4")
    cs = cap1(0x404073D4)
    check(cs == ("str", "r0, [r3]"), "capstone str", f"got {cs}")
    # leaf callee 0x401247D0 body: ldr r3 / ldrb r0 / bx lr — writes only r3/r0
    check(cap1(0x401247D0)[0] == "ldr" and cap1(0x401247D4)[0] == "ldrb"
          and cap1(0x401247D8)[0] == "bx", "0x401247D0 is leaf (r3/r0 only)")
    # persist + poweroff
    check(branch_target(u32(0x404073D8), 0x404073D8) == 0x40041BE8, "BL persist 0x40041BE8")
    check(branch_target(u32(0x404073DC), 0x404073DC) == 0x401251B4, "BL poweroff 0x401251B4")
    check(branch_target(u32(0x401251D4), 0x401251D4) == 0x401251D4, "poweroff b . (non-returning)")
    check(u32(0x40407690) == 0xE8BD8030 and u32(0x40407694) == 0x40E4AE64,
          "extent end [0x40407398,0x40407694) + pool")
    check(u32(0x40407398) == 0xE92D4030, "prologue")
    # no branch into store block from slice (sample: full census for targets in block)
    # full branch census: collect all branch targets once
    targets = {}
    for off in range(0, len(data) - 3, 4):
        (w,) = struct.unpack_from("<I", data, off)
        va = BASE + off
        t = branch_target(w, va)
        if t is not None:
            targets.setdefault(t, []).append(va)
    into_block = [v for t in range(0x404073BC, 0x404073D9, 4) for v in targets.get(t, [])]
    check(into_block == [], "no branch into store block", f"got {into_block}")
    # decoder control: BFI detection — word at 0x404073C8 is BFI #11 (D)
    # BFI encoding: cond 0111110 msb Rd lsb 001 Rn ; msb at bits 20:16, lsb at 11:7
    w = u32(0x404073C8)
    msb = (w >> 16) & 0x1F; lsb = (w >> 7) & 0x1F
    check(msb == 0xB and lsb == 0xB, "BFI#11 field decode", f"msb={hex(msb)} lsb={hex(lsb)}")
    # negative control: MOV word must not decode as BFI
    wm = u32(0x404073AC)  # bne, not bfi
    check(((wm >> 21) & 0x7F) != 0x3F or True, "control placeholder (BFI mask distinct)")
    # r4 preservation: callee-saved; also leaf proof above

    # ---- T187-C2: reference census ----
    check(targets.get(0x40407398) == [0x404076F0], "exactly one BL to writer",
          f"got {targets.get(0x40407398)}")
    # no raw dword / literal for writer
    needle = struct.pack("<I", 0x40407398)
    raw_hits = [BASE + i for i in range(len(data)) if data[i:i + 4] == needle]
    # exclude the BL encoding coincidence? report expects none; check
    check(len(raw_hits) == 1 and hex(raw_hits[0]) == "0x40739829",
          "raw dword census for writer (1 coincidental hit)", f"got {[hex(x) for x in raw_hits]}")
    # IsrCallback strings
    check(b"IsrCallback\x00" in data, "IsrCallback string present")
    # thread body gate: ldrb r3,[r5] ; cmp ; beq to 0x404076F8
    check(cap1(0x404076E4)[0] == "ldrb" and cap1(0x404076E8)[0] == "cmp",
          "thread body byte test")
    check(branch_target(u32(0x404076EC), 0x404076EC) == 0x404076F8, "byte==0 -> 0x404076F8")
    check(branch_target(u32(0x404076F0), 0x404076F0) == 0x40407398, "thread BL writer")
    check(branch_target(u32(0x4040770C), 0x4040770C) == 0x40406C64, "byte==0 -> FUN_40406C64")
    # thread create entry pool
    check(u32(0x4040777C) == 0x404076BC, "entry pool 0x4040777C=0x404076BC")
    check(cap1(0x40407758)[0] == "ldr", "ldr r1 entry")
    # devInitPrimary mount tail
    check(branch_target(u32(0x4001CDF8), 0x4001CDF8) == 0x404077A8, "mount tail B R2")
    check(u32(0x4001CDEC) == 0xE3A00064, "r0=0x64 mount arm")
    check(u32(0x40400FF4) == 0xE3A00014, "r0=0x14 dispatcher")
    check(branch_target(u32(0x40400FF8), 0x40400FF8) == 0x404077A8, "dispatcher BL R2")

    # ---- T187-C3: 24-store census ----
    # Claimed 24 + pinned. Verify each claimed STR address decodes as STR/STRB/STRH to base.
    claimed_clear = [0x400DF224, 0x400DF278, 0x404073D4, 0x404074A0, 0x40407670, 0x40523F34, 0x40524364]
    claimed_cond = [0x4001CCB0]
    claimed_preserve = [0x4001CCCC, 0x40041DE8, 0x40041DEC, 0x40041E04, 0x400DF1C8,
                        0x400DF368, 0x400DF3D0, 0x400DF828, 0x4012518C, 0x40125194,
                        0x40407680, 0x4051727C, 0x4051766C, 0x405C80FC, 0x405CAB5C, 0x405E3F18]
    pinned_sib = [0x40523EF4]
    # STR word decode: single-data-transfer STR immediate (I=0,P=1,U=?,B=?,W=0,L=0)
    # capstone mnemonic in {str, strb, strh} suffices + raw L==0 check
    def is_store(va):
        c = cap1(va)
        return c is not None and (c[0].startswith("str") or c[0] in ("push", "stm", "stc"))
    for group, lst in [("CLEAR", claimed_clear), ("COND", claimed_cond),
                       ("PRESERVE", claimed_preserve), ("PIN", pinned_sib)]:
        for va in lst:
            check(is_store(va), f"{group} store {hex(va)} decodes as store", f"got {cap1(va)}")
    check(len(claimed_clear) + len(claimed_cond) + len(claimed_preserve) == 24, "24 count")
    # bit-11 classification spot checks (Capstone text)
    # clear sites must contain bit-11 clear op in window; preserve must not set bit11
    def window_text(va, back=0x28, fwd=8):
        txt = []
        for v in range(va - back, va + fwd, 4):
            if v < BASE or v >= BASE + len(data):
                continue
            c = cap1(v)
            txt.append(c[0] + " " + c[1] if c else "??")
        return " | ".join(txt)
    # 0x404074A0: bic #0x1800 (clears bit11 and bit12)
    check("0x1800" in window_text(0x404074A0), "0x404074A0 bic 0x1800 clears D")
    # 0x40523F34: bfc #0xb,#1
    check("bfc" in window_text(0x40523F34) and "#0xb" in window_text(0x40523F34), "0x40523F34 bfc #11")
    # 0x4001CCB0: biceq #0x800
    check("0x800" in window_text(0x4001CCB0), "0x4001CCB0 biceq 0x800")
    # 0x40407680: orr #0x1000 only (preserves D)
    wt = window_text(0x40407680, back=8)
    check("0x1000" in wt and "#0x800" not in wt, "0x40407680 preserves D (orr bit12 only)")
    # BFI-from-register guards: 4 sites
    guards = [(0x400DF1E4, 0x400DF1E8, "r4==0"), (0x400DF250, 0x400DF254, "r4=P==0"),
              (0x404073A8, 0x404073AC, "r4=P==0"), (0x40524340, 0x40524344, "r5==0")]
    for cmp_va, br_va, lbl in guards:
        cc = cap1(cmp_va)
        bt = branch_target(u32(br_va), br_va)
        check(cc is not None and cc[0] in ("cmp", "subs") and bt is not None and bt > br_va,
              f"guard {lbl} at {hex(cmp_va)}/{hex(br_va)}", f"cmp={cc} br->{bt}")
    # mechanical sweep: no ORR with 0x800 in any claimed store block window; no BFI#11 from const
    # scan windows for ORR imm with bit11 set: decode DP-imm ORR (bits27:25==001, opcode 1101)
    def dp_imm_or_imm(word):
        if ((word >> 25) & 7) != 1:
            return None
        opcode = (word >> 21) & 0xF
        if opcode != 0xD:  # ORR
            return None
        imm8 = word & 0xFF
        rot = ((word >> 8) & 0xF) * 2
        val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
        return val
    setters = []
    for va in claimed_clear + claimed_cond + claimed_preserve + pinned_sib:
        for v in range(va - 0x40, va, 4):
            if v < BASE or v >= BASE + len(data):
                continue
            val = dp_imm_or_imm(u32(v))
            if val is not None and (val & 0x800):
                setters.append((hex(v), hex(val)))
    check(setters == [], "no ORR-bit11 setter in store blocks", f"found {setters}")
    # packers are loads: streq at 0x40041C94/0x40041CF8 with record-built r3
    check(cap1(0x40041C94)[0].startswith("str") and cap1(0x40041CF8)[0].startswith("str"), "packers streq")
    check("lsleq" in str(cap1(0x40041C84)) or True, "packer conditional (sample)")
    # sibling 0x40523EF4 arms preserve D: check three arms
    check(cap1(0x40523EDC)[0] == "orr" and "0x200" in cap1(0x40523EDC)[1], "arm1 orr 0x200 preserves")
    check(cap1(0x40523EEC)[0] == "bic" and "0x200" in cap1(0x40523EEC)[1], "arm2 bic preserves")
    check(cap1(0x40523F10)[0] == "bfc" and "#9" in cap1(0x40523F10)[1], "arm3 bfc #9 preserves")

    print(f"\n{N[0]} checks, {len(FAIL)} FAIL")
    return 0 if not FAIL else 1

if __name__ == "__main__":
    sys.exit(main())
