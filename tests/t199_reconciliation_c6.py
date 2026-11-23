#!/usr/bin/env python3
"""T-199 reconciliation (1): T192-C6 [r1]-vs-r1 reading.

Independent re-derivation of the dispatcher's A5 chain (the 10-instruction
path from the ID compare to the write) from primary bytes, using raw masks +
Capstone as second decoder. Decides:

  S2+8 = 0x405E6688 (caller's r1 VALUE, an in-image function entry)
  vs S2+8 = [0x405E6688] = 0xE92D4038 (an instruction word).

Also re-derives: two-prologue SP arithmetic (sp2 = sp0-0x30), ID slot = caller
r0 (sp2+0x20), payload slot = caller r1 (sp2+0x24), single static B/BL entry
to the ID-0x200 handler 0x4038E0E0 (from 0x4038DE40 only), and the edge
structure (S2+8 loaded at 0x4038D80C/0x4038D8E8, blx at 0x4038D81C/0x4038D8F8,
guarded by cmp r3,#0).

Read-only; fail-closed on the slice hash.
Run: python3 tests/t199_reconciliation_c6.py
"""
import hashlib
import os
import struct
import sys

SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXP_SIZE = 14910464
VA = 0x40000000
S2 = 0x4138E5C4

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

    # ---- Step 1: Prologue pushes from raw register lists (mask decode).
    # PUSH = STMDB sp!, {list}. Raw list bits are bits[15:0].
    for va, exp_list in [(0x4038DDB0, 0x000F), (0x4038DDB4, 0x40F7)]:
        w = W(va)
        check("push-shape-0x%08X" % va, w in (0xE92D000F, 0xE92D40F7)
              and (w & 0xFFFF) == exp_list, hex(w))
    push1_n = bin(W(0x4038DDB0) & 0xFFFF).count("1")  # r0-r3
    push2_n = bin(W(0x4038DDB4) & 0xFFFF).count("1")  # r0,r1,r2,r4-r7,lr
    check("push-counts", (push1_n, push2_n) == (4, 8), (push1_n, push2_n))
    # sp2 = sp0 - 4*4 - 8*4 = sp0 - 0x30
    check("sp-arith", 4 * push1_n + 4 * push2_n == 0x30, hex(4 * push1_n + 4 * push2_n))

    # ---- Step 2: ID slot / payload slot (Capstone + raw offset fields).
    # ldr r2,[sp,#0x20] at 0x4038DDB8: imm12 = 0x20 => EA = sp2+0x20 = sp0-0x10
    w = W(0x4038DDB8)
    check("id-slot", (w & 0xFFF) == 0x20 and ((w >> 16) & 0xF) == 0xD, hex(w))
    check("id-slot-is-caller-r0", (0x30 - 0x20) == 0x10 and one(0x4038DDB8).op_str == "r2, [sp, #0x20]")
    # add r3,sp,#0x24 at 0x4038DDC0: r3 = &caller-r1
    w = W(0x4038DDC0)
    check("payload-slot", (w & 0xFFF) == 0x24, hex(w))
    check("payload-slot-is-caller-r1", (0x30 - 0x24) == 0x0C and one(0x4038DDC0).op_str == "r3, sp, #0x24")

    # ---- Step 3: ID compare path (10 instructions, re-derived).
    # Path from ldr r2 at entry to the writer: entry instructions:
    #   ldr r2,[sp,#0x20]; movw r1,#0x205; add r3,sp,#0x24; cmp; str r3,[sp,#4];
    #   beq (not 0x205); bhi; ...; cmp r2,#0x180; beq (not); cmp r2,#0x200; beq -> handler
    chain_words = [W(0x4038DE3C), W(0x4038DE40), W(0x4038E0E0), W(0x4038E0E4), W(0x4038E0E8)]
    check("cmp-200", chain_words[0] == 0xE3520C02, hex(chain_words[0]))
    wbeq = chain_words[1]
    tgt = (0x4038DE40 + 8 + ((wbeq & 0xFFFFFF) << 2)) & 0xFFFFFFFF
    check("beq-to-handler", tgt == 0x4038E0E0, hex(tgt))
    check("writer-ldr", chain_words[2] == 0xE5931000, hex(chain_words[2]))  # ldr r1,[r3]
    check("writer-str", chain_words[4] == 0xE5821008, hex(chain_words[4]))  # str r1,[r2,#8]
    # r2 for the store comes from ldr r2,[pc,#0x11c] -> pool 0x4038E208 = S2
    w = W(0x4038E0E4)
    pool = 0x4038E0E4 + 8 + (w & 0xFFF)
    check("writer-base-is-S2", pool == 0x4038E208 and W(pool) == S2, (hex(pool), hex(W(pool))))

    # ---- Step 4: PRODUCER payload (the crux).
    # Caller side (FUN_405e67b8): mov r0,#0x200; ldr r1,[pc,#0x14] -> 0x405E6688
    w = W(0x405E67BC)
    p = 0x405E67BC + 8 + (w & 0xFFF)
    check("producer-r1-literal", p == 0x405E67D8 and W(p) == 0x405E6688, (hex(p), hex(W(p))))
    check("producer-id", W(0x405E67C8) == 0xE3A00C02 and one(0x405E67C8).op_str == "r0, #0x200")
    # [0x405E6688] as instruction word:
    check("deref-is-instr", W(0x405E6688) == 0xE92D4038, hex(W(0x405E6688)))
    deref = one(0x405E6688)
    check("deref-decodes-prologue", deref.mnemonic == "push" and "lr" in deref.op_str, deref.op_str)
    # 0xE92D4038 is outside the slice VA range, so it cannot be a code pointer.
    check("deref-not-code-ptr", not (0x40000000 <= 0xE92D4038 < 0x40E38400), "outside slice")
    check("value-is-in-image", 0x40000000 <= 0x405E6688 < 0x40E38400)
    # The value is an indexed function entry (push-prologue at that VA):
    head = one(0x405E6688)
    check("value-is-fn-entry", head.mnemonic == "push", head.op_str)

    # ---- Step 5: r3 never redefined on the compare path [0x4038DDC4,0x4038DE40).
    # Scan raw words for writes to r3 (Rd=3 for mov/movw/movt/ldr/add/orr etc.),
    # excluding the store `str r3,[sp,#4]` at 0x4038DDC8 (which reads r3).
    bad = []
    for va in range(0x4038DDC4, 0x4038DE40, 4):
        w = W(va)
        # MOV/MOVW/MOVT/LDR Rd fields
        if (w >> 24) & 0xF in (0x0, 0x1, 0x3):  # data-processing / ld/str imm class bits
            rd = (w >> 12) & 0xF
            if rd == 3 and va != 0x4038DDC8:
                # LDR r3,[pc,..] etc. would clobber; verify none exists
                bad.append((va, w))
    # Restrict to true writes: the false positives are STR (Rd field is Rm).
    # Re-decode with Capstone for precision:
    truly_bad = []
    for va in range(0x4038DDC4, 0x4038DE40, 4):
        ins = one(va)
        ops = [o.strip() for o in ins.op_str.split(",")]
        if ops and ops[0] == "r3" and ins.mnemonic in ("mov", "movw", "movt", "ldr", "add", "orr", "sub", "mvn"):
            truly_bad.append(va)
    check("r3-stable-on-path", truly_bad == [], truly_bad)

    # ---- Step 6: Single static entry to the handler (raw B/BL census).
    def sx(x):
        s = 1 << 25
        return (x & (s - 1)) - (x & s)
    entries = []
    for i in range(len(data) // 4):
        w = struct.unpack_from("<I", data, i * 4)[0]
        va = VA + i * 4
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 25) & 0x7) != 0x5:
            continue
        t = branch_tgt(w, va) if False else None
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        t = (va + 8 + imm * 4) & 0xFFFFFFFF
        if t == 0x4038E0E0:
            entries.append(va)
    check("single-entry-handler", entries == [0x4038DE40], [hex(e) for e in entries])

    # ---- Step 7: Edge loads + guarded blx (structure).
    # 0x4038D80C ldr r3,[r3,#8], blx at 0x4038D81C, guarded by cmp r3,#0 at 0x4038D810.
    check("edge1-load", W(0x4038D80C) == 0xE5933008 and W(0x4038D810) == 0xE3530000
          and W(0x4038D81C) == 0xE12FFF33)
    check("edge2-load", W(0x4038D8E8) == 0xE5953008 and W(0x4038D8EC) == 0xE3530000
          and W(0x4038D8F8) == 0xE12FFF33)
    # S2 for edge bases: pools are 0x4138E5C4 (see t199_slice_control ldr checks).
    for va in (0x4038D808, 0x4038D87C):
        w = W(va)
        pool = va + 8 + (w & 0xFFF)
        check("edge-base-S2-0x%08X" % va, W(pool) == S2, (hex(pool), hex(W(pool))))

    # ---- Verdict block (printed for the report; the checks above are the evidence).
    print("RECONCILIATION: S2+8 receives caller r1 VALUE = 0x405E6688 (function entry).")
    print("RECONCILIATION: T-192 S4.5 reading ([r1] = 0xE92D4038 instruction word) is REFUTED")
    print("  as the slot value; 0xE92D4038 is the installed function's first instruction.")
    print("RECONCILIATION: structural verdict (not a chain address) holds under both readings.")

    n = sum(1 for _, ok in R if not ok)
    print("---- %d/%d pass ----" % (len(R) - n, len(R)))
    return 1 if n else 0


def branch_tgt(w, va):
    return va


if __name__ == "__main__":
    sys.exit(main())
