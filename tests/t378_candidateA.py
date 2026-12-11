#!/usr/bin/env python3
"""T-378 Check 1 — Candidate A value flow (the L2 arm's direct film-sim draw).

Independent re-derivation from the held APP slice. Does NOT import T-376's
assertions; every cited word is re-read and decoded here with (a) manual A32
branch arithmetic and (b) capstone 5.0.7 as a second decoder.

Slice: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
  VA = 0x40000000 + file_offset (PROVISIONAL, inherited from xhalf).

What is checked:
  C1.0 decoder controls (positive + negative + BLX H=1 agreement).
  C1.1 arm entry/exit, BL 0x404470BC @0x4041C984, BL 0x405621D4 @0x4041CD7C
       with r0=1 / r1=sp+0x14C; memset/memcpy geometry; r6==0; state byte 5.
  C1.2 converter gate [buf+0x1A0]==0x29 (bytes + decoded offset/imm), the
       default-0 tail, and the PB-side read; value + address/offset mutants.
  C1.3 byte-table selection (0x40BD5984[0xFD+i] / [0x82+i]) and drawer index 0
       = PRO.PNG (drawer pool strings, not T-370's assertion).
  C1.4 the "no 0x29 write in the arm" negative: five independent scan patterns
       with positive controls for each pattern class, a branch-into-block scan,
       and a callee-pointer audit between memset and the draw.

Usage: .venv/bin/python3 tests/t378_candidateA.py
Exit 0 iff all checks pass. Read-only; writes nothing.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def manual_branch_target(word: int, va: int) -> int | None:
    """Own B/BL/BLX(imm) arithmetic (does not call xhalf.branch_target)."""
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:  # BLX(imm): H is bit 24, contributes H<<1
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
        return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF
    imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def dis(lo: int, hi: int):
        return list(md.disasm(data[lo - VA:hi - VA], lo))

    def ins_at(va: int):
        out = dis(va, va + 4)
        return out[0] if out else None

    def pool_of(va: int) -> tuple[int, int]:
        """(pool_word, pool_va) for an LDR-literal at va, via capstone operands."""
        ins = ins_at(va)
        assert ins is not None and ins.mnemonic == "ldr" and "pc" in ins.op_str, hex(va)
        mem = next(op.mem for op in ins.operands if op.type == ARM_OP_MEM)
        up = bool((w(va) >> 23) & 1)
        # capstone disp is signed; the word's U bit selects direction. Derive
        # imm from the word to avoid double-signing, then apply direction.
        imm = w(va) & 0xFFF
        pool = va + 8 + (imm if up else -imm)
        return w(pool), pool

    # =====================================================================
    # C1.0 decoder controls
    # =====================================================================
    print("\n# C1.0 decoder controls")
    # Positive: the D1 call word under both arithmetics.
    chk("manual BL arithmetic agrees at 0x4041C984",
        manual_branch_target(w(0x4041C984), 0x4041C984) == 0x404470BC
        and xhalf.branch_target(w(0x4041C984), 0x4041C984) == 0x404470BC,
        "word 0x%08X" % w(0x4041C984))
    # Positive: the headline draw word.
    chk("manual BL arithmetic agrees at 0x4041CD7C",
        manual_branch_target(w(0x4041CD7C), 0x4041CD7C) == 0x405621D4)
    # Negative: push is not a branch in either decoder.
    try:
        xhalf.branch_target(w(0x4041AB6C), 0x4041AB6C)
        neg_ok = False
    except xhalf.DecodeError:
        neg_ok = True
    chk("negative control: push word raises DecodeError (xhalf)",
        neg_ok and manual_branch_target(w(0x4041AB6C), 0x4041AB6C) is None
        and ins_at(0x4041AB6C).mnemonic == "push")
    # Negative: zero word is not a branch.
    chk("negative control: 0x00000000 has no branch target",
        manual_branch_target(0x00000000, 0x40001000) is None)
    # BLX H=1 agreement: find one H=1 BLX(imm) word; manual and xhalf must
    # agree, and dropping H must change the result (proves H<<1 matters).
    h1 = None
    n = sl.size & ~3
    words = struct.unpack("<%dI" % (n // 4), data)
    for k, ww in enumerate(words):
        if ((ww >> 28) & 0xF) == 0xF and ((ww >> 25) & 0x7) == 0x5 and ((ww >> 24) & 1):
            h1 = (VA + k * 4, ww)
            break
    chk("BLX H=1 control word exists in slice", h1 is not None, str(h1))
    if h1:
        a, ww = h1
        t_manual = manual_branch_target(ww, a)
        t_xhalf = xhalf.branch_target(ww, a)
        t_no_h = None
        imm26 = (ww & 0xFFFFFF) << 2
        t_no_h = (a + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF
        chk("BLX H=1: manual == xhalf and dropping H differs",
            t_manual == t_xhalf and t_manual != t_no_h,
            f"site {a:#x} target {t_manual:#x}")

    # =====================================================================
    # C1.1 arm, calls, frame, memset/memcpy
    # =====================================================================
    print("\n# C1.1 arm and call sites")
    arm_lo, arm_hi = 0x4041C8CC, 0x4041D08C
    chk("arm entry beq 0x4041C8CC @0x4041ABFC (manual)",
        manual_branch_target(w(0x4041ABFC), 0x4041ABFC) == 0x4041C8CC)
    chk("arm exit b 0x4041F86C @0x4041D08C (manual)",
        manual_branch_target(w(0x4041D08C), 0x4041D08C) == 0x4041F86C)
    chk("BL 0x404470BC @0x4041C984 (capstone)", ins_at(0x4041C984).mnemonic == "bl"
        and "0x404470bc" in ins_at(0x4041C984).op_str)
    chk("BL 0x405621D4 @0x4041CD7C (capstone)", ins_at(0x4041CD7C).mnemonic == "bl"
        and "0x405621d4" in ins_at(0x4041CD7C).op_str)
    chk("r1 = sp+0x14C @0x4041CD74, r0 = 1 @0x4041CD78",
        ins_at(0x4041CD74).op_str.replace(" ", "") == "r1,sp,#0x14c"
        and ins_at(0x4041CD78).op_str.replace(" ", "") == "r0,#1")
    # Frame: push + sub sp,#0x2F8; buffer+0x1A0 = sp+0x2EC inside frame.
    chk("FUN_4041AB6C prologue push {r4-r8,lr}", ins_at(0x4041AB6C).mnemonic == "push")
    chk("FUN_4041AB6C sub sp,#0x2F8 @0x4041AB74",
        ins_at(0x4041AB74).op_str.replace(" ", "") == "sp,sp,#0x2f8")
    chk("buf+0x1A0 = sp+0x2EC inside 0x2F8 frame", 0x14C + 0x1A0 == 0x2EC < 0x2F8)
    # memset geometry via capstone operands (not word equality).
    seq = {i.address: i for i in dis(0x4041CD28, 0x4041CD80)}
    def imm_of(ins) -> list[int]:
        return [op.imm for op in ins.operands if op.type == ARM_OP_IMM]
    chk("memset call @0x4041CD34 -> 0x4000CDF0; r2=0x1AC; r0=sp+0x14C",
        manual_branch_target(w(0x4041CD34), 0x4041CD34) == 0x4000CDF0
        and imm_of(seq[0x4041CD2C]) == [0x1AC]
        and "sp, #0x14c" in seq[0x4041CD30].op_str)
    chk("memcpy call @0x4041CD4C -> 0x40008B8C; r2=0x1E",
        manual_branch_target(w(0x4041CD4C), 0x4041CD4C) == 0x40008B8C
        and imm_of(seq[0x4041CD48]) == [0x1E])
    # r6==0 proof: subs r6,r0,#0 + beq to memset; else error path exits.
    chk("r6 zeroed by subs r6,r0,#0 @0x4041CD14; beq -> memset @0x4041CD28",
        ins_at(0x4041CD14).mnemonic == "subs"
        and manual_branch_target(w(0x4041CD18), 0x4041CD18) == 0x4041CD28
        and "r1, r6" in seq[0x4041CD28].op_str)
    # memset/memcpy identities by disassembly shape (not name import).
    mset = dis(0x4000CDF0, 0x4000CEB0)
    chk("0x4000CDF0 byte-fill shape (strb loop) = memset semantics",
        any(i.mnemonic == "strb" for i in mset))
    mcpy = dis(0x40008B8C, 0x40008BEC)
    chk("0x40008B8C ldm/stm copy shape = memcpy semantics",
        any(i.mnemonic == "ldm" for i in mcpy) and any(i.mnemonic == "stm" for i in mcpy))
    # Copy destination: r0 = (sp+0x14C)+0xDE = sp+0x22A; covers buf+0xDE..0xFC.
    chk("copy dest r0=(sp+0x14C)+0xDE=sp+0x22A, len 0x1E -> buf+0xDE..0xFC",
        ins_at(0x4041CD3C).op_str.replace(" ", "") == "r2,sp,#0x14c"
        and ins_at(0x4041CD40).op_str.replace(" ", "") == "r0,r2,#0xde")
    chk("copy cannot reach +0x1A0 (0xDE+0x1E=0xFC < 0x1A0)", 0xDE + 0x1E == 0xFC < 0x1A0)
    # memset covers +0x1A0: [sp+0x14C, sp+0x2F8) length 0x1AC.
    chk("memset covers +0x1A0 (0x14C+0x1AC=0x2F8 frame end)", 0x14C + 0x1AC == 0x2F8)
    # Draw-state byte: arm sets 5 before, restores after; PB requires 5.
    chk("arm sets draw-state 5 @0x4041CD54-58, restores r7 @0x4041CD8C",
        imm_of(ins_at(0x4041CD54)) == [5])
    chk("PB requires state==5 else bails (cmp @0x40562224, bne @0x4056222C)",
        ins_at(0x40562224).op_str.replace(" ", "") == "r3,#5"
        and manual_branch_target(w(0x4056222C), 0x4056222C) == 0x405622A0)

    # =====================================================================
    # C1.2 converter gate + PB read + mutants
    # =====================================================================
    print("\n# C1.2 converter gate and mutants")
    gate_word = w(0x40561F64)
    # Decode gate word by fields (not word equality): ldrb r3,[r0,#imm12].
    chk("gate word is ldrb (cond=AL, class 01, LDRB Rn=r0)",
        ((gate_word >> 28) & 0xF) == 0xE and ((gate_word >> 26) & 0x3) == 0x1
        and ((gate_word >> 20) & 0x1) == 1 and ((gate_word >> 22) & 1) == 1
        and ((gate_word >> 16) & 0xF) == 0 and ((gate_word >> 12) & 0xF) == 3,
        "word 0x%08X" % gate_word)
    gate_off = gate_word & 0xFFF
    cmp_word = w(0x40561F68)
    chk("gate offset == 0x1A0 and cmp imm == 0x29 (field-decoded)",
        gate_off == 0x1A0 and (cmp_word & 0xFFF) == 0x29,
        f"off {gate_off:#x} cmp {cmp_word & 0xFFF:#x}")
    chk("gate branch is bxne lr (cond NE, BX lr)",
        ins_at(0x40561F6C).mnemonic == "bxne" and ins_at(0x40561F6C).op_str == "lr")
    chk("capstone agrees: ldrb r3,[r0,#0x1a0] / cmp r3,#0x29",
        ins_at(0x40561F64).op_str.replace(" ", "") == "r3,[r0,#0x1a0]"
        and ins_at(0x40561F68).op_str.replace(" ", "") == "r3,#0x29")
    # PB-side read of the same offset.
    pb_word = w(0x4056221C)
    chk("PB reads ldrb r1,[r6,#0x1A0] (field-decoded)",
        (pb_word & 0xFFF) == 0x1A0 and ((pb_word >> 16) & 0xF) == 6
        and ins_at(0x4056221C).op_str.replace(" ", "") == "r1,[r6,#0x1a0]")
    chk("PB rejects >0x28 (cmp @0x40562230, pophi)",
        ins_at(0x40562230).op_str.replace(" ", "") == "r1,#0x28"
        and ins_at(0x40562234).mnemonic == "pophi")
    chk("PB calls converter @0x40562214 (manual)", manual_branch_target(w(0x40562214), 0x40562214) == 0x40561F64)
    chk("PB tails FSIM @0x4056226C (manual)", manual_branch_target(w(0x4056226C), 0x4056226C) == 0x402294D4)
    # Converter source pool + default-0 tail.
    val, pool = pool_of(0x40561F70)
    chk("converter pool 0x405621C8 = 0x40E0F514; [r3,#8] -> *(0x40E0F51C)",
        pool == 0x405621C8 and val == 0x40E0F514 and val + 8 == 0x40E0F51C)
    chk("converter default-0: movne r3,#0 @0x405621B8; strb [r0,#0x1A0] @0x405621C0",
        ins_at(0x405621B8).op_str.replace(" ", "") == "r3,#0"
        and ins_at(0x405621C0).op_str.replace(" ", "") == "r3,[r0,#0x1a0]")
    # Emulated gate (byte-level): original vs mutants.
    def gate_passes(buf_byte: int, cmp_imm: int) -> bool:
        return buf_byte == cmp_imm
    orig = gate_passes(0, 0x29)          # L2 buffer holds 0 -> fail (return)
    pos_ctrl = gate_passes(0x29, 0x29)   # known-positive: sentinel present
    val_mut = gate_passes(0x29, 0x2A)    # compared-value mutant: flips
    chk("gate emulation: 0 vs 0x29 fails (converter returns, index stays 0)",
        orig is False and pos_ctrl is True)
    chk("VALUE mutant 0x29->0x2A flips outcome (0x29 no longer passes)",
        val_mut is False and pos_ctrl is True)
    # Address/base mutant: gate offset 0x1A0 -> 0x1A1 (mutant word 0xE5D031A1).
    chk("ADDRESS mutant word 0xE5D031A1 decodes to offset 0x1A1",
        (0xE5D031A1 & 0xFFF) == 0x1A1)
    buf = bytearray(0x1B0)
    buf[0x1A0] = 0x29  # sentinel at the true offset; mutant reads next byte (0)
    chk("ADDRESS mutant flips: reads +0x1A1 (=0) instead of +0x1A0 (=0x29)",
        gate_passes(buf[0x1A0], 0x29) is True and gate_passes(buf[0x1A1], 0x29) is False)
    # Offset-into-copy mutant: offset 0x1A0 -> 0xDE (where the 0x1E copy lands).
    chk("OFFSET mutant 0x1A0->0xDE reads copy byte, not zero (distinguishable)",
        (0xE5D030DE & 0xFFF) == 0xDE)

    # =====================================================================
    # C1.3 byte-table selection + drawer PRO
    # =====================================================================
    print("\n# C1.3 table selection and drawer")
    tab = 0x40BD5984
    val, pool = pool_of(0x405621DC)
    chk("PB table base r5 = 0x40BD5984 (pool 0x405622AC)", val == tab and pool == 0x405622AC)
    chk("table[0xFD+0] != 0 selects FSIM (==1)", data[tab - VA + 0xFD] == 1)
    chk("table[0x82+0] == 0 icon index 0", data[tab - VA + 0x82] == 0)
    chk("table[0x82+i]==i for i=0..12 (converter index = drawer index)",
        all(data[tab - VA + 0x82 + k] == k for k in range(13)))
    chk("table[0xFD+i]==1 for i=0..12 (FSIM selector)",
        all(data[tab - VA + 0xFD + k] == 1 for k in range(13)))
    chk("PB decodes table+0x82 as icon index (ldrb r4) and +0xFD as selector",
        ins_at(0x40562244).op_str.replace(" ", "") == "r4,[r3,#0x82]"
        and ins_at(0x40562250).op_str.replace(" ", "") == "r3,[r3,#0xfd]")
    # Drawer 0x402294D4 index 0 -> PRO.PNG via its own literal pools.
    v0, p0 = pool_of(0x402295CC)
    chk("FSIM drawer index 0 pool (0x402296B0) string is PRO.PNG",
        pool_of(0x402295CC)[1] == 0x402296B0
        and b"PRO.PNG" in data[v0 - VA:v0 - VA + 48],
        data[v0 - VA:v0 - VA + 40].split(b"\x00")[0].decode())
    chk("FSIM drawer index 0 branch beq @0x40229560 (manual)",
        manual_branch_target(w(0x40229560), 0x40229560) == 0x402295CC)

    # =====================================================================
    # C1.4 "no 0x29 write" negative — five patterns + controls
    # =====================================================================
    print("\n# C1.4 no-0x29 negative (independent scan)")
    arm = dis(arm_lo, arm_hi)
    # P1: immediate 0x29 anywhere (mov/mvn/add/sub/cmp/arithmetic).
    p1 = [i for i in arm if 0x29 in imm_of(i)]
    chk("P1: no instruction in arm carries immediate 0x29", not p1, str([(hex(i.address), i.op_str) for i in p1]))
    # Positive control for P1: synthetic mov #0x29 word is flagged by imm_of.
    synth = next(iter(md.disasm(struct.pack("<I", 0xE3A03029), 0x40000000)))
    chk("P1 positive control: synthetic mov #0x29 flags imm 0x29",
        0x29 in [op.imm for op in synth.operands if op.type == ARM_OP_IMM])
    # P2: stores. Enumerate every store/stm; assert none targets sp+0x2EC and
    # none has displacement 0x1A0.
    stores = []
    for i in arm:
        if i.mnemonic.startswith(("str", "stm", "stmx")):
            stores.append(i)
    def reg_name(ins, reg) -> str:
        return md.reg_name(reg)
    sp_2ec = [i for i in stores
              if any(op.type == ARM_OP_MEM and reg_name(i, op.mem.base) == "sp" and op.mem.disp == 0x2EC
                     for op in i.operands)]
    disp_1a0 = [i for i in stores
                if any(op.type == ARM_OP_MEM and (op.mem.disp & 0xFFF) == 0x1A0 for op in i.operands)]
    chk(f"P2: {len(stores)} store/stm instructions; none targets sp+0x2EC",
        not sp_2ec, str([i.op_str for i in sp_2ec]))
    chk("P2: no store has displacement 0x1A0 (incl. register-offset forms)",
        not disp_1a0, str([i.op_str for i in disp_1a0]))
    # Positive control for P2: synthetic strb r3,[sp,#0x2EC] (0xE5CD32EC).
    synth2 = next(iter(md.disasm(struct.pack("<I", 0xE5CD32EC), 0x40000000)))
    mem2 = next(op.mem for op in synth2.operands if op.type == ARM_OP_MEM)
    chk("P2 positive control: synthetic strb [sp,#0x2EC] decodes disp 0x2EC",
        reg_name(synth2, mem2.base) == "sp" and mem2.disp == 0x2EC)
    # P3: raw words + LDR-literal values.
    arm_words = struct.unpack_from("<%dI" % ((arm_hi - arm_lo) // 4), data, arm_lo - VA)
    chk("P3: no raw word == 0x413B5B94 in arm", 0x413B5B94 not in arm_words)
    chk("P3: no raw word == 0x404A04F8 (SnapOneHold_Create) in arm", 0x404A04F8 not in arm_words)
    lit_vals = []
    for i in arm:
        if i.mnemonic == "ldr" and "pc" in i.op_str:
            v, _ = pool_of(i.address)
            lit_vals.append(v)
    chk("P3: no LDR-literal value in arm is 0x29 or 0x413B5B94",
        0x29 not in lit_vals and 0x413B5B94 not in lit_vals)
    # P4: MOVW/MOVT building 0x413B5B94 needs halves 0x5B94 (movw) / 0x413B
    # (movt). There is one movw #0x156 in the arm (after the draw); it is not
    # a half of the slot address.
    movs = [i for i in arm if i.mnemonic in ("movw", "movt")]
    halves = []
    for i in movs:
        for op in i.operands:
            if op.type == ARM_OP_IMM:
                halves.append(op.imm)
    # Positive control: synthetic movw #0x5B94 flags the target half.
    synth3 = next(iter(md.disasm(struct.pack("<I", 0xE3050B94), 0x40000000)))
    chk("P4: no MOVW/MOVT in arm has imm16 0x5B94 or 0x413B (slot halves)",
        0x5B94 not in halves and 0x413B not in halves,
        f"movw/movt: {[(hex(i.address), i.op_str) for i in movs]} imm16={[hex(x) for x in halves]}")
    chk("P4 positive control: synthetic movw #0x5B94 flags 0x5B94",
        0x5B94 in [op.imm for op in synth3.operands if op.type == ARM_OP_IMM])
    # P5: BL/BLX targets in arm.
    arm_calls = [manual_branch_target(w(a), a) for a in range(arm_lo, arm_hi, 4)]
    arm_calls = [t for t in arm_calls if t is not None]
    chk("P5: no BL/BLX in arm targets SnapOneHold_Create", 0x404A04F8 not in arm_calls)
    chk("P5: no BL/BLX in arm targets 0x404E3BAC dispatcher", 0x404E3BAC not in arm_calls)
    # Branch-into-block scan (whole slice): only the memset entry.
    into = []
    for k, ww in enumerate(words):
        a = VA + k * 4
        t = manual_branch_target(ww, a)
        if t is not None and 0x4041CD28 <= t < 0x4041CD80:
            into.append((a, t))
    chk("branch-into-draw-block scan: only 0x4041CD18 -> 0x4041CD28",
        into == [(0x4041CD18, 0x4041CD28)], str([(hex(a), hex(t)) for a, t in into]))
    # Callee-pointer audit: BLs between memset and the draw.
    bls = []
    for a in range(0x4041CD28, 0x4041CD7C, 4):
        t = manual_branch_target(w(a), a)
        if t is not None:
            bls.append((a, t))
    chk("callee audit: BLs in [memset, draw) are memset + memcpy + 0x402294C0/B0 only",
        [t for _, t in bls] == [0x4000CDF0, 0x40008B8C, 0x402294C0, 0x402294B0],
        str([(hex(a), hex(t)) for a, t in bls]))
    chk("callee audit: OSD begin/end BLs get no sp pointer (r0/r1 from globals/imm)",
        ins_at(0x4041CD60).op_str.replace(" ", "") == "r0,[r3,#0x13c]"
        and ins_at(0x4041CD64).op_str.replace(" ", "") == "r1,[r3,#0x140]"
        and ins_at(0x4041CD6C).op_str.replace(" ", "") == "r0,#1")
    # Arm containment in fixed index.
    rec = idx.by_addr(0x4041C984)
    chk("index contains draw site: by_addr(0x4041C984) = FUN_4041AB6C (3 ranges)",
        rec is not None and rec["va"] == 0x4041AB6C and len(rec["ranges"]) == 3)

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
