#!/usr/bin/env python3
"""T-061: deterministic A32-LE disassembly of named windows in the 2.00 main app.

Read-only. VA = 0x40000000 + f is PROVISIONAL (link mapping, physical unknown).

Usage:
  t061_dis.py <start_va> <end_va> [--amp]   # end exclusive, VA space
  t061_dis.py --verify                      # positive/negative controls
"""
import sys, hashlib, struct, os
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_INS_B, ARM_INS_BL, ARM_INS_LDR, ARM_INS_MOVW, ARM_INS_MOVT

BIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def load():
    with open(BIN, "rb") as fh:
        data = fh.read()
    h = hashlib.sha256(data).hexdigest()
    if h != SHA:
        print(f"FATAL: hash mismatch {h}", file=sys.stderr)
        sys.exit(2)
    return data


def rd32(data, va):
    f = va - BASE
    if f < 0 or f + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, f)[0]


def s32(x):
    return x - (1 << 32) if x & 0x80000000 else x


def branch_target(va, word):
    """A32 B/BL: sign-extend imm24<<2, add PC+8. Works for B and BL."""
    imm = word & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def lit_addr(va, word):
    """LDR/STR (immediate, PC-relative) literal address = align(PC,4) +/- imm12 (U=bit23)."""
    pc = (va + 8) & ~3
    imm = word & 0xFFF
    return (pc + imm if word & (1 << 23) else pc - imm) & 0xFFFFFFFF


def disasm(data, start, end):
    f0 = start - BASE
    f1 = end - BASE
    if f0 < 0 or f1 > len(data) or f1 <= f0:
        print(f"FATAL: bad range {start:#x}-{end:#x}", file=sys.stderr)
        sys.exit(2)
    code = data[f0:f1]
    print(f"# range VA [{start:#x},{end:#x})  f [{f0:#x},{f1:#x})  ORIG [{0x8FE3D20+f0:#x},{0x8FE3D20+f1:#x})")
    print(f"# sha256(bin)={SHA}")
    for ins in md.disasm(code, start):
        w = rd32(data, ins.address)
        ann = ""
        m = ins.mnemonic
        if m in ("b", "bl") and ins.operands and ins.operands[0].type == ARM_OP_IMM:
            ann = f"  ; target={ins.operands[0].imm:#x} (word {w:08x})"
        elif m == "blx" and ins.operands and ins.operands[0].type == ARM_OP_IMM:
            ann = f"  ; target={ins.operands[0].imm:#x} state=thumb(word {w:08x})"
        elif m in ("ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrh", "ldrsb", "ldrsh") and ins.operands:
            # detect PC-relative literal: base reg pc
            for op in ins.operands[1:]:
                if op.type == ARM_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and (op.mem.disp or True):
                    pass
            # simpler: check textual 'pc' in op_str
            if "pc" in ins.op_str:
                la = lit_addr(ins.address, w)
                lv = rd32(data, la)
                ann = f"  ; lit@{la:#x}=0x{lv:08x} (word {w:08x})" if lv is not None else f"  ; lit@{la:#x}=OOB"
        print(f"{ins.address:08x}: {w:08x}  {ins.mnemonic:<8}{ins.op_str}{ann}")


def verify(data):
    """Positive and negative controls for branch and literal arithmetic."""
    ok = fail = 0
    print("# controls")
    # 1. Known: first image word at 0x40000000 is a B; check target alignment/in-range
    w0 = rd32(data, BASE)
    print(f"word@0x40000000 = {w0:08x}; branch target = {branch_target(BASE, w0):#x}")
    # 2. Positive: crafted B with imm24=0 at VA 0x1000 -> 0x1008
    t = branch_target(0x1000, 0xEA000000)
    ok += 1 if t == 0x1008 else 0
    fail += 0 if t == 0x1008 else 1
    # 3. Negative: BL with imm24=-1 (0xEBFFFFFF) at 0x2000 -> 0x2000+8-4 = 0x2004
    t = branch_target(0x2000, 0xEBFFFFFF)
    ok += 1 if t == 0x2004 else 0
    fail += 0 if t == 0x2004 else 1
    # 4. Wraparound: imm24=0x800000 at VA 0xF0000000 -> 0xF0000008-0x2000000 = 0xEE000008
    t = branch_target(0xF0000000, 0xEA800000)
    ok += 1 if t == 0xEE000008 else 0
    fail += 0 if t == 0xEE000008 else 1
    # 5. Literal: ldr r0,[pc,#-4] at 0x3000 -> align(0x3008)=0x3008-4=0x3004
    t = lit_addr(0x3000, 0xE51F0004)
    ok += 1 if t == 0x3004 else 0
    fail += 0 if t == 0x3004 else 1
    # 6. Literal: ldr r0,[pc,#8] at 0x4006 -> align(0x400E)=0x400C+8=0x4014
    t = lit_addr(0x4006, 0xE59F0008)
    ok += 1 if t == 0x4014 else 0
    fail += 0 if t == 0x4014 else 1
    # 7. Known in-image control: reset B at 0x40000000 must land in [0x40000000,0x40E3D20)
    t = branch_target(BASE, w0)
    good = BASE <= t < BASE + len(data)
    ok += 1 if good else 0
    fail += 0 if good else 1
    # 8. Negative control: big-endian read of word0 must NOT be a sane branch
    be = struct.unpack_from(">I", data, 0)[0]
    print(f"BE word0={be:08x} (expect not EA/EB opcode)")
    good = (be >> 24) not in (0xEA, 0xEB)
    ok += 1 if good else 0
    fail += 0 if good else 1
    print(f"controls: {ok} passed, {fail} failed")
    sys.exit(0 if fail == 0 else 1)


def cstr(data, va, maxlen=96):
    f = va - BASE
    if f < 0 or f >= len(data):
        return None
    out = bytearray()
    while f < len(data) and len(out) < maxlen:
        b = data[f]
        if b == 0:
            break
        out.append(b)
        f += 1
    return out.decode("latin-1")


def main():
    data = load()
    if len(sys.argv) > 1 and sys.argv[1] == "--verify":
        verify(data)
    if len(sys.argv) > 1 and sys.argv[1] == "--str":
        for a in sys.argv[2:]:
            va = int(a, 0)
            print(f"{va:#x}: {cstr(data, va)!r}")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--bytes":
        # --bytes <va> <n>
        va = int(sys.argv[2], 0)
        n = int(sys.argv[3], 0)
        f = va - BASE
        print(f"{va:#x}: {data[f:f+n].hex(' ')}")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--word":
        for a in sys.argv[2:]:
            va = int(a, 0)
            v = rd32(data, va)
            if v is None:
                print(f"{va:#x}: outside image (RAM/MMIO address; not readable from file)")
            else:
                print(f"{va:#x}: 0x{v:08x}")
        return

    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    start = int(sys.argv[1], 0)
    end = int(sys.argv[2], 0)
    disasm(data, start, end)


if __name__ == "__main__":
    main()
