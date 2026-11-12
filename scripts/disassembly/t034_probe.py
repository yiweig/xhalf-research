#!/usr/bin/env python3
"""T-034 bounded read-only A32LE probe for the two approved 2.00 slices.

No extraction, no execution, no writes.  All offsets are slice-relative `f`;
UPD orig = f + 0x200, APP orig = f + 0x8FE3D20; working VA = 0x40000000 + f.

Subcommands:
  dis    IMG F LEN            linear A32LE disassembly (address = VA)
  words  IMG F N              N little-endian u32 words
  xref   IMG ADDR             aligned-word branch / PC-literal references to VA
  callee IMG F LEN            decode window, list BL/BLX/B targets + indirect calls
  lits   IMG F LEN            PC-relative literal loads with resolved target words
  memop  IMG F LEN            ldr/str (incl. byte/half) with base reg and disp
  find   IMG HEXBYTES         bounded byte-pattern search
"""
import sys, struct, hashlib, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

IMAGES = {
    "upd": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
            0x200, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    "app": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
            0x8FE3D20, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
}
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

_cache = {}


def load(img):
    if img in _cache:
        return _cache[img]
    path, orig_base, want = IMAGES[img]
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SystemExit(f"HASH MISMATCH {img}: {got}")
    _cache[img] = data
    return data


def va(f):
    return BASE + f


def u32(data, f):
    return struct.unpack_from("<I", data, f)[0]


def show_dis(img, f, ln):
    data = load(img)
    if f + ln > len(data):
        ln = len(data) - f
    n = 0
    for ins in md.disasm(data[f:f + ln], va(f)):
        rel = ins.address - BASE
        raw = data[rel:rel + 4].hex()
        print(f"f=0x{rel:05X} VA=0x{ins.address:08X} word=0x{raw}  {ins.mnemonic:<7} {ins.op_str}")
        n += 1
    print(f"-- {n} instructions, f=[0x{f:X},0x{f+ln:X}) orig_off_base=0x{IMAGES[img][1]:X}")


def show_words(img, f, n):
    data = load(img)
    for i in range(n):
        o = f + 4 * i
        if o + 4 > len(data):
            break
        w = u32(data, o)
        print(f"f=0x{o:05X} orig=0x{IMAGES[img][1]+o:X} 0x{w:08X}")


def branch_target(ins):
    """Return absolute A32 branch target for B/BL/BLX imm, else None."""
    if ins.mnemonic.split('.')[0] not in ("b", "bl", "blx"):
        return None
    if not ins.operands:
        return None
    op = ins.operands[0]
    if op.type != ARM_OP_IMM:
        return None
    return op.imm & 0xFFFFFFFF


def iter_code(data, f, ln):
    end = min(f + ln, len(data))
    for ins in md.disasm(data[f:end], va(f)):
        yield ins


def xref(img, target):
    data = load(img)
    tgt = target & 0xFFFFFFFF
    hits = []
    # every aligned word: decode as single instruction; check immediate branch target
    for f in range(0, len(data) - 3, 4):
        w = u32(data, f)
        # fast opcode prefilter for B/BL/BLX cond=1110: bits 27:25 == 101
        if (w >> 25) & 0x7 == 0x5:
            ins = next(md.disasm(data[f:f + 4], va(f)), None)
            if ins is None:
                continue
            t = branch_target(ins)
            if t == tgt:
                hits.append((f, ins.mnemonic, ins.op_str, w))
        if w == tgt:
            hits.append((f, "LITERAL", f"word 0x{w:08X}", w))
    print(f"# xref search: all aligned words of {img}, branch-imm and literal equality, target VA=0x{tgt:08X}")
    for f, m, o, w in hits:
        print(f"f=0x{f:05X} orig=0x{IMAGES[img][1]+f:X} word=0x{w:08X}  {m} {o}")
    if not hits:
        print("(none)")
    print(f"# {len(hits)} hit(s)")


def callee(img, f, ln):
    data = load(img)
    bls, ind = [], []
    for ins in iter_code(data, f, ln):
        rel = ins.address - BASE
        m = ins.mnemonic
        t = branch_target(ins)
        if t is not None:
            kind = "BL" if m.startswith("bl") and not m.startswith("blx") else ("BLX" if m.startswith("blx") else "B")
            bls.append((rel, kind, t, ins.op_str))
        if m in ("blx", "bx") and ins.operands and ins.operands[0].type == ARM_OP_REG \
                and ins.operands[0].reg != 14:  # not bx lr
            ind.append((rel, m, ins.op_str))
        if m in ("ldr", "ldm", "pop") and "pc" in ins.op_str:
            ind.append((rel, m, ins.op_str))
    print(f"# window f=[0x{f:X},0x{f+ln:X})")
    print("## direct branches")
    for rel, kind, t, o in bls:
        print(f"f=0x{rel:05X} {kind:<3} -> VA=0x{t:08X} (f=0x{t-BASE:05X})  [{o}]")
    print("## indirect / pc transfers")
    for rel, m, o in ind:
        print(f"f=0x{rel:05X} {m} {o}")
    if not ind:
        print("(none)")


def lits(img, f, ln):
    data = load(img)
    for ins in iter_code(data, f, ln):
        rel = ins.address - BASE
        if ins.mnemonic.startswith("ldr") and len(ins.operands) >= 2:
            op = ins.operands[1]
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                litva = (ins.address + 8 + op.mem.disp) & 0xFFFFFFFF
                litf = litva - BASE
                val = u32(data, litf) if 0 <= litf <= len(data) - 4 else None
                print(f"f=0x{rel:05X} {ins.mnemonic} {ins.op_str:<24} literal@f=0x{litf:05X} VA=0x{litva:08X} = "
                      + (f"0x{val:08X}" if val is not None else "OUT-OF-SLICE"))


def memop(img, f, ln):
    data = load(img)
    for ins in iter_code(data, f, ln):
        rel = ins.address - BASE
        if not ins.mnemonic.startswith(("ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsb", "ldrsh")):
            continue
        ops = ins.operands
        if len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            b = ops[1].mem.base
            d = ops[1].mem.disp
            bname = ins.reg_name(b) if b else "?"
            print(f"f=0x{rel:05X} {ins.mnemonic:<6} {ins.op_str:<28} base={bname} disp=0x{d & 0xFFFFFFFF:X}")


def find(img, hexpat):
    data = load(img)
    pat = bytes.fromhex(hexpat)
    hits = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    print(f"# byte pattern {hexpat} in {img}: {len(hits)} hit(s)")
    for i in hits[:200]:
        print(f"f=0x{i:05X} orig=0x{IMAGES[img][1]+i:X}")
    if len(hits) > 200:
        print(f"... {len(hits)-200} more")


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd, img = argv[1], argv[2]
    if img not in IMAGES:
        raise SystemExit("img must be upd|app")
    if cmd == "dis":
        show_dis(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "words":
        show_words(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "xref":
        xref(img, int(argv[3], 0))
    elif cmd == "callee":
        callee(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "lits":
        lits(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "memop":
        memop(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "find":
        find(img, argv[3])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
