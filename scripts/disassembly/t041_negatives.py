#!/usr/bin/env python3
"""T-041 scoped negatives, metadata scan, and selection-state reference census.

Read-only.  Inputs:
  firmware/original/2.00/FPUPDATE.DAT           (in place)
  firmware/extracted/2.00/updater_...bin        (approved slice)

N1 strict A32 vector signature (7 B words + 0xE24EE004 FIQ stub), relative
   target window only (mapping-independent).
N2 package metadata words equal to load/entry constants.
N3 real code references (ldr rX,[pc,#imm]) to the main-app VA range, from UPD.
N4 trailer inventory.
N5 literal-reference census for SoC "selection state" addresses in UPD vs APP.
   A literal-pool word is only counted when an ldr [pc,#imm] instruction
   resolves to that slot; movw/movt pairs are reported separately.
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

ROOT = Path(__file__).resolve().parents[2]
ORIG = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

APP_FILE = 0x8FE3D20
APP_LEN = 0xE38400


def pc_literals(buf, base_va):
    """yield (insn_off, mnemonic, op_str, literal_addr, literal_value)"""
    for off in range(0, len(buf) - 3, 4):
        va = base_va + off
        ins = list(md.disasm(buf[off:off + 4], va))
        if not ins:
            continue
        i = ins[0]
        for op in i.operands:
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                lit = (i.address + 8 + op.mem.disp) & 0xFFFFFFFF
                lf = lit - base_va
                if 0 <= lf <= len(buf) - 4:
                    yield off, i.mnemonic, i.op_str, lit, struct.unpack_from("<I", buf, lf)[0]
                break


def n1(d):
    print("== N1 strict A32 vector signature (7 B + 0xE24EE004), relative window ==")
    hits = []
    for off in range(0, len(d) - 32, 4):
        ws = struct.unpack_from("<8I", d, off)
        if ws[7] != 0xE24EE004:
            continue
        rel = []
        ok = True
        for i in range(7):
            w = ws[i]
            if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
                ok = False
                break
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            rel.append(4 * i + 8 + imm * 4)
        if ok and all(0 <= r < 0x100000 for r in rel):
            hits.append((off, rel))
    print(f"  hits: {len(hits)}")
    for off, rel in hits:
        print(f"    file 0x{off:X}: relative branch offsets {[hex(r) for r in rel]}")
    return hits


def n2(d):
    print("\n== N2 package metadata words equal to load/entry constants ==")
    targets = {0x40000000: "0x40000000", 0x40000340: "updater reset",
               0x40000EC0: "main reset", 0x8FE3D20: "main file base",
               0x200: "updater file base", 0xA2C00: "HDR1", 0x9E1C120: "HDR3"}
    regions = {"container header": (0x000, 0x200), "HDR1": (0xA2C00, 0xA3C00),
               "HDR2": (0xA3C00, 0xA3D20), "firstburn": (0x82A3D20, 0x82C3D20),
               "HDR3": (0x9E1C120, 0x9E1CA70), "DRAMPAR3V": (0x9E1CA70, 0x9E1D16A),
               "trailer": (0x9E1D16A, 0x9E1D66A)}
    for name, (a, b) in regions.items():
        found = [(off, targets[struct.unpack_from("<I", d, off)[0]])
                 for off in range(a, b - 3, 4)
                 if struct.unpack_from("<I", d, off)[0] in targets]
        print(f"  {name:16s}: {found if found else 'none'}")


def n3(upd):
    print("\n== N3 cross-image reference test (overlap-aware) ==")
    print("  FACT: APP is linked at 0x40000000 (same as UPD) and its VAs span")
    print("  [0x40000000,0x40E38400); UPD spans [0x40000000,0x400A2A00) plus BSS globals")
    print("  beyond that (e.g. 0x400A3A6C, 0x400BB860). The two VA ranges OVERLAP, so")
    print("  'value inside the APP range' cannot identify a cross-image reference.")
    lits = list(pc_literals(upd, BASE))
    for t in (0x8FE3D20, 0x9E1C120, 0x9E1D16A):
        h = [(o, m, s) for o, m, s, la, lv in lits if lv == t]
        print(f"  UPD refs to APP container offset 0x{t:08X}: {h if h else 'none'}")
    for t, why in ((0x40000EC0, "APP reset / also UPD f=0xEC0"),
                   (0x40000000, "both image bases")):
        h = [(o, m, s) for o, m, s, la, lv in lits if lv == t]
        print(f"  UPD literal 0x{t:08X} ({why}): {h if h else 'none'}")
    # direct branch whose numeric target is APP reset: show it resolves inside UPD
    print("  numeric branch targets equal to 0x40000EC0 inside UPD:")
    import struct as _s
    found = 0
    for off in range(0, len(udp) if False else len(upd) - 3, 4):
        w = _s.unpack_from("<I", upd, off)[0]
        if (w >> 28) != 0xF and ((w >> 25) & 7) == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            t = (BASE + off + 8 + imm * 4) & 0xFFFFFFFF
            if t in (0x40000EC0, 0x40000340):
                print(f"    f=0x{off:X} word=0x{w:08X} -> 0x{t:08X} "
                      f"(resolves to UPD f=0x{t-BASE:X})")
                found += 1
    if not found:
        print("    none")


def n4(d):
    print("\n== N4 trailer inventory ==")
    T = len(d) - 0x500
    tr = d[T:]
    runs = []
    i = 0
    while i < len(tr):
        if tr[i]:
            j = i
            while j < len(tr) and tr[j]:
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    print(f"  T=0x{T:X} len={len(tr)} nonzero runs (off,len): {runs}")
    for off in (0x150, 0x154, 0x158, 0x15C, 0x1FC):
        print(f"    +0x{off:03X} = 0x{struct.unpack_from('<I', tr, off)[0]:08X}")


def n5(upd, app):
    print("\n== N5 selection-state literal references, UPD vs APP ==")
    regs = {0x10001300: "boot-status word read at 0x9D0",
            0x10004054: "strap/status 16-bit (bit7 card, bits6:4 boot slot)",
            0x100040B4: "board strap byte 0",
            0x100040C0: "boot path/letter source",
            0x100040C1: "boot path byte",
            0x10000058: "media strap (bits 7:5)",
            0x1000003C: "written before reboot",
            0x10005000: "boot/reboot control block",
            0x10000000: "SoC block base (many uses)"}
    for name, buf, base in (("UPD", upd, BASE), ("APP", app, BASE)):
        print(f"  -- {name}")
        vals = {}
        for o, m, s, la, lv in pc_literals(buf, base):
            if lv in regs:
                vals.setdefault(lv, []).append((o, m, s))
        for r in sorted(regs):
            v = vals.get(r, [])
            print(f"     0x{r:08X} ({regs[r]}): {len(v)} ldr-literal refs"
                  + (f" offsets={[hex(x[0]) for x in v[:8]]}" if v else ""))
    # movw/movt build of the same constants
    for name, buf, base in (("UPD", upd, BASE), ("APP", app, BASE)):
        print(f"  -- {name} movw/movt immediates")
        prev = {}
        for off in range(0, len(buf) - 3, 4):
            ins = list(md.disasm(buf[off:off + 4], base + off))
            if not ins:
                prev = {}
                continue
            i = ins[0]
            if i.mnemonic == "movw" and i.operands and len(i.operands) == 2:
                prev[i.reg_name(i.operands[0].reg)] = i.operands[1].imm & 0xFFFF
            elif i.mnemonic == "movt" and i.operands and len(i.operands) == 2:
                reg = i.reg_name(i.operands[0].reg)
                if reg in prev:
                    v = (i.operands[1].imm << 16) | prev[reg]
                    if v in regs:
                        print(f"     0x{v:08X} built at f=0x{off-4:X}/0x{off:X}")


def main():
    d = ORIG.read_bytes()
    upd = d[0x200:0xA2C00]
    app = d[APP_FILE:APP_FILE + APP_LEN]
    n1(d)
    n2(d)
    n3(upd)
    n4(d)
    n5(upd, app)
    return 0


if __name__ == "__main__":
    sys.exit(main())
