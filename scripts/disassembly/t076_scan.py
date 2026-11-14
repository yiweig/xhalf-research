"""T-076 scanner: BL/BLX targets, literal-pool references, and absolute-offset
store/load census for named globals. Read-only, deterministic.

Usage:
  python3 scripts/disassembly/t076_scan.py bl <target> [<target> ...]
  python3 scripts/disassembly/t076_scan.py lit <value> [<value> ...]
"""
import sys
import t076_lib as L


def scan_bl(data, targets):
    """Find every A32 BL (immediate) whose target is in `targets`.
    Also reports BLX(imm) whose target is in `targets` (would be Thumb switch)."""
    hits = []
    res = {}
    for t in targets:
        res[t] = {"bl": [], "blx": []}
    n = len(data) // 4
    for i in range(n):
        va_ = L.va(i * 4)
        wd = L.w(data, va_)
        if L.is_b(wd):
            if L.is_bl(wd):
                tgt = L.b_target(wd, va_)
                if tgt in res:
                    res[tgt]["bl"].append(va_)
            else:
                tgt = L.blx_target_imm(wd, va_)
                if tgt in res:
                    res[tgt]["blx"].append(va_)
    return res


def iter_literals(data):
    """Yield (insn_va, slot_va, slot_value, kind) for every LDR-literal in slice."""
    for i in range(len(data) // 4):
        va_ = L.va(i * 4)
        wd = L.w(data, va_)
        if L.is_ldr_lit(wd):
            slot = L.ldr_lit_target(wd, va_)
            if 0 <= L.f(slot) and L.f(slot) + 4 <= len(data):
                yield va_, slot, L.w(data, slot)


def scan_lit(data, values):
    res = {v: [] for v in values}
    for ins_va, slot, val in iter_literals(data):
        if val in res:
            res[val].append((ins_va, slot))
    return res


def scan_li_imm(data, values):
    """Find MOV-immediate and MOVW that materialise a value (32-bit constants)."""
    res = {v: [] for v in values}
    for i in range(len(data) // 4):
        va_ = L.va(i * 4)
        wd = L.w(data, va_)
        m = L.mov_imm(wd)
        if m in res:
            res[m].append(("mov", va_))
        # MOVW: cond 0011 0000 imm4 Rd imm12
        if (wd & 0x0FF00000) == 0x03000000:
            rd = (wd >> 12) & 0xF
            imm = ((wd >> 4) & 0xF000) | (wd & 0xFFF)
            if imm in res:
                res[imm].append(("movw", va_))
    return res


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


if __name__ == "__main__":
    data = L.load()
    cmd = sys.argv[1]
    vals = [int(x, 0) for x in sys.argv[2:]]
    if cmd == "bl":
        r = scan_bl(data, set(vals))
        for t in vals:
            print("BL  -> 0x%08X : %s" % (t, [hex(x) for x in r[t]["bl"]] or "none"))
            print("BLX -> 0x%08X : %s" % (t, [hex(x) for x in r[t]["blx"]] or "none"))
    elif cmd == "lit":
        r = scan_lit(data, set(vals))
        for v in vals:
            hits = r[v]
            print("LIT 0x%08X : %d refs" % (v, len(hits)))
            for ins_va, slot in hits:
                print("   insn 0x%08X slot 0x%08X" % (ins_va, slot))
    elif cmd == "imm":
        r = scan_li_imm(data, set(vals))
        for v in vals:
            print("IMM 0x%08X : %s" % (v, [(k, hex(a)) for k, a in r[v]] or "none"))
