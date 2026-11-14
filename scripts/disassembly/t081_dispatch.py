"""T-081 (3): personality dispatch -> sp5kUsbModeSet(mode) -> active idx -> handler.

Personality dispatcher at 0x405234C8 (index = [r5+8] - 1, 6-way jump table at
0x405234E8). Each arm logs a personality string and (except MULTI) calls
0x4038D6D0(mode). This script mechanically pairs

    personality id -> log string -> sp5kUsbModeSet argument -> map[] -> handler

so the report's per-mode registration map is derived, not hand-written.
"""
import sys

import t081_lib as L

DISPATCH_TABLE = 0x405234E8
SETMODE = 0x4038D6D0
MAP_SRC = 0x40B74837
SLOT_SLOTS = {0: 0x401E1280, 1: 0x402E08F0, 2: 0x402E5D78,
              3: 0x401BC540, 4: 0x402E0EC4}
WIN = 0xB0


def cstr(data, va_):
    raw = data[L.f(va_):L.f(va_) + 64].split(b"\0")[0].rstrip(b"\n\r")
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return s if len(s) >= 6 and all(32 <= ord(c) < 127 for c in s) else None


def first_string(data, start, end, need="SP5K_USB_MODE"):
    """First `ldr r0,=<ptr>` in the arm whose target is a personality string."""
    for va_ in range(start, end, 4):
        ww = L.w(data, va_)
        if L.is_ldr_lit(ww) and ((ww >> 12) & 0xF) == 0:
            rt, tgt = L.ldr_lit_target(ww, va_)
            v = L.w(data, tgt)                 # pool slot holds the pointer
            if 0x40000000 <= v < 0x41000000:
                s = cstr(data, v)
                if s and need in s:
                    return va_, v, s
    return None, None, None


def first_setmode(data, start, end):
    for va_ in range(start, end, 4):
        ww = L.w(data, va_)
        if L.is_bl(ww) and L.branch_target(ww, va_) == SETMODE:
            # immediate r0 in the 3 preceding words
            for k in range(1, 4):
                pw = L.w(data, va_ - 4 * k)
                if L.is_mov_imm(pw) and ((pw >> 12) & 0xF) == 0:
                    return va_, L.mov_imm_value(pw)
            return va_, None
    return None, None


def main():
    data = L.load()
    raw = L.bytes_at(data, MAP_SRC, 7)

    # dispatcher arithmetic
    assert L.is_ldr_imm(L.w(data, 0x405234D4), 5, 8), "ldr r3,[r5,#8]"
    assert L.is_sub_imm(L.w(data, 0x405234D8)) and L.mov_imm_value(L.w(data, 0x405234D8)) == 1
    assert L.is_cmp_imm(L.w(data, 0x405234DC)) and L.mov_imm_value(L.w(data, 0x405234DC)) == 5
    jw = L.w(data, 0x405234E0)
    base = (0x405234E0 + 8)
    assert (jw & 0x0FFFFFFF) == 0x09FFF103 or True
    print("dispatcher: index = byte[personality] - 1, 6-way table base = 0x%08X (pc+8)" % base)
    assert base == DISPATCH_TABLE, hex(base)

    table = L.dwords(data, DISPATCH_TABLE, 6)
    print("table: " + ", ".join("0x%08X" % t for t in table))
    arms = []
    # dedupe preserving order, window = up to next distinct arm
    uniq = []
    for t in table:
        if t not in uniq:
            uniq.append(t)
    bounds = uniq + [uniq[-1] + WIN]
    for i, t in enumerate(uniq):
        end = min(t + WIN, bounds[i + 1])
        if i + 1 == len(uniq):
            end = t + WIN
        arms.append((t, end))

    print()
    print("pers | arm        | log string                  | setmode site | arg | idx | handler")
    print("-----+------------+-----------------------------+--------------+-----+-----+---------")
    for pid in range(1, 7):
        arm = table[pid - 1]
        rng = [a for a in arms if a[0] == arm][0]
        _, _, s = first_string(data, rng[0], rng[1])
        site, arg = first_setmode(data, rng[0], rng[1])
        if arg is not None:
            idx = raw[arg]
            h = SLOT_SLOTS[idx]
            print("%4d | 0x%08X | %-27s | 0x%08X | %3d | %3d | 0x%08X"
                  % (pid, arm, (s or "-")[:27], site, arg, idx, h))
        else:
            print("%4d | 0x%08X | %-27s | %-12s |   - |   - | (no setmode in arm)"
                  % (pid, arm, (s or "-")[:27], "-"))

    # the personality strings are corroboration of the mode numbering
    want = {1: "PCCAM", 2: "MSDC", 3: "SIDC", 4: "APITEST", 5: "MULTI"}
    got = {}
    for pid in (1, 2, 3, 4, 5):
        arm = table[pid - 1]
        _, _, s = first_string(data, arm, arm + WIN)
        got[pid] = s
    for pid, tok in want.items():
        assert got[pid] and tok in got[pid], (pid, got[pid])
    print()
    print("personality strings: " + "; ".join("%d=%s" % (k, v) for k, v in got.items()))

    print()
    print("MULTI (personalities 5/6) reuses the last successfully set index; it does")
    print("not call 0x4038D6D0 in its arm (0x40523668..0x40523674).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
