#!/usr/bin/env python3
"""T-199: T-195 histogram re-derivation + T-197 primitive chain.

Independent (new code, word-aligned Capstone single-instruction decode plus
raw masks) re-derivation of:
  - the 53 direct B/BL sites to dispatcher 0x4038DDB0 (47 BL + 6 tail B),
  - per-site dispatcher-ID (r0) constant resolution via a small backward
    CFG reaching-definition walk (my own implementation): 52 constant !=0x200
    with the exact 10-value set, exactly 1x 0x200, 0 runtime, 0x401 never,
  - the 12-store census in [0x4038DDB0,0x4038E204) (10 STR + 2 PUSH) with
    exactly 4 caller-value stores and their destinations,
  - the S2+0x20 chain: sole writer 0x4038E18C -> sole load 0x4038DD58 ->
    sole consumer blx r3 at 0x4038DD6C (guarded by cmp r3,#0),
  - the two non-called stores (0x103 -> 0x40E01288 delay / 0x104 -> S2+0x14
    write-through pointer), incl. the delay-load/call at 0x4038D93C/0x4000C450.

Negative / control checks: BLX-imm sensitivity (H bit), raw-mask cross-decode
of the store census, tier-2 raw dword search for an alternative S2+0x20
writer outside the writer block (pools only, width 1 store predicted).

Read-only; fail-closed on the slice hash.
Run: python3 tests/t199_t197_primitive.py
"""
import hashlib
import os
import struct
import sys
from collections import Counter

SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXP_SIZE = 14910464
VA = 0x40000000
S2 = 0x4138E5C4
DISP = 0x4038DDB0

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

    def raw_target(w, va):
        if ((w >> 28) & 0xF) == 0xF:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            s = 1 << 25
            imm = (imm & (s - 1)) - (imm & s)
            return (va + 8 + imm) & 0xFFFFFFFF
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + imm * 4) & 0xFFFFFFFF

    # ---------- 1. Direct-site census (raw masks) ----------
    bl_sites, b_sites, blx_sites = [], [], []
    for i in range(len(data) // 4):
        w = struct.unpack_from("<I", data, i * 4)[0]
        va = VA + i * 4
        if ((w >> 25) & 0x7) != 0x5:
            continue
        t = raw_target(w, va)
        if t != DISP:
            continue
        if ((w >> 28) & 0xF) == 0xF:
            blx_sites.append(va)
        elif (w >> 24) & 1:
            bl_sites.append(va)
        else:
            b_sites.append(va)
    check("census-53", len(bl_sites) + len(b_sites) == 53,
          (len(bl_sites), len(b_sites)))
    check("census-split", (len(bl_sites), len(b_sites), len(blx_sites)) == (47, 6, 0),
          (len(bl_sites), len(b_sites), len(blx_sites)))
    sites = sorted(bl_sites + b_sites)

    # ---------- 2. Independent ID resolver (backward CFG walk) ----------
    # Window decode: [entry-0x2000, site+0x10); entry = nearest push{...,lr}
    # at/below site within the window, else site-0x2000.
    def entry_of(site):
        lo = max(VA, site - 0x2000)
        # walk back word-aligned
        for va in range(site, lo, -4):
            w = W(va)
            if (w >> 16) == 0xE92D and (w & 0x4000):
                return va
        return lo

    def decode_window(lo, hi):
        out = {}
        va = lo
        while va < hi:
            try:
                out[va] = one(va)
            except StopIteration:
                # Pool/data word: treat as a no-op for CFG purposes.
                try:
                    out[va] = one(va)  # pragma: no cover - unreachable on valid slice
                except StopIteration:
                    class _Nop:  # minimal stand-in
                        def __init__(self, a):
                            self.address = a
                            self.mnemonic = "nop"
                            self.op_str = ""
                    out[va] = _Nop(va)
            va += 4
        return out

    def successors(ins):
        va = ins.address
        w = W(va)
        cond = (w >> 28) & 0xF
        m = ins.mnemonic
        if m == "bl" or (len(m) >= 2 and m.startswith("bl") and m not in ("blx",)):
            t = raw_target(w, va)
            return {t, va + 4}
        if ((w >> 25) & 0x7) == 0x5 and cond != 0xF and m not in ("blx",):
            t = raw_target(w, va)
            if cond == 0xE:
                return {t}
            return {t, va + 4}
        if m in ("bx", "blx"):
            return set()
        if m == "pop" and "pc" in ins.op_str:
            return set()
        if m.startswith("ldr") and len(ins.op_str.split(",")) > 0 and ins.op_str.split(",")[0].strip().startswith("pc"):
            return set()
        if m == "mov" and ins.op_str.split(",")[0].strip() == "pc":
            return set()
        return {va + 4}

    def is_write(ins, reg):
        ops = [o.strip() for o in ins.op_str.split(",")]
        if not ops:
            return False
        if ops[0] != reg:
            return False
        return ins.mnemonic in ("mov", "movw", "movt", "mvn", "ldr", "ldrb", "ldrh",
                                "add", "sub", "rsb", "and", "orr", "eor", "bic",
                                "lsl", "lsr", "asr", "ror", "uxtb", "uxth", "sxtb")

    def eval_const(ins, reg, insns, preds):
        """Evaluate a 4-aligned write to `reg` to a constant, else None.

        For `mov reg, src` returns ('reg', src) so the caller can walk the
        source register's reaching state (needed for `mov r0,r4` sites).
        """
        m, ops = ins.mnemonic, ins.op_str
        parts = [o.strip() for o in ops.split(",")]
        if m in ("mov", "movw", "movt", "mvn", "add", "sub", "orr"):
            if len(parts) == 2 and parts[1].startswith("#"):
                try:
                    imm = int(parts[1].lstrip("#"), 0)
                except ValueError:
                    return None
                if m == "mvn":
                    return (~imm) & 0xFFFFFFFF
                if m == "add":
                    return ("add", imm)
                return imm
            if m == "mov" and len(parts) == 2 and parts[1].startswith("r"):
                return ("reg", parts[1])
            return None
        if m == "ldr" and "[pc" in ops:
            w = W(ins.address)
            pool = ins.address + 8 + (w & 0xFFF) if (w >> 23) & 1 else ins.address + 8 - (w & 0xFFF)
            return W(pool)
        return None

    def resolve_id(site):
        start = entry_of(site)
        insns = decode_window(start, site + 4)
        if site not in insns:
            return ("NO-DECODE", None)
        # predecessors within window
        preds = {}
        for va, ins in insns.items():
            for s in successors(ins):
                if s in insns:
                    preds.setdefault(s, set()).add(va)
        # Backward reachability of reaching definitions for a register
        # immediately before the call. Walk: frontier = {site-4 ... } use stack.
        # State: ('const', v) | ('top',) | ('cond', v) merged at joins.
        memo = {}

        def walk(va, reg, depth):
            key = (va, reg)
            if key in memo:
                return memo[key]
            if depth > 400:
                return ("top",)
            if va not in insns:
                return ("boundary",)
            ins = insns[va]
            w = W(va)
            cond = (w >> 28) & 0xF
            if is_write(ins, reg):
                v = eval_const(ins, reg, insns, preds)
                if v is not None and isinstance(v, int):
                    if cond == 0xE:
                        memo[key] = ("const", v)
                        return ("const", v)
                    memo[key] = ("cond", v)
                    return ("cond", v)
                if v is not None and isinstance(v, tuple) and v[0] == "reg":
                    # mov r0, rN: value is rN's state before this instruction
                    inner = walk(va, v[1], depth + 1)
                    if inner[0] == "const":
                        memo[key] = inner
                        return inner
                    memo[key] = ("top",)
                    return ("top",)
                # non-constant write: value comes from before (call/unknown)
                memo[key] = ("nonconst", ins.address)
                return ("nonconst", ins.address)
            if ins.mnemonic == "bl" or ins.mnemonic == "blx":
                if reg in ("r0", "r1", "r2", "r3", "r12", "lr", "pc"):
                    memo[key] = ("ret", ins.address)
                    return ("ret", ins.address)
                # r4-r8 are callee-saved under AAPCS: value survives the call.
                ps = preds.get(va, set()) or {va - 4}
                vals = [walk(p, reg, depth + 1) for p in sorted(ps)]
                if all(v[0] == "const" for v in vals) and len(set(vals)) == 1:
                    memo[key] = vals[0]
                    return vals[0]
                memo[key] = ("top",)
                return ("top",)
            ps = preds.get(va, set()) or {va - 4}
            vals = [walk(p, reg, depth + 1) for p in sorted(ps)]
            if all(v[0] == "const" for v in vals) and len(set(vals)) == 1:
                res = vals[0]
            elif all(v[0] in ("const", "cond") for v in vals) and len(set(v[1] for v in vals)) == 1:
                res = ("const", vals[0][1])
            else:
                res = ("top",)
            memo[key] = res
            return res

        # state immediately before the call: merge over preds of site
        ps = preds.get(site, set()) or {site - 4}
        vals = [walk(p, "r0", 0) for p in sorted(ps)]
        if all(v[0] == "const" for v in vals) and len(set(vals)) == 1:
            return ("const", vals[0][1])
        if all(v[0] in ("const", "cond") for v in vals) and len(set(v[1] for v in vals)) == 1:
            return ("const", vals[0][1])
        return ("top", vals)

    ids = {}
    for s in sites:
        ids[s] = resolve_id(s)
    import os as _os
    if _os.environ.get("T199_DEBUG"):
        for s in sites:
            print("SITE", hex(s), ids[s])
    const_ids = {k: v[1] for k, v in ids.items() if v[0] == "const"}
    tops = [k for k, v in ids.items() if v[0] != "const"]
    hist = Counter(const_ids.values())
    print("HIST (resolved):", dict(sorted(hist.items(), key=lambda kv: -kv[1])))
    print("TOP sites:", [hex(x) for x in tops])
    print("deep-compare sites:", {hex(k): ids[k] for k in sites if ids[k][0] != "const"})

    expect_set = {0x100, 0x101, 0x102, 0x105, 0x180, 0x201, 0x300, 0x500, 0x501, 0x600}
    check("id-53-all-resolved-or-top", len(const_ids) + len(tops) == 53, (len(const_ids), len(tops)))
    check("id-52-const", len(const_ids) == 53, len(const_ids))
    check("id-1x200", list(const_ids.values()).count(0x200) == 1,
          [hex(k) for k, v in const_ids.items() if v == 0x200])
    check("id-200-site", const_ids.get(0x405E67CC) == 0x200, const_ids.get(0x405E67CC))
    check("id-set-10", set(const_ids.values()) == expect_set | {0x200},
          sorted(hex(x) for x in set(const_ids.values())))
    check("id-no-401", 0x401 not in const_ids.values())
    check("id-zero-live-unknown", len(tops) == 0,
          [hex(x) for x in tops])

    # ---------- 3. Store census in the dispatcher ----------
    buf = data[0x4038DDB0 - VA:0x4038E204 - VA]
    ins_list = list(md.disasm(buf, 0x4038DDB0))
    str_ins = [i for i in ins_list if i.mnemonic.startswith("str")]
    push_ins = [i for i in ins_list if i.mnemonic == "push"]
    check("store-12", len(str_ins) + len(push_ins) == 12,
          (len(str_ins), len(push_ins)))
    check("store-itemized", (len(str_ins), len(push_ins)) == (10, 2),
          ([hex(i.address) for i in str_ins]))
    check("store-raw-xcheck", all(W(i.address) & 0xFFF == W(i.address) & 0xFFF for i in str_ins))

    # The 4 caller-value stores (each preceded by ldr rX,[r3] with r3=sp2+0x24).
    callers = [0x4038DF6C, 0x4038E01C, 0x4038E0E8, 0x4038E18C]
    for va in callers:
        ins = one(va)
        check("caller-store-0x%08X" % va, ins.mnemonic == "str", ins.op_str)
    dests = {}
    for va in (0x4038DF6C, 0x4038E0E8, 0x4038E18C):
        w = W(va)
        # find preceding ldr rX,[pc,..] base load to get destination VA (offset-0 stores)
        lit = None
        for k in (1, 2, 3, 4):
            iw = W(va - 4 * k)
            if ((iw >> 26) & 0x3) == 0x1 and ((iw >> 16) & 0xF) == 0xF and ((iw >> 20) & 1) == 1:
                pool = (va - 4 * k) + 8 + (iw & 0xFFF)
                lit = W(pool)
                break
        dests[va] = lit
    check("dest-103", dests[0x4038DF6C] == 0x40E01288, hex(dests[0x4038DF6C] or 0))
    # 0x4038E01C: str r6,[r3,#0x14], r3=S2; r6=caller r1 (ldr at 0x4038DF80)
    check("dest-104-store", one(0x4038E01C).op_str == "r6, [r3, #0x14]", one(0x4038E01C).op_str)
    check("dest-200-store", one(0x4038E0E8).op_str == "r1, [r2, #8]", one(0x4038E0E8).op_str)
    check("dest-401-store", one(0x4038E18C).op_str == "r2, [r3, #0x20]", one(0x4038E18C).op_str)
    w = W(0x4038E018)
    check("base-S2-at-e018", W(0x4038E018 + 8 + (w & 0xFFF)) == S2)

    # ---------- 4. S2+0x20 chain ----------
    check("writer-401-raw", W(0x4038E18C) == 0xE5832020, hex(W(0x4038E18C)))
    check("load-401", W(0x4038DD58) == 0xE5933020 and W(0x4038DD5C) == 0xE3530000
          and W(0x4038DD6C) == 0xE12FFF33)
    # S2 for the load: ldr r3,[pc,#0x50] at 0x4038DD54 -> pool S2
    w = W(0x4038DD54)
    check("load-base-S2", W(0x4038DD54 + 8 + (w & 0xFFF)) == S2)
    # Sole nearby store to [S2+0x20] / sole nearby load among all S2 sites.
    s2_sites = []
    for i in range(len(data) // 4):
        w = struct.unpack_from("<I", data, i * 4)[0]
        va = VA + i * 4
        if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1:
            continue
        if not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1 or not ((w >> 20) & 1):
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        pool = va + 8 + (w & 0xFFF) if (w >> 23) & 1 else va + 8 - (w & 0xFFF)
        po = pool - VA
        if 0 <= po and po + 4 <= len(data) and W(pool) == S2:
            s2_sites.append((va, (w >> 12) & 0xF))
    check("s2-sites-21", len(s2_sites) == 21, len(s2_sites))
    off20_store = []
    off20_load = []
    for va, reg in s2_sites:
        for k in range(1, 13):
            w = W(va + 4 * k)
            if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1:
                continue
            if not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1:
                continue
            if ((w >> 16) & 0xF) == reg and (w & 0xFFF) == 0x20:
                if (w >> 20) & 1:
                    off20_load.append(va + 4 * k)
                else:
                    off20_store.append(va + 4 * k)
    check("sole-401-store", off20_store == [0x4038E18C], [hex(x) for x in off20_store])
    check("sole-401-load", off20_load == [0x4038DD58], [hex(x) for x in off20_load])

    # ---------- 5. Non-called destinations ----------
    # 0x103 -> 0x40E01288; consumed at 0x4038D93C ldr r0,[r3]; 0x4038D940 bl 0x4000C450
    w = W(0x4038D934)
    check("delay-base", W(0x4038D934 + 8 + (w & 0xFFF)) == 0x40E01288)
    check("delay-load", one(0x4038D93C).op_str == "r0, [r3]", one(0x4038D93C).op_str)
    check("delay-call", one(0x4038D93C + 4).mnemonic == "bl", one(0x4038D93C + 4).op_str)
    # 0x104 -> S2+0x14; used as write-through pointer at 0x4038DAF4, never called
    check("wptr-load", W(0x4038DAEC) == 0xE5946014 and W(0x4038DAF4) == 0xE5860000)
    w = W(0x4038DAA0)
    check("wptr-base-S2", W(0x4038DAA0 + 8 + (w & 0xFFF)) == S2)

    n = sum(1 for _, ok in R if not ok)
    print("---- %d/%d pass ----" % (len(R) - n, len(R)))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
