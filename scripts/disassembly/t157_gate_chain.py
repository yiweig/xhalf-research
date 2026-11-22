#!/usr/bin/env python3
"""T-157: the value source of the boot byte 0x40E38074.

Deterministic, read-only checks over the hash-pinned 2.00 APP slice.

What this script proves (and what it does not):

  A. The gate evaluator 0x4001D0DC executes as the modelled instruction subset
     (every decoded word is understood; unknown words raise).  Its return value
     is compared against an independently written Boolean formula over all
     128 input combinations of (mask, USB bit, config bytes) -> 128/128.
  B. The only store to 0x40E38074 in the APP slice is 0x400039BC (same-block
     constant-offset census + literal-pool + MOVW/MOVT scan).  The image byte
     0x09 has no read before that store on the boot path (script 2).
  C. The value cannot be 1 unless bit 0 of 0x1000517A is 1.  That address is a
     read-only (no store in this slice) byte in the USB controller window.
  D. The other external input is the 6-byte header of a 26-byte record read
     through the RTC register mailbox at 0x10000980; bytes 0/1 of that header
     are the config inputs.  This is a persistent, software-writable record,
     not an in-image constant.

Blind spots are printed with the results; see the report for the full list.
"""

from __future__ import annotations

import hashlib
import sys

import t157_lib as L

FAIL = 0


def chk(name, ok, detail=""):
    global FAIL
    if not L.check(name, ok, detail):
        FAIL += 1
    return ok


# ---------------------------------------------------------------------------
# 1. Exact-byte provenance of the functions that carry the chain
# ---------------------------------------------------------------------------

RANGES = {
    "gate evaluator 0x4001D0DC": (
        0x4001D0DC, 0x4001D1B4,
        "0a9ac0172e022e02ea932a60cee6f6c923c50caa2956364c8a42756f16cd9b91"),
    "mask builder 0x4001D89C": (
        0x4001D89C, 0x4001D8E8,
        "a8e1180afd2408bc7333a9851ec95cdd73acc81d62f0ee599ba920f40ae87548"),
    "sysAppInit gate words [0x40003600,0x4000361C)": (
        0x40003600, 0x4000361C,
        "44b62d90669ecabace5505e0bd108819c3949edc70d71a0cca7db1d200d25715"),
    "boot writer call sequence [0x400039A0,0x400039C4)": (
        0x400039A0, 0x400039C4,
        "6021f235390487b6b7c4e34efc91841332a61d9e438bc7c1d92ed3d05c7d37fa"),
    "appInit call site window [0x400F86F4,0x400F875C)": (
        0x400F86F4, 0x400F875C,
        "6faa8497ed117f66b939f9a851323b545fb752aae60751b43b7a86c5dbc8e3d6"),
    "sysAppInit queue sequence [0x40003B34,0x40003B4C)": (
        0x40003B34, 0x40003B4C,
        "68978e9499acfca5f04b270a7deefd15317ad8639b279599b79979526f21f358"),
}


def check_ranges(s):
    print("== exact function bytes")
    for name, (lo, hi, want) in RANGES.items():
        got = hashlib.sha256(s.read(s.va_to_off(lo), hi - lo)).hexdigest()
        chk(name, got == want, "%d B sha256 %s" % (hi - lo, got[:16] + "..."))


# ---------------------------------------------------------------------------
# 2. Instruction-accurate field checks
# ---------------------------------------------------------------------------

# Every word of the gate evaluator, for the interpreter and a compact audit.
GATE_WORDS = {
    0x4001D0DC: 0xE92D4073, 0x4001D0E0: 0xE59F50CC, 0x4001D0E4: 0xE3A04000,
    0x4001D0E8: 0xE28D6008, 0x4001D0EC: 0xE5264004, 0x4001D0F0: 0xE2850014,
    0x4001D0F4: 0xE5C54018, 0x4001D0F8: 0xEB0092E9, 0x4001D0FC: 0xE3E00000,
    0x4001D100: 0xE1A01006, 0x4001D104: 0xEB0001DD, 0x4001D108: 0xE59D3004,
    0x4001D10C: 0xE2132401, 0x4001D110: 0x0A000009, 0x4001D114: 0xE5D51014,
    0x4001D118: 0xE2011003, 0x4001D11C: 0xE2411001, 0x4001D120: 0xE3510001,
    0x4001D124: 0x9A000020, 0x4001D128: 0xE5D51015, 0x4001D12C: 0xE2011008,
    0x4001D130: 0xE6EF1071, 0x4001D134: 0xE1510004, 0x4001D138: 0x1A00001B,
    0x4001D13C: 0xE59F1074, 0x4001D140: 0xE5D1017A, 0x4001D144: 0xE3100001,
    0x4001D148: 0x0A000001, 0x4001D14C: 0xE3130902, 0x4001D150: 0x0A000009,
    0x4001D154: 0xE5D1017A, 0x4001D158: 0xE2100001, 0x4001D15C: 0x0A000013,
    0x4001D160: 0xE3520000, 0x4001D164: 0x0A000010, 0x4001D168: 0xE59F3044,
    0x4001D16C: 0xE5D33014, 0x4001D170: 0xE2033003, 0x4001D174: 0xE3530003,
    0x4001D178: 0x1A00000B, 0x4001D17C: 0xE59F3030, 0x4001D180: 0xE5D32015,
    0x4001D184: 0xE3120060, 0x4001D188: 0x1A000007, 0x4001D18C: 0xE3A00001,
    0x4001D190: 0xE5C3000D, 0x4001D194: 0xE5C30018, 0x4001D198: 0xE3A02201,
    0x4001D19C: 0xE5D223A3, 0x4001D1A0: 0xE7E02052, 0x4001D1A4: 0xE5C32021,
    0x4001D1A8: 0xEA000000, 0x4001D1AC: 0xE3A00000, 0x4001D1B0: 0xE8BD807C,
}


def check_words(s):
    print("== raw words and field decodes")
    bad = 0
    for va, want in GATE_WORDS.items():
        got = L.u32(s, va)
        if got != want:
            chk("word 0x%08X" % va, False, "got 0x%08X want 0x%08X" % (got, want))
            bad += 1
    chk("gate evaluator words exact", bad == 0, "%d words" % len(GATE_WORDS))

    # Branch targets are recomputed mechanically, not read from Capstone.
    for va, want in {
        0x4001D110: 0x4001D13C, 0x4001D124: 0x4001D1AC, 0x4001D138: 0x4001D1AC,
        0x4001D148: 0x4001D154, 0x4001D150: 0x4001D17C, 0x4001D15C: 0x4001D1B0,
        0x4001D164: 0x4001D1AC, 0x4001D178: 0x4001D1AC, 0x4001D188: 0x4001D1AC,
        0x4001D1A8: 0x4001D1B0, 0x4001D0F8: 0x40041CA4, 0x4001D104: 0x4001D880,
    }.items():
        br = L.branch(L.u32(s, va), va)
        chk("branch 0x%08X -> 0x%08X" % (va, want),
            br is not None and br[2] == want,
            "" if br is None else "got 0x%08X" % br[2])

    # Byte loads and the mask operands, re-derived from the raw words.
    for va, want in {
        0x4001D10C: ("ands", 3, 0x1000000),
        0x4001D118: ("and", 1, 3),
        0x4001D12C: ("and", 1, 8),
        0x4001D144: ("tst", 0, 1),
        0x4001D14C: ("tst", 3, 0x8000),
        0x4001D158: ("ands", 0, 1),
        0x4001D170: ("and", 3, 3),
        0x4001D184: ("tst", 2, 0x60),
        0x4001D19C: ("ldrb", 2, 0x3A3),
        0x4001D140: ("ldrb", 1, 0x17A),
        0x4001D154: ("ldrb", 1, 0x17A),
    }.items():
        word = L.u32(s, va)
        if want[0] in ("ands", "and", "tst"):
            d = L.dp_imm(word)
            op = None if d is None else d["op"]
            if op == "and" and d["s"]:
                op = "ands"
            ok = (d is not None and op == want[0]
                  and d["rn"] == want[1] and d["imm"] == want[2])
            detail = repr(d)
        else:
            d = L._single_transfer(word)
            ok = (d is not None and d["op"] == "ldrb"
                  and d["rn"] == want[1] and d["imm"] == want[2])
            detail = repr(d)
        chk("operand 0x%08X %s" % (va, want), ok, detail)

    # Register-operand compare at 0x4001D134 (cmp r1,r4), then the Z test.
    d = L.dp_reg(L.u32(s, 0x4001D134))
    chk("0x4001D134 = cmp r1,r4",
        d is not None and d["op"] == "cmp" and d["rn"] == 1 and d["rm"] == 4,
        repr(d))
    br = L.branch(L.u32(s, 0x4001D138), 0x4001D138)
    chk("0x4001D138 is bne", br is not None and br[0] == "b" and br[1] == 0x1,
        repr(br))

    # Pool values.
    for va, want in {
        0x4001D1B4: L.PARAM_BLOCK,
        0x4001D1B8: L.USB_BLOCK,
        0x4001D8E8: 0x10001000,
        0x4001D8EC: L.MASK_GLOBAL,
        0x400471D4: 0x10401000,
        0x40003B54: L.GATE_BYTE,
        0x4000374C: L.GATE_BYTE,
    }.items():
        chk("pool 0x%08X = 0x%08X" % (va, want), L.u32(s, va) == want)


# ---------------------------------------------------------------------------
# 3. Interpret the gate evaluator and compare with the Boolean formula
# ---------------------------------------------------------------------------

class Interp:
    def __init__(self, s):
        self.s = s
        self.r = [0] * 16
        self.mem = {}
        self.flags = {"z": False, "c": False}
        self.sp = 0x70000000
        self.r[13] = self.sp

    def rd32(self, addr):
        return sum(self.mem.get(addr + i, 0) << (8 * i) for i in range(4))

    def wr32(self, addr, value):
        for i in range(4):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def rd8(self, addr):
        return self.mem.get(addr, 0)

    def wr8(self, addr, value):
        self.mem[addr] = value & 0xFF

    def set_logic(self, value):
        self.flags["z"] = (value & 0xFFFFFFFF) == 0

    def set_sub(self, a, b):
        res = (a - b) & 0xFFFFFFFF
        self.flags["z"] = res == 0
        self.flags["c"] = a >= b

    def run(self, entry, hops=400):
        pc = entry
        for _ in range(hops):
            word = L.u32(self.s, pc)

            if (word & 0xFFFF0000) == 0xE92D0000:          # push
                pc += 4
                continue
            if (word & 0xFFFF0000) == 0xE8BD0000:          # pop {..., pc}
                if not (word & 0x8000):
                    raise L.DecodeError("pop without pc")
                return self.r[0]
            if (word & 0x0FFFFFFF) == 0x012FFF1E:          # bx lr
                return self.r[0]

            lit = L.ldr_literal(self.s, word, pc)
            if lit is not None:
                self.r[lit[0]] = lit[2]
                pc += 4
                continue

            dp = L.dp_imm(word)
            if dp is not None:
                op = dp["op"]
                if op == "mov":
                    self.r[dp["rd"]] = dp["imm"]
                elif op == "mvn":
                    self.r[dp["rd"]] = (~dp["imm"]) & 0xFFFFFFFF
                elif op == "add":
                    self.r[dp["rd"]] = (self.r[dp["rn"]] + dp["imm"]) & 0xFFFFFFFF
                elif op == "sub":
                    self.r[dp["rd"]] = (self.r[dp["rn"]] - dp["imm"]) & 0xFFFFFFFF
                elif op in ("and", "tst"):
                    res = self.r[dp["rn"]] & dp["imm"]
                    if op == "tst":
                        self.set_logic(res)
                    else:
                        self.r[dp["rd"]] = res
                        if dp["s"]:
                            self.set_logic(res)
                elif op == "cmp":
                    self.set_sub(self.r[dp["rn"]], dp["imm"])
                else:
                    raise L.DecodeError("DP op %s not modelled" % op)
                pc += 4
                continue

            mr = L.mov_reg(word)
            if mr is not None:
                self.r[mr["rd"]] = self.r[mr["rm"]]
                pc += 4
                continue

            dr = L.dp_reg(word)
            if dr is not None:
                op = dr["op"]
                a, b = self.r[dr["rn"]], self.r[dr["rm"]]
                if op == "and":
                    res = a & b
                    self.r[dr["rd"]] = res
                    if dr["s"]:
                        self.set_logic(res)
                elif op == "orr":
                    self.r[dr["rd"]] = a | b
                elif op == "add":
                    self.r[dr["rd"]] = (a + b) & 0xFFFFFFFF
                elif op == "sub":
                    self.r[dr["rd"]] = (a - b) & 0xFFFFFFFF
                elif op == "tst":
                    self.set_logic(a & b)
                elif op == "cmp":
                    self.set_sub(a, b)
                elif op == "mvn":
                    self.r[dr["rd"]] = (~b) & 0xFFFFFFFF
                else:
                    raise L.DecodeError("DP-reg op %s not modelled" % op)
                pc += 4
                continue

            ux = L.uxtb(word)
            if ux is not None:
                self.r[ux["rd"]] = self.r[ux["rm"]] & 0xFF
                pc += 4
                continue

            ub = L.ubfx(word)
            if ub is not None:
                mask = (1 << ub["width"]) - 1
                self.r[ub["rd"]] = (self.r[ub["rn"]] >> ub["lsb"]) & mask
                pc += 4
                continue

            tr = L._single_transfer(word)
            if tr is not None:
                base = self.r[tr["rn"]]
                offset = tr["imm"] if tr["u"] else -tr["imm"]
                addr = (base + offset) & 0xFFFFFFFF
                if tr["w"]:
                    self.r[tr["rn"]] = addr
                if tr["l"]:
                    if tr["size"] == 1:
                        val = self.rd8(addr)
                    elif tr["size"] == 2:
                        val = self.rd8(addr) | (self.rd8(addr + 1) << 8)
                    else:
                        val = self.rd32(addr)
                    self.r[tr["rt"]] = val
                else:
                    val = self.r[tr["rt"]]
                    if tr["size"] == 1:
                        self.wr8(addr, val)
                    elif tr["size"] == 2:
                        self.wr8(addr, val)
                        self.wr8(addr + 1, val >> 8)
                    else:
                        self.wr32(addr, val)
                pc += 4
                continue

            br = L.branch(word, pc)
            if br is not None:
                kind, cond, target = br
                if kind in ("bl", "blx"):
                    if target == 0x40041CA4:      # config read stub
                        self.wr32(L.PARAM_BLOCK + 0x14,
                                  self.cfg0 | (self.cfg1 << 8))
                        self.r[0] = 0
                        pc += 4
                        continue
                    if target == 0x4001D880:      # mask copy stub
                        self.wr32(self.r[1],
                                  self.r[0] & self.rd32(L.MASK_GLOBAL))
                        self.r[0] = 0
                        pc += 4
                        continue
                    raise L.DecodeError("unmodelled call target 0x%X" % target)
                if L.eval_cond(cond, self.flags):
                    pc = target
                else:
                    pc += 4
                continue

            raise L.DecodeError("unmodelled word 0x%08X at 0x%08X" % (word, pc))
        raise L.DecodeError("hop limit exceeded")


def formula(mask, usb_bit, cfg0, cfg1):
    """Independently written Boolean model of the gate evaluator's return."""
    b24 = (mask >> 24) & 1
    b15 = (mask >> 15) & 1
    if b24:
        if (cfg0 & 3) in (1, 2):
            return 0
        if cfg1 & 8:
            return 0
    if not (usb_bit & 1):
        return 0
    if b15:
        if not b24:
            return 0
        if (cfg0 & 3) != 3:
            return 0
    if cfg1 & 0x60:
        return 0
    return 1


def check_interpreter(s):
    print("== gate evaluator vs independent Boolean model")
    total = 0
    mismatches = []
    for mask in (0, 0x8000, 0x1000000, 0x108000):
        for usb_bit in (0, 1):
            for cfg0 in range(4):
                for cfg1 in (0, 8, 0x60, 0x68):
                    m = Interp(s)
                    m.cfg0, m.cfg1 = cfg0, cfg1
                    m.wr32(L.MASK_GLOBAL, mask)
                    m.wr8(L.USB_STATUS_17A, usb_bit)
                    got = m.run(L.GATE_EVALUATOR)
                    want = formula(mask, usb_bit, cfg0, cfg1)
                    total += 1
                    if got != want:
                        mismatches.append((mask, usb_bit, cfg0, cfg1, got, want))
    chk("interpreter == formula for all combos", not mismatches,
        "%d/%d combos" % (total - len(mismatches), total))
    if mismatches:
        print("   mismatches:", mismatches[:8])

    # The necessary-condition property (the only claim the report leans on).
    counter = 0
    for mask in (0, 0x8000, 0x1000000, 0x108000):
        for cfg0 in range(4):
            for cfg1 in (0, 8, 0x60, 0x68):
                m = Interp(s)
                m.cfg0, m.cfg1 = cfg0, cfg1
                m.wr32(L.MASK_GLOBAL, mask)
                m.wr8(L.USB_STATUS_17A, 0)
                if m.run(L.GATE_EVALUATOR) != 0:
                    counter += 1
    chk("return 1 requires USB status bit0 == 1", counter == 0,
        "%d positive runs with bit0=0" % counter)


# ---------------------------------------------------------------------------
# 4. Writers/readers of the gate byte and the USB status byte
# ---------------------------------------------------------------------------

GATE_LOADS = [0x400034B4, 0x40003568, 0x40003600, 0x40003A18, 0x40003A70]
# Direct ldrb [base,#0x17a] sites plus two pointer-selected reads:
#   0x40328E24  ldrb r2,[r1] after `ldr r1,=0x10005000; ...; moveq r1,=0x1000517A`
#   0x40329624  ldrb r1,[r2,#0x17a] after `mov r2,=0x10000000; add r2,#0x5000`
# The first is a conditional alias (only when the prior read is zero); the
# census deliberately over-approximates conditional assignments.
USB_LOADS = [0x4001D140, 0x4001D154, 0x4002C84C, 0x4005642C, 0x40056520,
             0x40056914, 0x40056DBC, 0x40056F20, 0x40122CD8, 0x40123010,
             0x40123900, 0x40123D48, 0x40328E14, 0x40328E24, 0x40329624]


def check_census(s):
    print("== access census (same-block constant offset; see lib method notes)")
    gate = L.access_census(s, L.GATE_BYTE, 1)
    stores = sorted(h["va"] for h in gate if not h["is_load"])
    loads = sorted(h["va"] for h in gate if h["is_load"])
    chk("sole store to 0x40E38074 is 0x400039BC", stores == [0x400039BC],
        ",".join("0x%X" % x for x in stores))
    chk("gate-byte load sites", loads == GATE_LOADS,
        ",".join("0x%X" % x for x in loads))
    chk("literal pool for 0x40E38074",
        sorted(h["va"] for h in s.literal_refs(L.GATE_BYTE))
        == [0x4000349C, 0x40003500, 0x40003564, 0x400035FC,
            0x400039B0, 0x40003A14, 0x40003A6C])
    chk("no MOVW/MOVT for 0x40E38074",
        L.movw_movt_refs(s, [L.GATE_BYTE]) == [])

    usb = L.access_census(s, L.USB_STATUS_17A, 1)
    ustores = sorted(h["va"] for h in usb if not h["is_load"])
    uloads = sorted(h["va"] for h in usb if h["is_load"])
    chk("no store to 0x1000517A in APP slice", ustores == [],
        ",".join("0x%X" % x for x in ustores))
    chk("0x1000517A load sites", uloads == USB_LOADS,
        ",".join("0x%X" % x for x in uloads))
    chk("no MOVW/MOVT for 0x1000517A",
        L.movw_movt_refs(s, [L.USB_STATUS_17A]) == [])

    # Negative control: a neighbouring target must yield a different answer.
    nbr = L.access_census(s, L.USB_STATUS_17A + 1, 1)
    chk("census negative/positive control (0x1000517B)",
        sorted(h["va"] for h in nbr if h["is_load"]) == [0x40056FCC]
        and all(h["is_load"] for h in nbr))
    # Positive control: the adjacent init flag at 0x40E38078 is written once.
    flag = L.access_census(s, L.GATE_BYTE + 4, 1)
    chk("census positive control (0x40E38078 writer)",
        sorted(h["va"] for h in flag if not h["is_load"]) == [0x40003510],
        repr([(hex(h["va"]), h["op"]) for h in flag]))

    # The mask global: one writer (mask builder) and one reader (evaluator).
    mask = L.access_census(s, L.MASK_GLOBAL, 4)
    chk("mask global writers",
        sorted(h["va"] for h in mask if not h["is_load"]) == [0x4001D8CC],
        repr([(hex(h["va"]), h["op"]) for h in mask]))
    chk("mask global readers",
        sorted(h["va"] for h in mask if h["is_load"]) == [0x4001D884],
        repr([(hex(h["va"]), h["op"]) for h in mask]))


# ---------------------------------------------------------------------------
# 5. The mask builder's hardware inputs and the RTC config path
# ---------------------------------------------------------------------------

def check_sources(s):
    print("== hardware inputs to the mask builder")
    # Read the actual words and decode them, rather than guessing encodings.
    w = L.u32(s, 0x400470C0)
    chk("0x400470C0 = mov r3,#0x10000000", w == 0xE3A03201, "0x%08X" % w)
    w = L.u32(s, 0x400470C4)
    d = L._single_transfer(w)
    chk("0x400470C4 = ldrb r0,[r3,#0x3a3]",
        d is not None and d["op"] == "ldrb" and d["rn"] == 3 and d["imm"] == 0x3A3,
        repr(d))
    w = L.u32(s, 0x400471C4)
    lit = L.ldr_literal(s, w, 0x400471C4)
    chk("0x400471C4 loads 0x10401000", lit is not None and lit[2] == 0x10401000,
        repr(lit))
    w = L.u32(s, 0x400471C8)
    d = L._single_transfer(w)
    chk("0x400471C8 = ldr r0,[r3,#0xd18]",
        d is not None and d["op"] == "ldr" and d["rn"] == 3 and d["imm"] == 0xD18,
        repr(d))
    w = L.u32(s, 0x400471CC)
    f = L.ubfx(w)
    chk("0x400471CC = ubfx r0,r0,#6,#1",
        f is not None and f["lsb"] == 6 and f["width"] == 1, repr(f))

    # Mask builder: 0x4001D89C calls the four getters and ORs them at
    # shifts 0, 5, 15, 24; bit 15 therefore comes from 0x10001304 bit 0 and
    # bit 24 from 0x10401D18 bit 6.
    for va, target in {
        0x4001D8A0: 0x400470C0, 0x4001D8A8: 0x40047160,
        0x4001D8BC: 0x400471C4, 0x4001D8CC: None,
    }.items():
        if target is None:
            continue
        br = L.branch(L.u32(s, va), va)
        chk("mask builder call 0x%08X -> 0x%08X" % (va, target),
            br is not None and br[2] == target, repr(br))
    w = L.u32(s, 0x4001D8B0)
    d = L._single_transfer(w)
    chk("0x4001D8B0 = ldrb r3,[r3,#0x304]",
        d is not None and d["op"] == "ldrb" and d["imm"] == 0x304, repr(d))
    w = L.u32(s, 0x4001D8B4)
    chk("0x4001D8B4 shifts 0x10001304 byte to bit 15",
        w == 0xE1844783, "0x%08X" % w)
    w = L.u32(s, 0x4001D8C4)
    chk("0x4001D8C4 ORs bit 24 of 0x10401D18 result",
        w == 0xE1844C00, "0x%08X" % w)

    # USB status accessor: 0x40056F1C returns bit 0 of 0x1000517A.
    lit = L.ldr_literal(s, L.u32(s, 0x40056F1C), 0x40056F1C)
    chk("USB status getter loads 0x10005000",
        lit is not None and lit[2] == L.USB_BLOCK, repr(lit))
    d = L._single_transfer(L.u32(s, 0x40056F20))
    chk("USB status getter ldrb [.,#0x17a]",
        d is not None and d["op"] == "ldrb" and d["imm"] == 0x17A, repr(d))

    print("== persistent config input (RTC record)")
    # Gate evaluator -> 0x40041CA4 -> 0x4006B4D4 -> 0x40028584 -> 0x4002832C
    # -> 0x40057524 (RTC register-read mailbox at 0x10000980).
    for va, target in {
        0x4001D0F8: 0x40041CA4, 0x40041CBC: 0x4006B4D4,
        0x4006B550: 0x40028584, 0x400285C0: 0x4002832C,
        0x40028344: 0x40057524,
    }.items():
        br = L.branch(L.u32(s, va), va)
        chk("config-read call 0x%08X -> 0x%08X" % (va, target),
            br is not None and br[2] == target, repr(br))

    # The record header is RTC-backed: the read/write mailboxes identify
    # themselves with hal_rtc_init.c strings.
    read_pool = L.ldr_literal(s, L.u32(s, 0x40057548), 0x40057548)
    chk("RTC read mailbox string", read_pool is not None
        and read_cstr(s, read_pool[2]).startswith("[ERR rtc] reg read"),
        repr(read_pool))
    write_pool = L.ldr_literal(s, L.u32(s, 0x400574A8), 0x400574A8)
    chk("RTC write mailbox string", write_pool is not None
        and read_cstr(s, write_pool[2]).startswith("[ERR rtc] reg write"),
        repr(write_pool))

    # The header is software-writable: 0x400283F0 writes the 6-byte RTC
    # header at offset 0x10 and sets RTC 0xB0 bit 0.
    for va, target in {
        0x4002841C: 0x4002832C, 0x4002842C: 0x40057484,
        0x4002844C: 0x40028368, 0x40028460: 0x40057484,
    }.items():
        br = L.branch(L.u32(s, va), va)
        chk("config-write call 0x%08X -> 0x%08X" % (va, target),
            br is not None and br[2] == target, repr(br))
    chk("0x400283F0 entry prologue", L.u32(s, 0x400283F0) == 0xE92D4073,
        "0x%08X" % L.u32(s, 0x400283F0))
    chk("RTC header write function called from 0x40028168",
        any(h["va"] == 0x40028168 for h in L.branch_census(s, [0x400283F0])))


def read_cstr(s, va, limit=96):
    out = bytearray()
    off = s.va_to_off(va)
    for i in range(limit):
        b = s.read(off + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("ascii", "replace")


# ---------------------------------------------------------------------------
# 6. Report facts
# ---------------------------------------------------------------------------

def main():
    s = L.load_slice()
    print("# T-157 gate-chain checks")
    print("# slice app sha256 %s (%d B)" % (s.sha256, s.size))
    print("# VA = 0x40000000 + file_offset (PROVISIONAL)")
    L.ubfx_selftest()
    check_ranges(s)
    check_words(s)
    check_interpreter(s)
    check_census(s)
    check_sources(s)

    print("\n# image byte at 0x40E38074 = 0x%02X (not the runtime value;"
          " overwritten at 0x400039BC before any read)" % L.u8(s, L.GATE_BYTE))
    print("# result: %s" % ("PASS" if FAIL == 0 else "FAIL (%d checks)" % FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
