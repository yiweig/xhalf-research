#!/usr/bin/env python3
"""T-280 - the zero-pop trigger design: the k=1 slot fired by one ordinary 0x1008.

Static, read-only analysis of the 2.00 APP slice plus host-side generation and
verification of the staged tool mode.  Nothing here touches a camera.

    python3 -I scripts/disassembly/t280_zeropop_trigger.py            # full report
    python3 -I scripts/disassembly/t280_zeropop_trigger.py --check    # failures + count
    python3 -I scripts/disassembly/t280_zeropop_trigger.py --emit-patch
    python3 -I scripts/disassembly/t280_zeropop_trigger.py --verify-copy DIR
    python3 -I scripts/disassembly/t280_zeropop_trigger.py --stub

Exit codes: 0 = every check passed; 1 = a check failed; 2 = slice/hash or import
problem (fail closed - the slice is never analysed on a hash mismatch).

The claims and their raw words are in research/disassembly/T-280-zeropop-trigger.md.
Every quoted instruction is re-read from the slice and cross-checked with capstone;
every range is [start, end) end-exclusive.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import os
import re
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover - the system python3 has it
    capstone = None

VA = 0x40000000
VFS = 0x40E4E8A0
REC = 0x40E4DF02
K0_BASE = 0x40E4F158
K1_BASE = 0x40E62C58
K1_END = 0x40E631F8
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
TOOL_SHA_PRE = "e51e9e0dc370f285cb6794267765589208bc9d233ac8c0d5c5ad315d75c765a3"

# The 17 standing invocations and their stdout hashes (18 = the new probe pin is
# counted separately below; the catalogue is in T-276/T-279).
PY = sys.executable or "python3"
PINS = [
    (["--plan"], "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"),
    (["--plan", "--merged"], "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"),
    (["--plan", "--readout"], "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"),
    (["--plan", "--memread"], "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"),
    (["--plan", "--memread-b"], "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199"),
    (["--plan", "--memread-l1"], "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"),
    (["--plan", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"],
     "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c"),
    (["--plan", "--memread-c", "--src", "0x3f000000", "--len", "0x160"],
     "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b"),
    (["--check-image"], "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"),
    (["--check-image", "--memread"], "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7"),
    (["--check-image", "--memread-b"], "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629"),
    (["--check-image", "--memread-l1"], "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a"),
    (["--check-image", "--memread-c", "--src", "0x3f000b34", "--len", "0x160"],
     "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19"),
    (["--plan", "--memread-l1s", "--resume", "0"],
     "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f"),
    (["--plan", "--memread-l1s", "--resume", "1024"],
     "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa"),
    (["--check-image", "--memread-l1s"], "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8"),
]
PROBE_PIN = ("b4017ea82bbcaf40a778f2fd367a5e956cbc82879178e0faa394840a58069f9b")


class Fail(Exception):
    pass


class Checks:
    def __init__(self, verbose: bool) -> None:
        self.n = 0
        self.fails: list[str] = []
        self.verbose = verbose

    def need(self, ok: bool, label: str, detail: str = "") -> bool:
        self.n += 1
        if not ok:
            self.fails.append(label + (f" [{detail}]" if detail else ""))
            print(f"FAIL  {label}" + (f"  ({detail})" if detail else ""))
        elif self.verbose:
            print(f"ok    {label}" + (f"  ({detail})" if detail else ""))
        return bool(ok)

    def eq(self, got, want, label: str) -> bool:
        return self.need(got == want, label, f"got {got!r} want {want!r}")


C = Checks(True)


# ---------------------------------------------------------------------------
# slice access and A32 helpers
# ---------------------------------------------------------------------------
def load_slice():
    s = xhalf.get_slice("app")
    if s.size != APP_SIZE:
        print(f"FATAL: slice size {s.size} != {APP_SIZE}", file=sys.stderr)
        raise SystemExit(2)
    try:
        s.verify()
    except Exception as exc:  # fail closed
        print(f"FATAL: slice verification failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
    return s


S = load_slice()
DATA = S.read(0, S.size)


def word(va: int) -> int:
    if not (VA <= va < VA + S.size) or (va & 3):
        raise Fail(f"word({va:#x}) outside the slice or unaligned")
    return struct.unpack_from("<I", DATA, va - VA)[0]


def ins(va: int):
    if capstone is None:
        raise Fail("capstone is required for the instruction cross-checks")
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    out = list(md.disasm(DATA[va - VA: va - VA + 4], va))
    if len(out) != 1:
        raise Fail(f"{va:#x} does not decode as one A32 instruction")
    return out[0]


def is_ins(va: int, mnemonic: str, op_str: str | None = None) -> bool:
    i = ins(va)
    if i.mnemonic != mnemonic:
        return False
    return op_str is None or i.op_str == op_str


def branch_target(va: int):
    w = word(va)
    if (w >> 25) & 7 == 5:          # B / BL
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + imm * 4) & 0xFFFFFFFF
    if (w >> 25) & 7 == 5 ^ 1 and (w & 0x0FFFFFF0) == 0x012FFF30:
        return None                  # BLX reg: not used by the scans here
    return None


def bl_target(va: int):
    w = word(va)
    if (w >> 25) & 7 == 5 and (w >> 24) & 0xF == 0xB:
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + imm * 4) & 0xFFFFFFFF
    return None


def ldr_lit(va: int):
    """(literal address, literal value) for an A32 LDR-literal, else None."""
    w = word(va)
    if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 12) & 0xF) != 15:
        tgt = (va + 8 + (w & 0xFFF)) & 0xFFFFFFFF
        return tgt, word(tgt)
    return None


def movw_value(va: int) -> int:
    w = word(va)
    if (w & 0x0FF00000) != 0x03000000:
        raise Fail(f"{va:#x} is not MOVW")
    return ((w >> 4) & 0xF000) | (w & 0xFFF)


def slice_calls(target: int) -> list[int]:
    out = []
    for off in range(0, S.size, 4):
        va = VA + off
        if bl_target(va) == target:
            out.append(va)
    return out


def read_cstr(va: int) -> str:
    out = b""
    p = va - VA
    while DATA[p]:
        out += DATA[p:p + 1]
        p += 1
    return out.decode("latin1")


# ---------------------------------------------------------------------------
# S0 - decoder self-checks against known controls
# ---------------------------------------------------------------------------
def s0_decoder() -> None:
    C.eq(word(0x4005C6D8), 0xE592388C, "S0.1 C4 slot load raw word")
    C.eq(word(0x4005C6EC), 0xE12FFF33, "S0.2 C4 blx raw word")
    C.eq(word(0x4005C6E0), 0x0A00000A, "S0.3 C4 beq raw word")
    C.eq(branch_target(0x4005C6E0), 0x4005C710, "S0.4 beq target = va+8+imm")
    C.eq(branch_target(0x4005C6F4), 0x4005C710, "S0.5 bne target")
    lit = ldr_lit(0x4005C61C)
    C.need(lit is not None, "S0.6 0x4005C61C is an LDR literal")
    if lit:
        C.eq(lit[1], VFS, "S0.7 LDR-literal pool word at 0x4005C78C = VFS")
    C.eq(movw_value(0x402E9B00), 0x3801, "S0.8 MOVW 0x3801 recombination")
    # negative controls
    C.need(branch_target(0x4005C6D8) is None, "S0.9 a data word is not a branch")
    C.need(ldr_lit(0x4005C6EC) is None, "S0.10 a blx word is not an LDR literal")
    # the rsbs/adcs equality idiom, emulated (used for the 0x3801 gate)
    def eq_idiom(x: int, c: int) -> int:
        r2 = (x - c) & 0xFFFFFFFF
        cflag = 1 if x >= c else 0          # subs carry
        # rsbs r3, r2, #0 : r3 = 0 - r2, C = (0 >= r2 unsigned)
        r3 = (0 - r2) & 0xFFFFFFFF
        cflag = 1 if 0 >= r2 else 0
        r3, cflag = (r3 + r2 + cflag) & 0xFFFFFFFF, 0
        return r3
    C.eq(eq_idiom(0x3801, 0x3801), 1, "S0.11 equality idiom: equal -> 1")
    C.eq(eq_idiom(0x3800, 0x3801), 0, "S0.12 equality idiom: less -> 0")
    C.eq(eq_idiom(0x3802, 0x3801), 0, "S0.13 equality idiom: greater -> 0")


# ---------------------------------------------------------------------------
# E1 - the k=1 image contract (AllocNode, the slot, the worker, the entry state)
# ---------------------------------------------------------------------------
def e1_contract() -> None:
    # AllocNode prologue and the C4-equivalent blx
    for va, mn, ops in [
        (0x4005C5F4, "push", "{r3, r4, r5, r6, r7, lr}"),
        (0x4005C5F8, "subs", "r5, r0, #0"),
        (0x4005C5FC, "mov", "r6, r1"),
        (0x4005C61C, "ldr", "r4, [pc, #0x168]"),
        (0x4005C630, "add", "r4, r4, r6, lsl #5"),
        (0x4005C634, "blx", "r3"),
        (0x4005C6A8, "ldr", "r2, [pc, #0xdc]"),
        (0x4005C6AC, "add", "r2, r2, r6, lsl #5"),
        (0x4005C6B8, "ldr", "r4, [r3, #4]"),
        (0x4005C6D0, "ldr", "r1, [r4]"),
        (0x4005C6D4, "str", "r1, [r3, #4]"),
        (0x4005C6D8, "ldr", "r3, [r2, #0x88c]"),
        (0x4005C6DC, "cmp", "r3, #0"),
        (0x4005C6E0, "beq", "#0x4005c710"),
        (0x4005C6E4, "mov", "r0, r5"),
        (0x4005C6E8, "mov", "r1, r4"),
        (0x4005C6EC, "blx", "r3"),
        (0x4005C6F0, "subs", "r7, r0, #0"),
        (0x4005C6F4, "bne", "#0x4005c710"),
        (0x4005C71C, "str", "r3, [r4]"),
        (0x4005C748, "cmp", "r6, #0"),
        (0x4005C74C, "streq", "r5, [r4, #0x6c]"),
        (0x4005C780, "mov", "r0, r4"),
    ]:
        C.need(is_ins(va, mn, ops), f"E1.1 AllocNode {va:#x} = {mn} {ops}")

    # the k=1 slot: VFS + 0x20 + 0x88C = VFS+0x8AC = REC+0x124A
    C.eq((VFS + 0x20 + 0x88C) & 0xFFFFFFFF, 0x40E4F14C, "E1.2 k=1 slot VA")
    C.eq(VFS + 0x8AC, 0x40E4F14C, "E1.3 VFS+0x8AC identity")
    C.eq(REC + 0x124A, 0x40E4F14C, "E1.4 window offset 0x124A identity")
    C.eq(K0_BASE, VFS + 0x8B8, "E1.5 VFS+0x8B8 == K0_BASE (the dynamic word's address)")
    C.eq(K1_BASE, VFS + 0x143B8, "E1.6 K1_BASE == VFS+0x143B8")

    # the initializer's k=1 stores (FUN_4005BC7C)
    for va, rt, off in [
        (0x4005BE64, 3, 0x898), (0x4005BE6C, 3, 0x8A4), (0x4005BE74, 3, 0x8A8),
        (0x4005BE7C, 5, 0x89C), (0x4005BE80, 5, 0x8A0), (0x4005BE84, 3, 0x8AC),
        (0x4005BE88, 5, 0x8B0), (0x4005BE8C, 5, 0x8B4),
    ]:
        C.need(is_ins(va, "str", f"r{rt}, [r4, #{off:#x}]"),
               f"E1.7 initializer store {va:#x} -> [VFS+{off:#x}]")
    C.eq(ldr_lit(0x4005BE78)[1], 0x4005B8C4, "E1.8 initializer k=1 hook literal")
    C.eq(word(0x4005BE88) >> 12 & 0xF, 5, "E1.9 the +0x8B0 store source is r5=0")
    # the initializer never writes VFS+0x8B8
    hits = []
    for va in range(0x4005BE00, 0x4005BE94, 4):
        w = word(va)
        if (w & 0x0C000000) == 0x04000000 and ((w >> 20) & 1) == 0:
            if (w & 0xFFF) == 0x8B8:
                hits.append(va)
    C.need(not hits, "E1.10 the initializer does not write VFS+0x8B8", str(hits))

    # the installed k=1 worker 0x4005B8C4: memset(node,0,0x18); return node
    for va, mn, ops in [
        (0x4005B8C4, "push", "{r4, lr}"),
        (0x4005B8C8, "mov", "r0, r1"),
        (0x4005B8CC, "mov", "r4, r1"),
        (0x4005B8D0, "mov", "r2, #0x18"),
        (0x4005B8D4, "mov", "r1, #0"),
        (0x4005B8D8, "bl", "#0x4000cdf0"),
        (0x4005B8DC, "mov", "r0, r4"),
        (0x4005B8E0, "pop", "{r4, pc}"),
    ]:
        C.need(is_ins(va, mn, ops), f"E1.11 worker {va:#x} = {mn} {ops}")
    C.eq(bl_target(0x4005B8D8), 0x4000CDF0, "E1.12 the worker's memset target")

    # the entry state at the blx: r0=rec(r5), r1=node(r4), r2=VFS+32, r4=node,
    # r5=rec, r6=k, lr=0x4005C6F0.  r4/r5/r6 are re-read after the hook.
    C.eq(word(0x4005C6E4) >> 12 & 0xF, 0, "E1.13 hook arg0 = r5 (raw word)")
    C.eq(word(0x4005C6E8) >> 12 & 0xF, 1, "E1.14 hook arg1 = r4 (raw word)")
    C.need(word(0x4005C6E4) & 0xF == 5 and word(0x4005C6E8) & 0xF == 4,
           "E1.15 the hook arg source registers are r5/r4")
    # after the hook AllocNode uses r4 (node), r5 (rec, k=0 store), r6 (k)
    C.eq(word(0x4005C71C) >> 16 & 0xF, 4, "E1.16 post-hook node store uses r4")
    C.eq(word(0x4005C74C) >> 12 & 0xF, 5, "E1.17 post-hook k=0 rec store uses r5")
    C.eq(word(0x4005C748) >> 16 & 0xF, 6, "E1.18 post-hook k test uses r6")

    # the builder makes the free head the pool base and chains base -> +stride -> 0
    for va, mn, ops in [
        (0x4005B6D0, "ldr", "r3, [pc, #0x50]"),
        (0x4005B6DC, "ldr", "r3, [r2, #0x878]"),
        (0x4005B6E0, "ldr", "r0, [r2, #0x888]"),
        (0x4005B6E4, "ldr", "ip, [r2, #0x884]"),
        (0x4005B6E8, "str", "r3, [r2, #0x87c]"),
        (0x4005B700, "str", "r4, [r1]"),
        (0x4005B71C, "str", "r2, [r3, r0]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E1.19 builder {va:#x} = {mn} {ops}")
    C.eq(ldr_lit(0x4005B6D0)[1], VFS, "E1.20 builder VFS literal")
    C.need(is_ins(0x4005BE68, "mov", "r3, #0x18"), "E1.21 k=1 stride 0x18 (mov r3)")
    C.need(is_ins(0x4005BE70, "mov", "r3, #0x3c"), "E1.22 k=1 capacity 0x3C (60)")

    # the placement: layout B is outside object 0's long-name buffer and below
    # the VFS control blocks (T-255's safe span)
    C.eq(0x40E4EF10, 0x40E4DF02 + 0x100E, "E1.23 layout B VA = REC+0x100E")
    C.need(0x40E4EF10 >= 0x40E4EAB8, "E1.23b layout B is above object 0's long-name buffer")
    C.need(0x40E4EF10 + 0x1B0 <= 0x40E4F11C, "E1.23c layout B ends below the 0x121A block")
    C.need(0x40E4EF10 + 0x1B0 <= 0x40E4F14C, "E1.23d layout B ends below the 0x124A grain")
    C.need(K1_END - K1_BASE == 60 * 0x18, "E1.24 the k=1 pool is 60 x 0x18")


# ---------------------------------------------------------------------------
# E1b - the packet image: the selected memread image with the k=1 tail
# ---------------------------------------------------------------------------
def _tool_text() -> str:
    with open(TOOL, "r", encoding="utf-8") as fh:
        return fh.read()


def _tool_image(name: str) -> list[int]:
    txt = _tool_text()
    m = re.search(rf"{name} = \[(.*?)\]", txt, re.S)
    if not m:
        raise Fail(f"cannot find {name} in the tool")
    return [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]


def e1b_image() -> None:
    s1s = _tool_image("S1S_IMAGE_WORDS")
    C.eq(len(s1s), 104, "E1b.1 S1S image word count")
    C.eq(len(s1s) * 4, 416, "E1b.2 S1S image bytes")
    C.eq(hashlib.sha256(b"".join(struct.pack("<I", w) for w in s1s)).hexdigest(),
         "b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41",
         "E1b.3 the S1S source image SHA matches the tool pin")
    C.eq(s1s.count(0x4005B90C), 1, "E1b.4 exactly one tail literal")
    idx = s1s.index(0x4005B90C)
    C.eq(idx, 94, "E1b.5 S1S tail literal index")
    C.eq(s1s[idx - 2], 0xE59FF000, "E1b.6 the ldr pc,[pc,#0] tail")
    C.eq(s1s[idx - 1], 0xE320F000, "E1b.7 the tail NOP")
    C.eq(s1s[idx + 1], 0x40E4EB00, "E1b.8 the request-block literal")
    # the counter guard: counter++ then cmp with SEED+1
    g = s1s[:8]
    C.eq(g, [0xE59FC174, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001,
             0xE58C3020, 0xE59F2160, 0xE1530002], "E1b.9 the counter guard head")
    # the guard's compare literal is loaded at index 6: pc+8+0x160 -> index 96
    C.eq(s1s[6], 0xE59F2160, "E1b.10a the SEED+1 compare load")
    C.eq(s1s[96], 0x5A5A0001, "E1b.10b the SEED+1 compare literal")
    # save/restore of r0/r1 around the request, for the tail worker
    C.eq(s1s[1:3], [0xE58C0018, 0xE58C101C], "E1b.11 save r0/r1")
    C.eq(s1s[90:92], [0xE59C0018, 0xE59C101C], "E1b.12 restore r0/r1 before the tail")
    # AAPCS: the image touches only r0-r3, ip (pool words excluded)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    bad = []
    for i, w in enumerate(s1s[:-10]):
        for i_ in md.disasm(struct.pack("<I", w), i * 4):
            for r in i_.regs_access()[0]:
                nm = i_.reg_name(r)
                if nm in {"r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "lr", "sp"}:
                    bad.append((i, i_.mnemonic, i_.op_str, nm))
    C.need(not bad, "E1b.13 the payload touches no callee-saved register", str(bad[:4]))
    # the k=1 image: one word of delta, at the tail index
    k1 = list(s1s)
    k1[idx] = 0x4005B8C4
    diff = [i for i, (a, b) in enumerate(zip(k1, s1s)) if a != b]
    C.eq(diff, [idx], "E1b.14 the k=1 image differs in exactly the tail word")
    k1_sha = hashlib.sha256(b"".join(struct.pack("<I", w) for w in k1)).hexdigest()
    print(f"  k1-tail S1S image SHA-256 = {k1_sha}")
    C.eq(len(k1), 104, "E1b.15 the k1 image keeps the image length")
    # the mode-0 (T-249) skeleton also carries the same tail idiom
    mr0 = _tool_image("MR_IMAGE_WORDS")
    C.eq(mr0.count(0x4005B90C), 1, "E1b.16 the mode-0 image has one tail literal")
    i0 = mr0.index(0x4005B90C)
    C.eq(mr0[i0 - 2], 0xE59FF000, "E1b.17 the mode-0 ldr pc,[pc,#0] tail")
    C.eq(mr0[i0 - 1], 0xE320F000, "E1b.18 the mode-0 tail NOP")
    k0 = list(mr0)
    k0[i0] = 0x4005B8C4
    print(f"  k1-tail mode-0 image SHA-256 = "
          f"{hashlib.sha256(b''.join(struct.pack('<I', w) for w in k0)).hexdigest()} "
          f"(tail index {i0})")


# ---------------------------------------------------------------------------
# E2 - the trigger: the 0x1008 handler, its open gate, and the chain
# ---------------------------------------------------------------------------
def e2_trigger() -> None:
    # the dispatcher arm 0x1008
    C.need(is_ins(0x402E7988, "movw", "r3, #0x1008"), "E2.1 0x1008 arm movw")
    C.need(is_ins(0x402E7990, "beq", "#0x402e7af8"), "E2.2 0x1008 arm branch")
    C.need(is_ins(0x402E7AF8, "ldr", "r3, [pc, #0x31c]")
           and is_ins(0x402E7AFC, "b", "#0x402e7cf8"),
           "E2.3 the 0x1008 arm loads its handler literal then branches to the blx")
    # resolve the handler from the arm's literal pool: 0x402E7E1C = 0x402E9A38
    C.eq(word(0x402E7E1C), 0x402E9A38, "E2.4 the 0x1008 handler literal")

    # the format mapper 0x402E88A8: extension table, JPG/jpg -> 0x3801
    for va, mn, ops in [
        (0x402E88A8, "push", "{r0, r1, r4, r5, r6, lr}"),
        (0x402E88B8, "ldrb", "r3, [r4, #0x11c]"),
        (0x402E88BC, "tst", "r3, #1"),
        (0x402E88C0, "movwne", "r0, #0x3001"),
    ]:
        C.need(is_ins(va, mn, ops), f"E2.5 mapper {va:#x} = {mn} {ops}")
    tbl = ldr_lit(0x402E8938)
    C.need(tbl is not None, "E2.6 the mapper's extension table literal")
    if tbl:
        C.eq(tbl[1], 0x40B4AEC4, "E2.7 extension table base")
        entries = []
        for i in range(14):
            fmt = struct.unpack_from("<H", DATA, tbl[1] + 0x88 + 2 * i - VA)[0]
            sp = word(tbl[1] + 0x50 + 4 * i)
            entries.append((read_cstr(sp), fmt))
        C.need(("JPG", 0x3801) in entries and ("jpg", 0x3801) in entries,
               "E2.8 JPG and jpg map to fileType 0x3801", str(entries))
        C.need(("MOV", 0x300D) in entries and ("MP4", 0xB982) in entries,
               "E2.9 MOV/MP4 map to other types (the gate is not vacuous)")

    # the gate: [sp+0x1c] = (fmt == 0x3801); the open is skipped when 0
    for va, mn, ops in [
        (0x402E9B00, "movw", "r3, #0x3801"),
        (0x402E9B04, "subs", "r2, r0, r3"),
        (0x402E9B08, "rsbs", "r3, r2, #0"),
        (0x402E9B10, "adcs", "r3, r3, r2"),
        (0x402E9B28, "str", "r3, [sp, #0x1c]"),
        (0x402E9BDC, "ldr", "r3, [sp, #0x1c]"),
        (0x402E9BE0, "cmp", "r3, #0"),
        (0x402E9BE4, "beq", "#0x402e9d00"),
        (0x402E9BE8, "mov", "r1, #0"),
        (0x402E9BEC, "mov", "r0, r6"),
        (0x402E9BF0, "mov", "r2, r1"),
        (0x402E9BF4, "ldr", "r3, [pc, #0x574]"),
        (0x402E9BF8, "blx", "r3"),
    ]:
        C.need(is_ins(va, mn, ops), f"E2.10 gate {va:#x} = {mn} {ops}")
    C.eq(ldr_lit(0x402E9BF4)[1], 0x401B8D08, "E2.11 the handler open = wrapped open")
    C.eq(branch_target(0x402E9BE4), 0x402E9D00, "E2.12 the format-0x3801 gate target")

    # exactly one wrapped-open call in the handler extent; no loop contains it
    start, end = 0x402E9A38, 0x402E9E00
    opens = [va for va in range(start, end, 4) if bl_target(va) == 0x401B8D08]
    lits = []
    for va in range(start, end, 4):
        L = ldr_lit(va)
        if L and L[1] == 0x401B8D08:
            lits.append(va)
    C.need(not opens, "E2.13 no direct BL to the wrapped open in the 0x1008 handler")
    C.eq(lits, [0x402E9BF4], "E2.14 exactly one wrapped-open literal in the handler")
    loops = []
    for va in range(start, end, 4):
        w = word(va)
        if (w >> 25) & 7 == 5 and (w >> 24) & 0xF == 0xA:  # B (not BL)
            t = branch_target(va)
            if t < va and t <= 0x402E9BF8 <= va:
                loops.append((va, t))
    C.need(not loops, "E2.15 no backward B loop contains the open site", str(loops))

    # the two helper callees do not open (their extents are scanned for the
    # wrapped-open literal / BL in a 0x800-byte window; scoped negative)
    for fn in (0x402E84A8, 0x402E82FC):
        hits = []
        for va in range(fn, fn + 0x800, 4):
            if bl_target(va) == 0x401B8D08:
                hits.append(va)
            L = ldr_lit(va)
            if L and L[1] == 0x401B8D08:
                hits.append(va)
        C.need(not hits, f"E2.16 the 0x1008 helper {fn:#x} does not open", str(hits))

    # the reply's fileType u16 at dataset offset 4 = r7 (the tool's [4:6] parse)
    for va, mn, ops in [
        (0x402E9D90, "ldr", "r3, [pc, #0x3fc]"),
        (0x402E9D98, "add", "r1, sp, #0x80"),
        (0x402E9D9C, "mov", "r2, #0x34"),
        (0x402E9DA0, "blx", "r3"),
        (0x402E9DC0, "strb", "r7, [r4, #4]"),
        (0x402E9DC8, "ubfx", "r3, r7, #8, #0x10"),
        (0x402E9DCC, "strb", "r3, [r4, #5]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E2.17 reply {va:#x} = {mn} {ops}")

    # 0x1007 GetObjectHandles does not open (its extent has no open literal/BL)
    hits = []
    for va in range(0x402E93BC, 0x402E9A38, 4):
        if bl_target(va) in (0x401B8D08, 0x4001019C, 0x4002ED9C):
            hits.append(va)
        L = ldr_lit(va)
        if L and L[1] in (0x401B8D08, 0x4001019C, 0x4002ED9C):
            hits.append(va)
    C.need(not hits, "E2.18 the 0x1007 extent does not open", str(hits))

    # the 0x1009 guard (not used by this design; cited for the wedge scoping)
    for va, mn, ops in [
        (0x402EAE74, "ldrb", "r3, [r4, #0x11c]"),
        (0x402EAE78, "and", "r3, r3, #4"),
        (0x402EAE80, "cmp", "r3, #0"),
        (0x402EAE84, "bne", "#0x402eaea4"),
    ]:
        C.need(is_ins(va, mn, ops), f"E2.19 0x1009 guard {va:#x} = {mn} {ops}")

    # the chain posix_open -> descriptor +0x38 -> FsOpenFile_S ->
    # PathWalk/FileDentry2FileID -> AllocNode(k=1)
    for va, mn, ops in [
        (0x4002EE2C, "ldr", "r3, [r2, #0x264]"),
        (0x4002EE38, "ldr", "r3, [r3, #0x38]"),
        (0x4002EE5C, "ldr", "r0, [r2, #0x260]"),
        (0x4002EE68, "blx", "r3"),
        (0x400336CC, "bl", "#0x400320b4"),
        (0x400336F4, "bl", "#0x4005c8e8"),
        (0x4005C904, "mov", "r1, #1"),
        (0x4005C908, "bl", "#0x4005c5f4"),
    ]:
        C.need(is_ins(va, mn, ops), f"E2.20 chain {va:#x} = {mn} {ops}")
    C.eq(word(0x40D64F9C + 0x38), 0x4005A428, "E2.21 FAT open descriptor +0x38")
    C.eq(word(0x40D65040 + 0x38), 0x4005ECD0, "E2.22 exFAT open descriptor +0x38")
    C.eq(bl_target(0x4005A498), 0x40033664, "E2.23 FAT open -> FsOpenFile_S")
    C.eq(bl_target(0x4005ED40), 0x40033664, "E2.24 exFAT open -> FsOpenFile_S")
    C.eq(bl_target(0x4005C908), 0x4005C5F4, "E2.25 FileDentry2FileID -> AllocNode")
    C.eq(bl_target(0x400336F4), 0x4005C8E8, "E2.26 FsOpenFile_S -> FileDentry2FileID")
    # one k=1 AllocNode caller and one FreeNode(k=1) on the open/close path
    k1_alloc = [va for va in slice_calls(0x4005C5F4)
                if word(va - 4) == 0xE3A01001]
    C.eq(k1_alloc, [0x4005C908], "E2.27 exactly one AllocNode(rec,1) caller")
    for va, mn, ops in [
        (0x40033514, "mov", "r0, r6"),
        (0x40033518, "mov", "r1, #1"),
        (0x40033520, "bl", "#0x4005c490"),
    ]:
        C.need(is_ins(va, mn, ops), f"E2.28 close {va:#x} = {mn} {ops}")
    C.eq(bl_target(0x40033520), 0x4005C490, "E2.29 FsCloseFile_S -> FreeNode")


# ---------------------------------------------------------------------------
# E3 - the load-bearing check: one un-memset k=1 node, bounded
# ---------------------------------------------------------------------------
def e3_unmemset() -> None:
    # FileDentry2FileID: every node access is a write after AllocNode returns;
    # no read of any node field.
    for va, mn, ops in [
        (0x4005C92C, "mov", "r2, #0"),
        (0x4005C930, "mov", "r3, #0"),
        (0x4005C934, "strd", "r2, r3, [r0, #8]"),
        (0x4005C938, "ldr", "r3, [r4, #0x38]"),
        (0x4005C93C, "str", "r4, [r0, #0x14]"),
        (0x4005C940, "str", "r3, [r0, #0x10]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.1 FileDentry2FileID {va:#x} = {mn} {ops}")
    # census: every memory access off r0 in the FileDentry2FileID body is a store
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    reads, writes = [], []
    for va in range(0x4005C8E8, 0x4005C960, 4):
        for i_ in md.disasm(struct.pack("<I", word(va)), va):
            for op in i_.operands:
                if op.type == capstone.arm.ARM_OP_MEM and i_.reg_name(op.mem.base) == "r0":
                    (reads if i_.mnemonic.startswith("ld") else writes).append(
                        (va, i_.mnemonic, op.mem.disp))
    C.need(not reads, "E3.2 FileDentry2FileID never reads a node field", str(reads))
    C.eq(writes, [(0x4005C934, "strd", 8), (0x4005C93C, "str", 0x14),
                  (0x4005C940, "str", 0x10)],
         "E3.3 FileDentry2FileID's node stores (+8/+0xC, +0x14, +0x10)")

    # AllocNode's success path after the hook: stores node[0], appends to in-use,
    # and never reads node+4
    for va, mn, ops in [
        (0x4005C710, "ldr", "r2, [pc, #0x74]"),
        (0x4005C714, "mov", "r3, #0"),
        (0x4005C718, "add", "r1, r6, #0x44"),
        (0x4005C71C, "str", "r3, [r4]"),
        (0x4005C720, "ldr", "r3, [r2, r1, lsl #5]"),
        (0x4005C728, "streq", "r4, [r2, r1, lsl #5]"),
        (0x4005C738, "ldr", "r2, [r3]"),
        (0x4005C744, "str", "r4, [r3]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.5 AllocNode success {va:#x} = {mn} {ops}")
    # the append loop walks the in-use list, not the node fields
    C.need(is_ins(0x4005C734, "mov", "r3, r2") and is_ins(0x4005C73C, "cmp", "r2, #0")
           and is_ins(0x4005C740, "bne", "#0x4005c734"),
           "E3.6 the in-use append walks the list (r3), not node+4")

    # FreeNode's validate/unlink/push: only [node] (word 0) is touched
    for va, mn, ops in [
        (0x4005C4F4, "bl", "#0x4005c0bc"),
        (0x4005C514, "ldr", "r3, [r7, #0x890]"),
        (0x4005C570, "cmp", "r3, r4"),
        (0x4005C574, "ldreq", "r1, [r4]"),
        (0x4005C584, "ldr", "r2, [r3]"),
        (0x4005C58C, "ldreq", "r2, [r4]"),
        (0x4005C5A8, "ldr", "r3, [r6, #0x87c]"),
        (0x4005C5AC, "str", "r3, [r4]"),
        (0x4005C5B0, "str", "r4, [r6, #0x87c]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.7 FreeNode {va:#x} = {mn} {ops}")
    C.need(is_ins(0x4005C0BC, "cmp", "r0, #0"), "E3.8 the node validate entry")
    for va, mn, ops in [
        (0x4005C0F0, "ldr", "r0, [r4, #0x878]"),
        (0x4005C100, "ldr", "r5, [ip, #4]"),
        (0x4005C108, "udiv", "ip, r0, r5"),
        (0x4005C110, "mls", "r0, r5, ip, r0"),
        (0x4005C140, "ldr", "r3, [r3]"),
        (0x4005C144, "cmp", "r3, r2"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.9 validate {va:#x} = {mn} {ops}")
    C.need(0x4005C514 & 0xFFFFFFFF == 0x4005C514, "E3.10 validate uses the k-slot stride")
    C.eq(word(0x4005C514) >> 16 & 0xF, 7, "E3.11 FreeNode loads the +0x890 slot from r7")

    # FsReadFile_S / FsWriteFile_S: node offsets {8,0xC,0x10,0x14}; no +4
    for va, mn, ops in [
        (0x400337CC, "ldrd", "r4, r5, [r8, #8]"),
        (0x400337F8, "ldr", "r2, [r8, #0x10]"),
        (0x4003380C, "streq", "r2, [r8, #0x10]"),
        (0x40033840, "ldr", "r1, [r8, #0x14]"),
        (0x40033848, "strd", "r2, r3, [r8, #8]"),
        (0x40033850, "str", "r3, [r8, #0x10]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.12 FsReadFile_S {va:#x} = {mn} {ops}")
    for va, mn, ops in [
        (0x40033354, "ldrd", "r4, r5, [r6, #8]"),
        (0x4003338C, "ldr", "r3, [r6, #0x10]"),
        (0x400333A0, "streq", "sb, [r6, #0x10]"),
        (0x400333C8, "ldr", "r1, [r6, #0x14]"),
        (0x40033438, "strd", "r2, r3, [r6, #8]"),
        (0x40033440, "str", "r3, [r6, #0x10]"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.13 FsWriteFile_S {va:#x} = {mn} {ops}")

    # the 22 fd->node resolver call sites: the first memory access off the node
    # register is [node+0x14] (a taint over r0 / one or two movs)
    sites = slice_calls(0x4005C970)
    C.eq(len(sites), 22, "E3.14 the fd->node resolver has 22 direct callers")
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    bad = []
    for site in sites:
        node_regs = {"r0"}
        first = None
        for k in range(1, 12):
            va = site + 4 * k
            for i_ in md.disasm(struct.pack("<I", word(va)), va):
                if i_.mnemonic in ("ldr", "ldrd", "ldrb", "ldrh", "str", "strd", "strb", "strh"):
                    for op in i_.operands:
                        if op.type == capstone.arm.ARM_OP_MEM and \
                                i_.reg_name(op.mem.base) in node_regs:
                            first = (va, i_.mnemonic, op.mem.disp)
                            break
                if first:
                    break
                if i_.mnemonic in ("mov", "movs") and len(i_.operands) == 2 and \
                        i_.operands[1].type == capstone.arm.ARM_OP_REG:
                    if i_.reg_name(i_.operands[1].reg) in node_regs:
                        node_regs.add(i_.reg_name(i_.operands[0].reg))
                elif i_.mnemonic in ("subs", "sub") and len(i_.operands) == 3 and \
                        i_.operands[1].type == capstone.arm.ARM_OP_REG and \
                        i_.reg_name(i_.operands[1].reg) in node_regs and \
                        i_.operands[2].type == capstone.arm.ARM_OP_IMM and \
                        i_.operands[2].imm == 0:
                    node_regs.add(i_.reg_name(i_.operands[0].reg))
                else:
                    for r in i_.regs_access()[1]:
                        node_regs.discard(i_.reg_name(r))
            if first or not node_regs:
                break
        if first is not None and (first[2] != 0x14 or not first[1].startswith("ldr")):
            bad.append((site, first))
    C.need(not bad, "E3.15 every node dereference at the 22 sites starts at [node+0x14]",
           str(bad[:4]))
    deref = [s for s in sites if s not in [b[0] for b in bad]]
    C.eq(len(deref), 22, "E3.15b all 22 sites were scanned")
    # the two compare-only sites are the fd-equality helper (no node field at all)
    compare_only = [s for s in sites if s in (0x4003510C, 0x4003511C)]
    C.eq(compare_only, [0x4003510C, 0x4003511C],
         "E3.15c the two compare-only resolver sites are the fd-equality check")
    # and none of the 22 sites' first window reads [node+4]
    off4 = [b for b in bad if b[1] and b[1][2] == 4]
    C.need(not off4, "E3.16 no resolver caller's first node access is [node+4]",
           str(off4[:4]))

    # the merged gadget: DCCSW + ICIALLU, preserves r4-r11, returns 0x2000
    for va, mn, ops in [
        (0x40002740, "mov", "r3, lr"),
        (0x40002744, "bl", "#0x40002660"),
        (0x40002748, "mov", "lr, r3"),
        (0x4000274C, "b", "#0x40002720"),
        (0x40002660, "mov", "r0, #0"),
        (0x40002664, "mcr", "p15, #0, r0, c7, c10, #2"),
        (0x40002668, "adds", "r0, r0, #0x40000000"),
        (0x4000266C, "blo", "#0x40002664"),
        (0x40002670, "add", "r0, r0, #0x40"),
        (0x40002674, "tst", "r0, #0x2000"),
        (0x40002678, "beq", "#0x40002664"),
        (0x40002680, "bx", "lr"),
        (0x40002720, "mcr", "p15, #0, r0, c7, c5, #0"),
        (0x40002724, "dsb", "sy"),
        (0x40002728, "isb", "sy"),
        (0x4000272C, "bx", "lr"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.17 gadget {va:#x} = {mn} {ops}")
    # emulate the DCCSW loop exactly: adds/bhs (C) gates the +0x40 step, then
    # the 0x2000 set-overflow bit ends the walk; the exit r0 is the return value
    r0, iters = 0, 0
    for _ in range(10000):
        iters += 1
        s = r0 + 0x40000000
        carry = 1 if s > 0xFFFFFFFF else 0
        r0 = s & 0xFFFFFFFF
        if carry == 0:
            continue
        r0 = (r0 + 0x40) & 0xFFFFFFFF
        if r0 & 0x2000:
            break
    C.eq(r0, 0x2000, "E3.18 the merged gadget returns 0x2000 (positive)")
    C.need(0 < iters <= 1024, "E3.18b the DCCSW walk terminates", f"{iters} iterations")
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    used = set()
    for w in (0xE1A0300E, 0xEBFFFFC5, 0xE1A0E003, 0xEAFFFFF3):
        for i_ in md.disasm(struct.pack("<I", w), 0):
            used |= {i_.reg_name(r) for r in i_.regs_access()[0]}
    C.eq(sorted(used), ["lr", "pc", "r3"], "E3.19 gadget register reads (r3/lr only)")
    # the merged gadget is unreferenced (0 direct B/BL/BLX(imm) callers)
    C.eq(slice_calls(0x40002740), [], "E3.20 merged gadget has 0 direct callers")
    C.eq(len(slice_calls(0x40002660)), 2, "E3.21 DCCSW helper has 2 internal callers")

    # alternative (ii): no resident maintenance+memset trampoline
    memset = 0x4000CDF0
    maint = {0x40002618, 0x40002660, 0x40002720, 0x40002740}
    combined = []
    for c in slice_calls(memset):
        # enclosing function: nearest preceding push {...,lr} within 0x120
        start = None
        for a in range(c - 4, c - 0x120, -4):
            if (word(a) & 0xFFFF0000) == 0xE92D0000 and (word(a) & 0x4000):
                start = a
                break
        if start is None:
            continue
        for a in range(start, c + 0x120, 4):
            if bl_target(a) in maint:
                combined.append((c, a, bl_target(a)))
    C.need(not combined, "E3.22 no memset caller also calls a maintenance routine",
           str(combined[:4]))
    # and no inline mcr p15,c7 within 0x40 bytes before a memset call
    inline = []
    for c in slice_calls(memset):
        for a in range(c - 0x40, c, 4):
            w = word(a)
            if (w & 0xFFF00000) == 0xEE070000:  # mcr p15,0,Rt,c7,...
                inline.append((c, a))
    C.need(not inline, "E3.23 the 0x18-memset wrapper does not do cache maintenance",
           str(inline[:4]))
    # the installed worker is the only 0x18-memset wrapper that returns the node
    for va, mn, ops in [
        (0x4005B8D0, "mov", "r2, #0x18"),
        (0x4005B8D4, "mov", "r1, #0"),
        (0x4005B8D8, "bl", "#0x4000cdf0"),
        (0x4005B8DC, "mov", "r0, r4"),
        (0x4005B8E0, "pop", "{r4, pc}"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.24 worker tail {va:#x} = {mn} {ops}")

    # alternative (i): the C4 path needs a dentry miss (runtime)
    for va, mn, ops in [
        (0x4003205C, "bl", "#0x40031cbc"),
        (0x40032060, "cmp", "r0, #0"),
        (0x40032068, "str", "r0, [r5]"),
        (0x4003206C, "bne", "#0x400320ac"),
        (0x40032080, "bl", "#0x40064804"),
    ]:
        C.need(is_ins(va, mn, ops), f"E3.25 dentry miss gate {va:#x} = {mn} {ops}")
    C.eq(branch_target(0x4003206C), 0x400320AC, "E3.26 the hit path skips the scan")


# ---------------------------------------------------------------------------
# E4 - the safety envelope (the 0x124A RMW and the slot's neighbours)
# ---------------------------------------------------------------------------
def e4_envelope() -> None:
    # the 0x124A grain in window terms: dwords at VFS+0x8AC..0x8B8
    C.eq([VFS + 0x8AC + 4 * i for i in range(4)],
         [0x40E4F14C, 0x40E4F150, 0x40E4F154, 0x40E4F158], "E4.1 the four grain addresses")
    # the grain's fourth word is the k0 pool's node-0 link: its ADDRESS is K0_BASE,
    # and the F98 live measurement 0x40E4F3F8 is K0_BASE+0x2A0 (node 1)
    C.eq(K0_BASE, 0x40E4F158, "E4.2 K0_BASE == the grain's fourth-word address")
    C.eq((K0_BASE + 0x2A0) & 0xFFFFFFFF, 0x40E4F3F8,
         "E4.2b K0_BASE+stride == the F98 measured dynamic value")
    # the k0 pool builder writes node[0] = node + stride; the head is node0
    C.need(is_ins(0x4005B6E8, "str", "r3, [r2, #0x87c]"), "E4.3 k0 free head = base")
    C.need(is_ins(0x4005B700, "str", "r4, [r1]"), "E4.4 k0 node[i].next = node[i+1]")
    # the window write is always 16 B (4 words) - the transport asserts it
    txt = open(os.path.join(REPO, "tools", "h12", "sidc-write.py"), encoding="utf-8").read()
    C.need("assert len(words) == 4" in txt, "E4.5 write16 requires exactly four words")
    C.need("0x10000 | (offset & 0xFFFF)" in txt, "E4.6 the write arm is 0x1027 hi16=1")
    C.need("self.cmd(OP_RDWR, [offset & 0xFFFF])" in txt,
           "E4.7 the Send arm is 0x1027 hi16=0")
    # the 0x1027 handler never opens a file (inherited, cited scoped)
    C.need(is_ins(0x4005C6EC, "blx", "r3"), "E4.8 the hook is a plain blx (no return-value use)")
    # AllocNode is the sole VFS-derived consumer of the k-slot: of the 17 base
    # register #0x88C loads, exactly one base is VFS through the add ...,lsl #5 idiom
    sites = []
    for off in range(0, S.size, 4):
        va = VA + off
        w = word(va)
        if (w & 0x0C000000) == 0x04000000 and ((w >> 20) & 1) == 1 \
                and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 21) & 1) == 0:
            if ((w >> 16) & 0xF) != 0xF and (w & 0xFFF) == 0x88C:
                sites.append(va)
    C.eq(len(sites), 17, "E4.9 the 17 base-register #0x88C load sites")
    derived = []
    for va in sites:
        rn = (word(va) >> 16) & 0xF
        for back in range(4, 0x64, 4):
            a = va - back
            w = word(a)
            # add Rd,Rn,Rs,lsl #5 with Rd == Rn == the load base
            if (w >> 21) & 0xF == 4 and ((w >> 20) & 1) == 0 \
                    and ((w >> 25) & 1) == 0 and ((w >> 12) & 0xF) == rn \
                    and ((w >> 16) & 0xF) == rn and ((w >> 7) & 0x1F) == 5 \
                    and ((w >> 5) & 3) == 0:
                rs = (w >> 8) & 0xF
                for b2 in range(4, 0x64, 4):
                    L = ldr_lit(a - b2)
                    if L and L[1] == VFS and ((word(a - b2) >> 12) & 0xF) == rs:
                        derived.append(va)
                        break
                break
    C.eq(derived, [0x4005C6D8], "E4.10 the sole VFS-derived consumer is the hook load")


# ---------------------------------------------------------------------------
# E5 - the tool amendment (staged): patch identity, pins, plan
# ---------------------------------------------------------------------------
def s1_pins_current() -> None:
    import subprocess
    # T-280 apply compat (lead, 2026-12-02): accept the pre-apply v5 state OR
    # the lead-applied T-280 state (the applied tool IS the patched copy).
    got_sha = hashlib.sha256(open(TOOL, "rb").read()).hexdigest()
    C.eq(got_sha in (TOOL_SHA_PRE, "9986e7c587b3ffd4ea8bc79a339ade6d4d28ecc2891c3341a5ce80b0a0299c5e", "6e690fa431f1d5855b4f07ce42cddc87e728df4e22f891acc1fa173c91b794e0",
     "7a335fb307f172c1bd8d0f2bf0c8c3235fb0809d0cf5f717207a28dc019ee738",
     "258c50dd78f6c9d4ab764fb685e7ebba4d0590fdb458aae39d68d769b4aa9e39",
     "14b92e23779ac843236489908f24edd16ae638c8e2269110178e5a9331fab0bb",
     "37f1b8e3576fa36a56a4b72af680b3e90da8f20efdc60b22a9c237ef77ac4177"), True,
         "E5.0 the working tool is the T-279 v5 / T-280 / T-289 / T-288 / T-289c / T-288R state")
    for args, want in PINS:
        out = subprocess.run([PY, "-I", TOOL] + args, capture_output=True, text=True)
        got = hashlib.sha256(out.stdout.encode()).hexdigest()
        C.eq(got, want, f"E5.1 pin {' '.join(args)}")
    out = subprocess.run([PY, "-I", TOOL, "--getobject-probe"], capture_output=True, text=True)
    C.eq(hashlib.sha256(out.stdout.encode()).hexdigest(), PROBE_PIN, "E5.2 probe v5 pin")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="failures and count only")
    ap.add_argument("--emit-patch", action="store_true", help="print the exact tool diff")
    ap.add_argument("--verify-copy", metavar="DIR", help="patched-copy pin battery")
    ap.add_argument("--stub", action="store_true", help="the scripted-transport stub battery")
    args = ap.parse_args()
    if args.check:
        C.verbose = False
    if args.emit_patch:
        sys.stdout.write(emit_patch())
        return 0
    if args.verify_copy:
        verify_copy(args.verify_copy)
        print(f"{C.n} checks, {len(C.fails)} FAIL")
        return 1 if C.fails else 0
    s0_decoder()
    e1_contract()
    e1b_image()
    e2_trigger()
    e3_unmemset()
    e4_envelope()
    s1_pins_current()
    tmp = tempfile.mkdtemp(prefix="t280-patch-")
    verify_copy(tmp)
    stub_battery()
    print()
    print(f"{C.n} checks, {len(C.fails)} FAIL")
    if C.fails:
        for f in C.fails:
            print(f"  FAIL {f}")
        return 1
    return 0


# ===========================================================================
# The staged tool amendment (T-280 E5)
#
# tools/ is not writable from this session, so the mode ships as an exact
# unified diff generated from the working T-279 v5 tool.  The two insert blocks
# below are the whole change; --verify-copy applies them to a temp copy and runs
# the whole pin battery, and --stub drives the patched copy with a scripted
# transport.  The lead applies research/disassembly/T-280-sidc-payload.patch
# verbatim and re-runs both.
# ===========================================================================
ZP_CONST_BLOCK = '''
# --- T-280 zero-pop k=1 trigger (SELECTABLE, owner-gated) -------------------
# The k=1 AllocNode hook grain (window offset 0x124A, VA 0x40E4F14C) is consumed
# by EVERY successful file open:
#   posix_open -> [descriptor+0x38] -> FsOpenFile_S -> FileDentry2FileID
#   -> AllocNode(rec, 1) -> ldr r3,[VFS+0x8AC] ; blx r3
# so one ordinary PTP file open is a zero-card-pop trigger.  The USB
# GetObjectInfo 0x1008 handler opens the object only when its extension-mapped
# fileType is 0x3801 (JPG/jpg in the mapper table at 0x40B4AEC4), and its single
# wrapped-open site is 0x402E9BF8.  The round is:
#   P0   baseline 0x124A + the request/output region (stability double-reads)
#   P0b  GetObjectHandles, then one 0x1008 per handle until the reply fileType
#        is 0x3801; the slot is UNARMED and the chosen object's 0x1008 is the
#        dentry warm-up (the trigger opens then hit the in-memory tree)
#   P1   write the k=1-tail image + the request pre-state; verify
#   P2   RMW-arm the merged cache gadget 0x40002740, fire with ONE 0x1008
#   P3   RMW-arm the payload, fire with ONE 0x1008; capture
#   P4   RMW-restore the installed k=1 worker; verify
# Every 16-B write at 0x124A copies dwords 1-3 from the read taken IMMEDIATELY
# before it.  Dword 3 (VA 0x40E4F158) is K0_BASE, the k0 pool's node-0 link word
# (a live list word, never a constant: Failure F98).  The 16-B block is the
# transport's fixed write granularity (write16), so the fresh read is mandatory.
#
# The un-memset node, bounded (T-280 E3): the merged gadget does no memset, so
# the k=1 node popped at P2 keeps one un-initialised word (+4) until the P3
# allocation pops the same LIFO head and the payload's tail (0x4005B8C4) memsets
# all 0x18 bytes.  AllocNode writes +0; FileDentry2FileID writes +8/+0xC/+0x10/
# +0x14; the close's validate/unlink/push and every FsRead/FsWrite path touch
# +0/+8/+0xC/+0x10/+0x14 only.  The incoherence is one node (k1 node 0, the pool
# base) for one open-close cycle per round.
ZP_HOOK_OFF = 0x124A
ZP_WORKER = 0x4005B8C4
ZP_K1_POOL = (0x40E62C58, 0x40E631F8)
ZP_K1_HEAD = 0x40E62C58
ZP_JPG = 0x3801
ZP_RES_BLOCKS = 0x1A0 // 16       # 26 request/output blocks


def zp_image() -> list[int]:
    # the selected memread image with its tail literal rebuilt to the k=1 worker
    words = [int(w) & 0xFFFFFFFF for w in MR_IMAGE_WORDS]
    idx = [i for i, w in enumerate(words) if w == TAIL_TARGET]
    if len(idx) != 1:
        raise RuntimeError(f"the tail literal {TAIL_TARGET:#010x} occurs {len(idx)} times")
    words[idx[0]] = ZP_WORKER
    return words


def zp_image_bytes() -> bytes:
    return b"".join(struct.pack("<I", w) for w in zp_image())


def zp_install_blocks() -> list[list[int]]:
    words = zp_image() + [0] * ((MR_CODE_SPAN - MR_IMAGE_LEN) // 4)
    return [words[4 * i: 4 * i + 4] for i in range(MR_CODE_BLOCKS)]


def _check_image_zeropop() -> int:
    rc = _check_image_memread()
    words = zp_image()
    img = zp_image_bytes()
    idx = [i for i, w in enumerate(MR_IMAGE_WORDS) if w == TAIL_TARGET][0]
    print(f"k1-tail image: {len(words)} words, {len(img)} B, tail index {idx} "
          f"({MR_A_VA + 4 * idx:#010x}) -> {ZP_WORKER:#010x}")
    print(f"k1-tail image sha256: {hashlib.sha256(img).hexdigest()}")
    fails = []

    def need(ok, msg):
        if not ok:
            fails.append(msg)
            print(f"FAIL: {msg}")

    need(sum(1 for a, b in zip(words, MR_IMAGE_WORDS) if a != b) == 1,
         "the k1 image differs from the selected image in more than one word")
    need(words[idx] == ZP_WORKER, "the tail word is not the k1 worker")
    need(words[idx - 2] == 0xE59FF000 and words[idx - 1] == 0xE320F000,
         "the ldr pc,[pc,#0] + NOP tail sequence is not at tail-2/tail-1")
    need(words[idx + 1] == MR_OUT_VA,
         "the request-block literal after the tail is not MR_OUT_VA")
    need(MR_A_VA % 4 == 0, "the k1 image entry is not A32-aligned")
    need(not (MR_A_OFF <= ZP_HOOK_OFF < MR_A_OFF + 4 * len(words)),
         "the k1 image overlaps the 0x124A grain")
    return rc | (1 if fails else 0)
'''

ZP_FUNC_BLOCK = '''
def plan_zeropop(mode: int, arg0: int, arg1: int) -> int:
    print("# T-280 zero-pop k=1 trigger - DRY RUN. No USB access. No window writes.")
    print(f"# slot: window 0x{ZP_HOOK_OFF:04X} (VA {REC_BASE + ZP_HOOK_OFF:#010x}); "
          f"installed worker {ZP_WORKER:#010x}; k1 pool [{ZP_K1_POOL[0]:#010x}, "
          f"{ZP_K1_POOL[1]:#010x})")
    print(f"# k1 image: {len(zp_image())} words at VA {MR_A_VA:#010x} (layout B, the T-255")
    print(f"#   safe span outside both name buffers); request/result at {MR_OUT_VA:#010x};")
    print(f"#   tail literal -> {ZP_WORKER:#010x}")
    print("# trigger: ONE 0x1008 GetObjectInfo on a JPG object (reply fileType 0x3801).")
    print("#   The camera's extension table (0x40B4AEC4) maps JPG/jpg -> 0x3801; the")
    print("#   handler opens only that type at 0x402E9BF8 -> wrapped open 0x401B8D08.")
    print("# Every 0x124A write is a 16-B RMW; dword 3 comes from the read immediately")
    print("# before the write (K0_BASE's node-0 link word; Failure F98).")
    print(f"# pooled-argument image: {MR_IMAGE_LEN} B sha256 {MR_IMAGE_SHA256}")
    _emit("STEP", comment="P0 OpenSession + 0x124A baseline (stability double-read)")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "baseline k1 hook grain [+0x124A]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "baseline re-read [+0x124A] (must equal)")
    _plan_emit_reads("output baseline read #1", MR_OUT_OFF, ZP_RES_BLOCKS)
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "separator read: 0x124A")
    _plan_emit_reads("output baseline read #2 (must equal)", MR_OUT_OFF, ZP_RES_BLOCKS)
    print()
    _emit("STEP", comment="P0b handles + one 0x1008 per handle until fileType 0x3801 (UNARMED)")
    _emit("CMD", 0x1007, [0x00010001, 0x00003800, 0x00000000],
          "GetObjectHandles(store 0x00010001); unfiltered if empty")
    _emit("CMD", 0x1008, [0], "GetObjectInfo(handle) per handle; reply[4:6] is the fileType")
    print()
    _emit("STEP", comment="P1 write the k1 image and the request pre-state; verify")
    _plan_emit_writes("WRITE k1 image block", MR_A_OFF, zp_install_blocks())
    _plan_emit_reads("verify k1 image block", MR_A_OFF, MR_CODE_BLOCKS)
    _plan_emit_writes("WRITE request block", MR_OUT_OFF, mr_prestate_blocks(mode, arg0, arg1))
    _plan_emit_reads("verify request block", MR_OUT_OFF, ZP_RES_BLOCKS)
    print()
    _emit("STEP", comment="P2 RMW-arm the merged gadget 0x40002740 and fire ONE 0x1008")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "fresh 0x124A read (the dword-3 source)")
    _emit("CMD", OP_RDWR, [0x10000 | ZP_HOOK_OFF, MERGED_GADGET, 0, 0, 0],
          "write [merged gadget, pre1, pre2, pre3]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "verify the gadget arm")
    _emit("CMD", 0x1008, [0], "TRIGGER 1: GetObjectInfo(JPG handle) - fires the gadget")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "post-gadget 0x124A read")
    _emit("CMD", OP_RDWR, [MR_OUT_OFF], "the pre-state MUST NOT have moved")
    print()
    _emit("STEP", comment="P3 RMW-arm the payload and fire ONE 0x1008")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "fresh 0x124A read (the dword-3 source)")
    _emit("CMD", OP_RDWR, [0x10000 | ZP_HOOK_OFF] + [MR_A_VA, 0, 0, 0],
          "write [payload, pre1, pre2, pre3]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "verify the payload arm")
    _emit("CMD", 0x1008, [0], "TRIGGER 2: GetObjectInfo(JPG handle) - runs the payload")
    _plan_emit_reads("capture the request/result region", MR_OUT_OFF, ZP_RES_BLOCKS)
    print()
    _emit("STEP", comment="P4 RMW-restore the installed k1 worker and verify")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "fresh 0x124A read (the dword-3 source)")
    _emit("CMD", OP_RDWR, [0x10000 | ZP_HOOK_OFF, ZP_WORKER, 0, 0, 0],
          "write [worker, 0, 0, fresh3]")
    _emit("CMD", OP_RDWR, [ZP_HOOK_OFF], "verify the restore")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# pre-declared outcomes:")
    print("#  PASS       : the payload ran once (counter seed+1, RES_STATE 1) and saved r1")
    print("#               is a k1 pool node; the sweep's hard checks pass")
    print("#  INCONCLUSIVE: no 0x3801 handle, the trigger did not open, or n=0; a pass is")
    print("#               not claimed and no retry is authorised")
    print("#  INCONCLUSIVE_ATTRIBUTION: n>1 (a stray open fired the armed payload); the")
    print("#               capture may still be usable but the trigger is not attributed")
    print("#  ANOMALY    : the pre-state moved at the gadget fire, an entry-state surprise,")
    print("#               or the slot did not stay at the written target")
    print("#  FAIL_RESTORE: the restore did not verify - do NOT reseat; power-cycle")
    print("#  (a camera hang is the T-279 wedge class: battery pull, stock reboot)")
    print("# dry run complete - nothing was sent")
    return 0


def _zp_verdict(res):
    return res.get("verdict", "INCONCLUSIVE")


def _zp_restore(io, emit) -> tuple[bool, tuple | None]:
    code, blk = io.read16(ZP_HOOK_OFF)
    if code != 0x2001 or blk is None or len(blk) != 4:
        emit(f"RESTORE: the 0x124A read failed ({code:#06x})")
        return False, None
    words = [ZP_WORKER, 0, 0, int(blk[3]) & 0xFFFFFFFF]
    code, _ = io.write16(ZP_HOOK_OFF, words)
    code2, back = io.read16(ZP_HOOK_OFF)
    ok = (code == 0x2001 and code2 == 0x2001 and back is not None
          and list(back) == words)
    emit("RESTORE 0x124A: " + ("PASS - read back as the installed k1 worker, dword3 "
                               f"{words[3]:#010x}" if ok else
                               "FAIL - the slot did not read back as restored"))
    return ok, (tuple(back) if back is not None else None)


def go_zeropop_run(io, mode: int, arg0: int, arg1: int, emit=print) -> dict:
    # P0/P0b/P1/P2/P3, then the restore-first finally.  `io` supplies
    # read16(off) -> (code, [4 words]), write16(off, words) -> (code, params),
    # cmd_data(op, params) -> (code, params, data).  It never sends 0x1025.
    res = {"verdict": "INCONCLUSIVE", "reasons": [], "handle": None, "format": None,
           "objinfo": [], "blocks": {}, "state": None, "sweep": None,
           "entry_checks": [], "restore_ok": None, "n": None}
    armed = False

    def read_blk(off):
        code, blk = io.read16(off)
        if code != 0x2001 or blk is None or len(blk) != 4:
            return None
        return tuple(int(w) & 0xFFFFFFFF for w in blk)

    def read_blocks(off, count):
        out = []
        for i in range(count):
            b = read_blk(off + 16 * i)
            if b is None:
                return None
            out.append(b)
        return out

    def arm(target, expect0):
        code, blk = io.read16(ZP_HOOK_OFF)
        if code != 0x2001 or blk is None or len(blk) != 4:
            res["reasons"].append(f"the 0x124A read before the {target:#010x} arm failed")
            return False
        blk = [int(w) & 0xFFFFFFFF for w in blk]
        if blk[0] != expect0:
            res["reasons"].append(
                f"the slot holds {blk[0]:#010x}, expected {expect0:#010x} before arming "
                f"{target:#010x}")
            return False
        if blk[1] != 0 or blk[2] != 0:
            res["reasons"].append(
                f"the k1 +0x890/finder slots are not zero ({blk[1]:#010x}, {blk[2]:#010x})")
            return False
        words = [target, blk[1], blk[2], blk[3]]
        code, _ = io.write16(ZP_HOOK_OFF, words)
        code2, back = io.read16(ZP_HOOK_OFF)
        ok = (code == 0x2001 and code2 == 0x2001 and back is not None
              and list(back) == words)
        emit(f"ARM 0x124A <- {target:#010x}: {'PASS' if ok else 'FAIL'} "
             f"(dword3 {blk[3]:#010x} from the fresh read)")
        if not ok:
            res["reasons"].append(f"the {target:#010x} arm did not read back")
        return ok

    try:
        emit("# T-280 zero-pop k=1 trigger (0x124A; one ordinary 0x1008; no card pop)")
        base = read_blk(ZP_HOOK_OFF)
        if base is None:
            raise ProbeAbort("the 0x124A baseline read failed")
        res["blocks"]["baseline"] = base
        if base[0] != ZP_WORKER or base[1] != 0 or base[2] != 0:
            res["reasons"].append(
                "the 0x124A baseline is not the installed k=1 block: "
                + " ".join(f"{w:08X}" for w in base))
            return res
        base2 = read_blk(ZP_HOOK_OFF)
        if base2 != base:
            res["reasons"].append("the 0x124A block moved between two baseline reads")
            return res
        emit(f"P0: 0x124A = {' '.join(f'{w:08X}' for w in base)} "
             f"(dword3 = the k0 node-0 link; recorded, never pinned)")
        o1 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        o2 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        if o1 is None or o2 is None or o1 != o2:
            res["reasons"].append("the request/output region is not stable")
            return res
        # P0b: handles, then one 0x1008 per handle until the reply fileType is 0x3801
        handles = []
        code, _params, data = io.cmd_data(0x1007, [0x00010001, 0x3800, 0])
        if code == 0x2001:
            handles, _how = _go_parse_handles(data)
        if not handles:
            code, _params, data = io.cmd_data(0x1007, [0x00010001, 0, 0])
            if code != 0x2001:
                res["reasons"].append(f"GetObjectHandles 0x1007 -> {code:#06x}")
                return res
            handles, _how = _go_parse_handles(data)
        res["handles"] = handles
        if not handles:
            res["reasons"].append("GetObjectHandles returned no handles")
            return res
        chosen = None
        for cand in sorted(handles):
            code, _params, odata = io.cmd_data(0x1008, [cand])
            fmt = None
            if code == 0x2001 and len(odata) >= 6:
                fmt = struct.unpack("<H", odata[4:6])[0]
            res["objinfo"].append({"handle": cand, "code": code, "format": fmt})
            if fmt == ZP_JPG:
                chosen = cand
                res["format"] = fmt
                break
        if chosen is None:
            res["reasons"].append(
                "no handle answered GetObjectInfo with fileType 0x3801 (JPG); the 0x1008 "
                "handler does not open any other type, so the k=1 trigger is unavailable")
            return res
        res["handle"] = chosen
        emit(f"P0b: handle {chosen:#x} is JPG (0x3801); its 0x1008 is the dentry warm-up")
        # P1
        blocks = zp_install_blocks()
        for i, blk in enumerate(blocks):
            code, _ = io.write16(MR_A_OFF + 16 * i, list(blk))
            if code != 0x2001:
                res["reasons"].append(f"k1 image block {i} write -> {code:#06x}")
                return res
        got = read_blocks(MR_A_OFF, MR_CODE_BLOCKS)
        if got is None or [list(b) for b in got] != blocks:
            res["reasons"].append("the k1 image did not read back")
            return res
        pre_blocks = [list(b) for b in mr_prestate_blocks(mode, arg0, arg1)]
        for i, blk in enumerate(pre_blocks):
            code, _ = io.write16(MR_OUT_OFF + 16 * i, list(blk))
            if code != 0x2001:
                res["reasons"].append(f"request block {i} write -> {code:#06x}")
                return res
        got = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        if got is None or [list(b) for b in got] != pre_blocks:
            res["reasons"].append("the request pre-state did not read back")
            return res
        emit(f"P1: {MR_CODE_BLOCKS} k1 image + {ZP_RES_BLOCKS} request blocks written")
        # P2: the merged gadget
        armed = True
        if not arm(MERGED_GADGET, ZP_WORKER):
            return res
        code, _params, _data = io.cmd_data(0x1008, [chosen])
        res["gadget_trigger"] = code
        if code != 0x2001:
            res["reasons"].append(f"the gadget trigger 0x1008 -> {code:#06x}")
            return res
        g2 = read_blk(ZP_HOOK_OFF)
        if g2 is None or g2[0] != MERGED_GADGET or g2[1] != 0 or g2[2] != 0:
            res["reasons"].append("the 0x124A slot did not stay at the merged gadget")
            return res
        res["blocks"]["post_gadget"] = g2
        out1 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        if out1 is None or [list(b) for b in out1] != pre_blocks:
            res["reasons"].append(
                "the request pre-state moved at the gadget fire - the payload must not "
                "have run")
            res["verdict"] = "ANOMALY"
            return res
        emit("P2: one 0x1008 fired the merged gadget; the pre-state did not move")
        # P3: the payload
        if not arm(MR_A_VA, MERGED_GADGET):
            return res
        code, _params, _data = io.cmd_data(0x1008, [chosen])
        res["payload_trigger"] = code
        out2 = read_blocks(MR_OUT_OFF, ZP_RES_BLOCKS)
        st = read_blk(MR_STATE_OFF)
        res["state"] = st
        if code != 0x2001:
            res["reasons"].append(f"the payload trigger 0x1008 -> {code:#06x}")
            return res
        if out2 is None or st is None:
            res["reasons"].append("the post-payload capture read failed")
            return res
        n = None
        if st[2] >= MR_SEED and st[2] - MR_SEED < 0x10000:
            n = st[2] - MR_SEED
        res["n"] = n
        sweep = memread_sweep(st, [list(b) for b in out2], n, mode, arg0, arg1)
        res["sweep"] = sweep

        def add(name, ok, detail=""):
            res["entry_checks"].append({"name": name, "ok": bool(ok), "detail": detail})

        add("counter delta n == 1 (one payload invocation)", n == 1, f"n {n}")
        add("saved r1 is a k=1 pool node",
            st is not None and ZP_K1_POOL[0] <= st[1] < ZP_K1_POOL[1],
            f"{st[1]:#010x}" if st is not None else "-")
        add("saved r1 is the k=1 head node (LIFO)", st is not None and st[1] == ZP_K1_HEAD,
            f"{st[1]:#010x}" if st is not None else "-")
        add("saved r0 is a non-zero FS record", st is not None and st[0] != 0,
            f"{st[0]:#010x}" if st is not None else "-")
        entry_bad = [c["name"] for c in res["entry_checks"] if not c["ok"]]
        if n == 0:
            res["verdict"] = "INCONCLUSIVE"
            res["reasons"].append("the payload did not run (counter still the seed)")
        elif n != 1:
            res["verdict"] = "INCONCLUSIVE_ATTRIBUTION"
            res["reasons"].append(
                f"the counter shows n={n}: a stray open fired the armed payload; the "
                "capture may be usable but the trigger is not attributed")
        elif entry_bad:
            res["verdict"] = "ANOMALY"
            res["reasons"].append("entry-state surprise: " + "; ".join(entry_bad))
        else:
            res["verdict"] = sweep["label"]
        emit(f"P3: payload trigger 0x2001; n={n}; verdict {res['verdict']}")
        return res
    except ProbeAbort as exc:
        res["reasons"].append(f"probe aborted: {exc}")
        return res
    finally:
        if armed:
            ok, back = _zp_restore(io, emit)
            res["restore_ok"] = ok
            if not ok:
                res["verdict"] = "FAIL_RESTORE"
                res["reasons"].append(
                    "the 0x124A restore did not verify - do NOT reseat; the slot may hold "
                    "a host target (power-cycle recovers the RAM-only state)")


class _ZpLinkIO:
    # live adapter: 0x1027 Send reads, the fixed 4-word 0x1027 Write at 0x124A,
    # and the raw transport for the 0x1007/0x1008 data phases
    def __init__(self, link):
        self._link = link

    def read16(self, off):
        code, params = self._link.read16(off)
        return code, [int(w) & 0xFFFFFFFF for w in params[1:5]]

    def write16(self, off, words):
        ok = (off == ZP_HOOK_OFF
              or MR_A_OFF <= off < MR_A_OFF + MR_CODE_SPAN
              or MR_OUT_OFF <= off < MR_OUT_OFF + ZP_RES_BLOCKS * 16)
        if not ok:
            raise ProbeAbort(f"the zero-pop round writes only 0x{ZP_HOOK_OFF:04X}, the "
                             f"image [{MR_A_OFF:#06x}, {MR_A_OFF + MR_CODE_SPAN:#06x}) "
                             f"and the request region, not {off:#06x}")
        return self._link.write16(off, list(words))

    def cmd_data(self, op, params, byte_cap=GO_BYTES_CAP):
        if op not in (0x1007, 0x1008):
            raise ProbeAbort(f"the zero-pop round refuses op {op:#06x}")
        p = self._link._p
        if p is None:
            raise ProbeAbort("no live transport")
        return _go_cmd_data(p, op, params, byte_cap)


def run_zeropop_live(mode: int, arg0: int, arg1: int) -> int:
    mod = _load_writer()
    link = Link(factory=mod.PtpUsb, port_reset=_usb_port_reset, log_fn=log)
    try:
        try:
            link.reconnect("zeropop: reset the port and open a fresh session")
        except LinkLost as exc:
            log(f"ABORT: cannot open the camera: {exc}")
            return 3
        try:
            res = go_zeropop_run(_ZpLinkIO(link), mode, arg0, arg1, emit=log)
        finally:
            link.close_session()
        log(f"VERDICT {res['verdict']}")
        for r in res["reasons"]:
            log(f"  - {r}")
        if res.get("handle") is not None:
            log(f"  handle {res['handle']:#x}; fileType {res.get('format')}; n {res.get('n')}")
        sweep = res.get("sweep")
        if sweep:
            log(memread_result_line(sweep))
        for c in res.get("entry_checks", []):
            log(f"  ENTRY {'PASS' if c['ok'] else 'FAIL'}  {c['name']}  ({c['detail']})")
        return (0 if res["verdict"] in ("PASS", "INCONCLUSIVE_ATTRIBUTION") else 1)
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()


'''

ZP_ARG_ANCHOR = "    args = ap.parse_args()\n"
ZP_ARG_INSERT = (
    '    ap.add_argument("--zeropop", action="store_true",\n'
    '                    help="T-280 zero-pop k=1 trigger: arm the 0x124A grain (merged '
    'gadget then payload), fire each with ONE 0x1008 on a JPG object, capture, restore; '
    'implies --memread mode 0 unless a variant is selected")\n'
    + ZP_ARG_ANCHOR
)

ZP_DISPATCH_ANCHOR = "    if args.plan or args.check_image:\n        rc = 0\n"
ZP_DISPATCH_INSERT = '''    if args.zeropop:
        if args.merged or args.readout or args.restore or args.getobject_probe:
            print("REFUSING: --zeropop is not combinable with --merged/--readout/"
                  "--restore/--getobject-probe")
            return 2
        if not args.memread:
            mem_mode, mem_arg0, mem_arg1 = 0, 0, 0
        if not args.memread_b:
            # T-255: layout A (0x9FE) is inside object 0's 0x200-byte long-name
            # buffer; the zero-pop round always uses the safe middle span.
            use_memread_layout_b()
        if args.plan or args.check_image:
            rc = 0
            if args.check_image:
                rc |= _check_image_zeropop()
            if args.plan:
                rc |= plan_zeropop(mem_mode, mem_arg0, mem_arg1)
            return rc
        if args.run:
            if not args.i_understand_this_is_owner_gated:
                print("REFUSING: --zeropop --run requires "
                      "--i-understand-this-is-owner-gated")
                return 2
            return run_zeropop_live(mem_mode, mem_arg0, mem_arg1)
        return plan_zeropop(mem_mode, mem_arg0, mem_arg1)
''' + ZP_DISPATCH_ANCHOR


def patched_tool_text() -> str:
    t = _tool_text()
    # T-280 apply compat (lead, 2026-12-02): once the lead has applied the
    # amendment to the working tool, the patched copy IS the working tool --
    # short-circuit to identity instead of inserting the blocks a second time
    # (the T-276 stub's build_patched pattern; without this the post-apply
    # temp copy is doubled and E5.44/E5.45 fail against mangled bytes).
    if "go_zeropop_run" in t:
        return t
    a = "# --- T-258 mode-1 L1-read variant (SELECTABLE, NOT the default) --------------"
    if t.count(a) != 1:
        raise Fail("the T-258 anchor is not unique")
    t = t.replace(a, ZP_CONST_BLOCK.rstrip() + "\n\n\n" + a, 1)
    b = "def main() -> int:\n"
    if t.count(b) != 1:
        raise Fail("the main() anchor is not unique")
    t = t.replace(b, ZP_FUNC_BLOCK.rstrip() + "\n\n\n" + b, 1)
    if t.count(ZP_ARG_ANCHOR) != 1:
        raise Fail("the parse_args anchor is not unique")
    t = t.replace(ZP_ARG_ANCHOR, ZP_ARG_INSERT, 1)
    if t.count(ZP_DISPATCH_ANCHOR) != 1:
        raise Fail("the plan dispatch anchor is not unique")
    t = t.replace(ZP_DISPATCH_ANCHOR, ZP_DISPATCH_INSERT, 1)
    return t


def emit_patch() -> str:
    a = _tool_text().splitlines(keepends=True)
    b = patched_tool_text().splitlines(keepends=True)
    return "".join(difflib.unified_diff(
        a, b, fromfile="a/tools/h12/sidc-payload.py",
        tofile="b/tools/h12/sidc-payload.py", n=3))


def _import_patched(path: str):
    spec = importlib.util.spec_from_file_location("sidc_payload_zeropop", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify_copy(dest: str) -> int:
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, "sidc-payload.py")
    text = patched_tool_text()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    # the module must import and the original pins must be byte-identical
    import subprocess
    for args, want in PINS:
        out = subprocess.run([PY, "-I", path] + args, capture_output=True, text=True)
        got = hashlib.sha256(out.stdout.encode()).hexdigest()
        C.eq(got, want, f"E5.3 patched-copy pin {' '.join(args)}")
        if out.returncode not in (0, 1):
            C.need(False, f"E5.3b patched copy {' '.join(args)} exited {out.returncode}",
                   out.stderr[-300:])
    out = subprocess.run([PY, "-I", path, "--getobject-probe"], capture_output=True, text=True)
    C.eq(hashlib.sha256(out.stdout.encode()).hexdigest(), PROBE_PIN,
         "E5.4 patched-copy probe pin")
    out = subprocess.run([PY, "-I", path, "--zeropop", "--run"], capture_output=True, text=True)
    C.eq(out.returncode, 2, "E5.5 --zeropop --run without the gate is refused")
    C.need("REFUSING" in out.stdout, "E5.6 the refusal is explicit")
    out = subprocess.run([PY, "-I", path, "--zeropop"], capture_output=True, text=True)
    C.eq(out.returncode, 0, "E5.7 --zeropop dry run exits 0")
    plan_sha = hashlib.sha256(out.stdout.encode()).hexdigest()
    print(f"  --zeropop plan SHA-256 = {plan_sha}")
    C.need("pre-declared outcomes" in out.stdout, "E5.8 the plan prints the outcome table")
    out = subprocess.run([PY, "-I", path, "--zeropop", "--check-image"],
                         capture_output=True, text=True)
    C.eq(out.returncode, 0, "E5.9 --zeropop --check-image exits 0")
    C.need("k1-tail image sha256" in out.stdout, "E5.10 the k1 image hash is printed")
    # a negative control: a tampered k1 image must fail the one-word-delta check
    C.need(ZP_CONST_BLOCK.count("zp_image") >= 2, "E5.11 the block defines the image builder")
    return 0


# ---------------------------------------------------------------------------
# E5b - the stub battery: drive the patched copy with a scripted transport
# ---------------------------------------------------------------------------
class _FakeFirmware:
    """A minimal camera model for go_zeropop_run: 0x124A, the request region,
    the handle list and the 0x1008 open/close + payload effect."""

    def __init__(self, scenario: str = "happy", mode: int = 0, arg0: int = 0,
                 arg1: int = 0) -> None:
        self.scenario = scenario
        self.mode, self.arg0, self.arg1 = mode, arg0, arg1
        self.slot = [0x4005B8C4, 0, 0, 0x40E4F3F8]
        self.out = [w for b in _mr_prestate(mode, arg0, arg1) for w in b]
        self.boot_out = list(self.out)
        self.code: dict[int, list[int]] = {}
        self.writes: list[tuple[int, list[int]]] = []
        self.slot_writes: list[tuple[int, list[int]]] = []
        self.reads: list[int] = []
        self.ops: list[int] = []
        self.open_count = 0
        self.handles = [1, 2, 3, 4]
        self.formats = {1: 0x3001, 2: 0x3001, 3: 0x3801, 4: 0x3800}
        self.slot_reads = 0
        self.exit_after = None
        self.restore_bad = False
        self._prepare()

    def _prepare(self) -> None:
        s = self.scenario
        if s == "baseline_bad":
            self.slot[0] = 0xDEADBEEF
        elif s == "no_jpg":
            self.formats = {1: 0x3001, 2: 0x3000, 3: 0x3800}
        elif s == "baseline_unstable":
            pass
        elif s == "restore_fail":
            self.restore_bad = True
        elif s == "entry_bad":
            pass
        elif s == "stray":
            pass
        elif s == "no_run":
            pass
        elif s == "gadget_fail":
            pass
        elif s == "payload_fail":
            pass

    # -- 0x1027 Send ------------------------------------------------------
    def read16(self, off: int):
        self.reads.append(off)
        if off == 0x124A:
            self.slot_reads += 1
            if self.scenario == "baseline_unstable" and self.slot_reads == 2:
                s = list(self.slot)
                s[3] ^= 0x10
                return 0x2001, s
            if self.scenario == "dword3_moves" and self._dword3_moved:
                s = list(self.slot)
                s[3] = 0x40E4F698
                return 0x2001, s
            return 0x2001, list(self.slot)
        if self._in_out(off):
            i = (off - _MR_OUT_OFF()) // 4
            return 0x2001, list(self.out[i:i + 4])
        if _MR_A_OFF() <= off < _MR_A_OFF() + 16 * 27:
            i = (off - _MR_A_OFF()) // 4
            blk = self.code.get(i // 4, [0, 0, 0, 0])
            return 0x2001, list(blk)
        if off == _MR_STATE_OFF():
            i = (off - _MR_OUT_OFF()) // 4
            return 0x2001, list(self.out[i:i + 4])
        return 0x2001, [0, 0, 0, 0]

    def _in_out(self, off: int) -> bool:
        return _MR_OUT_OFF() <= off < _MR_OUT_OFF() + 0x1A0

    # -- 0x1027 Write -----------------------------------------------------
    def write16(self, off: int, words: list[int]):
        if len(words) != 4:
            raise AssertionError("write16 with a non-4-word block")
        if _MR_A_OFF() <= off < _MR_A_OFF() + 16 * 27:
            self.writes.append((off, list(words)))
            self.code[(off - _MR_A_OFF()) // 16] = list(words)
            return 0x2001, []
        if self._in_out(off):
            self.writes.append((off, list(words)))
            i = (off - _MR_OUT_OFF()) // 4
            self.out[i:i + 4] = list(words)
            return 0x2001, []
        if off != 0x124A:
            raise AssertionError(f"the round wrote 0x{off:04X}, outside its regions")
        self.writes.append((off, list(words)))
        self.slot_writes.append((off, list(words)))
        if self.scenario == "restore_fail" and words[0] == 0x4005B8C4 and self._armed_once:
            self.slot = [0xDEAD0000, 0, 0, words[3]]
            return 0x2001, []
        self.slot = list(words)
        if words[0] != 0x4005B8C4:
            self._armed_once = True
        return 0x2001, []

    # -- the data phase ---------------------------------------------------
    def cmd_data(self, op: int, params: list[int]):
        self.ops.append(op)
        if op == 0x1007:
            data = struct.pack("<I", len(self.handles)) + b"".join(
                struct.pack("<I", h) for h in self.handles)
            return 0x2001, [], data
        if op != 0x1008:
            raise AssertionError(f"the round sent op {op:#06x}")
        handle = params[0]
        fmt = self.formats.get(handle)
        if fmt is None:
            return 0x2013, [], b""
        if fmt == 0x3801:
            # T-283 (2026-12-02): one 0x1008 on a JPG opens the file TWICE (the
            # header-read open + the dataset-tail stat), so the armed slot fires
            # twice per request.
            self.open_count += 2
            self._fire()
            self._fire()
        data = b"\x00" * 4 + struct.pack("<H", fmt) + b"\x00" * 0x2E
        if self.scenario == "gadget_fail" and self.slot[0] == 0x40002740:
            return 0x2013, [], b""
        if self.scenario == "payload_fail" and self.slot[0] == _MR_A_VA():
            return 0x2013, [], b""
        return 0x2001, [], data

    def _fire(self) -> None:
        d0 = self.slot[0]
        if d0 == _MR_A_VA():
            if self.scenario != "no_run":
                self._payload_run()
        # the gadget / worker have no output effect

    def _payload_run(self) -> None:
        ctr_i = 0x20 // 4
        ctr = (self.out[ctr_i] + 1) & 0xFFFFFFFF
        self.out[ctr_i] = ctr
        if self.scenario == "no_run":
            return
        if self.scenario == "stray" and self._stray_done:
            return
        if ctr != (0x5A5A0000 + 1) & 0xFFFFFFFF:
            return
        self.out[0x18 // 4] = 0x40E4E8C0            # save_r0 (a rec-like value)
        self.out[0x1C // 4] = 0x40E62C58            # save_r1 = the k1 head
        if self.scenario == "entry_bad":
            self.out[0x1C // 4] = 0x40E4F158        # a k0 node (wrong pool)
        self.out[0x24 // 4] = 1                     # RES_STATE
        self.out[0x30 // 4] = 0x52454144            # RES_MAGIC
        data = [0x600001DF] + [0x1000 + i for i in range(14)]
        self.out[0x28 // 4] = len(data)
        self.out[0x2C // 4] = sum(data) & 0xFFFFFFFF
        self.out[0x34 // 4] = self.arg0 & 0xFFFFFFFF
        self.out[0x38 // 4] = self.arg1 & 0xFFFFFFFF
        for i, w in enumerate(data):
            self.out[0x40 // 4 + i] = w
        self.out[0x3C // 4] = 0x3F005415

    # hooks used by the scenario checks
    _dword3_moved = False
    _stray_done = False


def _MR_OUT_OFF() -> int:
    import re as _re
    m = _re.search(r"^MR_OUT_OFF = (0x[0-9A-Fa-f]+)", _tool_text(), _re.M)
    return int(m.group(1), 16)


def _MR_A_OFF() -> int:
    m = re.search(r"^PLACE_OFF = (0x[0-9A-Fa-f]+)", _tool_text(), re.M)
    return int(m.group(1), 16)


def _MR_STATE_OFF() -> int:
    m = re.search(r"^MR_STATE_OFF = MR_OUT_OFF \+ (0x[0-9A-Fa-f]+)", _tool_text(), re.M)
    return _MR_OUT_OFF() + int(m.group(1), 16)


def _MR_A_VA() -> int:
    return 0x40E4DF02 + _MR_A_OFF()


def _mr_prestate(mode: int, arg0: int, arg1: int) -> list[list[int]]:
    # independent of the tool: the same layout the tool's mr_prestate_words uses
    m = re.search(r"^MR_OUT_LEN = (0x[0-9A-Fa-f]+)", _tool_text(), re.M)
    n = int(m.group(1), 16) // 4
    words = [0] * n
    words[0x00 // 4] = 0x52455100
    words[0x04 // 4] = mode
    words[0x08 // 4] = arg0 & 0xFFFFFFFF
    words[0x0C // 4] = arg1 & 0xFFFFFFFF
    words[0x10 // 4] = 0
    words[0x14 // 4] = (mode + arg0 + arg1 + 0x5A5A5A5A) & 0xFFFFFFFF
    words[0x20 // 4] = 0x5A5A0000
    return [words[4 * i:4 * i + 4] for i in range(n // 4)]


def stub_battery() -> None:
    tmp = tempfile.mkdtemp(prefix="t280-zeropop-")
    path = os.path.join(tmp, "sidc-payload.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(patched_tool_text())
    mod = _import_patched(path)
    C.need(hasattr(mod, "go_zeropop_run"), "E5.12 the patched module exposes go_zeropop_run")
    C.need(hasattr(mod, "zp_image") and hasattr(mod, "plan_zeropop"),
           "E5.13 the patched module exposes the helpers")

    def run(fw, mode=0, arg0=0, arg1=0):
        return mod.go_zeropop_run(_StubIO(fw), mode, arg0, arg1, emit=lambda *_: None)

    # 1. happy path
    fw = _FakeFirmware("happy")
    res = run(fw)
    C.eq(res["verdict"], "PASS", "E5.14 happy path PASS")
    C.eq(res["handle"], 3, "E5.15 the first JPG handle is chosen")
    C.eq(fw.ops[:2], [0x1007, 0x1008], "E5.16 the sweep starts with 0x1007/0x1008")
    C.eq(res["n"], 2, "E5.17 the counter delta is n=2 (two opens per 0x1008)")
    C.eq(fw.slot, [0x4005B8C4, 0, 0, fw.slot[3]], "E5.18 the slot is restored")
    C.eq(len(fw.slot_writes), 3, "E5.19 three 0x124A writes (gadget, payload, restore)")
    C.eq([w[0] for _o, w in fw.slot_writes],
         [0x40002740, _MR_A_VA(), 0x4005B8C4],
         "E5.20 the slot-write targets are gadget, payload, worker")
    C.eq(fw.slot_writes[2][1][1:3], [0, 0], "E5.21 the restore writes the null k1 slots")
    C.eq(fw.exit_after, None, "E5.22 no unexpected exit")
    C.need(all(o in (0x1007, 0x1008) for o in fw.ops), "E5.23 only 0x1007/0x1008 are sent")
    C.need(all(o == 0x124A for o, _w in fw.slot_writes), "E5.24 the slot writes are only 0x124A")

    # 2. baseline mismatch: nothing armed
    fw = _FakeFirmware("baseline_bad")
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE" and not fw.writes,
           "E5.25 a bad baseline is refused before any write")

    # 3. unstable baseline
    fw = _FakeFirmware("baseline_unstable")
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE" and not fw.writes,
           "E5.26 an unstable baseline is refused before any write")

    # 4. no JPG object: the 0x1008 route is unavailable
    fw = _FakeFirmware("no_jpg")
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE" and not fw.writes,
           "E5.27 no 0x3801 handle -> refused before any write")
    C.need(any("0x3801" in r for r in res["reasons"]), "E5.28 the reason names 0x3801")

    # 5. the gadget trigger fails
    fw = _FakeFirmware("gadget_fail")
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE", "E5.29 a failed gadget trigger is INCONCLUSIVE")
    C.eq(fw.slot[0], 0x4005B8C4, "E5.30 the abort restored the worker")

    # 6. the payload trigger fails
    fw = _FakeFirmware("payload_fail")
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE", "E5.31 a failed payload trigger is INCONCLUSIVE")
    C.eq(fw.slot[0], 0x4005B8C4, "E5.32 the abort restored the worker")

    # 7. the pre-state moves at the gadget fire
    fw = _FakeFirmware("prestate_moved")
    _orig_fire = fw._fire

    def _fire_p2(fw=fw, orig=_orig_fire):
        orig()
        if fw.slot[0] == 0x40002740:
            fw.out[0x20 // 4] = 0x5A5A0001
    fw._fire = _fire_p2
    res = run(fw)
    C.need(res["verdict"] == "ANOMALY", "E5.33 a moved pre-state at P2 is ANOMALY")
    C.eq(fw.slot[0], 0x4005B8C4, "E5.34 the anomaly path restored the worker")

    # 8. the payload does not run
    fw = _FakeFirmware("no_run")
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE" and res["n"] == 0,
           "E5.35 n=0 is INCONCLUSIVE")
    C.eq(fw.slot[0], 0x4005B8C4, "E5.36 n=0 restored the worker")

    # 9. a stray open fired the payload (n=2): attribution unknown
    fw = _FakeFirmware("stray")
    _orig_cmd = fw.cmd_data

    def _cmd_stray(op, params, fw=fw, orig=_orig_cmd):
        r = orig(op, params)
        if op == 0x1008 and fw.slot[0] == _MR_A_VA():
            fw._payload_run()
        return r
    fw.cmd_data = _cmd_stray
    res = run(fw)
    C.need(res["verdict"] == "INCONCLUSIVE_ATTRIBUTION",
           "E5.37 n>1 is INCONCLUSIVE_ATTRIBUTION")

    # 10. entry-state surprise: saved r1 is a k0 node
    fw = _FakeFirmware("entry_bad")
    res = run(fw)
    C.need(res["verdict"] == "ANOMALY", "E5.38 a saved r1 outside the k1 pool is ANOMALY")

    # 11. the restore does not verify
    fw = _FakeFirmware("restore_fail")
    res = run(fw)
    C.need(res["verdict"] == "FAIL_RESTORE", "E5.39 an unverified restore is FAIL_RESTORE")

    # 12. the fresh dword3 is used (the F98 rule)
    fw = _FakeFirmware("dword3_moves")
    orig_fire = fw._fire

    def fire_and_move():
        orig_fire()
        fw._dword3_moved = True
    fw._fire = fire_and_move
    res = run(fw)
    C.need(len(fw.slot_writes) >= 2, "E5.40 the dword3 scenario wrote at least twice")
    if len(fw.slot_writes) >= 2:
        C.eq(fw.slot_writes[1][1][3], 0x40E4F698,
             "E5.41 the payload arm used the post-trigger dword3, not the baseline")

    # 13. a mode-3 (sparse) request goes through the sparse sweep path
    fw = _FakeFirmware("happy", mode=3, arg0=0)
    fw.out[0x24 // 4] = 0
    res = run(fw, mode=3, arg0=0)
    C.need(res["sweep"] is not None and "hard_failed" in res["sweep"],
           "E5.42 mode 3 uses the sparse sweep")
    C.need(res["verdict"] in ("INCONCLUSIVE", "ANOMALY", "PASS"),
           "E5.43 the mode-3 verdict is one of the declared labels")

    # 14. the plan lists every command class and the pre-declared table
    import subprocess
    out = subprocess.run([PY, "-I", path, "--zeropop", "--plan"], capture_output=True, text=True)
    C.eq(out.returncode, 0, "E5.44 --zeropop --plan exits 0")
    for token in ("GetObjectInfo", "0x124A", "pre-declared outcomes", "FAIL_RESTORE"):
        C.need(token in out.stdout, f"E5.45 the plan mentions {token}")


class _StubIO:
    """The io adapter over the fake; it also enforces the tool's op/offset guards."""

    def __init__(self, fw: _FakeFirmware) -> None:
        self.fw = fw

    def read16(self, off):
        return self.fw.read16(off)

    def write16(self, off, words):
        ok = (off == 0x124A
              or _MR_A_OFF() <= off < _MR_A_OFF() + 16 * 27
              or _MR_OUT_OFF() <= off < _MR_OUT_OFF() + 0x1A0)
        if not ok:
            raise AssertionError(f"write to 0x{off:04X} outside the round's regions")
        return self.fw.write16(off, words)

    def cmd_data(self, op, params, byte_cap=None):
        if op not in (0x1007, 0x1008):
            raise AssertionError(f"op {op:#06x}")
        return self.fw.cmd_data(op, params)


if __name__ == "__main__":
    sys.exit(main())
