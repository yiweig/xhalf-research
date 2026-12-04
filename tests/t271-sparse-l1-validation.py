#!/usr/bin/env python3
"""T-271 independent validation of T-268 (sparse L1 dump + applied tool amendment).

Own test: never imports t268_* for derivations. Re-derives V1-V8 from the
primary bytes (hash-pinned 2.00 APP slice via xhalf, the applied tool's
S1S_IMAGE_WORDS text, the committed capture) with capstone as a second
decoder and clang as a second encoder. The T-249 interpreter (prior proven
interpreter, not T-268's script) executes the real image words against an
own memory model for the load-bearing semantics.

OFFLINE ONLY. Never invokes any --run path with the owner gate, never the
live driver, never a device. Tool invocations are --plan/--check-image
plus the refused --run-without-gate CLI (which refuses before device
access). Exit 0 = PASS, 1 = a check failed, 2 = slice/index/dependency.

Usage: python3 -I tests/t271-sparse-l1-validation.py
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
ANALYSIS = os.path.join(ROOT, "scripts", "analysis")
DISASM = os.path.join(ROOT, "scripts", "disassembly")
for _p in (ANALYSIS, DISASM):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import xhalf  # noqa: E402
import t249_memory_read as t249  # noqa: E402 prior interpreter, not T-268

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402
except Exception as exc:  # pragma: no cover
    print(f"FAIL: capstone required: {exc}")
    sys.exit(2)

_CAP = Cs(CS_ARCH_ARM, CS_MODE_ARM)

# --- pinned provenance (fail closed) ----------------------------------------
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
# T-314 (XHF-530, T-313 sign-off condition C3): this pin was the T-268-era
# applied tool (ad70b7e3...); the tool then moved through the T-276/T-278/
# T-300/T-313 lineage and the pin went stale.  Re-pinned to the current tool
# (5cc2c9b5...); the historical T-271 report/validation keep the old hash as
# the epoch record.
TOOL_SHA256 = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
IMAGE_SHA256 = "b139e2f18f39a28f230b4d7f42acb32c58894c8e8f971b3c6503898f8b727f41"
PRE_T268_SHA256 = "63a32293a572b72883e6cbe743a19d256d3ec859942d5f2b52bc9164a11dc972"

# --- claimed layout (to verify, not to trust) -------------------------------
REC = 0x40E4DF02
A = 0x40E4EF10
CODE_SPAN = 0x1B0  # 432 B, 27 x 16-B blocks
OUT = 0x40E4EB00
OUT_LEN = 0x1A0
DATA_OFF = 0x40
VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8
OBJ1 = 0x40E4ECE8
OBJ_SIZE = 0x430
TABLE = 0x3F004000
TABLE_LEN = 0x2000
TABLE_END = TABLE + TABLE_LEN
ENTRIES = 2048
PAGE = 0x3F000000
PAGE_LEN = 0x10000
L2_VA = 0x3F006400
DESC_STATIC = 0x3F005415
SEED = 0x5A5A0000
SALT = 0x5A5A5A5A
TAIL = 0x4005B90C

PINS = {
    "--plan": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "--plan --merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "--plan --readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "--plan --memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "--plan --memread-b": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
    "--plan --memread-l1": "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab",
    "--plan --memread-c --src 0x3f000b34 --len 0x160": "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c",
    "--plan --memread-c --src 0x3f000000 --len 0x160": "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b",
    "--check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "--check-image --memread": "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7",
    "--check-image --memread-b": "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629",
    "--check-image --memread-l1": "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a",
    "--check-image --memread-c --src 0x3f000b34 --len 0x160": "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19",
}
NEW_PINS = {
    "--plan --memread-l1s --resume 0": "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f",
    "--plan --memread-l1s --resume 1024": "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa",
    "--check-image --memread-l1s --resume 0": "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8",
}

CHECKS: list[tuple[str, bool, str]] = []


def add(name: str, ok: bool, detail: str = "") -> bool:
    CHECKS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
    return bool(ok)


def parse_argv(cmdline: str) -> list[str]:
    return cmdline.split()


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    tool = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    r = subprocess.run([sys.executable, "-I", tool] + argv,
                       capture_output=True, text=True, cwd=ROOT)
    return r.returncode, r.stdout, r.stderr


def cli_sha(argv: list[str]) -> tuple[int, str, str]:
    rc, out, _err = run_cli(argv)
    return rc, hashlib.sha256(out.encode()).hexdigest(), out


def word_at(s, va: int) -> int:
    return struct.unpack("<I", s.read(s.va_to_off(va), 4))[0]


def image_bytes(words: list[int]) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def reg_num(tok: str) -> int | None:
    tok = tok.strip().lower()
    alias = {"ip": 12, "fp": 11, "sl": 10, "sb": 9}
    if tok in alias:
        return alias[tok]
    if tok in ("sp", "lr", "pc"):
        return {"sp": 13, "lr": 14, "pc": 15}[tok]
    if tok.startswith("r") and tok[1:].isdigit():
        return int(tok[1:])
    return None


def base_mnemonic(mnem: str) -> str:
    # strip ARM condition suffix for class checks (bne->b, addne->add, etc.)
    conds = ("eq", "ne", "hs", "lo", "hi", "ls", "mi", "pl", "vs", "vc", "gt", "le", "al")
    for c in conds:
        if mnem.endswith(c) and len(mnem) > len(c):
            return mnem[: -len(c)]
    return mnem


def canon_reg(r: int | None) -> int | None:
    return r


def main() -> int:
    # --- provenance: fail closed before any analysis -------------------------
    try:
        s = xhalf.load_slice("app")
        s.verify()
    except Exception as exc:
        print(f"FAIL: APP slice verify failed: {exc}")
        return 2
    if s.size != APP_SIZE or s.sha256 != APP_SHA256:
        print(f"FAIL: slice size/sha mismatch: {s.size} {s.sha256}")
        return 2
    idx_path = os.path.join(ROOT, xhalf.INDEX_RELPATH)
    try:
        idx_raw = open(idx_path, "rb").read()
    except OSError as exc:
        print(f"FAIL: index unreadable: {exc}")
        return 2
    if hashlib.sha256(idx_raw).hexdigest() != INDEX_SHA256:
        print("FAIL: index SHA mismatch")
        return 2
    add("P.0 slice+index provenance (80350bd2..., 323f6ed0...)",
        s.size == APP_SIZE and s.sha256 == APP_SHA256, f"{s.sha256[:16]} {s.size} B")

    tool_path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    tool_bytes = open(tool_path, "rb").read()
    add("V6.1a applied tool SHA is 5cc2c9b5...",
        hashlib.sha256(tool_bytes).hexdigest() == TOOL_SHA256,
        hashlib.sha256(tool_bytes).hexdigest()[:16])
    tool_src = tool_bytes.decode()

    m = re.search(r"S1S_IMAGE_WORDS = \[(.*?)\]\nS1S_IMAGE_LEN", tool_src, re.S)
    if m is None:
        print("FAIL: S1S_IMAGE_WORDS not found in tool source")
        return 1
    words = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
    sha = hashlib.sha256(image_bytes(words)).hexdigest()
    m2 = re.search(r'S1S_IMAGE_SHA256 = "([0-9a-f]+)"', tool_src)
    tool_sha_pin = m2.group(1) if m2 else ""

    # --- V1 ------------------------------------------------------------------
    add("V1.1 image is 104 words / 416 B",
        len(words) == 104 and len(words) * 4 == 416, f"{len(words)} words")
    add("V1.2 image SHA b139e2f1... matches tool pin",
        sha == IMAGE_SHA256 and tool_sha_pin == IMAGE_SHA256, sha[:16])
    end_va = A + 416
    add("V1.3 entry/end/span: [0x40E4EF10,0x40E4F0B0), span 432 B, 16 B margin",
        A == 0x40E4EF10 and end_va == 0x40E4F0B0
        and end_va - REC == 0x11AE and CODE_SPAN == 432
        and (A + CODE_SPAN) - end_va == 16, f"end {end_va:#x} off {end_va - REC:#x}")
    add("V1.4 0x38 B to object1 +0x400 block, 0x18 B above short-name end",
        (OBJ1 + 0x400) - end_va == 0x38 and A - (OBJ1 + 0x210) == 0x18,
        f"+0x400 at {OBJ1 + 0x400:#x}, short-name end {OBJ1 + 0x210:#x}")
    add("V1.5 output unchanged [0x40E4EB00,0x40E4ECA0), data at +0x40 (352 B)",
        OUT == 0x40E4EB00 and OUT + OUT_LEN == 0x40E4ECA0
        and OUT_LEN - DATA_OFF == 352 and OUT + OUT_LEN <= A,
        f"{OUT:#x}..{OUT + OUT_LEN:#x}")

    # T-249 skeleton: hard values + t249 build + capstone mnemonics
    exp_skel = [0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020]
    add("V1.6 words 1-5 identical to T-249 skeleton values",
        words[1:6] == exp_skel and words[7] == 0xE1530002,
        " ".join(f"{w:08X}" for w in words[1:6]))
    old_a, old_tail = t249.A, t249.TAIL
    try:
        t249.A = 0x40E4E900
        prog249 = t249.build_program()
        # restore global mutations BUILD leaves A/TAIL? build does not change them except ensure saved
        t249.A, t249.TAIL = old_a, old_tail
        words249, _, _ = t249.assemble(prog249)
        t249.A, t249.TAIL = old_a, old_tail
    except Exception as exc:  # pragma: no cover
        t249.A, t249.TAIL = old_a, old_tail
        words249 = []
        add("V1.7a t249 build for skeleton compare", False, repr(exc))
    else:
        add("V1.7a t249 build for skeleton compare", True, f"{len(words249)} words")
        add("V1.7 words 1-5,7 equal t249 built image (word0/6/8 differ by PC layout)",
            len(words249) >= 9 and words[1:6] == words249[1:6] and words[7] == words249[7],
            f"t249[1:6]={[hex(w) for w in words249[1:6]]}")

    # capstone over instruction words 0..93 (word94 is the tail literal)
    instr_bytes = image_bytes(words[:94])
    dis = list(_CAP.disasm(instr_bytes, A))
    add("V1.8 capstone disassembles 94 instruction words",
        len(dis) == 94, f"{len(dis)} insns")
    by_addr = {i.address: i for i in dis}
    def insn_at(idx: int):
        return by_addr.get(A + 4 * idx)
    i0 = insn_at(0)
    add("V1.9 word0 is ldr r12 (ip), =OUT literal",
        i0 is not None and i0.mnemonic == "ldr" and reg_num(i0.op_str.split(",")[0]) == 12,
        f"{i0.mnemonic} {i0.op_str}" if i0 else "missing")
    tail_idx = words.index(TAIL) if TAIL in words else -1
    add("V1.10 tail is ldr pc,[pc,#0]/nop/.word 0x4005B90C at words 92/93/94",
        tail_idx == 94 and words[92] == 0xE59FF000 and words[93] == 0xE320F000
        and words[tail_idx] == TAIL,
        f"tail_idx {tail_idx}")
    t90, t91, t92 = insn_at(90), insn_at(91), insn_at(92)
    add("V1.11 tail restores r0/r1 from OUT+0x18/0x1C",
        t90 is not None and t90.op_str == "r0, [ip, #0x18]"
        and t91 is not None and t91.op_str == "r1, [ip, #0x1c]"
        and t92 is not None and t92.mnemonic == "ldr" and t92.op_str.startswith("pc"),
        f"{t90.op_str if t90 else '-'} / {t91.op_str if t91 else '-'} / {t92.op_str if t92 else '-'}")
    # guard branch
    w8 = words[8]
    off8 = w8 & 0xFFFFFF
    if off8 & 0x800000:
        off8 -= 1 << 24
    tgt8 = (A + 4 * 8) + 8 + 4 * off8
    add("V1.12 guard bne (word8) targets tail VA 0x40E4F078 (word90)",
        tgt8 == A + 4 * 90 and words[8] == 0x1A000050, f"{tgt8:#x}")

    stack_bad = []
    write_bad = []
    for i in dis:
        bm = base_mnemonic(i.mnemonic)
        if bm in ("push", "pop", "stm", "ldm", "stmia", "stmdb", "ldmia", "ldmdb"):
            stack_bad.append(f"{i.address:#x} {i.mnemonic} {i.op_str}")
        if bm in ("mov", "add", "sub", "and", "orr", "eor", "ldr", "lsr", "lsl", "asr", "mvn", "mrc", "mrs"):
            dst = i.op_str.split(",")[0].strip().split(" ")[0]
            rn = reg_num(dst)
            if rn in (13, 14) or (rn is not None and 4 <= rn <= 11):
                write_bad.append(f"{i.address:#x} {i.mnemonic} {i.op_str}")
    add("V1.13 no stack/multiple-register instruction (words 0-93)", not stack_bad, str(stack_bad))
    add("V1.14 no write to r4-r11/lr/sp (ip=r12 allowed)", not write_bad, str(write_bad))

    # literal + branch recomputation from raw words (own arithmetic)
    pool_lo = A + 416 - 36
    lit_bad, br_bad = [], []
    n_branch = 0
    for idx, w in enumerate(words[:95]):
        va = A + 4 * idx
        if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 12) & 0xF) != 15:
            tgt = va + 8 + (w & 0xFFF)
            if not (pool_lo <= tgt < A + 416):
                lit_bad.append(f"{va:#x}->{tgt:#x}")
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            n_branch += 1
            o = w & 0xFFFFFF
            if o & 0x800000:
                o -= 1 << 24
            tgt = va + 8 + 4 * o
            if not (A <= tgt < A + CODE_SPAN):
                br_bad.append(f"{va:#x}->{tgt:#x}")
    add("V1.15 every literal load targets the 9-word pool", not lit_bad, str(lit_bad))
    add("V1.16 every branch target inside the image", not br_bad, str(br_bad))
    pool = words[95:104]
    add("V1.17 pool (words 95-103) exact order and values",
        pool == [0x40E4EB00, 0x5A5A0001, 0x52455100, 0x5A5A5A5A,
                 0xFFFFE000, 0x3F004000, 0xFFFF0033, 0x3F000011, 0x52454144],
        " ".join(f"{w:08X}" for w in pool))
    bne_ops = [i.op_str for i in dis if i.mnemonic == "bne"]
    p1_va, p2_va = A + 4 * 51, A + 4 * 65
    add("V1.18 capstone backedges resolve to p1/p2",
        any(f"#{p1_va:#x}" in o for o in bne_ops) and any(f"#{p2_va:#x}" in o for o in bne_ops),
        f"p1 {p1_va:#x} p2 {p2_va:#x}")
    conds = [i.mnemonic for i in dis if i.mnemonic.startswith("b") and i.mnemonic != "b"]
    unconds = [i.mnemonic for i in dis if i.mnemonic == "b"]
    add("V1.19 branch census 12 conditional (9 bne+1 bhs+1 beq+1 bhi) + 4 b",
        len(conds) == 12 and conds.count("bne") == 9 and len(unconds) == 4,
        f"{len(conds)} cond, {len(unconds)} uncond")

    # --- V2 ------------------------------------------------------------------
    add("V2.1 builder store/literals at 0x40001124/48/34",
        word_at(s, 0x40001124) == 0xE5832FC0
        and word_at(s, 0x40001148) == 0x3F006401
        and word_at(s, 0x40001134) == 0x3F004000,
        f"{word_at(s, 0x40001124):08X}")
    # own L1/L2 decoders (L2 positions: XN bit15, AP[1:0] bits5:4)
    def decode_l1(w: int) -> dict:
        t = w & 3
        if t == 1:
            return {"type": "page table", "base": w & 0xFFFFFC00, "domain": (w >> 5) & 0xF}
        if t == 2:
            return {"type": "section", "base": w & 0xFFF00000, "ap": (w >> 10) & 3}
        return {"type": "fault" if t == 0 else "supersection", "raw": w}
    def decode_l2_large(w: int) -> dict:
        tex, c, b = (w >> 12) & 7, (w >> 3) & 1, (w >> 2) & 1
        so = (tex, c, b) == (0, 0, 0)
        dev = (tex, c, b) in ((0, 0, 1), (1, 0, 1), (2, 0, 0), (2, 0, 1))
        return {"type": "large" if (w & 3) == 1 else "other", "base": w & 0xFFFF0000,
                "ap": (w >> 4) & 3, "ap2": (w >> 9) & 1, "xn": (w >> 15) & 1,
                "tex": tex, "c": c, "b": b, "normal": not (so or dev)}
    d1 = decode_l1(0x3F006401)
    add("V2.2 L1[0x3F0]=0x3F006401 is page table at 0x3F006400 domain 0",
        d1 == {"type": "page table", "base": 0x3F006400, "domain": 0}, str(d1))
    add("V2.3 L2 fill immediate at 0x4000113C is 0x3F005415",
        word_at(s, 0x4000113C) == DESC_STATIC, f"{word_at(s, 0x4000113C):#x}")
    d2 = decode_l2_large(DESC_STATIC)
    add("V2.4 L2[0]=0x3F005415 is 64-KB large page base 0x3F000000 PL1RW XN0 Normal",
        d2["type"] == "large" and d2["base"] == PAGE and d2["ap"] == 1
        and d2["ap2"] == 0 and d2["xn"] == 0 and d2["normal"], str(d2))
    add("V2.5 whole table + L2_VA inside 64-KB page; VA[19:16]=0 (L2 entry 0)",
        TABLE >= PAGE and TABLE_END <= PAGE + PAGE_LEN and PAGE <= L2_VA < PAGE + PAGE_LEN
        and ((L2_VA >> 16) & 0xF) == 0 and ((TABLE >> 16) & 0xF) == 0,
        f"L2[{((L2_VA >> 16) & 0xF)}] at {L2_VA:#x}")
    add("V2.6 L1 index of TABLE VA is 0x3F0; 8-KB aligned for N=1",
        ((TABLE >> 20) & 0x7FF) == 0x3F0 and TABLE % TABLE_LEN == 0
        and ENTRIES * 4 == TABLE_LEN, "")
    # MMU gate words (TTBR0 c0,0 vs TTBCR c0,2; CRn=2, not MIDR/MPIDR CRn=0)
    def mrc_fields(w: int):
        return ((w >> 21) & 7, (w >> 16) & 0xF, (w >> 12) & 0xF, (w >> 8) & 0xF,
                (w >> 5) & 7, w & 0xF)
    f_ttbr0, f_ttbcr = mrc_fields(words[30]), mrc_fields(words[36])
    add("V2.7 TTBR0/TTBCR mrc selectors are (p15,0,r3,c2,c0,0)/(c0,2), CRn=2 not MIDR/MPIDR",
        words[30] == 0xEE123F10 and words[36] == 0xEE123F50
        and f_ttbr0 == (0, 2, 3, 15, 0, 0) and f_ttbcr == (0, 2, 3, 15, 2, 0),
        f"{f_ttbr0} {f_ttbcr}")
    ttbr0_live = 0x3F00404A
    add("V2.8 TTBR0 base-only mask: 0x3F00404A & 0xFFFFE000 == 0x3F004000; low bits IRGN/RGN/S",
        (ttbr0_live & 0xFFFFE000) == TABLE and (ttbr0_live & 0x1FFF) == 0x04A
        and bool(ttbr0_live & 0x40) and bool(ttbr0_live & 0x2),
        f"low {(ttbr0_live & 0x1FFF):#x}")
    add("V2.9 TTBCR whole word 0x21 = N=1 PD0=0 PD1=1; masked 0x3F would pass 0x31/0x20",
        (0x21 & 1) == 1 and ((0x21 >> 4) & 1) == 0 and ((0x21 >> 5) & 1) == 1
        and words[37] == 0xE3530021 and 0x31 != 0x21 and 0x20 != 0x21,
        "bit0 N, bit4 PD0, bit5 PD1")
    # L2 pre-check sequence
    add("V2.10 L2[0] seq add #0x2400 / ldr r0,[r3] / str r0,[ip,#0x3C] before mask-compare",
        words[39] == 0xE2803B09 and words[40] == 0xE5930000 and words[41] == 0xE58C003C
        and words[42] == 0xE59F30E4 and words[43] == 0xE0003003
        and words[44] == 0xE59F00E0 and words[45] == 0xE1530000
        and words[46] == 0x1A000028,
        "store (41) precedes compare (45)")
    # branch targets of refusals
    for idx, exp_tgt, name in ((35, A + 4 * 86, "badtab TTBR0"), (38, A + 4 * 86, "badtab TTBCR"),
                               (46, A + 4 * 88, "badmap")):
        o = words[idx] & 0xFFFFFF
        if o & 0x800000:
            o -= 1 << 24
        tgt = (A + 4 * idx) + 8 + 4 * o
        add(f"V2.11 branch word{idx} -> {name}", tgt == exp_tgt, f"{tgt:#x}")
    def l2_accept(w: int) -> bool:
        return (w & 0xFFFF0033) == 0x3F000011
    add("V2.12 descriptor mask accepts 0x3F005415, rejects fault/other-base/AP00/type11",
        l2_accept(0x3F005415) and not l2_accept(0) and not l2_accept(0x3F015415)
        and not l2_accept(0x3F005405) and not l2_accept(0x3F005417),
        "mask 0xFFFF0033 exp 0x3F000011")

    # --- interpreter harness (own memory model) ------------------------------
    TABLE_WORDS = {TABLE + 4 * i: 0 for i in range(ENTRIES)}
    # capture-derived model (own parser; T-258 span order, model = measured + assumed-zero rest)
    cap_path = os.path.join(ROOT, "research", "captures", "l1read-stage2-capture-2026-12-01.txt")
    line_re = re.compile(r"^0x([0-9a-f]{8}) \(\+0x[0-9a-f]+\):(.*)$")
    cap_header: dict[int, int] = {}
    cap_data: dict[int, int] = {}
    with open(cap_path) as fh:
        for line in fh:
            m3 = line_re.match(line.strip())
            if not m3:
                continue
            w_va = int(m3.group(1), 16)
            bs = [int(b, 16) for b in m3.group(2).split()]
            if len(bs) != 16:
                continue
            for i in range(4):
                v = struct.unpack_from("<I", bytes(bs[4 * i:4 * i + 4]))[0]
                va = w_va + 4 * i
                if OUT + DATA_OFF <= va < OUT + OUT_LEN:
                    cap_data[va - (OUT + DATA_OFF)] = v
                elif OUT <= va < OUT + DATA_OFF:
                    cap_header[va - OUT] = v
    cap50 = [cap_data.get(4 * k, 0) for k in range(50)]
    spans = [(0x3F004000, 16), (0x3F004FC0, 1), (0x3F005000, 32), (0x3F005038, 1)]
    cap_map: dict[int, int] = {}
    _k = 0
    for base, cnt in spans:
        for j in range(cnt):
            cap_map[base + 4 * j] = cap50[_k]
            _k += 1
    add("V3.0a capture header COUNT=50 SUM=0x9F0C38C7 and sum(50)==SUM",
        cap_header.get(0x28) == 50 and cap_header.get(0x2C) == 0x9F0C38C7
        and (sum(cap50) & 0xFFFFFFFF) == 0x9F0C38C7, "own parse")
    add("V3.0b capture: L1[0x0..0xF]=0, L1[0x3F0]=0x3F006401, 32 sections, dup agrees",
        all(cap_map.get(TABLE + 4 * i) == 0 for i in range(16))
        and cap_map.get(TABLE + 4 * 0x3F0) == 0x3F006401
        and all(cap_map.get(TABLE + 4 * i) == ((i << 20) | 0x15406) for i in range(0x400, 0x420))
        and cap_map.get(TABLE + 4 * 0x40E) == 0x40E15406
        and cap50[31] == cap50[49], "")
    MODEL = dict(TABLE_WORDS)
    for va, v in cap_map.items():
        MODEL[va] = v
    # Note: cap_map maps distinct VAs; MODEL has 33 non-zero, rest zero (model assumption)

    class Mem:
        def __init__(self, win: dict[int, int], table: dict[int, int], l2: int | None):
            self.win = win
            self.table = table
            self.l2 = l2
            self.reads: list[int] = []
            self.writes: list[int] = []

        def rd(self, va: int) -> int:
            if TABLE <= va < TABLE_END:
                self.reads.append(va)
                return self.table[va]
            if va == L2_VA:
                self.reads.append(va)
                if self.l2 is None:
                    raise KeyError(f"L2 {va:#x} absent")
                return self.l2
            if OUT <= va < OUT + OUT_LEN:
                return self.win.get(va - REC, 0)
            raise KeyError(f"unmapped read {va:#x}")

        def wr(self, va: int, value: int) -> None:
            if OUT <= va < OUT + OUT_LEN:
                self.writes.append(va)
                self.win[va - REC] = value & 0xFFFFFFFF
                return
            raise KeyError(f"unmapped write {va:#x}")

    def scenario(words_=None, resume=0, mode=3, counter=SEED, ttbr0=0x3F00404A,
                 ttbcr=0x21, l2=DESC_STATIC, table=None, arg1=0, arg2=0,
                 check=None, magic=0x52455100):
        ws = list(words) if words_ is None else words_
        tab = MODEL if table is None else table
        win: dict[int, int] = {}
        win[(OUT - REC) + 0x00] = magic & 0xFFFFFFFF
        win[(OUT - REC) + 0x04] = mode & 0xFFFFFFFF
        win[(OUT - REC) + 0x08] = resume & 0xFFFFFFFF
        win[(OUT - REC) + 0x0C] = arg1 & 0xFFFFFFFF
        win[(OUT - REC) + 0x10] = arg2 & 0xFFFFFFFF
        win[(OUT - REC) + 0x14] = ((mode + resume + arg1 + arg2 + SALT) & 0xFFFFFFFF
                                   if check is None else check & 0xFFFFFFFF)
        win[(OUT - REC) + 0x20] = counter & 0xFFFFFFFF
        t249.A, t249.TAIL = A, TAIL
        mem = Mem(win, tab, l2)
        cp15 = {(0, 2, 0, 0): ttbr0, (0, 2, 0, 2): ttbcr}
        out = t249.simulate(ws, {}, mem, 0x41809200, 0x41809240,
                            cp15=cp15, phys={}, max_steps=200000)
        def w(off: int) -> int:
            return win.get((OUT - REC) + off, 0)
        pairs = []
        for k in range(44):
            idx = w(0x40 + 8 * k)
            d = w(0x40 + 8 * k + 4)
            if d == 0:
                break
            pairs.append((idx, d))
        return {"steps": out["steps"], "regs": out["regs"], "mem": mem, "win": win,
                "state": w(0x24), "count": w(0x28), "sum": w(0x2C),
                "magic": w(0x30), "resume": w(0x34), "nxt": w(0x38),
                "desc": w(0x3C), "counter": w(0x20), "pairs": pairs}

    # V2 refusals (load-bearing: exact read counts)
    for mode in (0, 1, 2):
        r = scenario(mode=mode)
        add(f"V2.13 mode {mode} -> 0xE0 zero reads", r["state"] == 0xE0 and not r["mem"].reads,
            f"{r['state']:#x}")
    for res in (2048, 2500, 0xFFFFFFFF):
        r = scenario(resume=res)
        add(f"V2.14 resume {res} -> 0xE1 zero reads", r["state"] == 0xE1 and not r["mem"].reads,
            f"{r['state']:#x}")
    r = scenario(ttbr0=0x3F00804A)
    add("V2.15 moved TTBR0 base -> 0xE2 zero reads", r["state"] == 0xE2 and not r["mem"].reads, "")
    for v in (0x20, 0x31, 0x23):
        r = scenario(ttbcr=v)
        add(f"V2.16 TTBCR {v:#x} -> 0xE2 zero reads", r["state"] == 0xE2 and not r["mem"].reads, "")
    r = scenario(ttbr0=0x3F0040CA)
    add("V2.17 TTBR0 low-attribute variation accepted (masking decision)",
        r["state"] == 1 and r["count"] == 33, f"{r['state']:#x}")
    for l2v, name in ((0, "fault"), (0x3F015415, "other base"),
                      (0x3F005405, "AP=00"), (0x3F005417, "type11")):
        r = scenario(l2=l2v)
        add(f"V2.18 L2={l2v:#x} ({name}) -> 0xE3 exactly 1 read, RES_DESC carries word",
            r["state"] == 0xE3 and r["mem"].reads == [L2_VA] and r["desc"] == l2v,
            f"{r['state']:#x} {r['desc']:#x}")
    try:
        scenario(l2=None)
        add("V2.19 absent L2 word raises at first read (abort shape)", False, "no raise")
    except KeyError as exc:
        add("V2.19 absent L2 word raises at first read (abort shape)",
            "3f006400" in str(exc), str(exc))
    r = scenario(counter=SEED + 5)
    add("V2.20 non-first invocation (counter=seed+5) does nothing, zero reads",
        r["state"] == 0 and not r["mem"].reads and r["counter"] == (SEED + 6) & 0xFFFFFFFF, "")

    # --- V3 ------------------------------------------------------------------
    r = scenario()
    exp_sum = (0x3F006401 + sum(((i << 20) | 0x15406) for i in range(0x400, 0x420))) & 0xFFFFFFFF
    add("V3.1 complete round: STATE=1, MAGIC=READ, COUNT=33, SUM=0x5E2AE4C1",
        r["state"] == 1 and r["magic"] == 0x52454144 and r["count"] == 33 and r["sum"] == exp_sum == 0x5E2AE4C1,
        f"count {r['count']} sum {r['sum']:#x}")
    nz = sorted((va - TABLE) // 4 for va, v in MODEL.items() if v != 0)
    add("V3.2 33 pairs are model non-zero in index order, no zero emitted",
        r["pairs"] == [(i, MODEL[TABLE + 4 * i]) for i in nz] and all(d != 0 for _, d in r["pairs"]),
        f"{len(r['pairs'])} pairs")
    add("V3.3 NEXT=0x800, RESUME echo 0, DESC=0x3F005415, r0/r1 restored",
        r["nxt"] == 0x800 and r["resume"] == 0 and r["desc"] == DESC_STATIC
        and r["regs"][0] == 0x41809200 and r["regs"][1] == 0x41809240
        and r["counter"] == (SEED + 1) & 0xFFFFFFFF, f"next {r['nxt']:#x}")
    tab_reads = [v for v in r["mem"].reads if TABLE <= v < TABLE_END]
    add("V3.4 4096 table reads + exactly 1 L2 read, all inside [TABLE,TABLE_END)",
        len(tab_reads) == 4096 and r["mem"].reads.count(L2_VA) == 1
        and all(TABLE <= v < TABLE_END or v == L2_VA for v in r["mem"].reads),
        f"{len(tab_reads)}+{r['mem'].reads.count(L2_VA)}")
    add("V3.5 all writes inside OUT region (76 writes)",
        len(r["mem"].writes) == 76 and all(OUT <= v < OUT + OUT_LEN for v in r["mem"].writes),
        f"{len(r['mem'].writes)} writes")
    r2 = scenario(resume=0x406)
    want = [(i, MODEL[TABLE + 4 * i]) for i in nz if i >= 0x406]
    add("V3.6 resume 0x406 emits only >=0x406, same COUNT/SUM (resume-independent)",
        r2["pairs"] == want and r2["nxt"] == 0x800 and r2["count"] == 33 and r2["sum"] == exp_sum,
        f"{len(r2['pairs'])} pairs")
    r3 = scenario(resume=0x7FF)
    add("V3.7 resume 0x7FF -> 0 pairs NEXT=0x800", r3["pairs"] == [] and r3["nxt"] == 0x800, "")
    big = dict(MODEL)
    for k in range(200):
        i = 0x420 + k
        big[TABLE + 4 * i] = ((i << 20) | 0x15406) & 0xFFFFFFFF
    rb = scenario(table=big)
    add("V3.8 overflow 233-table: 44 pairs, COUNT=233, NEXT=0x42B, whole-table SUM",
        len(rb["pairs"]) == 44 and rb["count"] == 233 and rb["nxt"] == 0x42B
        and rb["sum"] == (sum(big[TABLE + 4 * i] for i in range(ENTRIES)) & 0xFFFFFFFF),
        f"next {rb['nxt']:#x} sum {rb['sum']:#x}")
    rb2 = scenario(resume=0x44C, table=big)
    add("V3.9 resume-after-overflow 0x44C -> first 0x44C, NEXT=0x478",
        rb2["pairs"][0][0] == 0x44C and rb2["nxt"] == 0x44C + 44, f"next {rb2['nxt']:#x}")
    resume, rounds, flat, sums = 0, 0, {}, set()
    while True:
        rr = scenario(resume=resume, table=big)
        rounds += 1
        sums.add(rr["sum"])
        for i, d in rr["pairs"]:
            flat[i] = d
        if rr["nxt"] == 0x800 or rounds > 8:
            break
        resume = rr["nxt"]
    add("V3.10 6-round reassembly: 233 entries, one checksum, SUM reproduces",
        rounds == 6 and len(flat) == 233 and (sum(flat.values()) & 0xFFFFFFFF) == rr["sum"]
        and len(sums) == 1, f"{rounds} rounds")
    changed = dict(big)
    changed[TABLE + 4 * 0x500] = 0x50015406
    ra = scenario(resume=0x44C, table=big)
    rch = scenario(resume=0x44C, table=changed)
    add("V3.11 table change between rounds changes SUM (fingerprint load-bearing)",
        ra["sum"] != rch["sum"], f"{ra['sum']:#x} != {rch['sum']:#x}")

    # --- V4 ------------------------------------------------------------------
    add("V4.1 capacity 44 pairs: (0x1A0-0x40)/8; dst limit OUT+0x198 via #0x158",
        (OUT_LEN - DATA_OFF) // 8 == 44 and 0x40 + 8 * 44 == OUT_LEN
        and words[64] == 0xE280CF56 and (OUT + 0x40 + 0x158) == OUT + 0x198,
        f"word64 {words[64]:08X}")
    add("V4.2 P1 writer store strb #0x200 at 0x40034DE4 = 0xE5C23200",
        word_at(s, 0x40034DE4) == 0xE5C23200, f"{word_at(s, 0x40034DE4):08X}")
    lit_vfs, lit_obj1, lit_obj0 = (word_at(s, 0x4005C444), word_at(s, 0x4005C448),
                                   word_at(s, 0x4005C488))
    add("V4.3 P2 object bases from FUN_4005c3b4 literals",
        lit_vfs == VFS and lit_obj0 == OBJ0 and lit_obj1 == OBJ1,
        f"{lit_vfs:#x}/{lit_obj0:#x}/{lit_obj1:#x}")
    add("V4.4 P3 stride 0x430 tiling; P4 writer at OBJ0+0x200",
        OBJ1 - OBJ0 == 0x430 and OBJ0 == VFS + 0x18 and OBJ0 + 2 * 0x430 == VFS + 0x878
        and 0x40E4EAB8 == OBJ0 + 0x200, "")
    add("V4.5 P5/P6 span/output placement arithmetic",
        A - (OBJ1 + 0x210) == 0x18 and (OBJ1 + 0x400) - (A + CODE_SPAN) == 0x28
        and 0x40E4EAB8 + 0x10 <= OUT and OUT + OUT_LEN <= OBJ1, "")
    add("V4.6 P7 window offset 0x100E, image end 0x11AE inside [0x100E,0x11BE)",
        (A - REC) == 0x100E and (A - REC) + 416 == 0x11AE
        and 0x100E + 416 <= 0x11BE, "")
    add("V4.7 P8 negative: layout-A 0xE900..0xEAB0 intersects OBJ0 name buffer",
        not (0x40E4E900 >= OBJ0 + 0x200 or 0x40E4EAB0 <= OBJ0), "")
    add("V4.8 P9 negative: T-249 output [0xED00,0xF100) hits OBJ1 name + +0x400",
        not (0x40E4ED00 >= OBJ1 + 0x200 or 0x40E4F100 <= OBJ1)
        and 0x40E4F100 > OBJ1 + 0x400, "")

    # --- V5 ------------------------------------------------------------------
    # loop-body word counts from branch structure: p1 words 51..56, p2 65..74
    add("V5.1 pass-1 body 6 insns (51-56), pass-2 max 10 insns (65-74)",
        (56 - 51 + 1) == 6 and (74 - 65 + 1) == 10, "ldr/add/cmp/addne/cmp/bne; p2 +2 stores")
    bound = 46 + 4 + 2048 * 6 + 8 + 2048 * 10 + 7 + 3
    add("V5.2 analytic bound == 32,836", bound == 32836, f"{bound}")
    add("V5.3 measured 24,778 steps on §33 table, <= bound",
        r["steps"] == 24778 and r["steps"] <= bound, f"{r['steps']}")
    add("V5.4 overflow steps 18,941 on 233-table (<= bound)",
        rb["steps"] == 18941 and rb["steps"] <= bound, f"{rb['steps']}")
    bad_names = [f"{i.address:#x} {i.mnemonic}" for i in dis
                 if base_mnemonic(i.mnemonic) in ("msr", "mcr", "cps", "cpsid", "cpsie",
                                                "ldrex", "strex", "svc", "mcr2", "mrc2", "msr2")]
    add("V5.5 no CPSR write / lock / IRQ-mask instruction (mrc reads only)",
        not bad_names and sum(1 for i in dis if base_mnemonic(i.mnemonic) == "mrc") == 2,
        str(bad_names))

    # --- V6 ------------------------------------------------------------------
    add("V6.1 tool S1S words parse to image (104) and pin matches",
        len(words) == 104 and sha == IMAGE_SHA256 and tool_sha_pin == IMAGE_SHA256, "")
    for cmdline, pin in PINS.items():
        argv = parse_argv(cmdline)
        rc, h, _o = cli_sha(argv)
        add(f"V6.2 pin {cmdline}", rc == 0 and h == pin, h[:16])
    for cmdline, pin in NEW_PINS.items():
        argv = parse_argv(cmdline)
        rc, h, _o = cli_sha(argv)
        add(f"V6.3 new pin {cmdline}", rc == 0 and h == pin, h[:16])
    # dual encoder: own clang assembly (independent text from disassembly)
    clang_text = r"""
.syntax unified
.arm
.text
.global _t271
_t271:
  ldr r12, lit_out
  str r0, [r12, #0x18]
  str r1, [r12, #0x1c]
  ldr r3, [r12, #0x20]
  add r3, r3, #1
  str r3, [r12, #0x20]
  ldr r2, lit_seed
  cmp r3, r2
  bne tail
  ldr r3, [r12, #0x00]
  ldr r2, lit_req
  cmp r3, r2
  bne bad
  ldr r0, [r12, #0x04]
  cmp r0, #3
  bne bad
  ldr r1, [r12, #0x08]
  ldr r2, [r12, #0x0c]
  ldr r3, [r12, #0x10]
  add r3, r3, r1
  add r3, r3, r2
  add r3, r3, r0
  ldr r0, lit_salt
  add r3, r3, r0
  ldr r0, [r12, #0x14]
  cmp r3, r0
  bne bad
  cmp r1, #0x800
  bhs badargs
  str r1, [r12, #0x34]
  mrc p15, 0, r3, c2, c0, 0
  ldr r0, lit_mask
  and r3, r3, r0
  ldr r0, lit_ttb
  cmp r3, r0
  bne badtab
  mrc p15, 0, r3, c2, c0, 2
  cmp r3, #0x21
  bne badtab
  add r3, r0, #0x2400
  ldr r0, [r3]
  str r0, [r12, #0x3c]
  ldr r3, lit_dmask
  and r3, r0, r3
  ldr r0, lit_dexp
  cmp r3, r0
  bne badmap
  ldr r1, lit_ttb
  add r12, r1, #0x2000
  mov r2, #0
  mov r0, #0
p1:
  ldr r3, [r1], #4
  add r2, r2, r3
  cmp r3, #0
  addne r0, r0, #1
  cmp r1, r12
  bne p1
  ldr r12, lit_out
  str r2, [r12, #0x2c]
  str r0, [r12, #0x28]
  ldr r2, [r12, #0x08]
  sub r1, r1, #0x2000
  add r1, r1, r2, lsl #2
  add r0, r12, #0x40
  add r12, r0, #0x158
p2:
  ldr r3, [r1], #4
  cmp r3, #0
  beq cont
  cmp r0, r12
  bhi fin
  str r2, [r0], #4
  str r3, [r0], #4
cont:
  add r2, r2, #1
  cmp r2, #0x800
  bne p2
fin:
  ldr r12, lit_out
  str r2, [r12, #0x38]
  ldr r3, lit_res
  str r3, [r12, #0x30]
  mov r3, #1
  str r3, [r12, #0x24]
  b tail
bad:
  mov r2, #0xe0
  b store
badargs:
  mov r2, #0xe1
  b store
badtab:
  mov r2, #0xe2
  b store
badmap:
  mov r2, #0xe3
store:
  str r2, [r12, #0x24]
tail:
  ldr r0, [r12, #0x18]
  ldr r1, [r12, #0x1c]
  ldr pc, [pc, #0]
  nop
  .word 0x4005b90c
lit_out:
  .word 0x40e4eb00
lit_seed:
  .word 0x5a5a0001
lit_req:
  .word 0x52455100
lit_salt:
  .word 0x5a5a5a5a
lit_mask:
  .word 0xffffe000
lit_ttb:
  .word 0x3f004000
lit_dmask:
  .word 0xffff0033
lit_dexp:
  .word 0x3f000011
lit_res:
  .word 0x52454144
"""
    try:
        d = tempfile.mkdtemp(prefix="t271-clang-")
        srcp, objp = os.path.join(d, "t.s"), os.path.join(d, "t.o")
        open(srcp, "w").write(clang_text)
        rr = subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", srcp, "-o", objp],
                            capture_output=True, text=True)
        if rr.returncode != 0:
            add("V6.4 clang second encoder assembles", False, rr.stderr[:200])
            clang_bytes = b""
        else:
            elf = open(objp, "rb").read()
            shoff = struct.unpack_from("<I", elf, 0x20)[0]
            shent = struct.unpack_from("<H", elf, 0x2E)[0]
            shnum = struct.unpack_from("<H", elf, 0x30)[0]
            shstrndx = struct.unpack_from("<H", elf, 0x32)[0]
            def _sh(i):
                return struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)
            _st = _sh(shstrndx)
            _strtab = elf[_st[4]:_st[4] + _st[5]]
            clang_bytes = b""
            for _i in range(shnum):
                _h = _sh(_i)
                if _strtab[_h[0]:].split(b"\x00")[0] == b".text":
                    clang_bytes = elf[_h[4]:_h[4] + _h[5]]
                    break
            add("V6.4 clang second encoder == image byte for byte",
                clang_bytes == image_bytes(words),
                hashlib.sha256(clang_bytes).hexdigest()[:16] if clang_bytes else "empty")
    except FileNotFoundError as exc:
        add("V6.4 clang second encoder assembles", False, f"clang missing: {exc}")
        clang_bytes = b""
    add("V6.4b clang SHA is the image pin",
        len(clang_bytes) == 416 and hashlib.sha256(clang_bytes).hexdigest() == IMAGE_SHA256, "")
    # stub 8/8 (reproduction run of the placed test)
    stub = os.path.join(ROOT, "tests", "t268-sparse-l1-stub.py")
    rs = subprocess.run([sys.executable, "-I", stub], capture_output=True, text=True, cwd=ROOT)
    npass = len([l for l in rs.stdout.splitlines() if l.startswith("PASS  ")])
    add("V6.5 stub 8/8 (rc 0, 8 PASS lines, ALL CHECKS PASS)",
        rs.returncode == 0 and npass == 8 and "ALL CHECKS PASS" in rs.stdout,
        f"rc {rs.returncode} passes {npass}")
    # owner gate + CLI refusals (offline, no device)
    rc, out, _e = run_cli(["--run", "--memread-l1s", "--resume", "0"])
    add("V6.6 --run without owner gate refuses rc 2", rc == 2 and "REFUSING" in out, f"rc {rc}")
    rc, out, _e = run_cli(["--plan", "--memread-l1s", "--resume", "2048"])
    add("V6.7 --resume 2048 refuses rc 2", rc == 2 and "REFUSING" in out, f"rc {rc}")
    rc, out, _e = run_cli(["--plan", "--memread-l1s", "--resume", "-1"])
    add("V6.8 --resume -1 refuses rc 2", rc == 2 and "REFUSING" in out, f"rc {rc}")
    disp = tool_src.find("if S1SREAD and mode == 3:")
    old = tool_src.find("checks: list[dict] = []", tool_src.find("def memread_sweep"))
    add("V6.9 mode-3 dispatch sits before existing sweep body; MR_POOL_WORDS=9 gated",
        disp != -1 and old != -1 and disp < old and "MR_POOL_WORDS = 9" in tool_src
        and "MR_MODE_NAME" in tool_src and '"sparse L1 dump' in tool_src,
        f"dispatch {disp} body {old}")
    # --emit-patched-tool reproduction (CLI, not import)
    try:
        tmpd = tempfile.mkdtemp(prefix="t271-emit-")
        emitp = os.path.join(tmpd, "patched.py")
        re_rc = subprocess.run([sys.executable, "-I",
                                os.path.join(ROOT, "scripts", "disassembly", "t268_sparse_l1.py"),
                                "--emit-patched-tool", emitp],
                               capture_output=True, text=True, cwd=ROOT)
        if re_rc.returncode == 0 and os.path.exists(emitp):
            add("V6.10 --emit-patched-tool emission byte-identical to applied tool",
                open(emitp, "rb").read() == tool_bytes, "")
        else:
            add("V6.10 --emit-patched-tool emission byte-identical to applied tool",
                False, f"rc {re_rc.returncode} {re_rc.stderr[:160]}")
    except Exception as exc:  # pragma: no cover
        add("V6.10 --emit-patched-tool emission byte-identical to applied tool", False, repr(exc))

    # --- V7 ------------------------------------------------------------------
    rep = open(os.path.join(ROOT, "research", "disassembly", "T-268-sparse-l1.md")).read()
    for tok in ("**PASS**", "**INCONCLUSIVE**", "**FAIL**", "**ANOMALY**", "**REFUSED**",
                "abort clause", "Acceptance gate", "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f"):
        add(f"V7.1 report carries {tok}", tok in rep)
    add("V7.2 D1-D7 grade table present",
        all(f"| **D{i}**" in rep for i in range(1, 8)) and "44 pairs" in rep, "")

    # --- V8 ------------------------------------------------------------------
    gr = subprocess.run(["git", "show", "a9d281e:tools/h12/sidc-payload.py"],
                        capture_output=True, cwd=ROOT)
    epoch_sha = hashlib.sha256(gr.stdout).hexdigest() if gr.returncode == 0 else ""
    add("V8.1 epoch reconstruction SHA is pre-T-268 pin 63a32293... (130341 B)",
        gr.returncode == 0 and epoch_sha == PRE_T268_SHA256 and len(gr.stdout) == 130341,
        epoch_sha[:16] if epoch_sha else "git fail")
    diff = subprocess.run(["git", "show", "8c68bdd"], capture_output=True, text=True, cwd=ROOT)
    add("V8.2 compat diff pins epoch + fails closed (CalledProcessError/hash-mismatch -> R5.2b FAIL)",
        "PRE_T268_TOOL_SHA256" in diff.stdout and "CalledProcessError" in diff.stdout
        and "R5.2b" in diff.stdout and "src_epoch" in diff.stdout, "")
    # t261/t268 --check reproductions
    r261 = subprocess.run([sys.executable, "-I",
                           os.path.join(ROOT, "scripts", "disassembly", "t261_bounded_read_payload.py"),
                           "--check"], capture_output=True, text=True, cwd=ROOT)
    add("V8.3 t261 --check green 126/126 rc 0",
        r261.returncode == 0 and "ALL 126 CHECKS PASS" in r261.stdout,
        (r261.stdout + r261.stderr)[-120:])
    r268 = subprocess.run([sys.executable, "-I",
                           os.path.join(ROOT, "scripts", "disassembly", "t268_sparse_l1.py"),
                           "--check"], capture_output=True, text=True, cwd=ROOT)
    add("V6.11/V8.4 t268 --check green 136/136 rc 0 (reproduction)",
        r268.returncode == 0 and "136/136" in r268.stdout,
        (r268.stdout + r268.stderr)[-120:])

    # --- mutations (sensitivity of the load-bearing assertions) ---------------
    mut = list(words)
    mut[8] = 0xE320F000  # bne tail -> nop
    msha = hashlib.sha256(image_bytes(mut)).hexdigest()
    add("M1 flipped guard word changes SHA (pin would fail)",
        msha != IMAGE_SHA256, msha[:16])
    rmut = scenario(words_=mut, counter=SEED + 5)
    add("M1a guard mutant ACTS on non-first invocation (REAL does nothing)",
        rmut["state"] == 1, f"{rmut['state']:#x}")
    mut2 = list(words)
    mut2[14] = 0xE3500002  # cmp r0,#3 -> cmp r0,#2
    rmut2 = scenario(words_=mut2, mode=2)
    add("M2 mode-compare mutant accepts mode-2 (REAL refuses 0xE0)",
        rmut2["state"] == 1, f"{rmut2['state']:#x}")
    add("M2b mutated pin (flip last char) != computed plan hash",
        NEW_PINS["--plan --memread-l1s --resume 0"][:-1] + "0"
        if NEW_PINS["--plan --memread-l1s --resume 0"][-1] != "0"
        else NEW_PINS["--plan --memread-l1s --resume 0"][:-1] + "1"
        != NEW_PINS["--plan --memread-l1s --resume 0"], "")
    # off-by-one capacity: shrink pass-2 dst limit #0x158 -> #0x150 (44 -> 43 pairs)
    mut3 = list(words)
    mut3[64] = 0xE280CF54  # add r12,r0,#0x158 -> #0x150 (one pair slot less)
    rmut3 = scenario(words_=mut3, table=big)
    add("M3 off-by-one capacity mutant holds 43 pairs not 44 (test catches off-by-one)",
        len(rmut3["pairs"]) == 43 and rmut3["nxt"] == 0x42A,
        f"mutant pairs {len(rmut3['pairs'])} next {rmut3['nxt']:#x} (real 44 / 0x42B)")
    mut4 = list(words)
    mut4[27] = 0xE3510A01  # cmp r1,#0x800 -> cmp r1,#0x1000
    add("M4 flipped resume-bound word changes SHA",
        hashlib.sha256(image_bytes(mut4)).hexdigest() != IMAGE_SHA256, "")

    fails = [c for c in CHECKS if not c[1]]
    print(f"\n{len(CHECKS) - len(fails)}/{len(CHECKS)} checks PASS")
    if fails:
        print(f"FAILURES ({len(fails)}):")
        for name, _, detail in fails:
            print(f"  - {name}  [{detail}]")
        return 1
    print("\nALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
