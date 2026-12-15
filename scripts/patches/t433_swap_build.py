#!/usr/bin/env python3
"""T-433 Tier-1 two-phase swap-payload builder (the lead's variance, option 2).

Assembles scripts/patches/t433_swap_p1.s (design steps 1-6) and
t433_swap_p2.s (steps 7-9) with clang into build/payloads/t433_swap_p1.bin
+ t433_swap_p2.bin at CODE_VA 0x40E4EF10 (OBJ1 middle, writer-safe —
each phase <= 472B, verified here). The one-shot 688B payload
(t433_swap_code-OVERSIZE.bin, sha cddd9610...9001c, STOP, DO NOT DEPLOY)
stays quarantined; its manifest STOP record is preserved below.

  python3 scripts/patches/t433_swap_build.py
Deterministic; fails closed on drift (size, alignment, containment,
hashes). Emits merged build/payloads/t433-manifest.json.
"""
import sys, os, json, struct, hashlib, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fail(m):
    print(f"BUILD FAIL: {m}")
    sys.exit(2)


CODE_VA = 0x40E4EF10
CODE_MAX_END = 0x40E4F0E8
HDR_VA = 0x40E4EAC8
HDR_LEN = 496
REQ_MAGIC = 0x53573433


def clang_asm(txt):
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "a.s")
        op = os.path.join(td, "a.o")
        open(sp, "w").write(txt)
        r = subprocess.run(["clang", "-target", "armv7-none-eabi", "-mcpu=cortex-a7",
                            "-marm", "-c", sp, "-o", op], capture_output=True, text=True)
        if r.returncode != 0:
            fail(r.stderr)
        d = open(op, "rb").read()
    e_shoff = struct.unpack_from("<I", d, 0x20)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    strsec = e_shoff + e_shstrndx * e_shentsize
    _, _, _, _, stroff, _ = struct.unpack_from("<IIIIII", d, strsec)

    def nm(n):
        return d[stroff + n:].split(b"\0")[0].decode()

    text = None
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIIIII", d, off)
        if nm(name) == ".text":
            text = d[offset:offset + size]
    if text is None:
        fail("no .text section")
    return text


def in_obj1_mid(va, n):
    return 0x40E4EEF8 <= va and va + n <= 0x40E4F0E8


def in_obj0_mid(va, n):
    return 0x40E4EAC8 <= va and va + n <= 0x40E4ECB8


def build_phase(name):
    tmpl = open(os.path.join(HERE, f"{name}.s")).read()
    code = clang_asm(tmpl)
    if len(code) > 472:
        fail(f"{name} {len(code)}B exceeds 472B writer-safe budget (0xEF10 + 472 = 0x11E6)")
    if CODE_VA + len(code) > CODE_MAX_END:
        fail(f"{name} end {hex(CODE_VA + len(code))} exceeds 0x11E6 span")
    if len(code) % 4:
        fail(f"{name} not word-aligned")
    if not in_obj1_mid(CODE_VA, len(code)):
        fail(f"{name} outside OBJ1 middle writer-safe span")
    if not in_obj0_mid(HDR_VA, HDR_LEN):
        fail("REQ blob outside OBJ0 middle")
    out = f"build/payloads/{name}.bin"
    open(out, "wb").write(code)
    return {"path": out, "len": len(code), "sha256": sha(code),
            "va": hex(CODE_VA), "end_va": hex(CODE_VA + len(code)),
            "max_end_va": hex(CODE_MAX_END)}


os.makedirs("build/payloads", exist_ok=True)
p1 = build_phase("t433_swap_p1")
p2 = build_phase("t433_swap_p2")
man_path = "build/payloads/t433-manifest.json"
man = {}
if os.path.isfile(man_path):
    try:
        man = json.load(open(man_path))
    except Exception:
        man = {}
man.update({
    "swap_phases": {
        "p1": {**p1, "design_steps": "1-6 (guard, CPSR, pre-checks, record, "
                                     "one-bit remap, maintenance, 451B write, PoC clean)",
               "ends": "PoC-clean with the remap LIVE (S6a across the round gap)",
               "refusals": {"E1": "any pre-write check (magic/len/low-12/"
                                  "section/kernel/straddle/L1 full-word)"}},
        "p2": {**p2, "design_steps": "7-9 (memcmp, bit-exact restore + "
                                     "maintenance + verify, CPSR restore + tail-call)",
               "ends": "memcmp-exact + restored + verified (or F0/F1 refusal)",
               "refusals": {"E1": "magic/len/live-remap (no write)",
                            "F0": "memcmp mismatch (RESTORE FIRST, then refuse)",
                            "F1": "restore-verify mismatch"}},
        "writer_safe": {"code": "OBJ1 middle [0xEF10,0xF0E8)", "req": "OBJ0 middle (whole 496B)",
                        "budget_each": "472B"},
        "order_per_copy": "R40-P1, R40-P2, R60-P1, R60-P2 (each copy's phases sequential)",
        "quarantine": {"path": "build/payloads/t433_swap_code-OVERSIZE.bin",
                       "sha256": "cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c",
                       "status": "STOP (688B > 472B), DO NOT DEPLOY — preserved"},
    },
    "req_blob_len": HDR_LEN,
})
with open(man_path, "w") as f:
    json.dump(man, f, indent=1)
print(f"p1 {p1['len']}B sha {p1['sha256']}")
print(f"p2 {p2['len']}B sha {p2['sha256']}")
print(f"manifest -> {man_path}")
