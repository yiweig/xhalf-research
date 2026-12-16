#!/usr/bin/env python3
"""T-437 Tier-1 S6a self-contained payload builder.

Assembles scripts/patches/t437_slice.s (one bounded slice per
invocation, descriptor restored before exit) and
scripts/patches/t437_verify.s (read-only full-span memcmp +
record check, zero MCR, never remaps) with clang into
build/payloads/t437_slice.bin + t437_verify.bin at CODE_VA
0x40E4EF10 (OBJ1 middle, writer-safe — each <= 472B, verified
here). The frozen T-433 two-phase payloads (P1 60abdfb6... /
P2 66147bc2..., 472B each) are NOT rebuilt or modified; their
hashes are recorded in the manifest as superseded, and the
t437 gates run them through the new CP15 census to prove the
census fails them (the ICIALLUIS-as-ISB defect).

  python3 scripts/patches/t437_swap_build.py
Deterministic; fails closed on drift (size, alignment,
containment, hashes). Emits build/payloads/t437-manifest.json
(git-ignored; provenance only in the report).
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

FROZEN = {
    "t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "t433_swap_p2.bin": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
}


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


def build_one(name):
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
    os.makedirs("build/payloads", exist_ok=True)
    open(out, "wb").write(code)
    return {"path": out, "len": len(code), "sha256": sha(code),
            "va": hex(CODE_VA), "end_va": hex(CODE_VA + len(code)),
            "max_end_va": hex(CODE_MAX_END)}


os.makedirs("build/payloads", exist_ok=True)
sl = build_one("t437_slice")
vf = build_one("t437_verify")
# Frozen-payload pins: verify the superseded bytes are the ones the
# gates will run through the new census (fail closed on drift).
for fn, want in FROZEN.items():
    p = os.path.join("build/payloads", fn)
    if not os.path.isfile(p) or sha(open(p, "rb").read()) != want:
        fail(f"frozen payload {fn} missing or sha drift (expected {want})")
man_path = "build/payloads/t437-manifest.json"
man = {
    "slice": {**sl,
              "structure": "self-contained: remap -> write slice -> PoC clean "
                           "-> restore -> DCCMVAU/DSB/TLBIMVA/DSB/ISB(c7,c5,4) "
                           "-> verify descriptor; ends restored",
              "slices_per_copy": [[0, 336], [336, 451]],
              "slice_arithmetic": "451 = 336 + 115; 2 slice rounds per copy, "
                                  "source-aligned (PLACE 336B, OUT spare 115B), "
                                  "max slice 336B",
              "refusals": {"E1": "pre-write gate (magic/len/slice/low-12/straddle/L1) — no L1 write",
                           "F1": "restore-verify mismatch (after the restore STR)"}},
    "verify": {**vf,
               "structure": "read-only full-span memcmp (PLACE 336 + OUT 115) + "
                            "record-vs-REQ+8 check; zero MCR; never remaps",
               "refusals": {"E1": "magic/len/low-12/L1-stock — no span read",
                            "F0": "record or memcmp mismatch — no write"}},
    "round_order_per_copy": "SLICE1 [0,336), SLICE2 [336,451), VERIFY (full 451B)",
    "maintenance_contract": "DCCMVAU(c7,c11,1) -> DSB(c7,c10,4) -> TLBIMVA(c8,c7,1) "
                            "-> DSB(c7,c10,4) -> ISB(c7,c5,4) after every descriptor "
                            "STR; PoC clean -> DSB -> ISB(c7,c5,4). No ICIALLUIS "
                            "(c7,c1,0) anywhere in either payload.",
    "req_layout": {"0": "magic 0x53573433", "4": "PA", "8": "expected stock L1",
                   "12": "451 total", "16": "slice offset", "20": "slice length",
                   "24": "slice source VA", "28": "0"},
    "superseded_frozen": {
        "t433_swap_p1.bin": FROZEN["t433_swap_p1.bin"],
        "t433_swap_p2.bin": FROZEN["t433_swap_p2.bin"],
        "status": "SUPERSEDED by T-437 (ICIALLUIS-as-ISB defect, T-436b §8.1.3); "
                  "the t437 CP15 census must FAIL these bytes",
    },
    "req_blob_len": HDR_LEN,
}
with open(man_path, "w") as f:
    json.dump(man, f, indent=1)
print(f"slice {sl['len']}B sha {sl['sha256']}")
print(f"verify {vf['len']}B sha {vf['sha256']}")
print(f"manifest -> {man_path}")
