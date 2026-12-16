#!/usr/bin/env python3
"""T-440 Tier-1 alias-route payload builder.

Assembles scripts/patches/t440_alias.s (one self-contained alias
slice invocation: pre-checks -> alias install (unused slot) -> slice
write through the alias VA -> PoC clean by alias MVA -> alias clear
-> read-back zero verify) into build/payloads/t440_alias.bin at
CODE_VA 0x40E4EF10 (OBJ1 middle, writer-safe, <= 472 B).

The verify payload is NOT rebuilt: its contract is identical to
T-437's (read-only full-span memcmp through the stock live mapping;
the alias route never touches what it reads or the record it checks),
so build/payloads/t437_verify.bin is reused UNCHANGED (SHA-256 pin
below, fail-closed on drift).

The frozen T-433 two-phase payloads (P1 60abdfb6... / P2
66147bc2...) are NOT rebuilt or modified; their hashes are
pin-checked here and they are the historical control the T-440
CP15 census must FAIL (ICIALLUIS-as-ISB).

  python3 scripts/patches/t440_swap_build.py
Deterministic; fails closed on drift (size, alignment,
containment, hashes). Emits build/payloads/t440-manifest.json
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

FROZEN = {
    "t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "t433_swap_p2.bin": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
}
VERIFY_REUSE = {
    "t437_verify.bin": "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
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
        fail(f"{name} end {hex(CODE_VA + len(code))} exceeds the writer-safe span")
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
            "max_end_va": hex(CODE_MAX_END),
            "spare_bytes": 0x40E4F0E8 - (CODE_VA + len(code))}


os.makedirs("build/payloads", exist_ok=True)
al = build_one("t440_alias")
for fn, want in list(FROZEN.items()) + list(VERIFY_REUSE.items()):
    p = os.path.join("build/payloads", fn)
    if not os.path.isfile(p) or sha(open(p, "rb").read()) != want:
        fail(f"{fn} missing or sha drift (expected {want})")
man_path = "build/payloads/t440-manifest.json"
man = {
    "alias": {**al,
              "structure": "self-contained: pre-checks (incl. L1[alias]==0) -> "
                           "install alias (STR L1[0x200]=(idx<<20)|0x15406) -> "
                           "DCCMVAU/DSB/TLBIMVA(alias VA)/DSB/ISB(c7,c5,4) -> "
                           "write bounded slice via alias VA -> PoC clean "
                           "(DCCIMVAC by alias MVA) -> DSB/ISB -> clear alias "
                           "(STR 0) -> same quintet with ISB -> read back "
                           "L1[0x200]==0 (else F1). Ends with the alias cleared.",
              "slices_per_copy": [[0, 336], [336, 451]],
              "slice_arithmetic": "451 = 336 + 115; 2 alias slice rounds + 1 "
                                  "read-only verify round per copy (unchanged from T-437)",
              "refusals": {"E1": "pre-write gate (magic/total-451/off+len/low-12/L1-live/alias-zero) - ZERO table writes",
                           "F1": "alias clear read-back != 0 (after the clear STR) - LOUD ABORT"},
              "live_slot_stores": "ZERO (gated at decode + emulation)",
              "barrier_order": "STR -> DCCMVAU(c7,c11,1) -> DSB(c7,c10,4) -> "
                               "TLBIMVA(c8,c7,1, MVA=0x20000000) -> DSB -> "
                               "ISB(0,7,5,4) on BOTH install and clear (shared "
                               "maint block); PoC DCCIMVAC -> DSB -> ISB",
              "in_payload_gates_dropped": {
                  "slice_straddle": "NOT in payload (layout-B budget). Driver "
                                    "check_pa_window refuses pa+451 section "
                                    "straddles before any REQ is built.",
                  "len_gt_zero": "NOT in payload (layout-B budget). Driver "
                                 "make_req_slice refuses length<=0; a zero "
                                 "round would refuse at VERIFY (F0).",
              }},
    "verify": {"path": "build/payloads/t437_verify.bin",
               "len": 316, "sha256": VERIFY_REUSE["t437_verify.bin"],
               "reuse": "UNCHANGED (no rebuild; contract identical: read-only "
                        "memcmp through stock live mapping + record==stock)",
               "refusals": {"E1": "live-slot / record gates",
                           "F0": "memcmp mismatch"}},
    "round_order_per_copy": "ALIAS1 [0,336), ALIAS2 [336,451), VERIFY (full 451B)",
    "alias_constants": {"idx": "0x200", "slot_va": "0x3F004800",
                        "alias_base_va": "0x20000000",
                        "alias_word": "(idx<<20)|0x15406"},
    "driver": {"go_required": "OWNER-GO-T440-DRYRUN"},
    "superseded_frozen": {
        "t433_swap_p1.bin": FROZEN["t433_swap_p1.bin"],
        "t433_swap_p2.bin": FROZEN["t433_swap_p2.bin"],
        "status": "SUPERSEDED by T-437 (ICIALLUIS-as-ISB defect, T-436b "
                  "§8.1.3) and retired by the alias route T-440 (live-slot "
                  "STR removed by construction); the t440 CP15 census "
                  "must FAIL these bytes",
    },
    "req_blob_len": HDR_LEN,
}
with open(man_path, "w") as f:
    json.dump(man, f, indent=1)
print(f"alias {al['len']}B sha {al['sha256']}")
print(f"verify (reused) 316B sha {VERIFY_REUSE['t437_verify.bin']}")
print(f"manifest -> {man_path}")
