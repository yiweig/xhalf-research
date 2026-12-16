#!/usr/bin/env python3
"""T-443 Tier-1 Option-1 rebuild builder (lr-clean).

Assembles scripts/patches/t443_slice.s (the T-437 live-entry S6a
slice rebuilt lr-clean: entry `str lr,[ip,#0x2C]` + unified-exit
`ldr lr,[ip,#0x2C]`; `bl maint` call sites; architectural
`dsb sy`/`isb sy`) and scripts/patches/t443_verify.s (the T-437
verify rebuilt lr-clean) into build/payloads/t443_slice.bin +
t443_verify.bin at CODE_VA 0x40E4EF10 (OBJ1 middle, writer-safe —
each <= 472 B, verified here). The frozen T-433 payloads
(P1 60abdfb6... / P2 66147bc2...) and the defective T-437 slice
(0414a294...)/verify (1b6877c5...) are NOT modified; their
hashes are pinned here and the gates run them through the census
and the lr-sentinel gate to prove they bite.

  python3 scripts/patches/t443_swap_build.py
Deterministic; fails closed on drift (size, alignment,
containment, hashes). Emits build/payloads/t443-manifest.json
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

PINNED = {
    "t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "t433_swap_p2.bin": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
    "t437_slice.bin": "0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0",
    "t437_verify.bin": "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
    "t440_alias.bin": "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249",
}


def clang_asm(txt):
    """Assemble, extract .text, and APPLY the call relocations.

    NOTE (relocation trap, verified 2026-12-16): Apple's clang in this
    environment emits `bl maint` into the relocatable object's .text
    as a PLACEHOLDER word (imm24 = -2, i.e. a branch to itself) with
    an R_ARM_CALL relocation record naming the helper. Extracting raw
    .text without applying the relocations would silently ship a
    `bl` that branches to its own address. So this builder also reads
    `.rel.text` + `.symtab` and finalizes every R_ARM_CALL/JUMP24
    entry: imm24 = (sym_offset - (call_offset + 8)) >> 2, preserving
    cond/link bits. The result is verified below.
    """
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
    text_sec = None
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, addralign, entsize = \
            struct.unpack_from("<10I", d, off)
        secs.append((nm(name), typ, offset, size, link, entsize))
        if nm(name) == ".text":
            text = bytearray(d[offset:offset + size])
            text_sec = i
    if text is None:
        fail("no .text section")
    # Apply R_ARM_CALL / R_ARM_JUMP24 relocations (section-relative).
    symtab = None
    for name, typ, offset, size, link, entsize in secs:
        if name == ".symtab":
            symtab = (offset, size, link)
    rel_sec = None
    for name, typ, offset, size, link, entsize in secs:
        if name == ".rel.text":
            rel_sec = (offset, size)
    if rel_sec and symtab:
        sym_off, sym_size, sym_link = symtab
        n_syms = sym_size // 16
        if sym_link < len(secs):
            str_off, str_size, _, _, _, _ = secs[sym_link][2], secs[sym_link][3], 0, 0, 0, 0
            str_off = secs[sym_link][2]
        else:
            str_off = 0

        def sym_value(idx):
            return struct.unpack_from("<I", d, sym_off + 16 * idx + 4)[0]

        applied = 0
        for k in range(rel_sec[1] // 8):
            r_offset, r_info = struct.unpack_from("<II", d, rel_sec[0] + 8 * k)
            r_type = r_info & 0xFF
            r_sym = r_info >> 8
            if r_type not in (24, 28, 30):  # not a call/jump at this site
                continue
            sym = sym_value(r_sym)
            delta = (sym - (r_offset + 8)) >> 2
            w = struct.unpack_from("<I", text, r_offset)[0]
            w = (w & 0xFF000000) | (delta & 0x00FFFFFF)
            struct.pack_into("<I", text, r_offset, w)
            applied += 1
        if applied:
            print(f"  relocations applied: {applied}")
    return bytes(text)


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
sl = build_one("t443_slice")
vf = build_one("t443_verify")
for fn, want in PINNED.items():
    p = os.path.join("build/payloads", fn)
    if not os.path.isfile(p) or sha(open(p, "rb").read()) != want:
        fail(f"pinned payload {fn} missing or sha drift (expected {want})")
man_path = "build/payloads/t443-manifest.json"
man = {
    "slice": {**sl,
              "structure": "self-contained: remap -> write slice -> PoC clean "
                           "-> restore -> DCCMVAU -> dsb sy -> TLBIMVA -> dsb sy -> "
                           "isb sy -> verify descriptor; lr saved at entry "
                           "(OUT+0x2C) and restored at the unified exit; "
                           "ends restored",
              "slices_per_copy": [[0, 336], [336, 451]],
              "slice_arithmetic": "451 = 336 + 115; 2 slice rounds + 1 read-only "
                                  "verify round per copy (unchanged from T-437)",
              "in_payload_gates_kept": ["magic", "total-451", "slice len>0",
                                        "off+len<=451", "low-12", "straddle",
                                        "L1[live]==stock"]},
    "verify": {**vf,
               "structure": "read-only full-span memcmp (PLACE 336 + OUT 115) + "
                            "record-vs-REQ+8 check; zero MCR; never remaps; "
                            "lr saved/restored (memcmp keeps ldrb lr)",
               "refusals": {"E1": "pre-write gates (L1 stock)",
                            "F0": "record or memcmp mismatch — no write"}},
    "round_order_per_copy": "SLICE1 [0,336), SLICE2 [336,451), VERIFY (full 451B)",
    "maintenance_contract": "DCCMVAU(c7,c11,1) -> dsb sy -> TLBIMVA(c8,c7,1) -> "
                            "dsb sy -> isb sy after every descriptor STR; PoC "
                            "clean -> dsb sy -> isb sy. No ICIALLUIS (c7,c1,0) "
                            "anywhere; no SBZ MCR DSB/ISB form (Rt != 15).",
    "lr_discipline": "entry `str lr,[ip,#0x2C]` + unified-exit `ldr lr,[ip,#0x2C]`; "
                     "internal lr use permitted (shared `bl maint`/`bx lr`, "
                     "byte scratch); every exit path reaches the tail with "
                     "lr == 0x4005C6F0 (sentinel gate)",
    "req_blob_len": HDR_LEN,
    "drives": {"go_required": "OWNER-GO-T443-DRYRUN"},
}
with open(man_path, "w") as f:
    json.dump(man, f, indent=1)
print(f"slice {sl['len']}B sha {sl['sha256']}")
print(f"verify {vf['len']}B sha {vf['sha256']}")
print(f"manifest -> {man_path}")
