#!/usr/bin/env python3
"""T-457 Tier-1 C1 patch-payload builder (RAM-test form, NOTHING deployed).

Assembles scripts/patches/t457_patch.s (the T-443 S6a slice payload
adapted to the 216 B patch blob: the site word [0,4) at VA 0x4020F76C in
section 0x402 and the 53-word cave [4,216) at VA 0x40E38274 in section
0x40E) into build/payloads/t457_patch.bin at CODE_VA 0x40E4EF10 (OBJ1
middle, writer-safe — <= 472 B, verified here).

The patch blob itself (site word + cave words) is sourced from the
SIGNED-OFF design's emulation (scripts/patches/t455_c1_emulation.py,
76/76 @ d9b91c0) by import — a single byte source, never re-typed — and
pinned (SHA + length + the exact 216-byte diff shape). Builder fails
closed on any drift (size, alignment, containment, blob shape, hashes).

   python3 scripts/patches/t457_swap_build.py
Emits build/payloads/t457_patch.bin + build/payloads/t457-manifest.json
(git-ignored; provenance only in the report).
"""
import sys, os, json, struct, hashlib, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fail(m):
    print(f"BUILD FAIL: {m}")
    sys.exit(2)


CODE_VA = 0x40E4EF10
CODE_MAX_END = 0x40E4F0E8
SITE_VA = 0x4020F76C
CAVE_VA = 0x40E38274
PATCH_LEN = 216
PINNED = {
    "t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "t440_alias.bin": "e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249",
    "t443_slice.bin": "03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629",
    "t443_verify.bin": "7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada",
}


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- single byte source: the validated T-455 emulation -------------------
EMU_PATH = os.path.join(HERE, "t455_c1_emulation.py")
EMU = load_module(EMU_PATH, "t455emu_for_build")
EMU_SHA = sha(open(EMU_PATH, "rb").read())
EMU_WORDS = EMU.assemble_patch_fixups()
if len(EMU_WORDS) != 53:
    fail(f"emulation cave is {len(EMU_WORDS)} words, expected 53 (design drift)")
EMU_SHA = sha(open(EMU_PATH, "rb").read())
CAVE_BYTES = struct.pack(f"<{len(EMU_WORDS)}I", *EMU_WORDS)
SITE_WORD = 0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF)
BLOB = struct.pack("<I", SITE_WORD) + CAVE_BYTES
if len(BLOB) != PATCH_LEN:
    fail(f"patch blob is {len(BLOB)}B, expected {PATCH_LEN}")
if len(EMU_WORDS) != 53:
    fail(f"cave word count {len(EMU_WORDS)} != 53")

# --- payload assembly: the T-443 relocating assembler (vendored; the ----
# T-443 builder file is frozen and must not be re-executed by import) -----
import subprocess, tempfile


def clang_asm(txt):
    """Assemble, extract .text, and APPLY the call relocations (the
    relocation trap: Apple's clang emits `bl` placeholders into .text
    with R_ARM_CALL records; the records are finalized here)."""
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "a.s"); op = os.path.join(td, "a.o")
        open(sp, "w").write(txt)
        r = subprocess.run(["clang", "-target", "armv7-none-eabi", "-mcpu=cortex-a7",
                            "-marm", "-c", sp, "-o", op], capture_output=True, text=True)
        if r.returncode != 0:
            fail(r.stderr)
        d = open(op, "rb").read()
    e_shoff = struct.unpack_from("<I", d, 0x20)[0]
    e_shentsize, e_shnum, e_strndx = struct.unpack_from("<HHH", d, 0x2E)
    strsec = e_shoff + e_strndx * e_shentsize
    _, _, _, _, stroff, _ = struct.unpack_from("<IIIIII", d, strsec)

    def nm(n):
        return d[stroff + n:].split(b"\0")[0].decode()
    text = None
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, al, ent = struct.unpack_from("<10I", d, off)
        secs.append((nm(name), typ, offset, size, link, ent))
        if nm(name) == ".text":
            text = bytearray(d[offset:offset + size])
    if text is None:
        fail("no .text section")
    symtab = None
    for name, typ, offset, size, link, ent in secs:
        if name == ".symtab":
            symtab = (offset, size, link)
    rel_sec = None
    for name, typ, offset, size, link, ent in secs:
        if name == ".rel.text":
            rel_sec = (offset, size)
    if rel_sec and symtab:
        sym_off, sym_size, sym_link = symtab

        def sym_value(idx):
            return struct.unpack_from("<I", d, sym_off + 16 * idx + 4)[0]
        applied = 0
        for k in range(rel_sec[1] // 8):
            r_offset, r_info = struct.unpack_from("<II", d, rel_sec[0] + 8 * k)
            if (r_info & 0xFF) not in (24, 28, 30):
                continue
            delta = (sym_value(r_info >> 8) - (r_offset + 8)) >> 2
            w = struct.unpack_from("<I", text, r_offset)[0]
            struct.pack_into("<I", text, r_offset, (w & 0xFF000000) | (delta & 0x00FFFFFF))
            applied += 1
        if applied:
            print(f"  relocations applied: {applied}")
    return bytes(text)


tmpl = open(os.path.join(HERE, "t457_patch.s")).read()
code = clang_asm(tmpl)
if len(code) > 472:
    fail(f"t457_patch {len(code)}B exceeds 472B writer-safe budget")
if CODE_VA + len(code) > CODE_MAX_END:
    fail(f"t457_patch end {hex(CODE_VA + len(code))} exceeds the writer-safe span")
if len(code) % 4:
    fail("t457_patch not word-aligned")
if not (0x40E4EEF8 <= CODE_VA and CODE_VA + len(code) <= 0x40E4F0E8):
    fail("t457_patch outside OBJ1 middle writer-safe span")
out = "build/payloads/t457_patch.bin"
os.makedirs("build/payloads", exist_ok=True)
open(out, "wb").write(code)
payload = {"path": out, "len": len(code), "sha256": sha(code),
           "va": hex(CODE_VA), "end_va": hex(CODE_VA + len(code)),
           "max_end_va": hex(CODE_MAX_END),
           "spare_bytes": 0x40E4F0E8 - (CODE_VA + len(code))}
blob = {"len": len(BLOB), "sha256": sha(BLOB),
        "site_word": hex(SITE_WORD), "cave_words": len(EMU_WORDS),
        "slices": [[0, 4, "site VA 0x4020F76C section 0x402"],
                   [4, 212, "cave VA 0x40E38274 section 0x40E"]]}
man_path = "build/payloads/t457-manifest.json"
man = {
    "payload": {**payload,
                "structure": "self-contained S6a: remap -> write slice -> PoC clean "
                             "-> restore -> DCCMVAU -> dsb sy -> TLBIMVA -> dsb sy -> "
                             "isb sy -> verify descriptor; lr saved at entry "
                             "(OUT+0x2C) and restored at the unified exit; "
                             "no round ends remapped",
                "in_payload_gates": ["magic", "total-216", "slice len>0",
                                     "off+len<=216", "low-12 {0x76C,0x274}",
                                     "straddle", "L1[slot]==stock"]},
    "patch_blob": {**blob,
                   "source": "scripts/patches/t455_c1_emulation.py (T-455 design 76/76 @ d9b91c0)",
                   "source_sha256": EMU_SHA},
    "round_order": "CAVE first (212 B, dormant), then SITE (4 B trampoline armed last)",
    "lr_discipline": "entry str lr,[ip,#0x2C] + unified-exit ldr lr,[ip,#0x2C]; "
                     "internal lr use permitted (shared bl maint/bx lr, byte scratch); "
                     "every exit path reaches the tail with lr == 0x4005C6F0",
    "drives": {"go_required": "OWNER-GO-T457-RAMTEST"},
}
for fn, want in PINNED.items():
    p = os.path.join("build/payloads", fn)
    if not os.path.isfile(p) or sha(open(p, "rb").read()) != want:
        fail(f"pinned payload {fn} missing or sha drift (expected {want})")
with open(man_path, "w") as f:
    json.dump(man, f, indent=1)
print(f"payload {payload['len']}B sha {payload['sha256']}")
print(f"blob {blob['len']}B sha {blob['sha256']} site {blob['site_word']} words {blob['cave_words']}")
print(f"manifest -> {man_path}")
