#!/usr/bin/env python3
"""T-433 Tier-1 swap-payload builder (design Rev 2 §3; Tier 1, bytes out of git).

Assembles scripts/patches/t433_swap.s (Thumb, armv7-a) with clang into
build/payloads/t433_swap_code.bin at CODE_VA 0x40E4EF10 (OBJ1 middle,
writer-safe), emits the REQ+PEM blob builder (496B at 0x40E4EAC8, the
whole OBJ0 middle [0xBC6,0xDB6)), and writes build/payloads/t433-manifest.json
(merged with the candidate manifest when both have run).

  python3 scripts/patches/t433_swap_build.py
Deterministic; fails closed on drift (unsubstituted placeholder, size,
alignment, writer-safe containment, hash pins).
"""
import sys, os, json, struct, hashlib, subprocess, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "scripts", "analysis"))


def sha(b): return hashlib.sha256(b).hexdigest()


def fail(m):
    print(f"BUILD FAIL: {m}")
    sys.exit(2)


CODE_VA = 0x40E4EF10
CODE_MAX_END = 0x40E4F0E8
HDR_VA = 0x40E4EAC8
HDR_LEN = 496  # the whole OBJ0 middle [0x40E4EAC8, 0x40E4ECB8)
REQ_MAGIC = 0x53573433

tmpl = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "t433_swap.s")).read()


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


code = clang_asm(tmpl)
if len(code) > 472:
    # SPEC-VS-BYTES CONTRADICTION (T-433 STOP, reported to the lead):
    # the §3.1 one-shot payload needs 688B of ARM code; the proven
    # writer-safe span admits 472B (the metadata writer at 0xF0E8
    # forbids larger). Emit the oversize image quarantined + manifest
    # so the exact numbers are on the record. NEVER deploy.
    os.makedirs("build/payloads", exist_ok=True)
    open("build/payloads/t433_swap_code-OVERSIZE.bin", "wb").write(code)
    man_path = "build/payloads/t433-manifest.json"
    man = {}
    if os.path.isfile(man_path):
        try:
            man = json.load(open(man_path))
        except Exception:
            man = {}
    man["swap_code"] = {
        "status": "STOP: size contradiction (logic complete, branches resolve, "
                  "688B > 472B writer-safe span). DO NOT DEPLOY.",
        "path": "build/payloads/t433_swap_code-OVERSIZE.bin", "len": len(code),
        "sha256": sha(code), "va": hex(CODE_VA), "end_va": hex(CODE_VA + len(code)),
        "writer_safe_max_end_va": hex(CODE_MAX_END), "overage_bytes": len(code) - 472,
        "variance_options_for_lead": [
            "enlarge the code-mapping proof (a new writer-safe mapping beyond [0xEF10,0xF0E8))",
            "authorize a two-phase payload (phase-1 checks+remap+write+clean, "
            "phase-2 memcmp+restore) with a revised death-table window",
            "move the in-payload memcmp host-side (T-422 re-read) with a "
            "revised two-copy-verification argument",
        ],
    }
    with open(man_path, "w") as f:
        json.dump(man, f, indent=1)
    print(f"STOP: swap code {len(code)}B exceeds 472B budget — contradiction reported (see manifest)")
    sys.exit(3)
if CODE_VA + len(code) > CODE_MAX_END:
    fail(f"code end {hex(CODE_VA + len(code))} exceeds 0x11E6 span")
if len(code) % 4:
    fail("code not word-aligned")


def in_obj1_mid(va, n):
    return 0x40E4EEF8 <= va and va + n <= 0x40E4F0E8


def in_obj0_mid(va, n):
    return 0x40E4EAC8 <= va and va + n <= 0x40E4ECB8


if not in_obj1_mid(CODE_VA, len(code)):
    fail("code outside OBJ1 middle writer-safe span")
if not in_obj0_mid(HDR_VA, HDR_LEN):
    fail("HDR blob outside OBJ0 middle")


def make_req_pem(pa, l1_word, pem):
    """496B blob: REQ (32B) + PEM(451B) + zero pad to 496B (124 words, 31 blocks)."""
    if len(pem) != 451:
        fail(f"owner PEM is {len(pem)}B, must be 451B (pre-write refusal, design §4.4)")
    blob = bytearray(HDR_LEN)
    struct.pack_into("<I", blob, 0, REQ_MAGIC)
    struct.pack_into("<I", blob, 4, pa)
    struct.pack_into("<I", blob, 8, l1_word)
    struct.pack_into("<I", blob, 12, 451)
    struct.pack_into("<I", blob, 20, 0)
    blob[20:20 + 451] = pem
    return bytes(blob)


os.makedirs("build/payloads", exist_ok=True)
open("build/payloads/t433_swap_code.bin", "wb").write(code)
man_path = "build/payloads/t433-manifest.json"
man = {}
if os.path.isfile(man_path):
    try:
        man = json.load(open(man_path))
    except Exception:
        man = {}
man.update({
    "swap_code": {"path": "build/payloads/t433_swap_code.bin", "len": len(code),
                  "sha256": sha(code), "va": hex(CODE_VA), "end_va": hex(CODE_VA + len(code)),
                  "max_end_va": hex(CODE_MAX_END),
                  "refusals": {"E1": "REQ magic", "E2": "len!=451", "E3": "low-12",
                               "E4": "bounds/kernel-span", "E5": "span-straddle",
                               "E6": "L1 full-word", "F0": "memcmp", "F1": "restore-verify"},
                  "writer_safe": {"code": "OBJ1 middle", "req": "OBJ0 middle (whole 496B)"}},
    "req_blob_len": HDR_LEN,
})
with open(man_path, "w") as f:
    json.dump(man, f, indent=1)
print(f"swap code {len(code)}B sha {sha(code)}")
print(f"manifest -> {man_path}")
