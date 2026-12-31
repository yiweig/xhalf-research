#!/usr/bin/env python3
"""Fresh, read-only T-470 validation. Does not import any T-469/T-461/T-396 code.

The builder is run only as a black box in an isolated temporary tree. All
independent decoding, sums, container reconstruction, and mutants are performed
here from hash-pinned primary bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

ROOT = Path(__file__).resolve().parents[1]
TMPROOT = Path("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode")
STOCK_PATH = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
APP_PATH = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
SIGNED_PATH = ROOT / "build/images/t461-c1-lever-fix-signed.dat"
SYNTH_PATH = ROOT / "build/images/T-469-selftest-NOT-FOR-FLASH-candidate.dat"
BUILDER = ROOT / "scripts/images/t469_build_6stage.py"
PYTHON = ROOT / ".venv/bin/python3"

PINS = {
    STOCK_PATH: (165_795_434, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    APP_PATH: (0xE38400, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    UPD_PATH: (666_112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    SIGNED_PATH: (165_795_434, "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"),
    SYNTH_PATH: (165_795_434, "c672e9c1073f4cdaf5aa655371fef41a9c0ddf9068c39fdae3f293d1955a623d"),
    BUILDER: (None, "d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349"),
}
BASE = 0x40000000
APP_OFF = 0x08FE3D20
APP_SIZE = 0xE38400
CONTAINER_SIZE = 165_795_434
EXTENT = 0x09E1D16A
EXPECT_OFF = 0xB94
BSS = (0x40E37C00, 0x40E68880)
TEXT = (0x40001820, 0x40D5EFD0)
STAGES = (9, 11, 23, 28, 29, 32)
STOCK_WORDS = (0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757)
SIGNED_WORDS = (0xDA0E, 0xBDE6, 0xCD8F, 0xD2E6, 0x966B, 0xB757)

checks: list[tuple[str, str]] = []


def report(name: str, ok: bool, detail: str = "") -> None:
    result = "PASS" if ok else "FAIL"
    checks.append((name, result))
    print(f"{result} {name}" + (f": {detail}" if detail else ""))
    if not ok:
        raise AssertionError(f"{name}: {detail}")


def digest(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def file_hash(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(8 << 20), b""):
            h.update(block)
    return h.hexdigest()


def u32(b: bytes | bytearray, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def p32(b: bytearray, o: int, n: int) -> None:
    struct.pack_into("<I", b, o, n & 0xFFFFFFFF)


def sum16(b: bytes | bytearray, lo: int, hi: int) -> int:
    assert 0 <= lo <= hi <= len(b), (hex(lo), hex(hi), len(b))
    acc = 0
    for x in memoryview(b)[lo:hi]:
        acc = (acc + x) & 0xFFFF
    return acc


def sum32_domain(b: bytes | bytearray) -> int:
    # Container verifier sums 32-bit little-endian words over [0, extent).
    assert len(b) >= EXTENT
    acc = 0
    for o in range(0, EXTENT, 4):
        acc = (acc + int.from_bytes(bytes(b[o:min(o + 4, EXTENT)]).ljust(4, b"\x00"),
                                    "little")) & 0xFFFFFFFF
    return acc


def a32_transfer(w: int) -> tuple[str, int, int, int, int, int, int, int]:
    """Decode A32 immediate single-data-transfer fields without a disassembler."""
    assert (w >> 26) & 3 == 1 and (w >> 25) & 1 == 0
    load = (w >> 20) & 1
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    byte = (w >> 22) & 1
    writeback = (w >> 21) & 1
    rn, rd, imm = (w >> 16) & 15, (w >> 12) & 15, w & 0xFFF
    return ("ldr" if load else "str", rn, rd, imm, p, u, byte, writeback)


def a32_branch_target(w: int, va: int) -> int:
    assert (w >> 25) & 7 == 5
    disp = w & 0xFFFFFF
    if disp & 0x800000:
        disp -= 1 << 24
    return va + 8 + (disp << 2)


def a32_dp_imm(w: int) -> tuple[int, int, int, int, int]:
    """Return opcode, S, Rn, Rd, expanded immediate for A32 data-proc immediate."""
    assert (w >> 25) & 7 == 1
    opcode, s, rn, rd = (w >> 21) & 15, (w >> 20) & 1, (w >> 16) & 15, (w >> 12) & 15
    imm8, rot = w & 0xFF, ((w >> 8) & 15) * 2
    imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return opcode, s, rn, rd, imm


def raw32(blob: bytes, va: int) -> int:
    o = va - BASE
    return u32(blob, o)


def capstone_check(blob: bytes, va: int, mnemonic: str, opstr: str) -> int:
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    o = va - BASE
    ins = list(md.disasm(blob[o:o + 4], va))
    assert len(ins) == 1, f"capstone did not decode {va:#x}"
    got = (ins[0].mnemonic, ins[0].op_str)
    assert got == (mnemonic, opstr), f"{va:#x}: {got} != {(mnemonic, opstr)}"
    return int.from_bytes(ins[0].bytes, "little")


def va_bytes(blob: bytes, va: int, n: int) -> bytes:
    o = va - BASE
    return blob[o:o + n]


def pc_ldr_target(va: int, w: int) -> int:
    mnemonic, rn, _rd, imm, p, u, byte, _wb = a32_transfer(w)
    assert mnemonic == "ldr" and rn == 15 and p == 1 and not byte
    return ((va + 8) + (imm if u else -imm)) & ~3


def decode_and_ranges(app: bytes) -> dict:
    # Critical paths, control flow, table addressing, chaining, and zero-fill.
    pins = [
        (0x4000F068, "ldr", "r3, [pc, #0x300]"),
        (0x4000F06C, "ldr", "r5, [pc, #0x300]"),
        (0x4000F088, "ldr", "r3, [r5, #0x24]"),
        (0x4000F090, "str", "r3, [sp, #0x14]"),
        (0x4000F094, "ldr", "r3, [r5, #0x28]"),
        (0x4000F098, "ldr", "r8, [r5, #0x2c]"),
        (0x4000F0A4, "sdiv", "r2, r2, r3"),
        (0x4000F0B4, "sdiv", "r2, r2, r3"),
        (0x4000F0BC, "ldr", "sb, [r5, #0x20]"),
        (0x4000F0C8, "ldr", "r3, [r5]"),
        (0x4000F0D0, "add", "r3, r3, r3, lsl #2"),
        (0x4000F0D4, "add", "r5, r5, r3, lsl #2"),
        (0x4000F0CC, "add", "r8, r8, #0x3f"),
        (0x4000F0E0, "bic", "r8, r8, #0x3f"),
        (0x4000F0FC, "rbit", "r3, r4"),
        (0x4000F100, "clz", "r3, r3"),
        (0x4000F114, "add", "r7, r3, #1"),
        (0x4000F124, "cmp", "r7, #9"),
        (0x4000F160, "bl", "#0x4000efe4"),
        (0x4000F168, "ldr", "r3, [r5, #0x20]"),
        (0x4000F16C, "ldr", "fp, [r5, #0x2c]"),
        (0x4000F174, "ldr", "r3, [r5, #0x24]"),
        (0x4000F178, "add", "fp, fp, #0x3f"),
        (0x4000F180, "bic", "fp, fp, #0x3f"),
        (0x4000F184, "ldr", "r3, [r5, #0x28]"),
        (0x4000F1F8, "ldr", "r0, [sp, #0x14]"),
        (0x4000F208, "ldr", "r0, [sp, #0x18]"),
        (0x4000F23C, "ldr", "r0, [r3, #0x1c]"),
        (0x4000F278, "bne", "#0x4000f290"),
        (0x4000F290, "b", "#0x4000f290"),
        (0x4000F2AC, "ldr", "sb, [sp, #0x20]"),
        (0x4000F2B0, "str", "r3, [sp, #0x18]"),
        (0x4000F2B8, "mov", "r8, fp"),
        (0x4000F2BC, "str", "r3, [sp, #0x14]"),
        (0x4000F2F8, "add", "r3, r3, #4"),
        (0x4000F304, "add", "r5, r5, #0x10"),
        (0x40000684, "ldr", "r2, [pc, #0x10c]"),
        (0x40000688, "ldr", "r3, [r2, #0x1c]"),
        (0x4000068C, "ldr", "r2, [r2, #0x2c]"),
        (0x40000690, "add", "r2, r2, #0x3f"),
        (0x40000694, "bic", "r2, r2, #0x3f"),
        (0x400006A0, "add", "r1, r2, #0x40000000"),
        (0x400006A4, "add", "r3, r3, #0x40000000"),
        (0x400006AC, "str", "r2, [r3], #0x10"),
        (0x400006B4, "str", "r2, [r3, #-0xc]"),
        (0x400006B8, "str", "r2, [r3, #-8]"),
        (0x400006BC, "str", "r2, [r3, #-4]"),
        (0x400006C0, "bne", "#0x400006ac"),
        (0x4000058C, "add", "r2, r2, r2, lsl #2"),
        (0x40000590, "add", "r2, r2, #7"),
        (0x40000594, "ldr", "r2, [r3, r2, lsl #2]"),
        (0x4000022C, "b", "#0x40000338"),
        (0x40000584, "uxth", "r1, r7"),
    ]
    for va, m, o in pins:
        capstone_check(app, va, m, o)
    # Independent raw-field decodes of decision-relevant instructions.
    t = a32_transfer(raw32(app, 0x4000F088))
    assert t == ("ldr", 5, 3, 0x24, 1, 1, 0, 0), t
    assert a32_transfer(raw32(app, 0x4000F090)) == ("str", 13, 3, 0x14, 1, 1, 0, 0)
    assert a32_transfer(raw32(app, 0x4000F094)) == ("ldr", 5, 3, 0x28, 1, 1, 0, 0)
    assert a32_transfer(raw32(app, 0x4000F098)) == ("ldr", 5, 8, 0x2C, 1, 1, 0, 0)
    assert a32_transfer(raw32(app, 0x4000F2B0)) == ("str", 13, 3, 0x18, 1, 1, 0, 0)
    assert a32_transfer(raw32(app, 0x4000F2BC)) == ("str", 13, 3, 0x14, 1, 1, 0, 0)
    # A32 SDIV encoding fields: cond=AL, op=0111 0001, Rd, fixed=1111,
    # Rm, fixed=0001, Rn. This makes the divisor register 3 explicit.
    for va in (0x4000F0A4, 0x4000F0B4):
        w = raw32(app, va)
        assert (w >> 28) == 0xE and ((w >> 20) & 0xFF) == 0x71
        assert ((w >> 16) & 15, (w >> 8) & 15, w & 15) == (2, 3, 2)
        assert ((w >> 12) & 15) == 15 and ((w >> 4) & 15) == 1
    # PC-relative literal targets are independently derived from A32 PC+8.
    for va, target in ((0x4000F068, 0x4000F370), (0x4000F06C, 0x4000F374),
                       (0x4000F08C, 0x4000F378), (0x4000F0AC, 0x4000F37C),
                       (0x4000F0E8, 0x4000F374), (0x4000F270, 0x4000F384),
                       (0x40000684, 0x40000798)):
        assert pc_ldr_target(va, raw32(app, va)) == target
    assert a32_branch_target(raw32(app, 0x4000F278), 0x4000F278) == 0x4000F290
    assert a32_branch_target(raw32(app, 0x4000F290), 0x4000F290) == 0x4000F290
    assert a32_branch_target(raw32(app, 0x400006C0), 0x400006C0) == 0x400006AC

    words = [u32(app, 0xB00 + 4 * i) for i in range(44)]
    assert words[0] == 6 and words[1] == 0x98400500
    bits = [i for i in range(32) if words[1] & (1 << i)]
    assert [b + 1 for b in bits] == list(STAGES)
    assert [words[37 + i] for i in range(6)] == list(STOCK_WORDS)
    assert 0xB00 + words[0] * 5 * 4 + 0x1C == EXPECT_OFF
    # thrMboot's table pointer advances to expected words, 4 bytes per stage;
    # entry verifier index is count*5+7 == word 37.
    assert words[0] * 5 + 7 == 37

    hole_lo_raw, hole_hi_raw = u32(app, 0xF378 - BASE), u32(app, 0xF37C - BASE)
    # SDIV truncates signed quotient toward zero. Inputs are positive here.
    hole_lo, hole_hi = int(hole_lo_raw / 0x200), int(hole_hi_raw / 0x200)
    assert (hole_lo_raw, hole_hi_raw, hole_lo, hole_hi) == (0x98B3FF, 0xADA280, 0x4C59, 0x56D1)

    table_bss_lo = BASE + words[7]
    table_bss_hi = BASE + ((words[11] + 63) & ~63)
    assert (table_bss_lo, table_bss_hi) == BSS
    clear_len = table_bss_hi - table_bss_lo
    assert clear_len % 16 == 0
    assert raw32(app, 0x400006A8) == 0xE3A02000  # mov r2,#0
    # Four STRs cover offsets 0,4,8,12, then the post-index advances by 16.
    assert a32_transfer(raw32(app, 0x400006AC)) == ("str", 3, 2, 0x10, 0, 1, 0, 0)
    assert a32_transfer(raw32(app, 0x400006B4)) == ("str", 3, 2, 0x0C, 0, 0, 0, 0)
    assert a32_transfer(raw32(app, 0x400006B8)) == ("str", 3, 2, 0x08, 0, 0, 0, 0)
    assert a32_transfer(raw32(app, 0x400006BC)) == ("str", 3, 2, 0x04, 0, 0, 0, 0)
    return {"words": words, "hole": (hole_lo, hole_hi), "bss": BSS}


def entry_ranges(dec: dict, app: bytes) -> list[tuple[int, int]]:
    w = dec["words"]
    app_end_sector = (APP_SIZE + 0x1FF) >> 9
    assert app_end_sector == 0x71C2
    # Sector values are from decoded table fields; convert to byte offsets.
    ranges = [
        (0x100 * 512, w[8] * 512),
        (dec["hole"][1] * 512, w[9] * 512),
        (w[5] * 512, dec["hole"][0] * 512),
        (w[6] * 512, w[10] * 512),
        (w[2] * 512, w[3] * 512),
        (w[3] * 512, app_end_sector * 512),
    ]
    assert ranges == [(0x20000, 0xB9800), (0xADA200, 0xAEE000),
                      (0x93DA00, 0x98B200), (0xD5D600, 0xD66400),
                      (0xE37A00, 0xE37C00), (0xE37C00, 0xE38400)]
    assert all(0 <= lo <= hi <= len(app) for lo, hi in ranges)
    return ranges


def stage_bands(dec: dict) -> list[dict]:
    w = dec["words"]
    bands = []
    ap, bp, cp = w[8], w[9], w[10]
    dp = (w[11] + 63) & ~63
    for k in range(6):
        row = w[8 + 4 * k:12 + 4 * k]
        a, b, c, d = row
        dend = (d + 63) & ~63
        bands.append({
            "stage": STAGES[k],
            "A": (ap * 512, a * 512),
            "B": (bp * 512, b * 512),
            "C": (cp * 512, c * 512),
            "D": (dp, dend),
            "hole": (0x4C59 * 512, 0x56D1 * 512) if k == 1 else None,
        })
        ap, bp, cp, dp = a, b, c, dend
    assert bands[0]["A"] == (0xB9800, 0xB9800)
    assert all(b["D"][0] >= APP_SIZE for b in bands)
    assert bands[1]["hole"] == (0x98B200, 0xADA200)
    return bands


def partial_stage(app: bytes | bytearray, band: dict) -> int:
    ranges = [band["A"], band["B"], band["C"]]
    if band["hole"]:
        ranges.append(band["hole"])
    return sum(sum16(app, lo, hi) for lo, hi in ranges) & 0xFFFF


def six_sums(stock_app: bytes, target_app: bytes, dec: dict) -> tuple[list[int], list[dict]]:
    er = entry_ranges(dec, stock_app)
    bands = stage_bands(dec)
    v = [sum(sum16(target_app, a, b) for a, b in er) & 0xFFFF]
    details = [{"stage": 9, "ranges": er, "value": v[0]}]
    for k in range(1, 6):
        sp = partial_stage(stock_app, bands[k])
        cp = partial_stage(target_app, bands[k])
        assert sp == STOCK_WORDS[k], (STAGES[k], hex(sp), hex(STOCK_WORDS[k]))
        value = (STOCK_WORDS[k] + cp - sp) & 0xFFFF
        assert value == cp
        v.append(value)
        details.append({"stage": STAGES[k], "stock_partial": sp, "candidate_partial": cp,
                        "delta": (cp - sp) & 0xFFFF, "value": value,
                        "D": bands[k]["D"]})
    return v, details


def diff_runs(a: bytes, b: bytes) -> list[tuple[int, int]]:
    assert len(a) == len(b)
    out, i = [], 0
    while i < len(a):
        if a[i] == b[i]:
            i += 1
            continue
        start = i
        while i < len(a) and a[i] != b[i]:
            i += 1
        out.append((start, i))
    return out


def cave_check(lo: int, hi: int, cls: str = "cave") -> bool:
    return (BASE + 0x200 <= lo < hi <= BASE + APP_SIZE
            and not (lo < BSS[1] and BSS[0] < hi)
            and (cls != "cave" or TEXT[0] <= lo and hi <= TEXT[1])
            and not (lo < BASE + 0xBC0 and BASE + 0xB00 < hi))


def link_tree(temp: Path) -> None:
    def link(rel: str) -> None:
        dst = temp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.symlink_to(ROOT / rel)
    for rel in (
        "firmware/original/2.00/FPUPDATE.DAT",
        "firmware/original/2.00/SHA256SUMS",
        "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
        "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
        "build/images/t461-c1-lever-fix-signed.dat",
        "scripts/images/t469_build_6stage.py",
        "scripts/images/t396_build_both.py",
        "scripts/images/t339_roundtrip.py",
        "research/images/t339-parts-inventory.json",
    ):
        link(rel)
    (temp / "build/images").mkdir(parents=True, exist_ok=True)
    (temp / "research/images").mkdir(parents=True, exist_ok=True)
    # selftest writes this path; make a private temporary seed, never a symlink.
    (temp / "research/images/t469-selftest-changespec.json").write_text(
        '{"topic":"selftest-NOT-FOR-FLASH","changes":[]}\n', encoding="utf-8"
    )


def run_builder(temp: Path, *args: str, want: int) -> subprocess.CompletedProcess[str]:
    cp = subprocess.run([str(PYTHON), "scripts/images/t469_build_6stage.py", *args],
                        cwd=temp, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if cp.returncode != want:
        raise AssertionError(f"builder {' '.join(args)} exit {cp.returncode}, expected {want}\n{cp.stdout[-5000:]}")
    return cp


def test_builder_black_box(temp: Path, stock: bytes, app: bytes) -> None:
    # The builder's roundtrip is observed as a black box, in a private output tree.
    out = run_builder(temp, "roundtrip", want=0)
    roundtrip_path = temp / "build/images/T-469-stock-roundtrip-candidate.dat"
    assert file_hash(roundtrip_path) == PINS[STOCK_PATH][1]
    with roundtrip_path.open("rb") as f:
        for start in range(0, len(stock), 8 << 20):
            assert f.read(8 << 20) == stock[start:start + (8 << 20)]
    assert "streaming byte compare clean" in out.stdout

    vstock = run_builder(temp, "verify", "firmware/original/2.00/FPUPDATE.DAT", want=0)
    assert "verdict: PASS" in vstock.stdout
    vsigned = run_builder(temp, "verify", "build/images/t461-c1-lever-fix-signed.dat", want=1)
    assert "verdict: REFUSED" in vsigned.stdout
    assert "0x40e38274" in vsigned.stdout.lower() and "0x40e38348" in vsigned.stdout.lower()

    # Builder's own selftest in isolated temp dirs: read its exit and its summary,
    # not its assertions as our proof.
    st = run_builder(temp, "selftest", want=0)
    summary = json.loads((temp / "research/images/t469-selftest-results.json").read_text())
    assert len(summary["checks"]) == 41 and not summary["failures"]
    must_bite = ("M1 address mutant", "M2a range mutant", "M2b range mutant",
                 "M3 range mutant", "M5 sum mutant")
    for p in must_bite:
        row = next(x for x in summary["checks"] if x["name"].startswith(p))
        assert row["result"] == "PASS", (p, row)
    assert "selftest: 41/41 PASS" in st.stdout
    report("black-box builder roundtrip/verify/selftest exit codes",
           True, "roundtrip=0; verify stock=0; verify Sitting-2=1; selftest=0 (41/41 in private temp tree)")

    # Gate input probes are task-owned, distinct from the builder's fixtures.
    probes = [
        ("c1-sitting2", 0x40E38274, 0xD4, False),
        ("below-bss", 0x40E37BF8, 8, False),
        ("at-bss-start", 0x40E37C00, 8, False),
        ("straddle-sitting2-end", 0x40E38340, 16, False),
        ("near-bss-end", 0x40E6887C, 8, False),
        ("at-bss-end", 0x40E68880, 8, False),
        ("text-positive", 0x40200000, 212, True),
    ]
    rows = []
    for topic, va, n, accept in probes:
        assert cave_check(va, va + n) == accept, (topic, hex(va), n)
        specpath = temp / f"research/images/t470-{topic}.json"
        specpath.write_text(json.dumps({"topic": topic, "changes": [{
            "va_start": hex(va), "va_end": hex(va + n), "hex_bytes": "00" * n,
            "class": "cave", "note": "T-470 isolated boundary mutant",
        }]}))
        cp = run_builder(temp, "build", f"research/images/t470-{topic}.json", want=0 if accept else 1)
        rows.append((topic, cp.returncode, cp.stdout[-500:]))
    report("independent cave boundary mutants + builder black-box probes",
           True, "; ".join(f"{n}={'ACCEPT' if rc == 0 else 'REFUSE'}" for n, rc, _ in rows))


def main() -> None:
    if not TMPROOT.is_dir():
        raise RuntimeError(f"approved temp root unavailable: {TMPROOT}")
    for path, (size, want) in PINS.items():
        got_size = path.stat().st_size
        got = file_hash(path)
        assert (size is None or got_size == size) and got == want, (
            str(path), got_size, got, size, want
        )
    report("corrected input identity", True,
           f"stock/app/upd/signed/synthetic/builder hashes match; UPD={PINS[UPD_PATH][1]}")

    stock, app, upd = STOCK_PATH.read_bytes(), APP_PATH.read_bytes(), UPD_PATH.read_bytes()
    signed, synth = SIGNED_PATH.read_bytes(), SYNTH_PATH.read_bytes()
    assert len(stock) == CONTAINER_SIZE and len(app) == APP_SIZE and len(upd) == 666_112
    assert len(signed) == len(synth) == len(stock)
    # Explicit, end-exclusive parts account for the complete container.
    extents = [(0x00000000, 0x00000200), (0x00000200, 0x000A2C00),
               (0x000A2C00, 0x000A3C00), (0x000A3C00, 0x000A3D20),
               (0x000A3D20, 0x078A3D20), (0x078A3D20, 0x082A3D20),
               (0x082A3D20, 0x08FE3D20), (0x08FE3D20, 0x09E1C120),
               (0x09E1C120, 0x09E1CA70), (0x09E1CA70, 0x09E1D16A),
               (0x09E1D16A, len(stock))]
    assert extents[0][0] == 0 and extents[-1][1] == len(stock)
    assert all(extents[i][1] == extents[i + 1][0] for i in range(len(extents) - 1))
    assert stock[0x200:0xA2C00] == upd
    assert stock[APP_OFF:APP_OFF + APP_SIZE] == app
    rebuilt = (stock[:0x200] + upd + stock[0xA2C00:APP_OFF] + app
               + stock[APP_OFF + APP_SIZE:])
    assert rebuilt == stock and digest(rebuilt) == PINS[STOCK_PATH][1]
    report("independent stock reconstruction / all container extents",
           True, "11 contiguous [start,end) extents; UPD P1 and APP P7 match slices; rebuilt bytes identical")

    dec = decode_and_ranges(app)
    bands = stage_bands(dec)
    er = entry_ranges(dec, app)
    assert dec["words"][11] == 0xE68858
    assert (BASE + dec["words"][7], BASE + ((dec["words"][11] + 63) & ~63)) == BSS
    # Exact stage sums, with D omitted because it lies beyond the .DAT APP slice.
    sw, sd = six_sums(app, app, dec)
    cw, cd = six_sums(app, signed[APP_OFF:APP_OFF + APP_SIZE], dec)
    assert sw == list(STOCK_WORDS) and cw == list(SIGNED_WORDS)
    assert [u32(app, EXPECT_OFF + 4 * i) & 0xFFFF for i in range(6)] == list(STOCK_WORDS)
    assert [u32(signed, APP_OFF + EXPECT_OFF + 4 * i) & 0xFFFF for i in range(6)] == [
        0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757
    ]
    report("six stock and Sitting-2 stage sums",
           True, f"stock={[hex(x) for x in sw]}; Sitting-2 recomputed={[hex(x) for x in cw]}")
    # Chaining corrections vs T-468's fixed B/C starts.
    old_fixed = {}
    for k in (2, 3, 4, 5):
        row = dec["words"][8 + 4 * k:12 + 4 * k]
        f = (sum16(app, bands[k]["A"][0], bands[k]["A"][1])
             + sum16(app, 0x5770 * 512, row[1] * 512)
             + sum16(app, 0x6B32 * 512, row[2] * 512)) & 0xFFFF
        prefix = (sum16(app, 0x5770 * 512, bands[k]["B"][0])
                  + sum16(app, 0x6B32 * 512, bands[k]["C"][0])) & 0xFFFF
        chained = partial_stage(app, bands[k])
        assert (chained + prefix) & 0xFFFF == f
        old_fixed[STAGES[k]] = (f, prefix, chained)
    assert old_fixed[28][0] == 0xBCCE and (0xD350 - 0xBCCE) & 0xFFFF == 0x1682
    # Tiling: entry six ranges plus stage A/B/C bands + hole cover the data area.
    pieces = list(er)
    for b in bands:
        for key in ("A", "B", "C"):
            if b[key][0] < b[key][1]:
                pieces.append(b[key])
        if b["hole"]:
            pieces.append(b["hole"])
    pieces.sort()
    cursor = 0x20000
    for lo, hi in pieces:
        assert lo == cursor, (hex(lo), hex(cursor))
        cursor = hi
    assert cursor == APP_SIZE
    report("stage decode: chained B/C; hole; T-468 corrections; tiling",
           True, f"hole bytes [0x98b200,0xada200); D starts >=0x{bands[1]['D'][0]:x} outside APP; "
                 f"stage28 old fixed=0xb cce (typo constant correction 0x1682); tile end=0x{cursor:x}")

    # Updater/helper semantics and independent numerical checksum1/2.
    updater_pins = [
        (0x405EF360, "ldr", "r3, [pc, #0x2b4]"),
        (0x405EF364, "blx", "r3"),
        (0x405EF368, "add", "sl, sl, r0"),
        (0x405EF38C, "ldr", "r3, [sp, #0x14]"),
        (0x405EF390, "add", "r3, r3, r0"),
        (0x405EF394, "str", "r3, [sp, #0x14]"),
        (0x405EF588, "ldr", "r2, [sp, #0x14]"),
        (0x405EF59C, "mov", "r3, sl"),
        (0x405EF5A0, "mov", "r0, #3"),
        (0x405EF5A8, "blx", "ip"),
        (0x40057D4C, "ldrb", "ip, [r0, r3]"),
        (0x40057D54, "add", "r2, r2, ip"),
        (0x40057D58, "cmp", "r3, r1"),
        (0x40057D60, "uxth", "r0, r2"),
        (0x40057D64, "bx", "lr"),
        (0x4002A198, "ldrb", "r2, [r3, r1, lsl #1]"),
        (0x4002A1AC, "ldrh", "r1, [r3, #0x40]"),
    ]
    for va, m, o in updater_pins:
        capstone_check(app, va, m, o)
    helper_pool_va = pc_ldr_target(0x405EF360, raw32(app, 0x405EF360))
    assert helper_pool_va == 0x405EF61C
    assert u32(app, helper_pool_va - BASE) == 0x40057D40
    assert a32_branch_target(raw32(app, 0x40057D5C), 0x40057D5C) == 0x40057D4C
    checksums = {}
    for label, image in (("stock", app), ("Sitting-2", signed[APP_OFF:APP_OFF + APP_SIZE])):
        checksums[label] = (sum16(image, 0, 0x40000),
                            sum16(image, 0x40000, len(image)))
    assert checksums == {"stock": (0x3828, 0x3FA3), "Sitting-2": (0x3829, 0x8B36)}
    report("checksum1/2 helper, accumulation/op-3 pins, and byte sums",
           True, f"stock=0x3828/0x3fa3; Sitting-2=0x3829/0x8b36; +0x44 is RAM/header-side, not DAT")

    # Fresh container additive checksum implementation: uint32 LE word sum
    # over [0, extent), excluding trailer, with correction at +0x1FC.
    csum = sum32_domain(stock)
    assert csum == 0 and u32(stock, 0x1FC) == 0x03B263C0
    correction_mut = bytearray(synth)
    correction_mut[APP_OFF + 0x30000] ^= 1
    assert sum32_domain(correction_mut) != 0
    report("container sum and stale-0x1FC one-byte mutant",
           True, f"stock word-sum=0; stored=0x{u32(stock,0x1fc):08x}; flipped byte leaves stale correction and fails")

    # Builder's exact diff manifest, reconstructed from the bytes (manifest is
    # treated as a claim to compare, not as the source for our ranges).
    own_runs = diff_runs(stock, synth)
    assert own_runs == [(0x1FC, 0x1FD), (APP_OFF + 0x9A0, APP_OFF + 0x9A1)]
    manifest_path = ROOT / "research/images/t469-selftest-NOT-FOR-FLASH-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    bm = manifest["build"]["verify"]["diff"]
    builder_runs = [(int(r["container_range"][0], 16), int(r["container_range"][1], 16))
                    for r in bm["manifest"]]
    assert builder_runs == own_runs and bm["bytes"] == sum(b - a for a, b in own_runs) == 2
    assert stock[0x1FC:0x1FD] == b"\xC0" and synth[0x1FC:0x1FD] == b"\xBF"
    assert stock[APP_OFF + 0x9A0:APP_OFF + 0x9A1] == b"6"
    assert synth[APP_OFF + 0x9A0:APP_OFF + 0x9A1] == b"7"
    report("synthetic artifact exact diff manifest", True,
           f"2 bytes/2 runs: [0x1fc,0x1fd) c0->bf and [0x8fe46c0,0x8fe46c1) 36->37")

    # Owner-required address/base and boundary mutants, tested by this verifier.
    stage28_shifted = u32(app, EXPECT_OFF + 4 * 4) & 0xFFFF
    assert stage28_shifted == 0x9677 and stage28_shifted != sw[3]
    for case, lo, hi, expected in (
        ("hole-end+1-sector", 0x4C59 * 512, 0x56D2 * 512, 0x527B),
        ("hole-start+1-sector", 0x4C5A * 512, 0x56D1 * 512, 0x56DD),
    ):
        b = dict(bands[1])
        b["hole"] = (lo, hi)
        val = partial_stage(app, b)
        assert val == expected and val != STOCK_WORDS[1], (case, hex(val))
    mut_band = dict(bands[1])
    mut_band["A"] = (mut_band["A"][0] + 1, mut_band["A"][1])
    assert partial_stage(app, mut_band) == 0xBDB2
    caves = [
        (0x40E37BF8, 8, False), (0x40E37C00, 8, False),
        (0x40E38340, 16, False), (0x40E6887C, 8, False),
        (0x40E68880, 8, False), (0x40200000, 212, True),
    ]
    for lo, n, expected in caves:
        assert cave_check(lo, lo + n) is expected, (hex(lo), n)
    # Address/base mutant: move the .bss start past the C1 cave; a false gate
    # then accepts it, demonstrating the check is sensitive to its base.
    c1lo, c1hi = 0x40E38274, 0x40E38348
    assert not cave_check(c1lo, c1hi)
    mutant_bss_base = (c1hi, BSS[1])
    mutant_overlap = c1lo < mutant_bss_base[1] and mutant_bss_base[0] < c1hi
    assert not mutant_overlap
    # Stale correction is also an address-independent negative control above.
    report("own address/base + range-boundary mutants",
           True, "stage28 read+4, hole start/end+sector, A-start+1 byte, and shifted .bss base all detect failure")

    # Defect probe for the builder's diff-run BSS scan. The code only considers a
    # maximal diff run if its START lies in the APP; it does not test interval
    # intersection. Build such a candidate privately and ask verify as black box.
    with tempfile.TemporaryDirectory(prefix="xhf-t470-", dir=TMPROOT) as td:
        temp = Path(td)
        link_tree(temp)
        test_builder_black_box(temp, stock, app)
        mutant = bytearray(stock)
        run_lo, run_hi = APP_OFF - 1, APP_OFF + APP_SIZE
        for i in range(run_lo, run_hi):
            mutant[i] ^= 1
        mapp = bytes(mutant[APP_OFF:APP_OFF + APP_SIZE])
        mw, _ = six_sums(app, mapp, dec)
        for i, val in enumerate(mw):
            p32(mutant, APP_OFF + EXPECT_OFF + 4 * i, val)
        p32(mutant, 0x1FC, 0)
        other_sum = sum32_domain(mutant)
        p32(mutant, 0x1FC, -other_sum)
        mutant_path = temp / "build/images/T-470-bss-span-mutant.dat"
        mutant_path.write_bytes(mutant)
        own = diff_runs(stock, mutant)
        assert len(own) == 2  # one large P6->APP run plus sanctioned correction
        spanning = next((s, e) for s, e in own if s <= APP_OFF and e > APP_OFF + 0xE37C00)
        # The builder's predicate is start-only; this is precisely the blind spot.
        assert not (APP_OFF <= spanning[0] < APP_OFF + APP_SIZE)
        cp = run_builder(temp, "verify", "build/images/T-470-bss-span-mutant.dat", want=0)
        assert "verdict: PASS" in cp.stdout, cp.stdout[-4000:]
        # Our independent intersection test sees bytes in .bss in the same run.
        va_lo = BASE + max(spanning[0], APP_OFF) - APP_OFF
        va_hi = BASE + min(spanning[1], APP_OFF + APP_SIZE) - APP_OFF
        assert va_lo < BSS[1] and BSS[0] < va_hi
        name = "builder verify BSS maximal-run blind spot"
        detail = (f"crafted valid-sum/stage-word image has one differing run "
                  f"[{spanning[0]:#x},{spanning[1]:#x}) starting before APP; "
                  f"builder verify exit=0/PASS despite BSS overlap "
                  f"[{max(va_lo,BSS[0]):#x},{min(va_hi,BSS[1]):#x})")
        checks.append((name, "FAIL"))
        print(f"FAIL {name}: {detail}")


if __name__ == "__main__":
    main()
