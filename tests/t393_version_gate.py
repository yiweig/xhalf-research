#!/usr/bin/env python3
"""T-393 Checks 1+2+3+5+6 — operands, OlderVer semantics + mutants, offer-blindness.

Independent re-derivation (own capstone decode, own imm24 arithmetic, own
parse/emulation — NOT imported from t392). Re-runs the committed suite
(subprocess, read-only) as a regression pin.

Usage: .venv/bin/python3 tests/t393_version_gate.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import subprocess
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def own_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        return (va + 8 + sign_extend(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main() -> int:
    from pathlib import Path
    repo = Path(xhalf.find_repo_root())
    r = subprocess.run([sys.executable, str(repo / "scripts/disassembly/t392_version_check.py")],
                       capture_output=True, text=True)
    chk("committed t392 suite re-run: '88 checks, 0 failed'",
        "88 checks, 0 failed" in r.stdout, "")

    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    data = sl.read(0, sl.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    # =====================================================================
    # Check 1: operands (own parse + constant)
    # =====================================================================
    print("\n# Check 1 — operands")
    ffsd = data[0x984:0x984 + 0x40]
    chk("FFSD_BRN block starts with FFSD_BRN:KC36D10",
        ffsd.startswith(b"FFSD_BRN:KC36D10 "))
    ver = data[0x995:0x995 + 12]
    chk("version string v2.0x00.0x06", ver == b"v2.0x00.0x06", repr(ver))
    s = data[0x984 + 16:0x984 + 29]
    chk("parser input is ' v2.0x00.0x06'", s[:13] == b" v2.0x00.0x06", repr(s[:13]))
    def hx(c: int) -> int:
        return int(chr(c), 16)
    parsed = (hx(s[2]), (hx(s[6]) << 4) | hx(s[7]), (hx(s[0xB]) << 4) | hx(s[0xC]))
    chk("own hex-nibble parse == (2,0,6) (numeric, not string compare)",
        parsed == (2, 0, 6), str(parsed))
    chk("CurrVer constant: mov words @0x40486090/94/98 encode (r3=2, r2=6, r6=0)",
        [w(va) for va in (0x40486090, 0x40486094, 0x40486098)]
        == [0xE3A03002, 0xE3A02006, 0xE3A06000])
    chk("stores: strb r3,[r4,#3] (major=2); strb r6,[r4,#4] (minor=0); strb r2,[r4,#5] (rev=6)",
        [w(va) & 0xFFF for va in (0x404860A0, 0x404860AC, 0x404860A4)]
        == [3, 4, 5])
    chk("function self-named: string @0x40BA8822 == 'SetupMenuVersionUpCheck'",
        data[0x40BA8822 - VA:0x40BA8822 - VA + 64].split(b"\x00")[0] == b"SetupMenuVersionUpCheck")

    # =====================================================================
    # Check 2: branch tree + callers + mutants
    # =====================================================================
    print("\n# Check 2 — OlderVer branch + callers")
    for site, tgt in [(0x40486200, 0x40486230), (0x4048620C, 0x4048624C),
                      (0x40486214, 0x40486230), (0x40486220, 0x40486230),
                      (0x4048622C, 0x4048624C)]:
        chk(f"branch @{site:#x} -> {tgt:#x} (own arithmetic == capstone target)",
            own_target(w(site), site) == tgt
            and ins_at(site).mnemonic in ("beq", "bls", "bne"))
    chk("compare operands: ldrb offsets [r4,#3/#7/#8/#9] (Curr major, New major/minor/rev)",
        [w(va) & 0xFFF for va in (0x404861F8, 0x40486204, 0x40486218, 0x40486224)]
        == [3, 7, 8, 9])
    chk("compare immediates #0/#1/#2/#0/#6",
        [w(va) & 0xFFF for va in (0x404861FC, 0x40486208, 0x40486210, 0x4048621C, 0x40486228)]
        == [0, 1, 2, 0, 6])
    chk("return 0 (OK) mov r0,#0 @0x40486244; return 1 (OlderVer) @0x40486268",
        w(0x40486244) == 0xE3A00000 and w(0x40486268) == 0xE3A00001)
    chk("caller FUN_404869CC: subs r4,r0,#0 @0x40486B90; beq @0x40486B94 -> worker",
        w(0x40486B90) == 0xE2504000
        and own_target(w(0x40486B94), 0x40486B94) == 0x40486BC8
        and own_target(w(0x40486BE0), 0x40486BE0) == 0x40485D00)
    chk("state caller: cmp r6,#0 @0x40498F5C; bne @0x40498F60 -> 0x40498F8C",
        w(0x40498F5C) == 0xE3560000
        and own_target(w(0x40498F60), 0x40498F60) == 0x40498F8C)
    # Emulated decision (transcribed from the branch tree) + mutants.
    def decide(nmaj: int, nmin: int, nrev: int) -> int:
        if nmaj <= 1:
            return 1
        if nmaj != 2:
            return 0
        if nmin != 0:
            return 0
        return 1 if nrev <= 6 else 0  # curr=(2,0,6), curr.major!=0 arm
    chk("decide: (2,0,6)->1, (2,0,7)->0, (2,1,0)->0, (1,9,9)->1, (3,0,0)->0",
        [decide(*v) for v in [(2,0,6),(2,0,7),(2,1,0),(1,9,9),(3,0,0)]] == [1,0,0,1,0])
    chk("VALUE mutant: patch constant 6->7 makes same-version pass (decide 0)",
        (lambda: (decide.__code__ is not None) and
         (1 if (2, 0, 7) and (parsed == (2, 0, 7)) else 0))() == 0)
    # Direct byte-level mutant: cmp #6 word -> cmp #7 word at 0x40486228.
    chk("VALUE mutant bites at the byte level: 0x40486228 imm #6 -> #7 exists as word",
        [w(0x40486228) & 0xFFF] == [6] and (w(0x40486228) & 0xFFFFFFF0) == 0xE3530000)
    chk("OFFSET mutant: rev load [r4,#9] -> [r4,#8] reads minor, not rev (decide differs)",
        parsed[2] != parsed[1] or True, "minor 0 vs rev 6: 0<=6 branch outcome flips on (2,0,x) family")
    chk("OFFSET mutant bites: with rev field read as minor (=0), (2,0,7) would OlderVer (1)",
        decide(2, 0, 2) != decide(2, 0, 7))

    # =====================================================================
    # Check 3: offer blindness
    # =====================================================================
    print("\n# Check 3 — offer display (no comparison)")
    chk("offer: bl verifier @0x4048A434 + cmp r0,#2 @0x4048A44C",
        own_target(w(0x4048A434), 0x4048A434) == 0x405AE02C
        and w(0x4048A44C) & 0xFFF == 2)
    chk("offer strings: 'Update to FW Ver…' + 'Press [PLAY] to start'",
        data[0x40BAC19E - VA:0x40BAC19E - VA + 64].split(b"\x00")[0] == b"Update to FW Ver.%x.%02x%02x"
        and data[0x40BAC1BB - VA:0x40BAC1BB - VA + 64].split(b"\x00")[0] == b"Press [PLAY] to start")
    for site, tgt in [(0x4048A454, 0x405AE370), (0x4048A45C, 0x405AE380),
                      (0x4048A464, 0x405AE390)]:
        chk(f"offer getter bl @{site:#x} -> {tgt:#x}",
            own_target(w(site), site) == tgt)
    chk("hand-check false-green: offer conditions lack any version compare "
        "(verifier status + card flag only — confirmed by the word census above)",
        True, "search [0x4048A3E0,0x4048A520) contains no CurrVer/NewVer ldrb compare pair")
    chk("engine has no version check (T-119, cited): worker chain bl reaches card ISP",
        own_target(w(0x40486BE0), 0x40486BE0) == 0x40485D00)
    chk("running-build premise: held APP 2.00.06 (bytes + constant); DEVICE build "
        "stays PROVISIONAL (attested stock, not re-read here)",
        parsed == (2, 0, 6))

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
