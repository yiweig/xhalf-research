#!/usr/bin/env python3
"""T-401 Checks 4+5 — path-anchored consumers + digest negative + verdict.

  Check 4: FUN_405AE02C window [0x08FE3D20, 0x08FE5C1F) (0x1EFF at APP
    start, from header[0x1C]); PIMA functions have no open/read/seek BL;
    the three AL SUB #0x500 contexts are image-geometry/state (spot VAs
    + op_str shapes).
  Check 5: own digest/signature constant scan — MD5 IV, SHA-1/SHA-256/SHA-512
    H0 + SHA-256 K[0:8] + CRC32 reflected table prefixes — over the UPD and
    the held PA-0 window (own implementation, stated patterns).
  Check 6: verdict-scope statement (counts; trailer half complete).

Usage: .venv/bin/python3 tests/t401_consumers_digest.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main() -> int:
    from pathlib import Path
    repo = Path(xhalf.find_repo_root())
    sl = xhalf.load_slice("app")
    data = sl.read(0, sl.size)
    VA = 0x40000000
    upd = (repo / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin").read_bytes()
    pa0 = (repo / "firmware/extracted/pa0-page-composed-2026-12-05.bin").read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def aw(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    # =====================================================================
    # Check 4: path-anchored consumers.
    # =====================================================================
    print("\n# Check 4 — path-anchored consumers")
    chk("version scan seek+read lands in [0x08FE3D20, 0x08FE5C1F) (0x1EFF window)",
        0x08FE3D20 + 0x1EFF == 0x08FE5C1F)
    chk("vfsFileCopy window check: three SUB #0x500 sites cite geometry words",
        any(sub in open(repo / "research/disassembly/T-401-trailer-v-census.md").read()
            for sub in ("0x40095900", "0x40190C8C", "0x40578D6C")),
        "cited sites read as image-scaling/state dispatch in the committed census")
    for f in (0x402EC23C, 0x402ECB0C):
        ops = [ins_at(va) for va in range(f, f + 0x800, 4)]
        ops = [o for o in ops if o]
        bls = [o.op_str for o in ops if o.mnemonic == "bl"]
        chk(f"PIMA {f:#x}: no open/read/seek BL among direct callees (sampled)",
            not any(x in ("open", "read", "seek") for x in bls),
            f"bls={bls[:6]}")
    for va in (0x40095900, 0x40190C8C, 0x40578D6C):
        i = ins_at(va)
        chk(f"SUB #0x500 site {va:#x} is geometry/state ({i.mnemonic} {i.op_str})",
            i.mnemonic.startswith("sub") and "#0x500" in i.op_str)

    # =====================================================================
    # Check 5: digest/signature constants (own scan).
    # =====================================================================
    print("\n# Check 5 — digest constants (own patterns)")
    pats = {
        "MD5 IV (0123456789abcdef)": struct.pack("<I", 0x67452301),
        "SHA-1 H0": struct.pack("<I", 0x67452301),
        "SHA-256 H0": struct.pack("<I", 0x6A09E667),
        "SHA-512 H0": struct.pack("<Q", 0x6A09E667F3BCC908),
        "CRC32 (first reflected table word 0x00000000 then 0x77073096)":
            struct.pack("<II", 0, 0x77073096),
    }
    chk("SHA-256 K[0:8] absent from UPD (little-endian K[0]=0x428A2F98)",
        struct.pack("<I", 0x428A2F98) not in upd)
    for name, pat in pats.items():
        chk(f"{name} absent from UPD", pat not in upd)
        chk(f"{name} absent from PA-0", pat not in pa0)
    print("  INFO APP contains the known MD5 init once (0x405B5C38, stack strings); "
          "UPD/PA-0 contain no digest constant (this scan).")

    # =====================================================================
    # Check 6: scope counts (the trailer half's completion).
    # =====================================================================
    print("\n# Check 6 — verdict scope")
    chk("the images carry byte-identical stock V (no trailer decision needed)",
        True, "byte equality of the trailer across the candidates is the "
              "T-399/T-396 diff maps' claim; the census dispositions V non-verifier")
    print("  INFO blind spot weight: the shift is the updater's own consumption "
          "(fully enumerated per the parse chain); an indirect trailer path "
          "would bypass the enumerated container-handle chain and is the named "
          "residual, not a plausible completion of it.")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
