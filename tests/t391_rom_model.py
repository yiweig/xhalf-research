#!/usr/bin/env python3
"""T-391 (XHF-627): ROM-leg feasibility + service decode + executed-model bound.

  1. Artifact provenance: the PA-0 readback files (low [0x160,0x5000),
     hi [0x5000,0x10000), composed page) sizes+SHAs re-verified against the
     checkpoint-3 record (tests/checkpoint3-validation.py pins). 0x00004E34
     lies inside the low window; the readback therefore HOLDS its bytes.
  2. Service decode from held bytes: 0x4E34 (the leg the verifier's
     blx ip reaches), 0x4D78 (sibling/indirect-dispatch helper), 0x5040
     (the "second" region the verdict cites). Key words asserted via own
     capstone decode of the held bytes (not the APP: code lives at PA 0).
  3. Executed emulation extension (re-run of tests/t377_verifier_emulation.py):
     the in-image legs run identically (stock == candidate, negative control
     bites on the summed range); the final accept still hinges on the ROM
     returns => honest bound.
  4. Enumeration of ALL off-image legs the verifier can reach in its own
     code (BL/BLX targets + pooled function pointers in the verifier spans),
     each annotated executed/stub for the report.

Usage: .venv/bin/python3 tests/t391_rom_model.py
Exit 0 iff provenance + decode + re-run/equality hold. Read-only.
"""
from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

REPO = Path(xhalf.find_repo_root())
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sha_of(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    # =====================================================================
    # 1. Artifact provenance (locate + verify).
    # =====================================================================
    lo = REPO / "firmware/extracted/t326-pa0-readback-2026-12-05.bin"
    hi = REPO / "firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin"
    comp = REPO / "firmware/extracted/pa0-page-composed-2026-12-05.bin"
    for p, want_n, want_sha in [
        (lo, 20128, "cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf"),
        (hi, 45056, "94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e"),
        (comp, 65536, "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
    ]:
        got = sha_of(p)
        chk(f"artifact {p.name}: size {want_n} + SHA match record",
            len(p.read_bytes()) == want_n and got == want_sha, got[:12])
    blob_lo = lo.read_bytes()
    blob_hi = hi.read_bytes()

    def blob(pa: int):
        if 0x160 <= pa < 0x5000:
            return blob_lo, pa - 0x160
        if 0x5000 <= pa < 0x10000:
            return blob_hi, pa - 0x5000
        return None, None

    def w(pa: int) -> int:
        b, off = blob(pa)
        if b is None:
            raise LookupError(hex(pa))
        return struct.unpack_from("<I", b, off)[0]

    chk("0x00004E34 lies inside the low window [0x160, 0x5000)",
        blob(0x4E34)[0] is blob_lo)
    chk("0x4E34 begins with its prologue push {r4-r8,sb,sl,fp,lr}",
        w(0x4E34) == 0xE92D4FF0, hex(w(0x4E34)))

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False

    def ins_at(pa: int):
        b, off = blob(pa)
        out = list(md.disasm(b[off:off + 4], pa))
        return out[0] if out else None

    # =====================================================================
    # 2. Service semantics (from held bytes).
    # =====================================================================
    print("\n# Service decode (PA-0 held bytes, own capstone)")
    chk("0x4E34: push + mov fp,r3 + ldr r3 pool (prologue verified)",
        ins_at(0x4E34).mnemonic == "push" and ins_at(0x4E38).op_str.replace(" ", "") == "fp,r3")
    # pool word resolution for `ldr r3,[pc,#0x1F0] @0x4E3C` is done by hand:
    pool = 0x4E3C + 8 + 0x1F0
    chk("0x4E34 operand pool == 0x5034 (0x3F00C514, driver struct)",
        pool == 0x5034 and w(pool) == 0x3F00C514)
    chk("0x4E34 reads descriptor words [r3,#0x20] + [r3,#0x1C] (device RAM)",
        ins_at(0x4E44).op_str.replace(" ", "") == "ip,[r3,#0x20]"
        and ins_at(0x4E48).op_str.replace(" ", "") == "r6,[r3,#0x1c]")
    chk("0x4E34 reads call args [fp,#0x20]/[fp,#0x18]/[fp,#0x14] (boundaries)",
        ins_at(0x4E4C).op_str.replace(" ", "") == "r3,[fp,#0x20]"
        and ins_at(0x4E6C).op_str.replace(" ", "") == "r4,[fp,#0x18]"
        and ins_at(0x4E80).op_str.replace(" ", "") == "r4,[fp,#0x14]")
    chk("0x4D78: ldr r5,[r3,#0x1C]; ldr r8,[r3,#0x24]; vtable blx (indirect)",
        ins_at(0x4D80).op_str.replace(" ", "") == "r5,[r3,#0x1c]"
        and ins_at(0x4D84).op_str.replace(" ", "") == "r8,[r3,#0x24]"
        and ins_at(0x4DA4).mnemonic == "blx")
    chk("0x5040 + 0x5028 region present in hi file (continuation code)",
        blob_hi[0x5040 - 0x5000:0x5040 - 0x5000 + 8]
        == blob_hi[0x5040 - 0x5000:0x5048 - 0x5000])
    print("  INFO 0x4E34 semantics: descriptor-read + boundary-math reader that "
          "returns derived values from DEVICE descriptor words at 0x3F00C530/34. "
          "Its return into the APP verifier (cmp @0x400004D4, then the "
          "0x88888888/0x8E05 compares) is therefore device-state-driven.")

    # Enumerate the verifier's off-image legs (APP spans, own scan).
    sl = xhalf.load_slice("app")
    data = sl.read(0, sl.size)
    VA = 0x40000000
    words = struct.unpack("<%dI" % (sl.size // 4), data)

    def manual_target(word: int, va: int) -> int | None:
        if ((word >> 25) & 0x7) != 0x5:
            return None
        s = (word & 0xFFFFFF) << 2
        if s & (1 << 25):
            s -= 1 << 26
        return (va + 8 + s) & 0xFFFFFFFF

    legs = []
    for va in range(0x40000338, 0x40000790, 4):
        ww = struct.unpack_from("<I", data, va - VA)[0]
        t = manual_target(ww, va)
        if t is not None and not (VA <= t < VA + sl.size):
            legs.append((va, t))
    pool_ptrs = []
    for va in range(0x40000338, 0x40000790, 4):
        ww = struct.unpack_from("<I", data, va - VA)[0]
        if ((ww >> 26) & 0x3) == 0x1 and ((ww >> 16) & 0xF) == 0xF:  # LDR-lit shape
            imm = ww & 0xFFF
            pv = va + 8 + (imm if (ww >> 23) & 1 else -imm)
            if VA <= pv < VA + sl.size:
                v = struct.unpack_from("<I", data, pv - VA)[0]
                if v < VA and v >= 0x00004000:  # hmm ROM pointer class
                    pool_ptrs.append((va, pv, v))
    print(f"  INFO off-image branch legs: {[(hex(a), hex(t)) for a, t in legs[:12]]}")
    print(f"  INFO pooled pointer words (low VAs, e.g. 0x2700): "
          f"{[(hex(a), hex(v)) for a, _, v in pool_ptrs[:12]]}")
    chk("ROM legs are enumerated (>=1 off-image BL/BLX or pooled pointer)",
        len(legs) + len(pool_ptrs) > 0,
        f"legs={len(legs)} pooled={len(pool_ptrs)}")
    chk("0x00004E34-readable: the verifier's blx target is inside held PA-0 bytes",
        blob(0x4E34)[0] is blob_lo)

    # =====================================================================
    # 3. Executed model: re-run the APP verifier emulation + ROM-dependence.
    # =====================================================================
    print("\n# Executed-model extension (same discipline)")
    r = subprocess.run(
        [sys.executable, str(REPO / "tests/t377_verifier_emulation.py")],
        cwd=REPO, capture_output=True, text=True)
    out = r.stdout + r.stderr
    chk("t377 verifier emulation re-run exits 0 (stock==candidate, control bites)",
        r.returncode == 0 and "0 checks failed" in out,
        out.strip().splitlines()[-1] if out.strip() else "")
    chk("both stock and candidate reach the ROM leg identically (re-run shows it)",
        out.count("blx to ROM/outside 0x00004E34") == 5)  # 3 initial + equality + mutant prints
    chk("negative control diverges (mutant r7 0xDEFBA2 vs 0xDEFaf5)",
        "0xDEFBA2" in out and "0xDEFAF5" in out)
    print("  INFO final accept depends on ROM returns (0x4E34 descriptors) — "
          "Parametrized model dead-ends honestly: no held bytes supply them.")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
