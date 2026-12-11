#!/usr/bin/env python3
"""T-389 Checks 1+2+4 — input gates, coverage arithmetic, persist guard.

Check 1: container size+SHA re-verified; P6 range + SHA; SquashFS superblock
  values + bytes_used arithmetic; zImage stream end + Image SHA re-verified.
Check 2: coverage re-derivation — SquashFS data-region [0x60,0x909CD0) =
  9,477,232; 10 metadata blocks; 164 data spans (unique by (pos,csize)); 28
  fragments; walk counts 72/594/192 = 858; zImage +0x3193, 3,486,368-byte
  Image + SHA. Re-run = the committed script (streamed, in-memory only).
Check 4: persist guard audit (write refusal classes + reads=={container} +
  no tempfile); originals re-hashed after the run.

Usage: .venv/bin/python3 tests/t389_coverage.py
Exit 0 iff all checks pass. Re-runs the committed --check (decompression
in-memory only; nothing persisted beyond this runner's own print).
"""
from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

REPO = Path(xhalf.find_repo_root())
CONTAINER_REL = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
P6_START, P6_END = 0x082A3D20, 0x08FE3D20
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main() -> int:
    cpath = REPO / CONTAINER_REL
    h = hashlib.sha256()
    with open(cpath, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    chk("container SHA verified (pre-run)", h.hexdigest() == CONTAINER_SHA, h.hexdigest()[:12])
    blob = cpath.read_bytes()
    chk("container size 165,795,434", len(blob) == 165_795_434)
    p6 = blob[P6_START:P6_END]
    chk("P6 range size 13,893,632 + SHA",
        len(p6) == 13_893_632
        and hashlib.sha256(p6).hexdigest() == "9207675155ecad52f9167105bdb2cdd9f630e37edee4afdf1a85a34d456f4783")
    sq = blob[0x086C3D20:0x08FD2820]
    chk("SquashFS slice [0x086C3D20,0x08FD2820) slice SHA",
        hashlib.sha256(sq).hexdigest() == "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113")
    (ic, _mt, bs, fc, comp, blog, _fl, _idc,
     _vmaj, _vmin) = struct.unpack_from("<IIIIHHHHHH", sq, 4)
    chk("SquashFS superblock: hsqs, comp 1, block 131072, 858 inodes, 28 fragments",
        sq[:4] == b"hsqs" and comp == 1 and bs == 131072 and ic == 858 and fc == 28)
    (_r, bu, _it, _xt, _idt, _ddt, _ft, _lt) = struct.unpack_from("<QQQQQQQQ", sq, 0x20)
    chk("bytes_used 0x90EB00 == slice length (u64 @+0x28)", bu == 0x90EB00 == len(sq))

    # Re-run the committed scan (the only decompression; in-memory).
    r = subprocess.run(
        [sys.executable, str(REPO / "scripts/disassembly/t387_p6_decompression_scan.py"), "--check"],
        cwd=REPO, capture_output=True, text=True)
    out = r.stdout + r.stderr
    chk("committed script --check exits 0 (10/10)",
        r.returncode == 0 and "CHECK: PASS" in out and out.count("PASS ") >= 10,
        out.strip().splitlines()[-1] if out.strip() else "")
    chk("walk 72/594/192 = 858 inodes (printed)",
        "dirs=72 files=594 symlinks=192" in out and "(inodes=858)" in out)
    chk("data region covered 9477232 of 9477232, gaps=[] (printed)",
        "covered=9477232 of 9477232; gaps=[]" in out)
    chk("region arithmetic: 0x909CD0-0x60 == 9,477,232",
        0x909CD0 - 0x60 == 9_477_232)
    chk("metadata 10 blocks / data 164 / fragments 28 (printed)",
        "blocks=10" in out and "blocks=164" in out and "fragments=28" in out)
    chk("Image 3,486,368 B + SHA d3e1cfb1 (printed)",
        "Image=3486368" in out and "d3e1cfb1" in out)
    chk("metadata 19,992 -> 53,446; data out 19,115,993; frag out 2,949,478",
        "in=19992 out=53446" in out and "out=19115993" in out and "frag_out=2949478" in out)
    chk("hits 30 (aligned 4), BE coincidences 1 (printed)",
        "LE hits=30 (4-byte aligned=4) BE-coincidences=1" in out)
    chk("unique bytes 39,498,941 (printed arithmetic checks out)",
        13_893_632 + 53_446 + 24 + 19_115_993 + 2_949_478 + 3_486_368 == 39_498_941)

    # Persist guard (source audit; execution is the committed run above).
    src = (REPO / "scripts/disassembly/t387_p6_decompression_scan.py").read_text()
    chk("persist guard: write-mode open + os.open write flags refused",
        'any(c in mode for c in "wax+")' in src and "os.O_WRONLY" in src)
    chk("persist guard: mutating os.* calls refused (remove/mkdir/...)",
        all(f'"{n}"' in src for n in ("remove", "mkdir", "truncate", "symlink")))
    chk("persist guard self-test is asserted (blocked==1)",
        'guard.blocked != 1' in src or "blocked != 1" in src)
    chk("post-run: the only read path is the container (asserted in-script)",
        "only opened path is the container" in src)
    chk("tempfile never imported", "import tempfile" not in src)
    chk("no decompressed-byte file writes (no wb/w/a modes outside the guard "
        "itself; search loop only prints offsets)",
        src.count('"wb"') == 1 and '"wa"' not in src and "os.write" not in src)
    h2 = hashlib.sha256()
    with open(cpath, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h2.update(chunk)
    chk("originals byte-identical post-run (second hash, in-validator)", h2.hexdigest() == CONTAINER_SHA)

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
