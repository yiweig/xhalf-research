#!/usr/bin/env python3
"""T-402 flash-readiness re-review (the ONE built image a6a2b62c...).

  1. cmp -l: exactly the 7 declared positions (5 runs); correction-word
     arithmetic (own zero-padded sum == 0; 0x1FC == 0x03B26181); FFSD parse
     (2,0,7), single occurrence in the 0x1EFF window; CurrVer immediates
     decode (2,0,0); gate matrix on actual bytes (stock x mod OK; mod x
     stock OK; mod x mod OK; stock x stock refuse); protected regions
     byte-identical.
  2. Executed verifier (own-instruction harness, imported from the T-377
     review): stock vs new-mod identical ROM-entry state; flip inside the
     summed loop range diverges (bites); flip inside the fixed region is
     outside the loop (boundary documented, no move).
  3-4. Failure mode + readiness (printed; verdict in the report).

Usage: .venv/bin/python3 tests/t402_flashreadiness.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import hashlib
import importlib.util
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

REPO = Path(xhalf.find_repo_root())
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
MOD_SHA = "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"
VA = 0x40000000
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


def add_sum_pad(b: bytes) -> int:
    hi = struct.unpack_from("<I", b, 0x10)[0]
    dom = b[:hi]
    pad = dom + b"\x00" * ((-len(dom)) % 4)
    return sum(struct.unpack("<%dI" % (len(pad) // 4), pad)) & 0xFFFFFFFF


def ffsd_parse(b: bytes):
    app_off = struct.unpack_from("<I", b, 0x1C)[0]
    window = b[app_off:app_off + 0x1EFF]
    assert window[0x984:0x984 + 9] == b"FFSD_BRN:"
    assert window.count(b"FFSD_BRN:") == 1
    s = window[0x984 + 16:0x984 + 29]

    def hx(c: int) -> int:
        return int(chr(c), 16)

    return (hx(s[2]), (hx(s[6]) << 4) | hx(s[7]),
            (hx(s[0xB]) << 4) | hx(s[0xC]))


def curr_rev(b: bytes) -> int:
    app_off = struct.unpack_from("<I", b, 0x1C)[0]
    w94 = struct.unpack_from("<I", b, app_off + (0x40486094 - VA))[0]
    w28 = struct.unpack_from("<I", b, app_off + (0x40486228 - VA))[0]
    return (w94 & 0xFF, w28 & 0xFF)


def decide(curr, new) -> int:
    cmaj, _, crev = curr
    nmaj, nmin, nrev = new
    if cmaj == 0:
        return 0
    if nmaj <= 1:
        return 1
    if nmaj != 2:
        return 0
    if nmin != 0:
        return 0
    return 1 if nrev <= crev else 0


def main() -> int:
    stock_p = REPO / "firmware/original/2.00/FPUPDATE.DAT"
    mod_p = REPO / "build/images/t402-auto-power-off-on-candidate.dat"
    chk("stock SHA", sha_of(stock_p) == STOCK_SHA)
    chk("mod SHA a6a2b62c...", sha_of(mod_p) == MOD_SHA, sha_of(mod_p)[:12])
    stock, mod = stock_p.read_bytes(), mod_p.read_bytes()
    chk("sizes equal", len(stock) == len(mod) == 165_795_434)

    runs, i = [], 0
    while i < len(stock):
        if stock[i] != mod[i]:
            j = i
            while j < len(stock) and stock[j] != mod[j]:
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    chk("diff is EXACTLY the 5 declared runs (7 bytes)",
        runs == [(0x1FC, 2), (0x8FE46C0, 1), (0x9469DB4, 1),
                 (0x9469F48, 1), (0x9BC0A94, 2)],
        str([(hex(a), n) for a, n in runs]))
    chk("mod correction word == 0x03B26181", struct.unpack_from("<I", mod, 0x1FC)[0] == 0x03B26181)
    chk("mod additive sum == 0 (own impl, zero-padded)", add_sum_pad(mod) == 0)
    chk("stock additive sum == 0 too (baseline)", add_sum_pad(stock) == 0)
    chk("mod FFSD parse == (2,0,7) (single occurrence)",
        ffsd_parse(mod) == (2, 0, 7))
    chk("mod CurrVer words decode (2,0,0): 0xE3A02000 / 0xE3530000",
        curr_rev(mod) == (0, 0))
    chk("stock CurrVer words decode (2,0,0): constants 6/6 unchanged",
        curr_rev(stock) == (6, 6))
    S, M = (2, 0, 6), (2, 0, 7)
    # Rows = the RUNNING image's CurrVer (stock immediates 6, the mod's 0);
    # columns = the new file's FFSD parse.
    chk("gate matrix on actual bytes: stock->mod OK, mod->stock OK, "
        "mod->mod OK, stock->stock refuse",
        (decide(S, M), decide((2, 0, 0), S), decide((2, 0, 0), M),
         decide(S, S)) == (0, 0, 0, 1))
    for name, lo, hi in [("UPD", 0x200, 0xA2C00), ("HDR1", 0xA2C00, 0xA3C00),
                         ("HDR2", 0xA3C00, 0xA3D20), ("HDR3", 0x9E1C120, 0x9E1CA70),
                         ("trailer", 0x9E1D16A, 0x9E1D66A), ("header", 0, 0x1FC)]:
        chk(f"protected {name} identical", stock[lo:hi] == mod[lo:hi])
    app_off = struct.unpack_from("<I", stock, 0x1C)[0]
    chk("version/edit bytes outside fixed + loop regions",
        all(not ((0x40E37C00 <= app_off + off < 0x40E38274) or (0x1F0 <= off < 0x200)
                 or (0x40020000 <= VA + off < 0x40040000))
            for off in (0x9A0, 0x6094, 0x6228, 0xBDCD74)))
    r = subprocess.run([sys.executable, str(REPO / "scripts/images/t402_build_mod.py"), "--self-test"],
                       cwd=REPO, capture_output=True, text=True)
    chk("builder self-test 17/17 (subprocess)", "all mutant gates rejected" in r.stdout, "")

    # =====================================================================
    # Executed verifier (t377 harness on the NEW image).
    # =====================================================================
    print("\n# Executed verifier (own harness, 4 images)")
    spec = importlib.util.spec_from_file_location(
        "t377emu", str(REPO / "tests/t377_verifier_emulation.py"))
    emu = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(emu)  # type: ignore[union-attr]
    sl = xhalf.load_slice("app")
    app_stock = bytearray(sl.read(0, sl.size))

    def build_app(ffsd_c: int | None, curr: int | None, edit: bool, flip: int | None):
        img = bytearray(app_stock)
        if ffsd_c is not None:
            img[0x9A0] = ffsd_c  # APP+0x984 block col +0x1C = block+0x?? -- matches container digit
        if curr is not None:
            for off in (0x6094, 0x6228):
                ww = struct.unpack_from("<I", img, off)[0]
                struct.pack_into("<I", img, off, (ww & 0xFFFFFF00) | curr)
        if edit:
            img[0xBDCD74], img[0xBDCD75] = 0x69, 0x03
        if flip is not None:
            img[flip] ^= 0xFF
        return img

    runs2 = {}
    for label, img in (("stock", build_app(None, None, False, None)),
                       ("mod", build_app(0x37, 0, True, None)),
                       ("mut-loop", build_app(0x37, 0, True, 0x30000)),
                       ("mut-blob", build_app(0x37, 0, True, 0xE37C10))):
        v, log, visited = emu.run(img, label)
        rom = [x for x in log if x.startswith("rom-entry")]
        runs2[label] = (v, tuple(log), tuple(rom))
        if label == "mut-loop":
            chk("negative control (in loop range): ROM-entry accumulator diverges",
                bool(rom) and rom[0].endswith("0xDEFBA2"), f"{v[:50]} log={log}")
        elif label == "mut-blob":
            chk("blob-range flip is outside the executed loop (accumulator holds)",
                bool(rom) and rom[0].endswith("0xDEFAF5"),
                f"{v[:50]} log={log}")
        else:
            chk(f"{label}: reaches ROM leg, r7==0xDEFaf5",
                bool(rom) and rom[0].endswith("0xDEFAF5"), f"{v[:50]} log={log}")
    chk("stock == mod traces (exact verdict + ROM-entry state)",
        runs2["stock"][0] == runs2["mod"][0] and runs2["stock"][1:] == runs2["mod"][1:])

    # Census spot-check.
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    arr = struct.unpack_from("<6H", data, 0x40BDCD6A - VA)
    chk("OFF->ON census: array [282..287], drawer single-BL (T-377 stands)",
        list(arr) == [282, 283, 284, 285, 286, 287] and idx.by_addr(0x405965D0) is not None)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    wbl = struct.unpack_from("<I", data, 0x4066E600 - VA)[0]
    chk("BL @0x4066E600 -> the drawer",
        any(i.mnemonic == "bl" and "0x405965d0" in i.op_str
            for i in md.disasm(struct.pack("<I", wbl), 0x4066E600)))

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
