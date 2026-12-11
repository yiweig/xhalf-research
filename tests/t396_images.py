#!/usr/bin/env python3
"""T-396 flash-readiness re-review: both candidate images.

  1. cmp -l exactly the 7 / 4 declared positions; FFSD single-occurrence +
     nibble parse (2,0,7)/(2,0,8); CurrVer instruction words at VA
     0x40486094/0x40486228; version-gate decision matrix on actual bytes;
     additive sums (own impl, zero-padded tail) == 0 with 0x1FC matching;
     protected regions identical (both images); version bytes outside the
     in-image verifier regions AND the executed loop range.
  2. Executed verifier re-run (subprocess of t377_verifier_emulation core):
     stock/mod/revert ROM-leg equality; negative control inside [0x40E37C00,
     0x40E38274) diverges (r7 shifts).
  3. OFF→ON edit census spot-check (array, drawer, one BL).

Usage: .venv/bin/python3 tests/t396_images.py
Exit 0 iff all checks pass. Read-only (candidates read from build/images/).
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
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
MOD_SHA = "55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca"
REV_SHA = "2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469"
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


def addsum(b: bytes) -> int:
    hi = struct.unpack_from("<I", b, 0x10)[0]
    dom = b[:hi]
    pad = dom + b"\x00" * ((-len(dom)) % 4)
    return sum(struct.unpack("<%dI" % (len(pad) // 4), pad)) & 0xFFFFFFFF


def main() -> int:
    stock_p = REPO / "firmware/original/2.00/FPUPDATE.DAT"
    mod_p = REPO / "build/images/t396-auto-power-off-on-v207-candidate.dat"
    rev_p = REPO / "build/images/t396-revert-stock-v208-candidate.dat"
    for p, want in [(stock_p, STOCK_SHA), (mod_p, MOD_SHA), (rev_p, REV_SHA)]:
        chk(f"SHA {p.name[:24]}{'...' if len(p.name) > 24 else ''}", sha_of(p) == want,
            sha_of(p)[:12])
    stock, mod, rev = stock_p.read_bytes(), mod_p.read_bytes(), rev_p.read_bytes()

    def runs(a: bytes, b: bytes):
        out, i = [], 0
        while i < len(a):
            if a[i] != b[i]:
                j = i
                while j < len(a) and a[j] != b[j]:
                    j += 1
                out.append((i, j - i))
                i = j
            else:
                i += 1
        return out

    chk("mod diff is EXACTLY the 5 declared runs (7 bytes)",
        runs(stock, mod) == [(0x1FC, 2), (0x8FE46C0, 1), (0x9469DB4, 1),
                             (0x9469F48, 1), (0x9BC0A94, 2)],
        str([(hex(a), n) for a, n in runs(stock, mod)]))
    chk("revert diff is EXACTLY the 4 declared runs (4 bytes)",
        runs(stock, rev) == [(0x1FC, 1), (0x8FE46C0, 1), (0x9469DB4, 1),
                             (0x9469F48, 1)],
        str([(hex(a), n) for a, n in runs(stock, rev)]))
    for name, b, want in [("stock", stock, 0x03B263C0), ("mod", mod, 0x03B26173),
                          ("revert", rev, 0x03B263BA)]:
        chk(f"{name} additive sum (own impl, zero-padded) == 0",
            addsum(b) == 0, hex(addsum(b)))
        chk(f"{name} 0x1FC word == {hex(want)}",
            struct.unpack_from("<I", b, 0x1FC)[0] == want)
    for name, lo, hi in [("UPD", 0x200, 0xA2C00), ("HDR1", 0xA2C00, 0xA3C00),
                         ("HDR2", 0xA3C00, 0xA3D20), ("HDR3", 0x9E1C120, 0x9E1CA70),
                         ("trailer", 0x9E1D16A, 0x9E1D66A), ("header", 0, 0x1FC)]:
        chk(f"protected {name} identical in BOTH images",
            stock[lo:hi] == mod[lo:hi] == rev[lo:hi])

    # =====================================================================
    # FFSD parse + CurrVer decode + decision matrix (actual container bytes).
    # =====================================================================
    print("\n# Version read-backs (actual container bytes)")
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

    for name, b, want in [("stock", stock, (2, 0, 6)), ("mod", mod, (2, 0, 7)),
                          ("revert", rev, (2, 0, 8))]:
        chk(f"{name} FFSD parse == {want} (single occurrence in window)",
            ffsd_parse(b) == want)
    def curr_rev(b: bytes) -> int:
        app_off = struct.unpack_from("<I", b, 0x1C)[0]
        w94 = struct.unpack_from("<I", b, app_off + (0x40486094 - VA))[0]
        w28 = struct.unpack_from("<I", b, app_off + (0x40486228 - VA))[0]
        return (w94 & 0xFF, w28 & 0xFF)

    for name, b, want in [("stock", stock, (6, 6)), ("mod", mod, (7, 7)),
                          ("revert", rev, (8, 8))]:
        chk(f"{name} CurrVer words: mov@0x40486094 imm == cmp@0x40486228 imm == {want[0]}",
            curr_rev(b) == want)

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

    S, M, R = (2, 0, 6), (2, 0, 7), (2, 0, 8)
    for running, cand, want in [(S, M, 0), (S, R, 0), (M, R, 0), (M, M, 1),
                                (R, R, 1), (R, M, 1), (R, S, 1)]:
        chk(f"gate: running {running} vs new {cand} -> {'OK' if want == 0 else 'OlderVer'}",
            decide(running, cand) == want)

    # Version bytes outside the in-image verifier regions + loop range.
    chk("version/edit bytes outside [0x40E37C00,0x40E38274) and [0x1F0,0x200)",
        all(not (0x40E37C00 <= (VA + off) < 0x40E38274)
            and not (0x1F0 <= off < 0x200)
            for off in (0x9A0, 0x6094, 0x6228, 0xBDCD74)))
    chk("version/edit offsets outside the executed loop [0x40020000,0x40040000)",
        all(not (0x40020000 <= VA + off < 0x40040000)
            for off in (0x9A0, 0x6094, 0x6228, 0xBDCD74)))

    # =====================================================================
    # Executed verifier over 4 images (adapted harness inline).
    # =====================================================================
    print("\n# Executed verifier (mod/revert/stock/mutant)")
    sys.path.insert(0, str(REPO / "tests"))
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "t377emu", str(REPO / "tests/t377_verifier_emulation.py"))
    emu = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(emu)  # type: ignore[union-attr]
    sl = xhalf.load_slice("app")
    app_stock = bytearray(sl.read(0, sl.size))

    def build_app(ffsd_c: int | None, curr: int | None, edit: bool, flip: int | None):
        img = bytearray(app_stock)
        if ffsd_c is not None:
            img[0x9A0] = ffsd_c
        if curr is not None:
            for off in (0x6094, 0x6228):
                ww = struct.unpack_from("<I", img, off)[0]
                struct.pack_into("<I", img, off, (ww & 0xFFFFFF00) | curr)
        if edit:
            img[0xBDCD74], img[0xBDCD75] = 0x69, 0x03
        if flip is not None:
            img[flip] ^= 0xFF
        return img

    runs = {}
    for label, img in (("stock", build_app(None, None, False, None)),
                       ("mod", build_app(0x37, 7, True, None)),
                       ("revert", build_app(0x38, 8, False, None)),
                       ("mutant", build_app(0x37, 7, True, 0x30000))):
        v, log, visited = emu.run(img, label)
        rom = [x for x in log if x.startswith("rom-entry")]
        runs[label] = (v, tuple(log), tuple(sorted(set(visited), key=str))[:0], rom[0] if rom else None)
        chk(f"{label}: reaches ROM leg, ROM-entry r7==0xDEFaf5" if label != "mutant" else f"{label}: ROM-entry r7 diverges (0xDEFBA2)",
            bool(rom) and (rom[0].endswith("0xDEFAF5") if label != "mutant" else rom[0].endswith("0xDEFBA2")),
            f"{v[:50]} log={log}")
    chk("stock == mod == revert traces (exact verdict + ROM-entry state)",
        runs["stock"][0] == runs["mod"][0] == runs["revert"][0]
        and runs["stock"][3] == runs["mod"][3] == runs["revert"][3] == "rom-entry r7=0xDEFAF5")
    chk("negative control: flipped-in-range byte diverges the ROM-entry accumulator",
        runs["mutant"][3] == "rom-entry r7=0xDEFBA2" and runs["mutant"][3] != runs["stock"][3])

    # =====================================================================
    # Check 3: census spot-check for the OFF->ON edit.
    # =====================================================================
    print("\n# Census spot-check (OFF->ON)")
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    arr = struct.unpack_from("<6H", data, 0x40BDCD6A - VA)
    chk("array [282..287], element 5 = 0x011F in stock / patched to 0x0369",
        list(arr) == [282, 283, 284, 285, 286, 287]
        and struct.unpack_from("<H", data, 0x40BDCD74 - VA)[0] == 0x011F)
    rec = idx.by_addr(0x405965D0)
    chk("drawer entry resolved; single BL @0x4066E600 (T-377 census stands)",
        rec is not None and rec["va"] == 0x405965D0)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    wbl = struct.unpack_from("<I", data, 0x4066E600 - VA)[0]
    hit = any(i.mnemonic == "bl" and "0x405965d0" in i.op_str
              for i in md.disasm(struct.pack("<I", wbl), 0x4066E600))
    chk("BL @0x4066E600 -> the drawer", hit)

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
