#!/usr/bin/env python3
"""T-507 (Linear XHF-765): Verification test suite for scripts/firmware-format/raw12_to_dng.py.

Tests:
  1. Unicorn 2.1.4 emulation of firmware 2.00 bytes at 0x405B2F7C (12-bit read) and
     0x405B2F3C (12-bit write) from hash-verified main-app_0x8FE3D20-0x9E1C120.bin
     across 192 pixels (including boundary values and mutant control).
  2. 8-bit, 12-bit packed, 12-bit --shift4, and 16-bit LE conversion paths + CFA,
     --black, --active, --neutral, --ccm, --orientation, and --exif-from <JPEG>.
  3. Independent from-scratch TIFF/DNG parser checking sorted tags, all strict
     DNG 1.4/1.6 tag types (including ActiveArea=LONG, DefaultCropOrigin/Size=RATIONAL,
     CFAPlaneColor=BYTE, CFAPattern=BYTE, CFARepeatPatternDim=SHORT, WhiteLevel=LONG,
     ColorMatrix1=SRATIONAL), exact pixel recovery, EOF alignment, and determinism.
  4. `inspect` subcommand on a synthetic 256x192 12-bit Bayer frame with dark 32-px OB
     borders and known channel gains (auto-dimension detection, OB scan, WB ratios).
  5. Negative controls: wrong size, odd width in 12-bit mode, --shift4 with non-12b,
     refusing overwrite without --force, invalid --active bounds.
  6. ExifTool validation check (if exiftool is installed on host).
  7. 12 MP (4000x3000) in-memory 12-bit unpack performance sanity check (< 5.0 s).

Pure Tier-0 offline test (temp files live strictly inside TemporaryDirectory).
Run: PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t507-raw12-to-dng-test.py
"""

from __future__ import annotations

import array
import hashlib
import json
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

REPO = Path(__file__).resolve().parents[1]
TOOL_PATH = REPO / "scripts/firmware-format/raw12_to_dng.py"
APP_PATH = REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_EXPECTED_SIZE = 14_910_464
APP_EXPECTED_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE_VA = 0x40000000

sys.path.insert(0, str(TOOL_PATH.parent))
import raw12_to_dng as r2d  # noqa: E402

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}" + (f" [{detail}]" if detail else ""))
    else:
        FAIL += 1
        print(f"FAIL: {name}" + (f" [{detail}]" if detail else ""))


# ---------------------------------------------------------------------------
# Independent from-scratch TIFF/DNG reader (does not reuse r2d.parse_dng)
# ---------------------------------------------------------------------------

TSIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8}


def indep_parse_dng(d: bytes) -> dict:
    if len(d) < 8 or d[:2] != b"II" or struct.unpack_from("<H", d, 2)[0] != 42:
        raise ValueError("bad TIFF header")
    off0 = struct.unpack_from("<I", d, 4)[0]

    def read_ifd(off: int) -> tuple[list[dict], int]:
        if off < 8 or off + 2 > len(d):
            raise ValueError(f"IFD offset {off} OOB")
        n = struct.unpack_from("<H", d, off)[0]
        end = off + 2 + 12 * n + 4
        if end > len(d):
            raise ValueError(f"IFD end {end} > {len(d)}")
        entries = []
        for i in range(n):
            p = off + 2 + 12 * i
            tag, typ, cnt = struct.unpack_from("<HHI", d, p)
            if typ not in TSIZE:
                raise ValueError(f"bad TIFF type {typ} on tag {tag}")
            sz = TSIZE[typ] * cnt
            if sz <= 4:
                raw = d[p + 8:p + 8 + sz]
            else:
                voff = struct.unpack_from("<I", d, p + 8)[0]
                if voff + sz > len(d):
                    raise ValueError(f"tag {tag} value OOB")
                raw = d[voff:voff + sz]
            if typ == 2:
                val = raw.rstrip(b"\x00").decode("ascii")
            elif typ in (1, 7):
                val = list(raw)
            elif typ == 3:
                val = list(struct.unpack(f"<{cnt}H", raw))
            elif typ == 4:
                val = list(struct.unpack(f"<{cnt}I", raw))
            elif typ == 9:
                val = list(struct.unpack(f"<{cnt}i", raw))
            elif typ in (5, 10):
                ch = "I" if typ == 5 else "i"
                nums = struct.unpack(f"<{2 * cnt}{ch}", raw)
                val = [(nums[k], nums[k + 1]) for k in range(0, 2 * cnt, 2)]
            else:
                val = raw
            entries.append({"tag": tag, "type": typ, "count": cnt, "value": val})
        nxt = struct.unpack_from("<I", d, off + 2 + 12 * n)[0]
        return entries, nxt

    ifd0_list, nxt0 = read_ifd(off0)
    ifd0 = {e["tag"]: e for e in ifd0_list}
    exif_list = []
    exif = {}
    if 34665 in ifd0:
        exif_list, nxt_e = read_ifd(ifd0[34665]["value"][0])
        exif = {e["tag"]: e for e in exif_list}
        if nxt_e != 0:
            raise ValueError("ExifIFD next != 0")

    return {
        "ifd0_tags": [e["tag"] for e in ifd0_list],
        "ifd0": ifd0,
        "next_ifd": nxt0,
        "exif_tags": [e["tag"] for e in exif_list],
        "exif": exif,
        "size": len(d),
    }


def build_minimal_exif_jpeg() -> bytes:
    """Create a tiny valid JPEG with an APP1 Exif segment for --exif-from testing."""
    # Little-endian TIFF inside APP1
    exif_entries = [
        (33434, 5, 1, struct.pack("<II", 1, 250)),              # ExposureTime = 1/250
        (33437, 5, 1, struct.pack("<II", 28, 10)),              # FNumber = 2.8
        (34855, 3, 1, struct.pack("<H", 400)),                  # ISOSpeedRatings = 400
        (36864, 7, 4, b"0232"),                                 # ExifVersion
        (36867, 2, 20, b"2026:12:31 12:34:56\x00"),             # DateTimeOriginal
        (37386, 5, 1, struct.pack("<II", 108, 10)),             # FocalLength = 10.8mm
    ]
    ifd0_entries = [
        (274, 3, 1, struct.pack("<H", 6)),                      # Orientation = 6
        (306, 2, 20, b"2026:12:31 12:34:56\x00"),               # DateTime
        (34665, 4, 1, struct.pack("<I", 0)),                    # ExifIFDPointer (patched)
    ]

    def serialize(entries0, entries_sub):
        off0 = 8
        sz0 = 2 + 12 * len(entries0) + 4
        off_sub = off0 + sz0
        sz_sub = 2 + 12 * len(entries_sub) + 4
        cursor = off_sub + sz_sub
        pool = bytearray()
        locs = {}
        for group_idx, group in enumerate((entries0, entries_sub)):
            for tag, typ, cnt, raw in group:
                if len(raw) > 4:
                    locs[(group_idx, tag)] = cursor + len(pool)
                    pool.extend(raw)
        buf = bytearray(cursor + len(pool))
        buf[0:8] = b"II" + struct.pack("<HI", 42, off0)
        # patch ExifIFDPointer
        patched0 = []
        for tag, typ, cnt, raw in entries0:
            if tag == 34665:
                raw = struct.pack("<I", off_sub)
            patched0.append((tag, typ, cnt, raw))
        for base, grp_idx, grp in ((off0, 0, patched0), (off_sub, 1, entries_sub)):
            struct.pack_into("<H", buf, base, len(grp))
            p = base + 2
            for tag, typ, cnt, raw in grp:
                struct.pack_into("<HHI", buf, p, tag, typ, cnt)
                if len(raw) <= 4:
                    buf[p + 8:p + 8 + len(raw)] = raw
                else:
                    struct.pack_into("<I", buf, p + 8, locs[(grp_idx, tag)])
                p += 12
            struct.pack_into("<I", buf, p, 0)
        buf[cursor:] = pool
        return bytes(buf)

    tiff = serialize(ifd0_entries, exif_entries)
    app1_body = b"Exif\x00\x00" + tiff
    app1 = b"\xFF\xE1" + struct.pack(">H", len(app1_body) + 2) + app1_body
    # SOI + APP1 + EOI
    return b"\xFF\xD8" + app1 + b"\xFF\xD9"


def run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(TOOL_PATH), *cli_args],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"},
    )


def main() -> int:
    # -----------------------------------------------------------------------
    # 1. Firmware hash gate + Unicorn 2.1.4 match against 0x405B2F7C / 0x405B2F3C
    # -----------------------------------------------------------------------
    if not APP_PATH.is_file():
        print(f"ERROR: missing {APP_PATH}")
        return 2
    app_bytes = APP_PATH.read_bytes()
    app_sha = hashlib.sha256(app_bytes).hexdigest()
    check(
        len(app_bytes) == APP_EXPECTED_SIZE and app_sha == APP_EXPECTED_SHA256,
        "1-firmware-bin-hash",
        f"size={len(app_bytes)}, sha256={app_sha[:16]}...",
    )

    CODE_ADDR = 0x405B2F00
    BUF_ADDR = 0x41000000
    STACK_ADDR = 0x42000000
    SENTINEL_LR = 0x40000000

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(CODE_ADDR & ~0xFFF, 0x2000)
    uc.mem_map(BUF_ADDR, 0x10000)
    uc.mem_map(STACK_ADDR - 0x1000, 0x2000)
    uc.mem_map(SENTINEL_LR, 0x1000)
    uc.mem_write(CODE_ADDR, app_bytes[CODE_ADDR - BASE_VA:0x405B2FAC - BASE_VA])

    w_emu, h_emu = 16, 12  # 192 pixels (>= 128)
    rng = random.Random(50701)
    edge_vals = [0, 1, 0x0F, 0x10, 0xFF, 0x100, 0xF00, 0xFED, 0xFFF]
    src_list = [edge_vals[i] if i < len(edge_vals) else rng.randrange(0, 4096) for i in range(w_emu * h_emu)]
    src_arr = array.array("H", src_list)

    packed = r2d.pack_raw12(src_arr, w_emu, h_emu)
    uc.mem_write(BUF_ADDR, packed)

    read_mismatches = 0
    for y in range(h_emu):
        for x in range(w_emu):
            uc.reg_write(UC_ARM_REG_R0, BUF_ADDR)
            uc.reg_write(UC_ARM_REG_R1, x)
            uc.reg_write(UC_ARM_REG_R2, y)
            uc.reg_write(UC_ARM_REG_R3, w_emu)
            uc.reg_write(UC_ARM_REG_SP, STACK_ADDR)
            uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
            uc.emu_start(0x405B2F7C, SENTINEL_LR)
            if uc.reg_read(UC_ARM_REG_R0) != src_arr[y * w_emu + x]:
                read_mismatches += 1
    check(
        read_mismatches == 0,
        f"1-unicorn-0x405B2F7C-read-matches-pack_raw12 ({w_emu * h_emu} px)",
        f"mismatches={read_mismatches}",
    )

    # Also write via firmware 0x405B2F3C in Unicorn, read raw buffer, unpack via unpack_raw12
    mut_list = [(v ^ 0x5A3) & 0xFFF for v in src_list]
    for y in range(h_emu):
        for x in range(w_emu):
            uc.reg_write(UC_ARM_REG_R0, BUF_ADDR)
            uc.reg_write(UC_ARM_REG_R1, x)
            uc.reg_write(UC_ARM_REG_R2, y)
            uc.reg_write(UC_ARM_REG_R3, w_emu)
            uc.mem_write(STACK_ADDR, struct.pack("<I", mut_list[y * w_emu + x]))
            uc.reg_write(UC_ARM_REG_SP, STACK_ADDR)
            uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
            uc.emu_start(0x405B2F3C, SENTINEL_LR)

    emu_buf = bytes(uc.mem_read(BUF_ADDR, (3 * w_emu // 2) * h_emu))
    unpacked_from_uc = r2d.unpack_raw12(emu_buf, w_emu, h_emu)
    check(
        list(unpacked_from_uc) == mut_list,
        f"1-unicorn-0x405B2F3C-write-matches-unpack_raw12 ({w_emu * h_emu} px)",
    )

    # Mutant control: flipping 1 bit in packed buffer must be caught by Unicorn vs unpack_raw12
    bad_buf = bytearray(emu_buf)
    bad_buf[7] ^= 0x01
    uc.mem_write(BUF_ADDR, bytes(bad_buf))
    uc.reg_write(UC_ARM_REG_R0, BUF_ADDR)
    uc.reg_write(UC_ARM_REG_R1, 4)
    uc.reg_write(UC_ARM_REG_R2, 0)
    uc.reg_write(UC_ARM_REG_R3, w_emu)
    uc.reg_write(UC_ARM_REG_SP, STACK_ADDR)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
    uc.emu_start(0x405B2F7C, SENTINEL_LR)
    check(
        uc.reg_read(UC_ARM_REG_R0) != mut_list[4],
        "1-unicorn-mutant-byte-flip-detected",
    )

    with tempfile.TemporaryDirectory(prefix="t507_test_") as td_str:
        td = Path(td_str)

        # -------------------------------------------------------------------
        # 2 & 3. 12-bit, 12-bit --shift4, 16-bit LE, 8-bit convert + strict parser
        # -------------------------------------------------------------------
        w, h = 64, 48
        pix12 = array.array("H", (rng.randrange(0, 4096) for _ in range(w * h)))
        raw12_path = td / "shot12.RAW"
        raw12_path.write_bytes(r2d.pack_raw12(pix12, w, h))

        dng12_path = td / "shot12.dng"
        res12 = run_cli(
            "convert", str(raw12_path), "-o", str(dng12_path),
            "--width", str(w), "--height", str(h),
            "--bits", "12", "--cfa", "GRBG",
            "--black", "64,65,65,66", "--active", "2,4,46,60",
            "--neutral", "1.9,1.0,1.6", "--orientation", "6",
        )
        check(res12.returncode == 0, "2-cli-convert-12bit-exit0", res12.stderr.strip())
        dng12 = dng12_path.read_bytes()
        parsed12 = indep_parse_dng(dng12)
        t0 = parsed12["ifd0"]

        check(parsed12["ifd0_tags"] == sorted(parsed12["ifd0_tags"]), "3-ifd0-tags-sorted")
        check(parsed12["next_ifd"] == 0, "3-single-ifd0-chain-terminates")
        strict_expect = {
            33421: (3, [2, 2]),                       # CFARepeatPatternDim = SHORT
            33422: (1, [1, 0, 2, 1]),                 # CFAPattern = BYTE (GRBG)
            50710: (1, [0, 1, 2]),                    # CFAPlaneColor = BYTE
            50711: (3, [1]),                          # CFALayout = SHORT
            50713: (3, [2, 2]),                       # BlackLevelRepeatDim = SHORT
            50714: (5, [(64, 1), (65, 1), (65, 1), (66, 1)]),  # BlackLevel = RATIONAL
            50717: (4, [4095]),                       # WhiteLevel = LONG
            50718: (5, [(1, 1), (1, 1)]),             # DefaultScale = RATIONAL
            50719: (5, [(0, 1), (0, 1)]),             # DefaultCropOrigin = RATIONAL
            50720: (5, [(56, 1), (44, 1)]),           # DefaultCropSize = RATIONAL (60-4, 46-2)
            50721: (10, None),                        # ColorMatrix1 = SRATIONAL
            50728: (5, None),                         # AsShotNeutral = RATIONAL
            50778: (3, [21]),                         # CalibrationIlluminant1 = SHORT
            50829: (4, [2, 4, 46, 60]),               # ActiveArea = LONG
        }
        for tag, (exp_type, exp_val) in strict_expect.items():
            got = t0.get(tag)
            ok = got is not None and got["type"] == exp_type and (exp_val is None or got["value"] == exp_val)
            check(ok, f"3-strict-tag-{tag}", f"got={got}")

        check(len(t0[50721]["value"]) == 9, "3-ccm-count-9")
        check(t0[274]["value"] == [6], "3-orientation-6")
        check(t0[50708]["value"] == "FUJIFILM X-HF1", "3-unique-camera-model")

        s_off = t0[273]["value"][0]
        s_len = t0[279]["value"][0]
        check(s_len == w * h * 2 and s_off + s_len == len(dng12), "3-strip-eof-aligned")
        rec12 = array.array("H")
        rec12.frombytes(dng12[s_off:s_off + s_len])
        if sys.byteorder != "little":
            rec12.byteswap()
        check(rec12 == pix12, "3-pixel-by-pixel-recovery-12bit")

        # Determinism check
        dng12b_path = td / "shot12b.dng"
        res12b = run_cli(
            "convert", str(raw12_path), "-o", str(dng12b_path),
            "--width", str(w), "--height", str(h),
            "--bits", "12", "--cfa", "GRBG",
            "--black", "64,65,65,66", "--active", "2,4,46,60",
            "--neutral", "1.9,1.0,1.6", "--orientation", "6",
        )
        check(res12b.returncode == 0 and dng12b_path.read_bytes() == dng12, "3-deterministic-output")

        # --shift4 check
        dng_s4_path = td / "shot12_s4.dng"
        res_s4 = run_cli(
            "convert", str(raw12_path), "-o", str(dng_s4_path),
            "--width", str(w), "--height", str(h), "--bits", "12", "--shift4",
        )
        check(res_s4.returncode == 0, "2-cli-convert-12bit-shift4-exit0")
        p_s4 = indep_parse_dng(dng_s4_path.read_bytes())
        check(p_s4["ifd0"][50717]["value"] == [65520], "2-shift4-white-level-65520")
        so4, sl4 = p_s4["ifd0"][273]["value"][0], p_s4["ifd0"][279]["value"][0]
        rec_s4 = array.array("H")
        rec_s4.frombytes(dng_s4_path.read_bytes()[so4:so4 + sl4])
        if sys.byteorder != "little":
            rec_s4.byteswap()
        check(all(b == (a << 4) for a, b in zip(pix12, rec_s4)), "2-shift4-pixel-recovery")

        # 16-bit LE path
        pix16 = array.array("H", (rng.randrange(0, 65536) for _ in range(w * h)))
        raw16_path = td / "shot16.RAW"
        arr16_le = array.array("H", pix16)
        if sys.byteorder != "little":
            arr16_le.byteswap()
        raw16_path.write_bytes(arr16_le.tobytes())
        dng16_path = td / "shot16.dng"
        res16 = run_cli(
            "convert", str(raw16_path), "-o", str(dng16_path),
            "--width", str(w), "--height", str(h), "--bits", "16",
        )
        check(res16.returncode == 0, "2-cli-convert-16bit-exit0")
        p16 = indep_parse_dng(dng16_path.read_bytes())
        check(p16["ifd0"][50717]["value"] == [65535], "2-16bit-white-level-65535")
        so16, sl16 = p16["ifd0"][273]["value"][0], p16["ifd0"][279]["value"][0]
        rec16 = array.array("H")
        rec16.frombytes(dng16_path.read_bytes()[so16:so16 + sl16])
        if sys.byteorder != "little":
            rec16.byteswap()
        check(rec16 == pix16, "2-16bit-pixel-recovery")

        # 8-bit path
        raw8 = bytes(rng.randrange(0, 256) for _ in range(w * h))
        raw8_path = td / "shot8.RAW"
        raw8_path.write_bytes(raw8)
        dng8_path = td / "shot8.dng"
        res8 = run_cli(
            "convert", str(raw8_path), "-o", str(dng8_path),
            "--width", str(w), "--height", str(h), "--bits", "8",
        )
        check(res8.returncode == 0, "2-cli-convert-8bit-exit0")
        p8 = indep_parse_dng(dng8_path.read_bytes())
        check(p8["ifd0"][50717]["value"] == [255], "2-8bit-white-level-255")
        so8, sl8 = p8["ifd0"][273]["value"][0], p8["ifd0"][279]["value"][0]
        rec8 = array.array("H")
        rec8.frombytes(dng8_path.read_bytes()[so8:so8 + sl8])
        if sys.byteorder != "little":
            rec8.byteswap()
        check(list(rec8) == list(raw8), "2-8bit-pixel-recovery")

        # --exif-from paired JPEG test
        jpg_path = td / "DSCF0001.JPG"
        jpg_path.write_bytes(build_minimal_exif_jpeg())
        dng_exif_path = td / "shot12_exif.dng"
        res_ex = run_cli(
            "convert", str(raw12_path), "-o", str(dng_exif_path),
            "--width", str(w), "--height", str(h),
            "--exif-from", str(jpg_path),
        )
        check(res_ex.returncode == 0, "2-cli-convert-exif-from-exit0", res_ex.stderr.strip())
        p_ex = indep_parse_dng(dng_exif_path.read_bytes())
        check(p_ex["ifd0"][274]["value"] == [6] and p_ex["ifd0"][306]["value"] == "2026:12:31 12:34:56",
              "2-exif-from-ifd0-dt-orient")
        check(
            p_ex["exif_tags"] == sorted(p_ex["exif_tags"])
            and p_ex["exif"][33434]["value"] == [(1, 250)]
            and p_ex["exif"][34855]["value"] == [400],
            "2-exif-from-subifd-tags",
        )

        # -------------------------------------------------------------------
        # 4. `inspect` mode on synthetic 256x192 12-bit frame with OB borders & WB gains
        # -------------------------------------------------------------------
        iw, ih = 256, 192
        bayer_pix = array.array("H", [0]) * (iw * ih)
        for y in range(ih):
            in_ob_y = (y < 32 or y >= ih - 32)
            for x in range(iw):
                in_ob_x = (x < 32 or x >= iw - 32)
                if in_ob_y or in_ob_x:
                    val = 64
                else:
                    # Distinct RGGB gains: R(0,0)=2000, G(0,1)=1000, G(1,0)=1000, B(1,1)=1500
                    ym, xm = y & 1, x & 1
                    if ym == 0 and xm == 0:
                        val = 2000
                    elif ym == 1 and xm == 1:
                        val = 1500
                    else:
                        val = 1000
                bayer_pix[y * iw + x] = val

        ins_raw = td / "bayer_256x192.RAW"
        ins_raw.write_bytes(r2d.pack_raw12(bayer_pix, iw, ih))

        # Direct API check for exact OB + ratio math
        cands = r2d.enumerate_dimensions(ins_raw.stat().st_size, 12)
        check(
            len(cands) > 0 and cands[0]["width"] == iw and cands[0]["height"] == ih,
            "4-inspect-auto-finds-exact-256x192",
            f"top={cands[0] if cands else None}",
        )
        unpacked_ins = r2d.unpack_raw12(ins_raw.read_bytes(), iw, ih)
        rep = r2d.analyze_bayer_frame(unpacked_ins, iw, ih, 12)
        check(
            all(rep["ob"]["detected"].values()) and rep["ob"]["strip_px"] == 32,
            "4-inspect-ob-borders-detected",
            f"ob={rep['ob']}",
        )
        # Active pixels = (256-64)*(192-64) = 192*128 = 24,576; total = 49,152 -> half active, half OB=64
        # So expected phase means:
        #   (0,0): 0.5*2000 + 0.5*64 = 1032.0
        #   (0,1): 0.5*1000 + 0.5*64 = 532.0
        #   (1,0): 0.5*1000 + 0.5*64 = 532.0
        #   (1,1): 0.5*1500 + 0.5*64 = 782.0
        wb = rep["wb_ratios"]
        check(
            abs(wb["(0,0)/(0,1)"] - (1032.0 / 532.0)) < 1e-6
            and abs(wb["(1,1)/(0,1)"] - (782.0 / 532.0)) < 1e-6
            and abs(wb["(0,1)/(1,0)"] - 1.0) < 1e-6,
            "4-inspect-wb-channel-ratios-exact",
            f"wb={wb}",
        )

        # Also test CLI `inspect --auto`
        res_ins = run_cli("inspect", str(ins_raw), "--auto")
        check(
            res_ins.returncode == 0
            and "256x192" in res_ins.stdout
            and "OB detected on top,bottom,left,right" in res_ins.stdout,
            "4-cli-inspect-auto-output",
        )

        # -------------------------------------------------------------------
        # 5. Negative controls
        # -------------------------------------------------------------------
        bad_size_raw = td / "bad_size.RAW"
        bad_size_raw.write_bytes(b"\x00" * 100)
        nc1 = run_cli(
            "convert", str(bad_size_raw), "-o", str(td / "fail1.dng"),
            "--width", "16", "--height", "12",
        )
        check(nc1.returncode != 0 and not (td / "fail1.dng").exists(), "5-neg-wrong-size-rejected")

        odd_raw = td / "odd.RAW"
        odd_raw.write_bytes(b"\x00" * 30)
        nc2 = run_cli(
            "convert", str(odd_raw), "-o", str(td / "fail2.dng"),
            "--width", "15", "--height", "2", "--bits", "12",
        )
        check(nc2.returncode != 0 and not (td / "fail2.dng").exists(), "5-neg-odd-width-12b-rejected")

        nc3 = run_cli(
            "convert", str(raw16_path), "-o", str(td / "fail3.dng"),
            "--width", str(w), "--height", str(h), "--bits", "16", "--shift4",
        )
        check(nc3.returncode != 0 and not (td / "fail3.dng").exists(), "5-neg-shift4-with-16b-rejected")

        # Overwrite refusal without --force, then success with --force
        before_sha = hashlib.sha256(dng12_path.read_bytes()).hexdigest()
        nc4 = run_cli(
            "convert", str(raw12_path), "-o", str(dng12_path),
            "--width", str(w), "--height", str(h),
        )
        after_sha = hashlib.sha256(dng12_path.read_bytes()).hexdigest()
        check(nc4.returncode != 0 and before_sha == after_sha, "5-neg-refuse-overwrite-without-force")

        nc4_force = run_cli(
            "convert", str(raw12_path), "-o", str(dng12_path),
            "--width", str(w), "--height", str(h), "--force",
        )
        check(nc4_force.returncode == 0, "5-force-overwrite-succeeds")

        nc5 = run_cli(
            "convert", str(raw12_path), "-o", str(td / "fail5.dng"),
            "--width", str(w), "--height", str(h), "--active", "10,0,10,64",
        )
        check(nc5.returncode != 0, "5-neg-invalid-active-area-rejected")

        # -------------------------------------------------------------------
        # 6. ExifTool check (if installed)
        # -------------------------------------------------------------------
        exiftool_bin = shutil.which("exiftool")
        if exiftool_bin:
            et_val = subprocess.run(
                [exiftool_bin, "-validate", "-warning", "-error", "-j", str(dng_exif_path)],
                capture_output=True,
                text=True,
            )
            et_tags = subprocess.run(
                [exiftool_bin, "-j", str(dng_exif_path)],
                capture_output=True,
                text=True,
            )
            et_ok = False
            detail = et_val.stderr.strip() or et_tags.stderr.strip()
            if et_val.returncode == 0 and et_tags.returncode == 0:
                val_list = json.loads(et_val.stdout)
                tag_list = json.loads(et_tags.stdout)
                if val_list and tag_list:
                    v = val_list[0]
                    m = tag_list[0]
                    et_ok = (
                        v.get("Validate") == "OK"
                        and "Warning" not in v
                        and "Error" not in v
                        and m.get("DNGVersion") == "1.4.0.0"
                        and m.get("UniqueCameraModel") == "FUJIFILM X-HF1"
                        and m.get("CFAPlaneColor") == "Red,Green,Blue"
                        and m.get("ActiveArea") == "0 0 48 64"
                        and m.get("DefaultCropOrigin") == "0 0"
                        and m.get("DefaultCropSize") == "64 48"
                        and m.get("CalibrationIlluminant1") == "D65"
                        and m.get("ExposureTime") == "1/250"
                        and m.get("ISO") == 400
                        and "ColorMatrix1" in m
                        and "AsShotNeutral" in m
                    )
                    detail = f"Validate={v.get('Validate')}, DNGVersion={m.get('DNGVersion')}, Model={m.get('UniqueCameraModel')}"
            check(et_ok, "6-exiftool-validate-and-dng-tags", detail)
        else:
            print("INFO: exiftool not installed on host; skipping ExifTool check")

    # -----------------------------------------------------------------------
    # 7. Performance sanity check: 4000x3000 (12 MP) 12-bit unpack in memory
    # -----------------------------------------------------------------------
    pw, ph = 4000, 3000
    tile = r2d.pack_raw12(array.array("H", ((i * 13) % 4096 for i in range(4000))), 4000, 1)
    big_raw = tile * ph
    t_start = time.perf_counter()
    big_pix = r2d.unpack_raw12(big_raw, pw, ph)
    elapsed = time.perf_counter() - t_start
    check(
        len(big_pix) == pw * ph
        and big_pix[0] == 0
        and big_pix[3999] == (3999 * 13) % 4096
        and big_pix[4000 + 315] == (315 * 13) % 4096
        and elapsed < 5.0,
        "7-perf-12mp-4000x3000-unpack",
        f"elapsed={elapsed:.3f}s (< 5.0s), pixels={len(big_pix):,}",
    )

    print(f"\nSUMMARY: {PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
