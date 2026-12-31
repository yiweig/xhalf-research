#!/usr/bin/env python3
"""T-480b: pin the ERROR! (site-1) trigger chain; bounded Task-2 everyday scan.

Deterministic, hash-pinned, read-only. Prints PASS/FAIL lines and
"SUMMARY: N PASS, M FAIL"; exit 0 iff M == 0.
Run:  python3 -B scripts/disassembly/t480b_trigger_check.py
"""
import sys

sys.dont_write_bytecode = True

import hashlib
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
sys.path.insert(0, str(ROOT / "scripts" / "images"))

import xhalf  # noqa: E402
import flash_gate as fg  # noqa: E402

STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
STOCK_SIZE = 165_795_434
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
FG_SHA = "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0"
VA0 = 0x40000000
APP_SIZE = 0xE38400

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {name} :: {detail}")
    else:
        FAIL += 1
        print(f"FAIL {name} :: {detail}")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def own_target(word, va):
    if ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
    elif ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5:
        imm26 = (word & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch")
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


def main():
    stock_path = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
    slice_path = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
    fg_path = ROOT / "scripts/images/flash_gate.py"
    check("stock_sha", sha256_file(stock_path) == STOCK_SHA and stock_path.stat().st_size == STOCK_SIZE,
          "container pin")
    check("slice_sha", sha256_file(slice_path) == APP_SHA, "slice pin")
    check("flash_gate_sha", sha256_file(fg_path) == FG_SHA, "gate pin")

    app = xhalf.load_slice("app")
    blob = app.read(0, APP_SIZE)

    def W(va):
        return struct.unpack_from("<I", blob, va - VA0)[0]

    def T(va):
        return own_target(W(va), va)

    ranges = fg.stage_ranges(blob)

    def band_of(off):
        for k, st in enumerate(fg.STAGES):
            for s, e in ranges[k]:
                if s * 0x200 <= off < e * 0x200:
                    return st
        return None

    # single raw caller-census pass
    want = {0x4052241C, 0x40586FD8, 0x405859EC, 0x405DA76C, 0x405DB640, 0x405856DC, 0x405DA6F8}
    callers = {t: [] for t in want}
    for off in range(0, APP_SIZE - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        va = VA0 + off
        try:
            t = own_target(w, va)
        except ValueError:
            continue
        if t in want:
            callers[t].append(va)
    exp_callers = {
        0x4052241C: [], 0x40586FD8: [], 0x405859EC: [0x4051F7B8],
        0x405DA76C: [0x405DB88C], 0x405DB640: [0x404D5114],
        0x405856DC: [0x405DA75C], 0x405DA6F8: [0x405DA7CC],
    }
    for t in sorted(want):
        check(f"callers_{t:#x}", callers[t] == exp_callers[t],
              str([hex(c) for c in callers[t]]))

    # ---- Task 1: FUN_405856DC straight-line draw -----------------------
    cond_branches = []
    for va in range(0x405856DC, 0x405857AC, 4):
        w = W(va)
        if ((w >> 28) & 0xF) != 0xE and (((w >> 25) & 0x7) == 0x5 or ((w >> 26) & 0x3) == 0x3):
            cond_branches.append(va)
    check("site1_fn_straightline_to_draw", cond_branches == [],
          "no conditional branch in [entry,0x405857AC) selects site 1")
    check("site1_error_lines",
          W(0x4058584C) == 0x40BDBFD3 and W(0x40585850) == 0x40BDBFDA and W(0x40585854) == 0x40BDBFE3
          and blob[0xBDBFD3:0xBDBFE9] == b"ERROR!\x00Executes\x00First\x00"
          and T(0x4058577C) == 0x40008CAC and T(0x405857AC) == 0x405845E0
          and T(0x405857DC) == 0x405845E0 and T(0x40585810) == 0x405845E0 and T(0x40585840) == 0x405845E0
          and W(0x40585784) == 0xE0000095,
          "ERROR!/Executes/msg/First lines; strlen x15 centering; 4 draws via 0x405845E0")
    check("site1_error_byte", blob[0xBDBFD6] == 0x4F and band_of(0xBDBFD6) == 29,
          "'O' at APP 0xBDBFD6 in stage 29 (proposed 'O'->'Z' is on the drawn byte)")
    # site 2: stub draws
    check("site2_stub_draws",
          W(0x401FECC4) == 0xE3A00001 and W(0x401FECC8) == 0xE12FFF1E
          and T(0x40585A6C) == 0x401FECC4 and T(0x40585AA8) == 0x401FECC4
          and T(0x40585AD8) == 0x401FECC4 and T(0x40585B0C) == 0x401FECC4
          and W(0x40585B10) == 0x40BDBFD3 and W(0x40585B1C) == 0x40BDBFF5
          and blob[0xBDBFF5:0xBDBFF5 + 12] == b"Reupdate FW\x00",
          "site-2 fn draws ERROR!/Reupdate FW only via stub (compiled out)")

    # ---- dispatcher FUN_405DA6F8 ---------------------------------------
    check("dispatcher_switch",
          W(0x405DA768) == 0x40C01165 and W(0x405DA70C) == 0xE3A0203C
          and T(0x405DA75C) == 0x405856DC,
          "memcpy 0x3C from 0x40C01165; bl draw fn @0x405DA75C")
    slots = [blob[0xC01165 + s * 0xC:blob.find(b"\x00", 0xC01165 + s * 0xC)] for s in range(4)]
    check("dispatcher_slot_strings", slots == [b"OB", b"AGC", b"Light DPC", b"Dark DPC"],
          str(slots))
    check("dispatcher_type_words",
          W(0x405DA714) == 0xE3540008 and W(0x405DA720) == 0xE3540004
          and W(0x405DA72C) == 0xE3540040 and W(0x405DA734) == 0xE3540080,
          "cmp #8/#4/#0x40/#0x80 arms")

    # ---- scan FUN_405DA76C ---------------------------------------------
    check("scan_loop_words",
          W(0x405DA7F8) == 0x40E13DEC and W(0x405DA7F4) == 0x413E3D98
          and W(0x405DA7DC) == 0xE353001E and T(0x405DA7CC) == 0x405DA6F8
          and W(0x405DA7AC) == 0xE2000004 and W(0x405DA7C4) == 0xE1100005,
          "30-row scan; desc flag&4; mask tst; bl dispatcher(1<<i)")
    masks = {}
    for i in (2, 3, 6, 7):
        row = 0xE13DEC + i * 0xB4
        masks[i] = struct.unpack_from("<I", blob, row + 0x28)[0]
    check("scan_row_masks_2367", masks == {2: 0, 3: 4, 6: 0x84, 7: 0xC},
          str({k: hex(v) for k, v in masks.items()}))

    # ---- handler FUN_405DB640 gates ------------------------------------
    banner = b"----------------AFLAMP REFLASH---------------"
    check("handler_aflamp_string", blob[0xC014E3:0xC014E3 + len(banner)] == banner,
          "AFLAMP REFLASH banner at APP 0xC014E3 (handler identity)")
    check("handler_gates",
          W(0x405DB884) == 0xE3530000 and own_target(W(0x405DB888), 0x405DB888) == 0x405DBA7C
          and T(0x405DB88C) == 0x405DA76C and W(0x405DBBBC) == 0xEAF0870F
          and W(0x405DBBCC) == 0x413E3D98,
          "[state+8]==0 skips scan; holder 0x413E3D98")
    check("handler_entry_cases",
          W(0x405DB640) == 0xE35002CF and T(0x405DB64C) == 0x405DB6B4
          and own_target(W(0x405DB668), 0x405DB668) == 0x405DBBB8,
          "msg dispatch head (0xF000000C arm -> toggle; other arms -> redraw path)")

    # ---- top dispatcher: uwMode==0xE300 --------------------------------
    check("top_dispatch_e300",
          W(0x404D5094) == 0xE3013008 and W(0x404D5098) == 0xE19230B3
          and W(0x404D50C8) == 0xE3530CE3 and own_target(W(0x404D50CC), 0x404D50CC) == 0x404D5110
          and T(0x404D5114) == 0x405DB640,
          "ldrh uwMode[+0x1008]; cmp 0xE300 beq -> bl handler")
    movw_e300 = 0
    for off in range(0, APP_SIZE - 3, 4):
        w = W(VA0 + off)
        if ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) == 0x0 and ((w >> 28) & 0xF) != 0xF:
            if ((((w >> 16) & 0xF) << 12) | (w & 0xFFF)) == 0xE300:
                movw_e300 += 1
    check("no_movw_e300_writer", movw_e300 == 0, "uwMode 0xE300 set via table/message, not a plain movw")

    # ---- Task 2: bounded everyday census -------------------------------
    # USB prompt chain identity (calibration debug thread)
    clbt = blob.find(b"ClbtDbgMsg_Thread")
    usb_rows = [blob[0xBDBC84 + i * 0x20:blob.find(b"\x00", 0xBDBC84 + i * 0x20)] for i in range(5)]
    check("usb_prompt_table",
          usb_rows == [b"Plug Out USB!!", b"Plug in Type-C speaker", b"Press PB Key.", b"Playing",
                       b"Done! Plug in USB back"] and clbt >= 0
          and T(0x40584CD0) == 0x405845E0 and T(0x40584E10) == 0x40584C1C,
          "prompt table + ClbtDbgMsg_Thread caller identity")
    pat = re.compile(rb"\x00([\x20-\x7e]{5,32})\x00")
    DRAW = {0x405845E0, 0x4029F0C4, 0x4029DB6C}

    def fwd(site_va, window=64):
        hits = []
        for j in range(1, window + 1):
            va = site_va + 4 * j
            off = va - VA0
            if off + 4 > APP_SIZE:
                break
            w = struct.unpack_from("<I", blob, off)[0]
            try:
                t = own_target(w, va)
            except ValueError:
                continue
            if t in DRAW:
                hits.append(t)
        return hits

    idx = xhalf.FunctionIndex(repo_root=str(ROOT))
    hit_lines = 0
    everyday_hits = []
    for m in pat.finditer(blob):
        s = m.start(1)
        t = m.group(1).decode("ascii")
        if "%" in t or not any(c.isalpha() for c in t):
            continue
        if 0xE37C00 <= s < 0xE68880:
            continue
        if any(a <= s < b for a, b in fg.MODEL_BASIS):
            continue
        if any(a <= s < b for _, a, b in fg.OVERWRITTEN):
            continue
        if band_of(s) not in (28, 29):
            continue
        for lit in app.literal_refs(VA0 + s):
            if fwd(lit["va"]):
                hit_lines += 1
                r = idx.by_addr(lit["va"])
                fnstr = " ".join(r["strings"]) if r else ""
                if any(k in fnstr for k in ("ViewOsdMain", "PlaybackOsd", "SetupMenu")):
                    everyday_hits.append((t, lit["va"]))
    check("task2_census_repro", hit_lines == 82, f"draw-hit lit sites = {hit_lines}")
    check("task2_no_everyday_fn", everyday_hits == [],
          f"hits in ViewOsd/Playback/SetupMenu fns = {everyday_hits}")

    print(f"SUMMARY: {PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
