#!/usr/bin/env python3
"""Task T-515 (Linear XHF-773): Independent fresh-code adversarial validation of T-512, T-513, and T-514.

Strict independence:
  - Zero imports from scripts/disassembly/t512_*, t513_*, t514_*, or scripts/images/flash_gate.py.
  - Re-derives every claim directly from the four hash-gated primary binaries using Python,
    Capstone 5.0.7, and Unicorn 2.1.4.
  - Fails closed (exit 2) on any primary input size or SHA-256 mismatch.
  - Read-only: writes nothing to disk, builds no images, modifies no repository files.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from array import array
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_ERR_FETCH_UNMAPPED,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MODE_ARM,
    Uc,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_IP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]

INPUTS = {
    "APP": (
        ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
        14_910_464,
        "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    ),
    "UPD": (
        ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
        666_112,
        "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    ),
    "PA0": (
        ROOT / "firmware/extracted/pa0-page-composed-2026-12-05.bin",
        65_536,
        "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
    ),
    "FPU": (
        ROOT / "firmware/original/2.00/FPUPDATE.DAT",
        165_795_434,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    ),
}

APP_BASE = 0x40000000
APP_OFF_IN_FPU = 0x08FE3D20
APP_SIZE = 0x00E38400
FPU_SUM_END = 0x09E1D16A
SENTINEL_RET = 0x3F00E000

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)

PASS_CNT = 0
FAIL_CNT = 0


def check(cid: str, ok: bool, detail: str) -> None:
    global PASS_CNT, FAIL_CNT
    tag = "PASS" if ok else "FAIL"
    if ok:
        PASS_CNT += 1
    else:
        FAIL_CNT += 1
    print(f"[{tag}] {cid}: {detail}")


def u32(blob: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", blob, off)[0]


def dis_one(word: int, va: int) -> str:
    ins = list(MD.disasm(struct.pack("<I", word), va))
    if not ins:
        return "<invalid>"
    return f"{ins[0].mnemonic} {ins[0].op_str}".strip()


def decode_branch_target(word: int, va: int) -> int | None:
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0x5:
        return None
    imm24 = word & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (va + 8 + (imm24 << 2)) & 0xFFFFFFFF


def scan_direct_branches(blob: bytes, base: int, lo: int, hi: int) -> list[tuple[int, int]]:
    hits = []
    for off in range(0, len(blob), 4):
        w = u32(blob, off)
        tgt = decode_branch_target(w, base + off)
        if tgt is not None and lo <= tgt < hi:
            hits.append((base + off, tgt))
    return hits


def scan_literals(blob: bytes, base: int, lo: int, hi: int) -> list[tuple[int, int]]:
    hits = []
    for off in range(0, len(blob), 4):
        w = u32(blob, off)
        if lo <= w < hi:
            hits.append((base + off, w))
    return hits


def load_verified_inputs() -> dict[str, bytes]:
    blobs: dict[str, bytes] = {}
    for key, (path, exp_size, exp_sha) in INPUTS.items():
        try:
            data = path.read_bytes()
        except OSError as exc:
            print(f"BLOCKED: cannot read {path}: {exc}")
            sys.exit(2)
        got_sha = hashlib.sha256(data).hexdigest()
        if len(data) != exp_size or got_sha != exp_sha:
            print(
                f"BLOCKED: hash/size mismatch on {key} ({path}): "
                f"size={len(data)} (exp {exp_size}), sha={got_sha} (exp {exp_sha})"
            )
            sys.exit(2)
        blobs[key] = data
    return blobs


def derive_stage_ranges(app: bytes) -> list[list[tuple[int, int]]]:
    """Derive all 6 multiboot sector ranges directly from APP table at 0x40000B00."""
    words = struct.unpack_from("<32I", app, 0xB00)
    rows = [words[8 + 4 * k : 11 + 4 * k] for k in range(6)]
    hole = (0x4C59, 0x56D1)
    # Stage 9 (entry verifier 0x40000338)
    s9 = [
        (0x100, rows[0][0]),
        (hole[1], rows[0][1]),
        (words[5], hole[0]),
        (words[6], rows[0][2]),
        (words[2], words[3]),
        (words[3], APP_SIZE // 0x200),
    ]
    out = [s9]
    for k in range(1, 6):
        seg = list(zip(rows[k - 1], rows[k]))
        if k == 1:
            seg.append(hole)
        out.append(seg)
    return out


def calc_stage_sums(app: bytes | bytearray, ranges: list[list[tuple[int, int]]]) -> list[int]:
    return [
        sum(sum(app[s * 0x200 : e * 0x200]) for s, e in stage) & 0xFFFF
        for stage in ranges
    ]


def chksum32_ref(buf: bytes, start: int, size: int) -> int:
    """Reference 32-bit LE word sum matching PA-0 0xB2F4."""
    end = start + size
    s_aln = start & ~3
    e_aln = end & ~3
    total = 0
    for off in range(s_aln, e_aln, 4):
        total = (total + struct.unpack_from("<I", buf, off)[0]) & 0xFFFFFFFF
    if end & 3:
        tail = struct.unpack_from("<I", buf, e_aln)[0]
        mask = (1 << (8 * (end & 3))) - 1
        total = (total + (tail & mask)) & 0xFFFFFFFF
    if start & 3:
        head = struct.unpack_from("<I", buf, s_aln)[0]
        mask = (1 << (8 * (start & 3))) - 1
        total = (total - (head & mask)) & 0xFFFFFFFF
    return total


def find_base_imm_accesses(
    blob: bytes, base: int, base_val: int, target_off: int, is_load: bool
) -> list[int]:
    """Scan ARM32 code for LDR/STR (word/byte) using base_val + target_off."""
    hits = []
    for off in range(0, len(blob), 4):
        w = u32(blob, off)
        if (w & 0x0E000000) != 0x04000000:
            continue
        if ((w >> 20) & 1) != (1 if is_load else 0):
            continue
        if ((w >> 23) & 1) != 1:
            continue
        if (w & 0xFFF) != target_off:
            continue
        rn = (w >> 16) & 0xF
        if rn in (13, 15):
            continue
        for back in range(1, 20):
            poff = off - 4 * back
            if poff < 0:
                break
            pw = u32(blob, poff)
            # Only consider instructions writing Rd == rn (stop tracing if rn is overwritten by anything else!)
            # Data processing (bits 27..26 == 00) or single-data-transfer load (bits 27..26 == 01, L=1)
            dp = (pw & 0x0C000000) == 0x00000000 and ((pw >> 21) & 0xF) not in (8, 9, 10, 11)
            ld = (pw & 0x0C100000) == 0x04100000
            if not (dp or ld):
                continue
            if ((pw >> 12) & 0xF) != rn:
                continue
            if (pw & 0x0FE00000) == 0x03A00000:  # MOV imm
                rot = ((pw >> 8) & 0xF) * 2
                imm8 = pw & 0xFF
                val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
                if val == base_val:
                    hits.append(base + off)
                break
            if (pw & 0x0F7F0000) == 0x051F0000:  # LDR Rn, [pc, +/-imm]
                pimm = pw & 0xFFF
                pu = (pw >> 23) & 1
                laddr = poff + 8 + (pimm if pu else -pimm)
                if 0 <= laddr <= len(blob) - 4 and u32(blob, laddr) == base_val:
                    hits.append(base + off)
                break
            # Any other write to rn (e.g., ADD rn, rn, #0x1000) invalidates direct base tracking
            break
    return hits


def run_part1(blobs: dict[str, bytes]) -> None:
    app, upd, pa0, fpu = blobs["APP"], blobs["UPD"], blobs["PA0"], blobs["FPU"]
    print("=== PART 1 (T-512) FRESH-CODE VERIFICATION ===")

    # P1-01: PA-0 command table 0xD814 (32 entries, zero flash-writing commands)
    exp_cmds = [
        ("cachef", 0xB6D8), ("chksum", 0xB2F4), ("clkdump", 0xB498), ("clktree", 0xBD68),
        ("cpuinv", 0xB658), ("cpuwb", 0xB5D8), ("dump", 0xC930), ("emmcid", 0xBC6C),
        ("etfdump", 0xAFA0), ("fill", 0xC958), ("gicdump", 0xB450), ("help", 0xB0A4),
        ("j", 0xB97C), ("loadfw", 0xBC04), ("memcpy", 0xBB9C), ("nandblk", 0xBB48),
        ("nandid", 0xB4E8), ("nandrd", 0xBA94), ("r", 0xC978), ("ramcpu", 0xB758),
        ("ramdma", 0xAF74), ("rampara", 0xBA64), ("ramsize", 0xB1C4), ("regdump", 0xC4F0),
        ("rtcreg", 0xB9AC), ("search", 0xC968), ("spiid", 0xB4B8), ("stkdump", 0xB410),
        ("tlbdump", 0xB3D0), ("uartld", 0xBCD4), ("usbld", 0xB0F4), ("w", 0xC9B0),
    ]
    got_cmds = []
    for idx in range(32):
        off = 0xD814 + idx * 16
        name = pa0[off : off + 8].split(b"\x00", 1)[0].decode("ascii")
        fn = u32(pa0, off + 8)
        got_cmds.append((name, fn))
    # Also verify exact fixed 32-entry bound in PA-0 help (0xB0D4: cmp r4, #0x20, base 0xD814)
    tbl_bound_ok = u32(pa0, 0xB0D4) == 0xE3540020 and u32(pa0, 0xB0E8) == 0x0000D814
    nand_write_cmds = [n for n, _ in got_cmds if any(k in n for k in ("wr", "er", "prog", "burn", "flash", "isp"))]
    check(
        "P1-01",
        got_cmds == exp_cmds and tbl_bound_ok and not nand_write_cmds,
        f"32 PA-0 cmds match exact table (0xB0D4 cmp #0x20={tbl_bound_ok}); flash-write cmds={nand_write_cmds}",
    )

    # P1-02: uartld (0xBCD4), getc (0x2DB4), timer_us (0x2D18) — static + Unicorn 2.1.4
    getc_words = [u32(pa0, 0x2DB4 + 4 * k) for k in range(7)]
    # 0x2DB4..0x2DCC: mov r3,#0x10000000; ldrb r2,[r3,#0x911]; and r2,r2,#2; uxtb; cmp #0; ldrbne [r3,#0x91c]; mvneq #-1
    getc_ok = (
        getc_words[0] == 0xE3A03201
        and getc_words[1] == 0xE5D32911
        and getc_words[2] == 0xE2022002
        and getc_words[5] == 0x15D3091C
        and getc_words[6] == 0x03E00000
    )
    timeout_const = u32(pa0, 0xBD60)

    def emu_uartld(rx_bytes: list[int], idle_steps_us: list[int], max_insns: int = 20000):
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x0, 0x10000)
        mu.mem_write(0x0, pa0)
        mu.mem_map(0x10000000, 0x10000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x10000)
        # argv[0] = "0x40001000"
        mu.mem_write(0x3F008000, b"0x40001000\x00")
        mu.mem_write(0x3F008100, struct.pack("<I", 0x3F008000))
        mu.reg_write(UC_ARM_REG_R0, 1)
        mu.reg_write(UC_ARM_REG_R1, 0x3F008100)
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F000)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)

        rx_idx = [0]
        idle_idx = [0]
        cur_us = [1000]
        printed = []

        def hook_code(uc, addr, size, ud):
            if addr == 0xC9C0:  # strtoul("0x40001000")
                uc.reg_write(UC_ARM_REG_R0, 0x40001000)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == 0x2DB4:  # intercept getc to feed stream
                if rx_idx[0] < len(rx_bytes):
                    b = rx_bytes[rx_idx[0]]
                    rx_idx[0] += 1
                    cur_us[0] += 100
                    uc.reg_write(UC_ARM_REG_R0, b)
                else:
                    if idle_idx[0] < len(idle_steps_us):
                        cur_us[0] = idle_steps_us[idle_idx[0]]
                        idle_idx[0] += 1
                    else:
                        cur_us[0] += 500_000
                    uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == 0x2D18:  # timer_us (also verify CNTPCT/27 arithmetic separately)
                uc.reg_write(UC_ARM_REG_R0, cur_us[0] & 0xFFFFFFFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == 0x2700:  # printf
                printed.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        mu.hook_add(UC_HOOK_CODE, hook_code)
        try:
            mu.emu_start(0xBCD4, SENTINEL_RET, count=max_insns)
        except UcError:
            pass
        return (
            mu.reg_read(UC_ARM_REG_PC),
            mu.reg_read(UC_ARM_REG_R0),
            bytes(mu.mem_read(0x40001000, len(rx_bytes))),
            printed,
            idle_idx[0],
        )

    # Case 1: 0 bytes received -> infinite wait (never exits even after 10+ s)
    pc0, _, _, pr0, _ = emu_uartld([], [], max_insns=5000)
    # Case 2: 16 bytes received, boundary delta == 0x1E8480 stays, 0x1E8481 exits
    payload16 = bytes(range(0x10, 0x20))
    last_rx_us = 1000 + 16 * 100
    pc1, r0_1, mem1, pr1, idles1 = emu_uartld(
        list(payload16),
        [last_rx_us + 0x1E8480, last_rx_us + 0x1E8481],
        max_insns=20000,
    )
    # Verify PA-0 0x2D18 magic division by 27 in Unicorn (patching mrrc with r2/r3 setup)
    mu_t = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu_t.mem_map(0x0, 0x10000)
    mu_t.mem_write(0x0, pa0)
    div_ok = True
    for ticks in (0, 27, 27_000_000, 54_000_000, 0x12345678):
        mu_t.reg_write(UC_ARM_REG_R2, ticks)
        mu_t.reg_write(UC_ARM_REG_R3, 0)
        mu_t.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        mu_t.emu_start(0x2D1C, SENTINEL_RET, count=100)  # skip mrrc at 0x2D18
        if mu_t.reg_read(UC_ARM_REG_R0) != ticks // 27:
            div_ok = False
    check(
        "P1-02",
        getc_ok
        and timeout_const == 0x1E8480
        and div_ok
        and pc0 != SENTINEL_RET
        and not pr0
        and pc1 == SENTINEL_RET
        and r0_1 == 0
        and mem1 == payload16
        and pr1 == [(0xF4A8, 16)]
        and idles1 == 2,
        f"getc no-err-check={getc_ok}, timeout=0x{timeout_const:x}, div27={div_ok}, "
        f"0-byte-hang_pc=0x{pc0:x}, 16B_exit_ok={pc1==SENTINEL_RET} (boundary_polls={idles1})",
    )

    # P1-03 & Mutant M-01: PA-0 chksum (0xB2F4) in Unicorn on aligned & unaligned inputs + 1-byte drop mutant
    def emu_chksum(buf: bytes, start_off: int, size: int) -> int:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x0, 0x10000)
        mu.mem_write(0x0, pa0)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x10000)
        mu.mem_write(0x40000000, buf)
        s_va = 0x40000000 + start_off
        a0 = f"{s_va:#x}\x00".encode()
        a1 = f"{size:#x}\x00".encode()
        mu.mem_write(0x3F008000, a0)
        mu.mem_write(0x3F008040, a1)
        mu.mem_write(0x3F008100, struct.pack("<II", 0x3F008000, 0x3F008040))
        mu.reg_write(UC_ARM_REG_R0, 2)
        mu.reg_write(UC_ARM_REG_R1, 0x3F008100)
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F000)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        out_sum = [None]
        arg_vals = [s_va, size]
        arg_i = [0]

        def hk(uc, addr, sz, ud):
            if addr == 0xC9C0:
                uc.reg_write(UC_ARM_REG_R0, arg_vals[arg_i[0]])
                arg_i[0] += 1
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == 0x2700:
                out_sum[0] = uc.reg_read(UC_ARM_REG_R3)
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        mu.hook_add(UC_HOOK_CODE, hk)
        mu.emu_start(0xB2F4, SENTINEL_RET, count=50000)
        assert out_sum[0] is not None
        return out_sum[0]

    test_buf = bytes((i * 37 + 13) & 0xFF for i in range(0x200))
    cases = [(0x00, 0x100), (0x01, 0x103), (0x03, 0x15), (0x02, 0x07)]
    chk_ok = all(emu_chksum(test_buf, s, sz) == chksum32_ref(test_buf, s, sz) for s, sz in cases)
    s_orig = emu_chksum(test_buf, 0, 0x100)
    dropped = test_buf[:17] + test_buf[18:0x100] + b"\x00"
    s_drop = emu_chksum(dropped, 0, 0x100)
    check("P1-03", chk_ok, f"PA-0 chksum matches reference across {len(cases)} aligned/unaligned cases")
    check("M-01", s_drop != s_orig, f"1-byte drop mutant changes chksum: {s_orig:#010x} -> {s_drop:#010x}")

    # P1-04 & Mutant M-02: V3 (0x40486228) in Unicorn + exact Stage-29 & checksum2 deltas
    def emu_v3(app_bytes: bytes | bytearray) -> int:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        # Map slice around 0x40486000
        mu.mem_map(0x40486000, 0x1000)
        mu.mem_write(0x40486000, bytes(app_bytes[0x486000:0x487000]))
        mu.mem_map(0x3F000000, 0x2000)
        # Struct at r4 = 0x3F000100: [r4+3]=1, [r4+7]=2, [r4+8]=0, [r4+9]=6 (SD 2.00.06)
        hdr = bytearray(0x20)
        hdr[3] = 1
        hdr[7] = 2
        hdr[8] = 0
        hdr[9] = 6
        mu.mem_write(0x3F000100, bytes(hdr))
        mu.reg_write(UC_ARM_REG_R4, 0x3F000100)
        mu.reg_write(UC_ARM_REG_SP, 0x3F001800)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        res = [None]

        def hk(uc, addr, sz, ud):
            if addr == 0x40486230:  # accept path
                res[0] = 0
                uc.emu_stop()
            elif addr == 0x4048624C:  # reject path (OlderVer)
                res[0] = 1
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hk)
        mu.emu_start(0x404861F8, 0x4048626C, count=500)
        assert res[0] is not None
        return res[0]

    r_stock = emu_v3(app)
    app_v3 = bytearray(app)
    struct.pack_into("<I", app_v3, 0x486228, 0xE3530000)
    r_v3 = emu_v3(app_v3)
    app_v2 = bytearray(app)
    struct.pack_into("<I", app_v2, 0x486094, 0xE3A02000)
    r_v2 = emu_v3(app_v2)

    ranges = derive_stage_ranges(app)
    exp_tbl = list(struct.unpack_from("<6I", app, 0xB94))
    sums_stock = calc_stage_sums(app, ranges)
    sums_v3 = calc_stage_sums(app_v3, ranges)
    c1_stock = sum(app[:0x40000]) & 0xFFFF
    c2_stock = sum(app[0x40000:]) & 0xFFFF
    c2_v3 = sum(app_v3[0x40000:]) & 0xFFFF
    check(
        "P1-04",
        u32(app, 0x486228) == 0xE3530006
        and r_stock == 1
        and r_v3 == 0
        and sums_stock == exp_tbl == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]
        and sums_v3 == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757]
        and c1_stock == 0x3828
        and c2_stock == 0x3FA3
        and c2_v3 == 0x3F9D,
        f"stock=reject({r_stock}), V3=accept({r_v3}), stg29 {sums_stock[4]:#x}->{sums_v3[4]:#x}, c2 {c2_stock:#x}->{c2_v3:#x}",
    )
    check("M-02", r_v2 == 1, f"V2-only mutant (0x40486094) still rejected SD 2.00.06 (ret={r_v2})")

    # P1-05: UPD :DEF_FW2 load & 0 refs to [0x3F00C500, 0x3F00C580)
    upd_c5 = scan_literals(upd, APP_BASE, 0x3F00C500, 0x3F00C580)
    upd_f6c0_bge = u32(upd, 0xF6C0) == 0xAA00000B and decode_branch_target(u32(upd, 0xF6C0), 0x4000F6C0) == 0x4000F6F4
    check(
        "P1-05",
        len(upd_c5) == 0 and upd_f6c0_bge,
        f"UPD refs to [0x3F00C500,0x3F00C580)={len(upd_c5)}, UPD 0x4000F6C0 bge 0x4000F6F4={upd_f6c0_bge}",
    )

    # P1-06 & Mutant M-03: Full Entry Verifier 0x40000338 (Stage 9) in Unicorn 2.1.4
    def emu_entry_verifier(
        app_img: bytes | bytearray,
        blk_size_hdr: int,
        hdr_off_override: int = 0x0C,
        clobber_hook_at_340: bool = False,
        clobber_r6: bool = False,
    ) -> dict:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x0, 0x10000)
        mu.mem_write(0x0, pa0)
        mu.mem_map(0x10000000, 0x10000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x01000000)
        mu.mem_write(0x40000000, bytes(app_img))
        # Reserved header at 0x3F000000
        mu.mem_write(0x3F000000 + 0x0C, struct.pack("<I", 0x40000))
        mu.mem_write(0x3F000000 + hdr_off_override, struct.pack("<I", blk_size_hdr))
        mu.mem_write(0x3F000000 + 0x14, struct.pack("<I", 4))  # fw1StartBlk
        mu.mem_write(0x3F000000 + 0x1C, struct.pack("<I", APP_SIZE))
        mu.mem_write(0x3F000000 + 0x44, struct.pack("<H", 0x3FA3))
        # [0x10004054] = 0x0100 (FW1 bit1=0)
        mu.mem_write(0x10004054, struct.pack("<H", 0x0100))
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F800)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)

        nand_calls: list[tuple[int, int]] = []
        outcome = ["RUNNING"]
        err_msg = [None]

        def hk(uc, addr, sz, ud):
            if clobber_hook_at_340 and addr == 0x40000340:
                uc.reg_write(UC_ARM_REG_R0, 0xDEADBEEF)
                uc.reg_write(UC_ARM_REG_R1, 0xCAFEBABE)
                uc.reg_write(UC_ARM_REG_R2, 0x13371337)
                uc.reg_write(UC_ARM_REG_R3, 0xBAD0F00D)
                uc.reg_write(UC_ARM_REG_IP, 0xFEEDFACE)
                uc.reg_write(UC_ARM_REG_CPSR, (uc.reg_read(UC_ARM_REG_CPSR) & 0x0FFFFFFF) | 0xF0000000)
                if clobber_r6:
                    uc.reg_write(UC_ARM_REG_R6, 0xDEAD0000)
            elif addr == 0x400008E8:  # NAND read wrapper(sec_off, nsec, dst) -> returns sum16
                sec_off = uc.reg_read(UC_ARM_REG_R0)
                nsec = uc.reg_read(UC_ARM_REG_R1)
                dst = uc.reg_read(UC_ARM_REG_R2)
                nand_calls.append((sec_off, nsec))
                # Return sum16 of those sectors from app_img (simulating NAND read)
                chunk = app_img[sec_off * 0x200 : (sec_off + nsec) * 0x200]
                uc.mem_write(dst, bytes(chunk))
                uc.reg_write(UC_ARM_REG_R0, sum(chunk) & 0xFFFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr in (0x2700, 0xB34):  # printf / cache stub
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr == 0x400005E8:  # accept tail reached!
                outcome[0] = "ACCEPT"
                uc.emu_stop()
            elif addr == 0x31D8:
                outcome[0] = "SPBOOT"
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hk)
        try:
            mu.emu_start(0x40000338, 0x40000790, count=20_000_000)
        except UcError as exc:
            outcome[0] = "FAULT"
            err_msg[0] = str(exc)
        ad_c = struct.unpack("<I", mu.mem_read(0x40000ADC, 4))[0]
        return {"outcome": outcome[0], "nand_calls": nand_calls, "ad_c": ad_c, "err": err_msg[0]}

    ev_stock = emu_entry_verifier(app, 0x40000)
    ev_ram = emu_entry_verifier(app, 0x01000000)
    ev_mut = emu_entry_verifier(app, 0x01000000, hdr_off_override=0x10)
    check(
        "P1-06",
        ev_stock["outcome"] == "ACCEPT"
        and len(ev_stock["nand_calls"]) > 0
        and all(sec >= 0x200 for sec, _ in ev_stock["nand_calls"])
        and ev_stock["ad_c"] != 0
        and ev_ram["outcome"] == "ACCEPT"
        and len(ev_ram["nand_calls"]) == 0
        and ev_ram["ad_c"] == 0,
        f"stock: {ev_stock['outcome']} nand_calls={len(ev_stock['nand_calls'])} AD+C={ev_stock['ad_c']:#x}; "
        f"override: {ev_ram['outcome']} nand_calls={len(ev_ram['nand_calls'])} AD+C={ev_ram['ad_c']:#x}",
    )
    check(
        "M-03",
        len(ev_mut["nand_calls"]) > 0,
        f"shifted header blkSize mutant ([0x3F000010]) reverted to {len(ev_mut['nand_calls'])} NAND reads",
    )

    # P1-07 & Mutants M-04, M-05: Full Hook 2 (0x40029E04) & Hook 3 (0x4002A174) across all 5 thrMboot stages + final
    def emu_thrmboot_hooks(
        app_img: bytes | bytearray,
        c530_val: int,
        hdr44_val: int,
        c530_addr: int = 0x3F00C530,
    ) -> dict:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x10000000, 0x10000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x01000000)
        mu.mem_write(0x40000000, bytes(app_img))
        mu.mem_write(0x10004054, struct.pack("<H", 0x0100))
        mu.mem_write(0x3F00000C, struct.pack("<I", 0x01000000))
        mu.mem_write(0x3F000044, struct.pack("<H", hdr44_val))
        mu.mem_write(0x3F00C530, struct.pack("<I", 0x40000))  # stock default
        mu.mem_write(c530_addr, struct.pack("<I", c530_val))  # override (or shifted mutant)
        mu.mem_write(0x40000ADC, struct.pack("<I", 0))  # AD+C = 0 from RAM-only entry verifier
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F800)

        # Step 1: Run accept-tail helper 0x40000878 (copies 0x3F000000->0x40000C80, 0x3F00C518->0x40000E80, AD+C->0x40000C40)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        mu.emu_start(0x40000878, SENTINEL_RET, count=10000)

        nand_leg_hits = [0]

        def hk_hook2(uc, addr, sz, ud):
            if addr == 0x40029E68:  # NAND-read leg entered!
                nand_leg_hits[0] += 1
                uc.emu_stop()
            elif addr == 0x40004064:  # printf
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        h = mu.hook_add(UC_HOOK_CODE, hk_hook2)
        stage_rets = []
        exp_words = list(struct.unpack_from("<6I", app_img, 0xB94))
        for k in range(1, 6):
            for s_sec, e_sec in ranges[k]:
                mu.reg_write(UC_ARM_REG_R0, s_sec)
                mu.reg_write(UC_ARM_REG_R1, e_sec - s_sec)
                mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
                mu.emu_start(0x40029E04, SENTINEL_RET, count=50_000_000)
                if nand_leg_hits[0] > 0:
                    mu.hook_del(h)
                    return {"nand_leg_hits": nand_leg_hits[0], "stage_rets": stage_rets, "final_ret": None}
            # Hook 3 stage check
            mu.reg_write(UC_ARM_REG_R0, exp_words[k])
            mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
            mu.emu_start(0x4002A174, SENTINEL_RET, count=10000)
            stage_rets.append(mu.reg_read(UC_ARM_REG_R0))

        # Hook 3 final check (-1)
        mu.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        mu.emu_start(0x4002A174, SENTINEL_RET, count=10000)
        final_ret = mu.reg_read(UC_ARM_REG_R0)
        mu.hook_del(h)
        return {"nand_leg_hits": nand_leg_hits[0], "stage_rets": stage_rets, "final_ret": final_ret}

    # Build V3-patched RAM image (with Stage-29 expected sum updated to 0x9671)
    app_ram_v3 = bytearray(app_v3)
    struct.pack_into("<I", app_ram_v3, 0xBA4, 0x00009671)

    tm_stock = emu_thrmboot_hooks(app_ram_v3, 0x40000, 0x3F9D)
    tm_ram = emu_thrmboot_hooks(app_ram_v3, 0x01000000, 0x0000)
    tm_m4 = emu_thrmboot_hooks(app_ram_v3, 0x01000000, 0x3F9D)
    tm_m5 = emu_thrmboot_hooks(app_ram_v3, 0x01000000, 0x0000, c530_addr=0x3F00C534)
    check(
        "P1-07",
        tm_stock["nand_leg_hits"] > 0
        and tm_ram["nand_leg_hits"] == 0
        and tm_ram["stage_rets"] == [0, 0, 0, 0, 0]
        and tm_ram["final_ret"] == 0,
        f"stock_nand_leg={tm_stock['nand_leg_hits']}; 3-field override: nand_leg=0, stages={tm_ram['stage_rets']}, final={tm_ram['final_ret']}",
    )
    check("M-04", tm_m4["final_ret"] == 1, f"stale [0x3F000044]=0x3F9D mutant failed Hook 3 final check (ret={tm_m4['final_ret']})")
    check("M-05", tm_m5["nand_leg_hits"] > 0, f"shifted [0x3F00C534] mutant reverted to NAND-read leg (hits={tm_m5['nand_leg_hits']})")

    # P1-08: Whole-APP pool reference audit for [0x40000C80, 0x40000EC0)
    pool_refs = scan_literals(app, APP_BASE, 0x40000C80, 0x40000EC0)
    c80_refs = [va for va, val in pool_refs if val == 0x40000C80]
    e80_refs = [va for va, val in pool_refs if val == 0x40000E80]
    other_refs = [(va, val) for va, val in pool_refs if val not in (0x40000C80, 0x40000E80)]
    all_scoped = (
        c80_refs == [0x400008C0, 0x4002A164, 0x4002A1F0]
        and len(e80_refs) == 9
        and all(0x40028A00 <= va <= 0x4002A200 for va in e80_refs)
        and len(other_refs) == 0
    )
    check(
        "P1-08",
        all_scoped,
        f"APP pool refs in [0x40000C80,0x40000EC0): 3x 0x40000C80 + 9x 0x40000E80, 0 others; all in accept-tail/multiboot_nand.c",
    )

    # P1-09: CodeSentry 0x4002AC00(2) & 0x4002AC00(0) in Unicorn + UPD disarm
    def emu_codesentry(arg0: int) -> dict[int, tuple[int, int]]:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x10000000, 0x20000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x01000000)
        mu.mem_write(0x40000000, app)
        mu.reg_write(UC_ARM_REG_R0, arg0)
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F800)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        writes: dict[int, tuple[int, int]] = {}
        irq_regs: list[tuple[int, int]] = []

        def hk_w(uc, access, addr, size, val, ud):
            if 0x10015000 <= addr < 0x10016000:
                writes[addr] = (size, val)

        def hk_c(uc, addr, sz, ud):
            if addr == 0x40003D7C:  # irqIsrReg(irq_id, handler)
                irq_regs.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif addr in (0x4000C30C, 0x40004064):
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        mu.hook_add(UC_HOOK_MEM_WRITE, hk_w)
        mu.hook_add(UC_HOOK_CODE, hk_c)
        mu.emu_start(0x4002AC00, SENTINEL_RET, count=50000)
        return writes, irq_regs

    cs_arm, cs_irqs = emu_codesentry(2)
    cs_dis, _ = emu_codesentry(0)
    arm_ok = (
        cs_irqs == [(0xC1, 0x40001B10)]
        and cs_arm.get(0x10015800) == (4, 0x1B)
        and cs_arm.get(0x10015808) == (4, 0x1B)
        and cs_arm.get(0x10015886) == (2, 1)
        and cs_arm.get(0x10015871) == (1, 0xF)
        and cs_arm.get(0x10015888) == (4, 0x00001820)
        and cs_arm.get(0x1001588C) == (4, 0x00D5D7B0)
        and cs_arm.get(0x10015878) == (2, 0xFFFF)
        and cs_arm.get(0x10015880) == (2, 0x0000)
        and cs_arm.get(0x10015890) == (4, 0x00000000)
        and cs_arm.get(0x10015894) == (4, 0x00000950)
        and cs_arm.get(0x1001587A) == (2, 0xFFFF)
        and cs_arm.get(0x10015882) == (2, 0x0000)
        and cs_arm.get(0x10015873) == (1, 0x03)
    )
    dis_ok = all(cs_dis.get(a) == (2, 0) for a in (0x10015878, 0x1001587A, 0x10015880, 0x10015882))
    upd_disarm = (
        u32(upd, 0xF1C4) == 0xE3A00000
        and decode_branch_target(u32(upd, 0xF1C8), 0x4000F1C8) == 0x400874E8
    )
    check(
        "P1-09",
        arm_ok and dis_ok and upd_disarm,
        f"CodeSentry(2) arms 2 regions (R0=[0x1820..0xD5D7B0], R1=[0..0x950], en=3, w=0xFFFF); "
        f"CodeSentry(0) clears all masks={dis_ok}; UPD 0x4000F1C8 disarm={upd_disarm}",
    )

    # P1-10: Context 2 blockers (L1[0] unmap, UART0 RX ISR drain in Unicorn, accept-tail copy & .bss zero, 0x400006C4 live)
    unmap_caller = decode_branch_target(u32(app, 0x3B34), 0x40003B34) == 0x40001840
    unmap_target_pool = u32(app, 0x1868) == 0x3F004000 and u32(app, 0x184C) == 0xE5823000
    # Emulate UART0 RX ISR 0x4002A468 draining 3 bytes from [0x1000091C]
    mu_u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu_u.mem_map(0x10000000, 0x10000)
    mu_u.mem_map(0x3F000000, 0x10000)
    mu_u.mem_map(0x40000000, 0x01000000)
    mu_u.mem_write(0x40000000, app)
    tbl_ptr = u32(app, 0x2A4D0)
    mu_u.mem_write(tbl_ptr, struct.pack("<I", 0x3F009000))
    mu_u.mem_write(0x3F00901C, struct.pack("<II", 0x3F009100, 0x10000000))
    mu_u.reg_write(UC_ARM_REG_R0, 35)
    mu_u.reg_write(UC_ARM_REG_SP, 0x3F00F800)
    mu_u.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
    fifo = [0x41, 0x42, 0x43]
    stolen = []

    def hk_u_r(uc, access, addr, size, val, ud):
        if addr == 0x10000911:
            uc.mem_write(0x10000911, bytes([2 if fifo else 0]))
        elif addr == 0x1000091C and fifo:
            uc.mem_write(0x1000091C, bytes([fifo.pop(0)]))

    def hk_u_c(uc, addr, sz, ud):
        if addr == 0x3F009100:
            stolen.append(uc.reg_read(UC_ARM_REG_R1) & 0xFF)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu_u.hook_add(UC_HOOK_MEM_READ, hk_u_r)
    mu_u.hook_add(UC_HOOK_CODE, hk_u_c)
    mu_u.emu_start(0x4002A468, SENTINEL_RET, count=5000)
    # Accept-tail constants: 0x400005F4..0x40000608 copies [0x40E37C00..+0x674) -> [0x3F000000..0x3F000674)
    # and 0x40000684..0x400006C0 zeroes [0x40000000+[0x40000B1C], 0x40000000+align64([0x40000B2C])) = [0x40E37C00, 0x40E68880)
    sram_dst = u32(app, 0x7AC)
    sram_dst_end = u32(app, 0x7A4)
    sram_src = u32(app, 0x7D0)
    bss_start = APP_BASE + u32(app, 0xB1C)
    bss_end = APP_BASE + ((u32(app, 0xB2C) + 0x3F) & ~0x3F)
    live_6c4 = u32(app, 0x6C4) == 0xEA000016 and decode_branch_target(u32(app, 0x6C4), 0x400006C4) == 0x40000724
    check(
        "P1-10",
        unmap_caller
        and unmap_target_pool
        and stolen == [0x41, 0x42, 0x43]
        and sram_src == 0x40E37C00
        and sram_dst == 0x3F000000
        and sram_dst_end == 0x3F000674
        and bss_start == 0x40E37C00
        and bss_end == 0x40E68880
        and live_6c4,
        f"L1[0] unmap={unmap_caller and unmap_target_pool}, UART0 ISR drained={stolen}, "
        f"sram_copy=[{sram_dst:#x},{sram_dst_end:#x}), .bss=[{bss_start:#x},{bss_end:#x}), 0x400006C4 live b 0x40000724={live_6c4}",
    )

    return ev_ram  # unused


def run_part2(blobs: dict[str, bytes]) -> None:
    app, upd, pa0, fpu = blobs["APP"], blobs["UPD"], blobs["PA0"], blobs["FPU"]
    print("=== PART 2 (T-513) ADVERSARIAL FRESH-CODE VERIFICATION ===")

    # Helper to run full entry verifier 0x40000338 with optional patched APP, RTC mock, GPIO/CNTPCT mock
    def run_verifier_e2e(
        app_img: bytes | bytearray,
        *,
        clobber_at_340: bool = False,
        clobber_r6: bool = False,
        rtc_regs: dict[int, int] | None = None,
        gpio_seq: list[tuple[int, int, int]] | None = None,  # list of (cntpct_lo, reg903c, rega10e)
        hdr_blk_size: int = 0x01000000,
    ) -> dict:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x0, 0x10000)
        mu.mem_write(0x0, pa0)
        mu.mem_map(0x10000000, 0x20000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x01000000)
        mu.mem_write(0x40000000, bytes(app_img))
        mu.mem_write(0x3F00000C, struct.pack("<I", hdr_blk_size))
        mu.mem_write(0x3F000014, struct.pack("<I", 4))
        mu.mem_write(0x3F00001C, struct.pack("<I", APP_SIZE))
        mu.mem_write(0x10004054, struct.pack("<H", 0x0100))

        # Fill sentinel values into callee-saved regs to verify preservation across 0x40000340 -> 0x4000081C -> 0x40000344
        init_sp = 0x3F00F800
        mu.reg_write(UC_ARM_REG_SP, init_sp)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        mu.reg_write(UC_ARM_REG_R4, 0x44444444)
        mu.reg_write(UC_ARM_REG_R5, 0x55555555)
        mu.reg_write(UC_ARM_REG_R7, 0x77777777)
        mu.reg_write(UC_ARM_REG_R8, 0x88888888)
        mu.reg_write(UC_ARM_REG_R9, 0x99999999)
        mu.reg_write(UC_ARM_REG_R10, 0xAAAAAAAA)
        mu.reg_write(UC_ARM_REG_R11, 0xBBBBBBBB)

        rtc = dict(rtc_regs) if rtc_regs is not None else {}
        rtc_latched_reg = [0]
        rtc_latched_val = [0]
        seq = list(gpio_seq) if gpio_seq is not None else [(0, 0xFF, 0xFF)]
        seq_i = [0]
        cur_cnt = [seq[0][0]]
        mu.mem_write(0x1000903C, bytes([seq[0][1]]))
        mu.mem_write(0x1000A10E, bytes([seq[0][2]]))
        mu.mem_write(0x10000980, bytes([2]))  # RTC bridge ready bit

        cave_insns = [0]
        cave_stack_writes = [0]
        in_cave = [False]
        reached_344 = [False]
        regs_at_81c: dict[str, int] = {}
        outcome = ["RUNNING"]

        def hk_r(uc, access, addr, size, val, ud):
            if addr == 0x10000980:
                uc.mem_write(0x10000980, bytes([2]))

        def hk_w(uc, access, addr, size, val, ud):
            if in_cave[0] and 0x3F00F000 <= addr < 0x3F010000:
                cave_stack_writes[0] += 1
            if addr == 0x10000988:
                rtc_latched_reg[0] = val & 0xFF
            elif addr == 0x1000098A:
                rtc_latched_val[0] = val & 0xFF
            elif addr == 0x10000984:
                if (val & 0xFF) == 1:
                    rtc[rtc_latched_reg[0]] = rtc_latched_val[0]
                elif (val & 0xFF) == 2:
                    uc.mem_write(0x1000098C, bytes([rtc.get(rtc_latched_reg[0], 0)]))

        def hk_c(uc, addr, sz, ud):
            if addr == 0x40000340:
                if clobber_at_340:
                    uc.reg_write(UC_ARM_REG_R0, 0xDEADBEEF)
                    uc.reg_write(UC_ARM_REG_R1, 0xCAFEBABE)
                    uc.reg_write(UC_ARM_REG_R2, 0x13371337)
                    uc.reg_write(UC_ARM_REG_R3, 0xBAD0F00D)
                    uc.reg_write(UC_ARM_REG_IP, 0xFEEDFACE)
                    uc.reg_write(UC_ARM_REG_CPSR, (uc.reg_read(UC_ARM_REG_CPSR) & 0x0FFFFFFF) | 0xF0000000)
                    if clobber_r6:
                        uc.reg_write(UC_ARM_REG_R6, 0xDEAD0000)
                in_cave[0] = True
                cave_insns[0] += 1  # count the bl at 0x40000340
            elif 0x400006C8 <= addr < 0x40000724:
                cave_insns[0] += 1
                w = u32(app_img, addr - APP_BASE)
                # Emulate mrrc p15, #0, Rt, Rt2, c14 (0xEC53CF0E -> ip,r3; 0xEC532F0E -> r2,r3)
                if w in (0xEC53CF0E, 0xEC532F0E):
                    idx = min(seq_i[0], len(seq) - 1)
                    t_val, g9, ga = seq[idx]
                    cur_cnt[0] = t_val
                    uc.mem_write(0x1000903C, bytes([g9]))
                    uc.mem_write(0x1000A10E, bytes([ga]))
                    if seq_i[0] + 1 < len(seq):
                        seq_i[0] += 1
                    if w == 0xEC53CF0E:
                        uc.reg_write(UC_ARM_REG_IP, t_val & 0xFFFFFFFF)
                    else:
                        uc.reg_write(UC_ARM_REG_R2, t_val & 0xFFFFFFFF)
                    uc.reg_write(UC_ARM_REG_R3, 0)
                    uc.reg_write(UC_ARM_REG_PC, addr + 4)
            elif addr == 0x4000081C:
                in_cave[0] = False
                regs_at_81c["sp"] = uc.reg_read(UC_ARM_REG_SP)
                regs_at_81c["lr"] = uc.reg_read(UC_ARM_REG_LR)
                regs_at_81c["r4"] = uc.reg_read(UC_ARM_REG_R4)
                regs_at_81c["r6"] = uc.reg_read(UC_ARM_REG_R6)
                regs_at_81c["r8"] = uc.reg_read(UC_ARM_REG_R8)
                regs_at_81c["r11"] = uc.reg_read(UC_ARM_REG_R11)
            elif addr == 0x40000344:
                reached_344[0] = True
            elif addr == 0x400005E8:
                outcome[0] = "ACCEPT"
                uc.emu_stop()
            elif addr == 0x31D8:
                in_cave[0] = False
                outcome[0] = "SPBOOT"
                uc.emu_stop()
            elif addr in (0x2700, 0xB34):
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        mu.hook_add(UC_HOOK_MEM_READ, hk_r)
        mu.hook_add(UC_HOOK_MEM_WRITE, hk_w)
        mu.hook_add(UC_HOOK_CODE, hk_c)
        try:
            mu.emu_start(0x40000338, 0x40000790, count=20_000_000)
        except UcError as exc:
            outcome[0] = f"FAULT:{exc}"
        return {
            "outcome": outcome[0],
            "reached_344": reached_344[0],
            "cave_insns": cave_insns[0],
            "cave_stack_writes": cave_stack_writes[0],
            "regs_at_81c": regs_at_81c,
            "rtc": rtc,
        }

    # P2-01 & Mutant M-06: CRITICAL REGISTER/ABI CHECK AT 0x40000340
    # Verify 0x4000081C -> 0x400007F4 reads ZERO incoming caller-saved regs/flags
    abi_ok = run_verifier_e2e(app, clobber_at_340=True, clobber_r6=False)
    abi_r6_mut = run_verifier_e2e(app, clobber_at_340=True, clobber_r6=True)
    check(
        "P2-01",
        abi_ok["outcome"] == "ACCEPT" and abi_ok["reached_344"] and abi_ok["regs_at_81c"].get("r6") == 0x40000AD0,
        f"clobbering r0..r3/ip/NZCV at 0x40000340 -> real 0x4000081C -> 0x40000344 -> Stage-9 {abi_ok['outcome']}",
    )
    check(
        "M-06",
        abi_r6_mut["outcome"].startswith("FAULT:"),
        f"clobbering live r6 at 0x40000340 breaks verifier as expected ({abi_r6_mut['outcome']})",
    )

    # P2-02: Stock cave [0x400006C8, 0x40000724) census
    cave_words = struct.unpack_from("<23I", app, 0x6C8)
    all_nonzero = all(w != 0 for w in cave_words)
    cave_b = scan_direct_branches(app, APP_BASE, 0x400006C8, 0x40000724)
    cave_lit = scan_literals(app, APP_BASE, 0x400006C0, 0x40000728)
    b00_val = u32(app, 0xB00)
    check(
        "P2-02",
        all_nonzero
        and cave_b == [(0x40000370, 0x400006C8), (0x400006CC, 0x40000710)]
        and len(cave_lit) == 0
        and b00_val == 6,
        f"23 cave words non-zero={all_nonzero}, B/BL refs={[(hex(a),hex(t)) for a,t in cave_b]}, "
        f"lit_refs={len(cave_lit)}, [0x40000B00]={b00_val}",
    )

    # P2-03: Design A1 PABT + Design A2 encoding/delta + thrMboot 0x700 stack
    mu_a1 = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    # Do NOT map VA 0x0..0x10000 (simulating L1[0]=0 after 0x40003B34 bl 0x40001840)
    mu_a1.mem_map(0x4000F000, 0x1000)
    mu_a1.mem_write(0x4000F290, struct.pack("<II", 0xE30331D8, 0xE12FFF33))  # movw r3,#0x31d8; blx r3
    a1_errno = None
    try:
        mu_a1.emu_start(0x4000F290, 0x4000F298, count=10)
    except UcError as exc:
        a1_errno = exc.errno
    a2_patches = [
        (0x4000F270, [0xF10C00C0, 0xE3A02000, 0xE3A03201, 0xE5C32A30, 0xEBFFC979, 0xE3A00000, 0xEB006E5C, 0xE30331D8, 0xE12FFF33]),
        (0x4000F35C, [0xEAFFFFC3]),
    ]
    a2_tgts_ok = (
        decode_branch_target(0xEBFFC979, 0x4000F280) == 0x4000186C
        and decode_branch_target(0xEB006E5C, 0x4000F288) == 0x4002AC00
        and decode_branch_target(0xEAFFFFC3, 0x4000F35C) == 0x4000F270
    )
    app_a2 = bytearray(app)
    for va, ws in a2_patches:
        for i, w in enumerate(ws):
            struct.pack_into("<I", app_a2, va - APP_BASE + 4 * i, w)
    a2_c1 = sum(app_a2[:0x40000]) & 0xFFFF
    a2_c2 = sum(app_a2[0x40000:]) & 0xFFFF
    thrmboot_stk = u32(app, 0xF3EC)  # mov r3, #0x700 (0xE3A03C07)
    check(
        "P2-03",
        a1_errno == UC_ERR_FETCH_UNMAPPED
        and mu_a1.reg_read(UC_ARM_REG_PC) == 0x31D8
        and a2_tgts_ok
        and a2_c1 == 0x38BE
        and a2_c2 == 0x3FA3
        and thrmboot_stk == 0xE3A03C07,
        f"A1 PABT at 0x{mu_a1.reg_read(UC_ARM_REG_PC):x} (errno={a1_errno}), A2 c1={a2_c1:#x} c2={a2_c2:#x}, thrMboot stk insn=0x{thrmboot_stk:08x} (mov r3,#0x700)",
    )

    # P2-04 & Mutant M-07: [0x1000003C] census, PA-0 ch3 0x2FFC->0xAF00 trap, RTC[0x40..0x53] writer census
    st_pa0 = find_base_imm_accesses(pa0, 0, 0x10000000, 0x3C, is_load=False)
    st_upd = find_base_imm_accesses(upd, APP_BASE, 0x10000000, 0x3C, is_load=False)
    st_app = find_base_imm_accesses(app, APP_BASE, 0x10000000, 0x3C, is_load=False)
    ld_all = (
        find_base_imm_accesses(pa0, 0, 0x10000000, 0x3C, is_load=True)
        + find_base_imm_accesses(upd, APP_BASE, 0x10000000, 0x3C, is_load=True)
        + find_base_imm_accesses(app, APP_BASE, 0x10000000, 0x3C, is_load=True)
    )
    mut_base = (
        find_base_imm_accesses(pa0, 0, 0x10000004, 0x3C, is_load=False)
        + find_base_imm_accesses(upd, APP_BASE, 0x10000004, 0x3C, is_load=False)
        + find_base_imm_accesses(app, APP_BASE, 0x10000004, 0x3C, is_load=False)
    )
    ch3_trap_ok = (
        decode_branch_target(u32(pa0, 0x302C), 0x302C) == 0xAF00
        and u32(pa0, 0x3030) == 0xE3500000
        and u32(pa0, 0x303C) == 0x0A000000
        and decode_branch_target(u32(pa0, 0x303C), 0x303C) == 0x3044
        and decode_branch_target(u32(pa0, 0x3040), 0x3040) == 0xD9C
    )
    # RTC scratch driver: 0x40028584 / 0x40028608 maps offsets 6..25 via +0x3A -> RTC[0x40..0x53]
    rtc_drv_ok = u32(app, 0x285E8) == 0xE281103A and u32(app, 0x28668) == 0xE281103A
    # Sole direct caller of 0x40028608 is 0x400414B0 (in 0x4004148C), whose sole direct caller is 0x40041C38 (r1=0, r2=6)
    c_28608 = [a for a, _ in scan_direct_branches(app, APP_BASE, 0x40028608, 0x4002860C)]
    c_4148c = [a for a, _ in scan_direct_branches(app, APP_BASE, 0x4004148C, 0x40041490)]
    c_41c38_args = u32(app, 0x41C30) == 0xE3A01000 and u32(app, 0x41C34) == 0xE3A02006
    # Check UPD has zero RTC bridge writes to 0x40..0x52 (check 0x10000988 stores in UPD)
    upd_988 = find_base_imm_accesses(upd, APP_BASE, 0x10000000, 0x988, is_load=False)
    check(
        "P2-04",
        st_pa0 == []
        and st_upd == [0x4000106C]
        and st_app == [0x400005C8, 0x4000F28C, 0x4000F358]
        and ld_all == []
        and ch3_trap_ok
        and rtc_drv_ok
        and c_28608 == [0x400414B0]
        and c_4148c == [0x40041C38]
        and c_41c38_args,
        f"[0x1000003C] stores={len(st_upd)+len(st_app)} loads=0; ch3_trap={ch3_trap_ok}; "
        f"RTC[0x40..0x53] sole writer 0x40041C38 writes only 0..5 (UPD 0x988 stores={len(upd_988)})",
    )
    check("M-07", mut_base == [], f"[0x1000003C] base mutant (0x10000004) returned {len(mut_base)} hits")

    # P2-05: CRITICAL CHECK — APP 0x40057484 stage placement (Stage 9!) & zero OS locks / .bss globals
    ranges = derive_stage_ranges(app)
    in_s9 = any(s * 0x200 <= 0x57484 < e * 0x200 for s, e in ranges[0])
    in_s11 = any(s * 0x200 <= 0x57484 < e * 0x200 for s, e in ranges[1])
    # Inspect all B/BL inside [0x40057484, 0x40057520)
    rtc_wr_calls = [
        (va, tgt)
        for va, tgt in scan_direct_branches(app[0x57484:0x57520], 0x40057484, 0, 0xFFFFFFFF)
        if not (0x40057484 <= tgt < 0x40057520)
    ]
    # Only external call is timeout printf 0x40004064; zero .bss literals (only string literal at 0x40057520)
    rtc_wr_lits = [u32(app, off) for off in range(0x57520, 0x57524, 4)]
    no_bss_lits = all(not (0x40E37C00 <= w < 0x42000000) for w in rtc_wr_lits)
    # Check PA-0 0xAC4C (push {r3,lr} at 0xAC4C) and 0xAB64 (push {r4,lr} at 0xAB70)
    pa0_rtc_abi = u32(pa0, 0xAC4C) == 0xE92D4008 and u32(pa0, 0xAB70) == 0xE92D4010
    check(
        "P2-05",
        in_s9 and not in_s11 and rtc_wr_calls == [(0x400574AC, 0x40004064)] and no_bss_lits and pa0_rtc_abi,
        f"0x40057484 in Stage 9={in_s9} (Stage 11={in_s11}), ext_calls={[(hex(a),hex(t)) for a,t in rtc_wr_calls]}, "
        f"zero .bss={no_bss_lits}, PA-0 0xAC4C/0xAB64 AAPCS={pa0_rtc_abi}",
    )

    # P2-06 & Mutants M-08, M-09: Design B (& B+) full encodings + Unicorn end-to-end emulation
    b_patches = [
        (0x40000340, [0xEB0000E0]),
        (
            0x400006C8,
            [
                0xE92D4010, 0xE30A4C4C, 0xE3A00048, 0xE12FFF34, 0xE35000A5, 0x1A00000C,
                0xE3A00049, 0xE12FFF34, 0xE350005A, 0x1A000008, 0xE30A4B64, 0xE3A00048,
                0xE3A01000, 0xE12FFF34, 0xE3A00049, 0xE3A01000, 0xE12FFF34, 0xE8BD4010,
                0xEA00001C, 0xE8BD4010, 0xEA00003F,
            ],
        ),
        (0x4000F270, [0xE3A00048, 0xE3A010A5, 0xEB012081, 0xE3A00049, 0xE3A0105A, 0xEB01207E, 0xEA000030]),
        (0x4000F33C, [0xEAFFFFCB]),
    ]
    b_branch_checks = [
        (0x40000340, 0xEB0000E0, 0x400006C8),
        (0x400006DC, 0x1A00000C, 0x40000714),
        (0x400006EC, 0x1A000008, 0x40000714),
        (0x40000710, 0xEA00001C, 0x40000788),
        (0x40000718, 0xEA00003F, 0x4000081C),
        (0x4000F278, 0xEB012081, 0x40057484),
        (0x4000F284, 0xEB01207E, 0x40057484),
        (0x4000F288, 0xEA000030, 0x4000F350),
        (0x4000F33C, 0xEAFFFFCB, 0x4000F270),
        (0x4000214C, 0xEA003447, 0x4000F270),  # B+
    ]
    b_br_ok = all(decode_branch_target(w, va) == exp for va, w, exp in b_branch_checks)
    app_b = bytearray(app)
    for va, ws in b_patches:
        for i, w in enumerate(ws):
            struct.pack_into("<I", app_b, va - APP_BASE + 4 * i, w)
    app_bp = bytearray(app_b)
    struct.pack_into("<I", app_bp, 0x214C, 0xEA003447)

    # Emulate thrMboot trigger from both 0x4000F270 and 0x4000F33C
    def emu_b_trigger(start_va: int, img: bytearray) -> tuple[dict[int, int], int, int]:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x10000000, 0x10000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x01000000)
        mu.mem_write(0x40000000, bytes(img))
        mu.mem_write(0x10000980, bytes([2]))
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F800)
        rtc: dict[int, int] = {}
        reg_lat = [0]
        val_lat = [0]
        reset_val = [0]

        def hk_r(uc, access, addr, size, val, ud):
            if addr == 0x10000980:
                uc.mem_write(0x10000980, bytes([2]))

        def hk_w(uc, access, addr, size, val, ud):
            if addr == 0x10000988:
                reg_lat[0] = val & 0xFF
            elif addr == 0x1000098A:
                val_lat[0] = val & 0xFF
            elif addr == 0x10000984 and (val & 0xFF) == 1:
                rtc[reg_lat[0]] = val_lat[0]
            elif addr == 0x1000003C:
                reset_val[0] = val

        mu.hook_add(UC_HOOK_MEM_READ, hk_r)
        mu.hook_add(UC_HOOK_MEM_WRITE, hk_w)
        mu.emu_start(start_va, 0x4000F35C, count=5000)
        return rtc, reset_val[0], mu.reg_read(UC_ARM_REG_PC)

    rtc_t1, rst1, pc_t1 = emu_b_trigger(0x4000F270, app_b)
    rtc_t2, rst2, pc_t2 = emu_b_trigger(0x4000F33C, app_b)
    # Emulate verifier after warm reset -> enters SPBoot> and one-shot clears RTC[0x48..0x49]
    b_res1 = run_verifier_e2e(app_b, rtc_regs=rtc_t1)
    # Immediate re-run (j 0x40000200) -> falls through to 0x4000081C -> 0x40000344 -> ACCEPT
    b_res2 = run_verifier_e2e(app_b, rtc_regs=b_res1["rtc"])
    # Mutant M-08: partial magic (0xA5, 0x00) -> must NOT trigger SPBoot>
    b_m8 = run_verifier_e2e(app_b, rtc_regs={0x48: 0xA5, 0x49: 0x00})
    # Mutant M-09: address mutant writing RTC[0x4A] instead of RTC[0x48] -> must NOT trigger SPBoot>
    app_b_mut = bytearray(app_b)
    struct.pack_into("<I", app_b_mut, 0xF270, 0xE3A0004A)  # mov r0, #0x4A
    rtc_m9, _, _ = emu_b_trigger(0x4000F270, app_b_mut)
    b_m9 = run_verifier_e2e(app_b, rtc_regs=rtc_m9)

    b_c1 = sum(app_b[:0x40000]) & 0xFFFF
    bp_c1 = sum(app_bp[:0x40000]) & 0xFFFF
    check(
        "P2-06",
        b_br_ok
        and rtc_t1 == {0x48: 0xA5, 0x49: 0x5A}
        and rst1 == 1
        and pc_t1 == 0x4000F35C
        and rtc_t2 == {0x48: 0xA5, 0x49: 0x5A}
        and rst2 == 1
        and pc_t2 == 0x4000F35C
        and b_res1["outcome"] == "SPBOOT"
        and b_res1["rtc"] == {0x48: 0, 0x49: 0}
        and b_res2["outcome"] == "ACCEPT"
        and b_res2["reached_344"]
        and b_c1 == 0x383F
        and bp_c1 == 0x35BE,
        f"Design B branches={b_br_ok}, trigger->reset->SPBoot>(cleared={b_res1['rtc']})->re-run({b_res2['outcome']}), "
        f"c1 B={b_c1:#x} B+={bp_c1:#x}",
    )
    check("M-08", b_m8["outcome"] == "ACCEPT", f"Design B partial magic (0xA5,0x00) rejected -> {b_m8['outcome']}")
    check("M-09", b_m9["outcome"] == "ACCEPT", f"Design B RTC addr mutant (0x48->0x4A) rejected -> {b_m9['outcome']}")

    # P2-07: Design C GPIO button decode across APP 0x40122EF4, PreBoot 0x400DF3F4, FWUP 0x40499130, UPD 0x4006573C/0x4008E510
    # APP 0x40122EF4: r4=[0x40122FBC]=0x1000A000 -> ldrb r2,[r4,#0x10E]; eor #2; ubfx #1,#1; bfi r3,#0,#1 (bit 0 = SNAP2)
    #                 r2=[0x40122FC4]=0x10009000 -> ldrb r2,[r2,#0x3C]; eor #0x20; ubfx #5,#1; bfi r3,#0xE,#1 (bit 14 = PLAYBACK)
    app_btn_ok = (
        u32(app, 0x122FBC) == 0x1000A000
        and u32(app, 0x122FC4) == 0x10009000
        and u32(app, 0x122F1C) == 0xE5D4210E
        and u32(app, 0x122F24) == 0xE2222002
        and u32(app, 0x122F7C) == 0xE5D2203C
        and u32(app, 0x122F84) == 0xE2222020
    )
    preboot_ok = (
        decode_branch_target(u32(app, 0xDF3F4), 0x400DF3F4) == 0x40122EF4
        and u32(app, 0xDF3FC) == 0xE3130001  # tst r3, #1 (SNAP2)
        and u32(app, 0xDF424) == 0xE3130901  # tst r3, #0x4000 (PLAYBACK)
    )
    fwup_btn_ok = u32(app, 0x49913C) == 0xE5D5303C and u32(app, 0x499140) == 0xE2033020
    # UPD GPIO HAL table at 0x4008E510 + 0xE0: group 0 -> 0x40074350 ([0x1000903C]), group 5 -> 0x40073150 ([0x1000A10C])
    upd_g0_fn = u32(upd, 0x8E510 + 0xE0 + 0 * 4)
    upd_g5_fn = u32(upd, 0x8E510 + 0xE0 + 5 * 4)
    upd_btn_ok = (
        upd_g0_fn == 0x40074350
        and upd_g5_fn == 0x40073150
        and u32(upd, 0x73154) == 0xE593310C
        and u32(upd, 0x73160) == 0x1000A000
    )
    check(
        "P2-07",
        app_btn_ok and preboot_ok and fwup_btn_ok and upd_btn_ok,
        f"PLAYBACK=[0x1000903C].b5(active-LOW) & SHUTTER_S2=[0x1000A10E].b1(active-LOW) confirmed across APP/PreBoot/FWUP/UPD",
    )

    # P2-08: CRITICAL ADVERSARIAL MMU & CLOCK-GATING AUDIT AT 0x40000340
    # Verify UPD L1[0x100] = 0x10010417 (maps 0x10000000..0x100FFFFF) and PA-0 L1[0x100] = 0x10010417
    upd_l1_mmio = u32(upd, 0x69C) == 0x10010417 and u32(upd, 0x608) == 0xE5832400
    pa0_l1_mmio = 0x10010417 in [val for _, val in scan_literals(pa0, 0, 0x10010417, 0x10010418)]
    # Clock-gate masks:
    # PA-0 0x48C..0x4AC: [0x60]=0x07, [0x64]=0x088B0005, [0x68]=0x00010000, [0x6C]=0x00000200
    pa0_clk_ok = (
        u32(pa0, 0x48C) == 0xE3A01007
        and u32(pa0, 0x494) == 0xE3001005
        and u32(pa0, 0x498) == 0xE340188B
        and u32(pa0, 0x4A0) == 0xE3A01801
        and u32(pa0, 0x4A8) == 0xE3A01C02
    )
    # UPD only adds [0x10000064] |= 0x40 at 0x4001241C/20 (0 writes to [0x68]/[0x6C])
    upd_68_w = find_base_imm_accesses(upd, APP_BASE, 0x10000000, 0x68, is_load=False)
    upd_6c_w = find_base_imm_accesses(upd, APP_BASE, 0x10000000, 0x6C, is_load=False)
    upd_dma_clk = u32(upd, 0x1241C) == 0xE3822040 and u32(upd, 0x12420) == 0xE5832064
    # APP post-0x40003B30 disables 0x777C0EA8 (bank 0), 0xFE72BDDF (bank 1), 0xFE0E (bank 2) -> leaves extra bits ON vs PA-0+UPD
    app_dis0 = u32(app, 0x3B78)
    app_dis1 = u32(app, 0x3B7C)
    app_post_64 = (~0x1000 & ~app_dis0) & 0xFFFFFFFF
    app_post_68 = (~app_dis1) & 0xFFFFFFFF
    app_post_6c = (~0xFFFF0001 & ~0xFE0E) & 0xFFFFFFFF
    delta_64 = app_post_64 & ~(0x088B0005 | 0x40)
    delta_68 = app_post_68 & ~0x00010000
    delta_6c = app_post_6c & ~0x00000200
    # APP standby_ex.c (0x403291C8..0x403292B0) explicitly brackets [0x10009030..0x10009B01] reads with bit 22 (0x400000)
    standby_bit22 = (
        u32(app, 0x3291C8) == 0xE3A00501
        and decode_branch_target(u32(app, 0x3291D0), 0x403291D0) == 0x4000B608
        and u32(app, 0x3292C4) == 0x10009000
    )
    check(
        "P2-08",
        upd_l1_mmio
        and pa0_l1_mmio
        and pa0_clk_ok
        and upd_dma_clk
        and upd_68_w == []
        and upd_6c_w == []
        and delta_64 == 0x8000E112
        and delta_68 == 0x018C4220
        and delta_6c == 0x000001F0
        and standby_bit22,
        f"MMU maps L1[0x100]=0x10010417 (PA0+UPD); clock-gate delta APP-vs-(PA0+UPD): "
        f"[0x64]+={delta_64:#x} [0x68]+={delta_68:#x} [0x6C]+={delta_6c:#x}; standby_ex bit22={standby_bit22}",
    )

    # P2-09 & Mutants M-10, M-11, M-12: Design C full encodings + Unicorn e2e from 0x40000338 through 0x4000081C -> 0x40000344 -> Stage 9
    c_words = [
        0xE3A00201, 0xE2801A09, 0xE5D1203C, 0xE3120020, 0x1A00004F,
        0xE2800A0A, 0xE5D0210E, 0xE3120002, 0x1A00004B,
        0xEC53CF0E, 0xE5D1203C, 0xE5D0310E, 0xE3120020, 0x03130002,
        0x1A000045, 0xEC532F0E, 0xE042200C, 0xE3520852, 0x3AFFFFF6,
        0xEA00001B,
    ]
    c_branch_checks = [
        (0x40000340, 0xEB0000E0, 0x400006C8),
        (0x400006D8, 0x1A00004F, 0x4000081C),
        (0x400006E8, 0x1A00004B, 0x4000081C),
        (0x40000700, 0x1A000045, 0x4000081C),
        (0x40000710, 0x3AFFFFF6, 0x400006F0),
        (0x40000714, 0xEA00001B, 0x40000788),
    ]
    c_br_ok = all(decode_branch_target(w, va) == exp for va, w, exp in c_branch_checks)
    app_c = bytearray(app)
    struct.pack_into("<I", app_c, 0x340, 0xEB0000E0)
    for i, w in enumerate(c_words):
        struct.pack_into("<I", app_c, 0x6C8 + 4 * i, w)

    # 1. Normal boot (0xFF, 0xFF): exact 6 extra insns, 0 stack writes, full Stage-9 ACCEPT
    c_norm = run_verifier_e2e(app_c, gpio_seq=[(0x1000, 0xFF, 0xFF)])
    # 2. PLAYBACK only (0xDF, 0xFF) -> ACCEPT
    c_play = run_verifier_e2e(app_c, gpio_seq=[(0x1000, 0xDF, 0xFF)])
    # 3. SHUTTER S2 only (0xFF, 0xFD) -> ACCEPT
    c_shut = run_verifier_e2e(app_c, gpio_seq=[(0x1000, 0xFF, 0xFD)])
    # 4. Early release at ~111 ms (0x2E0000 < 0x520000) -> ACCEPT
    c_early = run_verifier_e2e(
        app_c,
        gpio_seq=[
            (0x1000, 0xDF, 0xFD),       # start mrrc
            (0x002E1000, 0xDF, 0xFD),   # poll 1: < 0x520000, still held (next read sees release)
            (0x002E2000, 0xFF, 0xFD),   # released -> exit to 0x4000081C
        ],
    )
    # 5. Both held >= 199 ms across 32-bit CNTPCT wrap (0xFFFFF000 -> 0x00520000, elapsed 0x521000) -> SPBOOT
    c_trig = run_verifier_e2e(
        app_c,
        gpio_seq=[
            (0xFFFFF000, 0xDF, 0xFD),   # start mrrc
            (0x00100000, 0xDF, 0xFD),   # elapsed 0x101000 < 0x520000
            (0x00520000, 0xDF, 0xFD),   # elapsed 0x521000 >= 0x520000 -> trigger!
        ],
    )
    # Mutant M-10: base 0x10009000 -> 0x10008000 (0xE2801A08)
    app_c_m10 = bytearray(app_c)
    struct.pack_into("<I", app_c_m10, 0x6CC, 0xE2801A08)
    # Set [0x1000803C] = 0xFF via unpressed default? Uninitialized MMIO is 0x00!
    # Wait: on real hardware an unpressed reg has bit 5 = 1; write 0xFF to 0x1000803C & 0x1000B10E in mutant tests!
    # Let's test M-10/M-11 with a dedicated helper that initializes 0x1000803C=0xFF and 0x1000B10E=0xFF!
    def run_c_mutant(mut_img: bytearray) -> str:
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x0, 0x10000)
        mu.mem_write(0x0, pa0)
        mu.mem_map(0x10000000, 0x20000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x40000000, 0x01000000)
        mu.mem_write(0x40000000, bytes(mut_img))
        mu.mem_write(0x3F00000C, struct.pack("<I", 0x01000000))
        mu.mem_write(0x3F00001C, struct.pack("<I", APP_SIZE))
        mu.mem_write(0x10004054, struct.pack("<H", 0x0100))
        # Both buttons held on REAL regs, unpressed (0xFF) on shifted regs
        mu.mem_write(0x1000903C, bytes([0xDF]))
        mu.mem_write(0x1000A10E, bytes([0xFD]))
        mu.mem_write(0x1000803C, bytes([0xFF]))
        mu.mem_write(0x1000B10E, bytes([0xFF]))
        mu.reg_write(UC_ARM_REG_SP, 0x3F00F800)
        mu.reg_write(UC_ARM_REG_LR, SENTINEL_RET)
        out = ["RUNNING"]
        t_step = [0]

        def hk(uc, addr, sz, ud):
            if 0x400006C8 <= addr < 0x40000724:
                w = u32(mut_img, addr - APP_BASE)
                if w == 0xEC53CF0E:
                    uc.reg_write(UC_ARM_REG_IP, 0x1000)
                    uc.reg_write(UC_ARM_REG_R3, 0)
                    uc.reg_write(UC_ARM_REG_PC, addr + 4)
                elif w == 0xEC532F0E:
                    t_step[0] += 0x600000
                    uc.reg_write(UC_ARM_REG_R2, 0x1000 + t_step[0])
                    uc.reg_write(UC_ARM_REG_R3, 0)
                    uc.reg_write(UC_ARM_REG_PC, addr + 4)
            elif addr == 0x4000081C:
                out[0] = "REJECT_81C"
                uc.emu_stop()
            elif addr == 0x31D8:
                out[0] = "SPBOOT"
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hk)
        mu.emu_start(0x40000338, 0x40000790, count=50000)
        return out[0]

    app_c_m11 = bytearray(app_c)
    struct.pack_into("<I", app_c_m11, 0x6DC, 0xE2800A0B)  # 0x1000A000 -> 0x1000B000
    app_c_m12 = bytearray(app_c)
    struct.pack_into("<I", app_c_m12, 0x6D4, 0xE3120010)  # tst r2, #0x20 -> #0x10 (bit 4 is 1 in 0xDF!)

    m10_out = run_c_mutant(app_c_m10)
    m11_out = run_c_mutant(app_c_m11)
    m12_out = run_c_mutant(app_c_m12)

    c_c1 = sum(app_c[:0x40000]) & 0xFFFF
    c_c2 = sum(app_c[0x40000:]) & 0xFFFF
    check(
        "P2-09",
        c_br_ok
        and c_norm["outcome"] == "ACCEPT"
        and c_norm["reached_344"]
        and c_norm["cave_insns"] == 6
        and c_norm["cave_stack_writes"] == 0
        and c_norm["regs_at_81c"]["r6"] == 0x40000AD0
        and c_norm["regs_at_81c"]["lr"] == 0x40000344
        and c_play["outcome"] == "ACCEPT"
        and c_shut["outcome"] == "ACCEPT"
        and c_early["outcome"] == "ACCEPT"
        and c_trig["outcome"] == "SPBOOT"
        and c_c1 == 0x3137
        and c_c2 == 0x3FA3,
        f"Design C branches={c_br_ok}, normal=ACCEPT(6 insns, 0 stk writes), play={c_play['outcome']}, "
        f"shut={c_shut['outcome']}, early={c_early['outcome']}, wrap_trig={c_trig['outcome']}, c1={c_c1:#x} c2={c_c2:#x}",
    )
    check("M-10", m10_out == "REJECT_81C", f"Design C Group-0 base mutant (0x10009000->0x10008000) rejected ({m10_out})")
    check("M-11", m11_out == "REJECT_81C", f"Design C Group-5 base mutant (0x1000A000->0x1000B000) rejected ({m11_out})")
    check("M-12", m12_out == "REJECT_81C", f"Design C PLAYBACK bit-mask mutant (#0x20->#0x10) rejected ({m12_out})")

    # P2-10: Independent fresh-code flash_gate-equivalent verification for A2, B, B+, C
    # Re-compute container sum 0x1FC fixup, all 6 stage sums, overwritten check, blank-space check, MODEL_BASIS overlap
    model_basis = [(0x0, 0x954), (0xB00, 0xB94), (0xBAC, 0xBC0), (0xEFE4, 0xF384), (0x29314, 0x2A200)]
    overwritten = [(0xE37C00, APP_SIZE), (0xAD0, 0xAE0), (0xBC0, 0xBD0), (0xC00, 0xC44), (0xC80, 0xEA4)]
    # Verify stock container sum over [0, FPU_SUM_END) == 0
    fpu_padded = fpu[:FPU_SUM_END] + bytes(-FPU_SUM_END % 4)
    w_arr = array("I", fpu_padded)
    if sys.byteorder == "big":
        w_arr.byteswap()
    stock_csum = sum(w_arr) & 0xFFFFFFFF

    def fresh_gate_eval(mod_app: bytearray) -> tuple[bool, bool, bool, bool]:
        diff_offs = [i for i in range(APP_SIZE) if mod_app[i] != app[i]]
        # 1. All 6 stage sums match expected
        s_ok = calc_stage_sums(mod_app, ranges) == list(struct.unpack_from("<6I", mod_app, 0xB94))
        # 2. Zero overlap with overwritten startup regions
        ov_ok = all(not any(s <= i < e for s, e in overwritten) for i in diff_offs)
        # 3. Zero stock-zero 32-bit words modified (no "new content in blank space")
        mod_words = {i & ~3 for i in diff_offs}
        blank_ok = all(u32(app, w) != 0 for w in mod_words)
        # 4. Expected MODEL_BASIS overlap (causes INCONCLUSIVE exit 3)
        basis_hit = any(any(s <= i < e for s, e in model_basis) for i in diff_offs)
        return s_ok, ov_ok, blank_ok, basis_hit

    g_a2 = fresh_gate_eval(app_a2)
    g_b = fresh_gate_eval(app_b)
    g_bp = fresh_gate_eval(app_bp)
    g_c = fresh_gate_eval(app_c)
    check(
        "P2-10",
        stock_csum == 0
        and g_a2 == (True, True, True, True)
        and g_b == (True, True, True, True)
        and g_bp == (True, True, True, True)
        and g_c == (True, True, True, True),
        f"stock_csum=0; A2/B/B+/C all pass 6 stage sums, 0 overwritten, 0 blank-space, MODEL_BASIS overlap -> exit 3",
    )

    # P2-11: Cross-task consistency checks (T-512 vs T-513 vs T-514)
    # 1. T-514 prescaler discovery: 0x6977 = 26999 = (27_000_000 // 1000) - 1 (refuting T-513 §5.1 "magic 0x6977" wording)
    prescaler_ok = (
        u32(pa0, 0x2CF4) == 0xE306C977  # movw ip, #0x6977 in PA-0 0x2CEC
        and (27_000_000 // 1000 - 1) == 0x6977
    )
    # 2. T-513 correction of T-512's 0x401EB2F8 label: strings around 0x401EB3B0 are USB vendor loader (pispBuf/pimemBuf)
    str_isp = app[0xB18174 : 0xB18174 + 13] == b"pispBuf = %x\n"
    # 3. T-514 damage FW1 checksum1 (+2) guard non-collision for A2, B, B+, C vs stock 0x3828
    c1_stock = 0x3828
    no_plus2_coll = all(
        c1 != ((c1_stock + 2) & 0xFFFF) and c1_stock != ((c1 + 2) & 0xFFFF)
        for c1 in (a2_c1, b_c1, bp_c1, c_c1)
    )
    # 4. T-513 Step 1 contradiction with T-512 §3.3: stock SetupMenuVersionUpCheck rejects 2.00.06 -> 2.00.06
    #    (already proven in P1-04: r_stock == 1 without V3!)
    step1_needs_v3 = u32(app_c, 0x486228) == 0xE3530006
    check(
        "P2-11",
        prescaler_ok and str_isp and no_plus2_coll and step1_needs_v3,
        f"0x6977=26999 prescaler={prescaler_ok}, 0x401EB2F8=USB-vendor-ISP={str_isp}, "
        f"T-514 +2 guard collision-free={no_plus2_coll}, Step-1-without-V3-blocks-menu-revert={step1_needs_v3}",
    )


def main() -> int:
    blobs = load_verified_inputs()
    print("Hash gate PASS: all 4 primary binaries verified.")
    run_part1(blobs)
    run_part2(blobs)
    print(f"SUMMARY: {PASS_CNT} PASS, {FAIL_CNT} FAIL")
    return 0 if FAIL_CNT == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
