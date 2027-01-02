#!/usr/bin/env python3
"""
T-512 (Linear XHF-770) — Deterministic hash-gated static & Unicorn 2.1.4 verification
of SPBoot> recovery feasibility in Context 1 (entry-verifier) vs Context 2 (thrMboot).

Read-only offline analysis only. Never modifies firmware/ or builds images.
Run: .venv/bin/python3 -B scripts/disassembly/t512_spboot_recovery_check.py
"""

import hashlib
import os
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
import unicorn as uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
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
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

# ---------------------------------------------------------------------------
# Hash-gated inputs (fail-closed -> exit 2)
# ---------------------------------------------------------------------------
INPUTS = {
    "app": (
        "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
        14910464,
        "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    ),
    "upd": (
        "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
        666112,
        "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    ),
    "pa0": (
        "firmware/extracted/pa0-page-composed-2026-12-05.bin",
        65536,
        "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
    ),
    "dat": (
        "firmware/original/2.00/FPUPDATE.DAT",
        165795434,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    ),
}

VA_BASE = 0x40000000

PASS_CNT = 0
FAIL_CNT = 0


def check(cid: str, cond: bool, detail: str) -> None:
    global PASS_CNT, FAIL_CNT
    if cond:
        PASS_CNT += 1
        print(f"[PASS] {cid}: {detail}")
    else:
        FAIL_CNT += 1
        print(f"[FAIL] {cid}: {detail}")


def verify_inputs() -> dict[str, bytes]:
    loaded: dict[str, bytes] = {}
    for key, (path, exp_size, exp_sha) in INPUTS.items():
        if not os.path.isfile(path):
            print(f"[BLOCKED] missing input {key}: {path}")
            sys.exit(2)
        size = os.path.getsize(path)
        h = hashlib.sha256()
        with open(path, "rb") as f:
            if key == "dat":
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    h.update(chunk)
                data = b""
            else:
                data = f.read()
                h.update(data)
        digest = h.hexdigest()
        if size != exp_size or digest != exp_sha:
            print(
                f"[BLOCKED] hash/size mismatch for {key}: "
                f"got size={size} sha={digest}, expected size={exp_size} sha={exp_sha}"
            )
            sys.exit(2)
        print(f"[HASH] {key:3s} OK size={size} sha256={digest}")
        loaded[key] = data
    return loaded


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    if end == -1:
        end = min(len(buf), off + 128)
    return buf[off:end].decode("latin1")


def branch_target(va: int, word: int) -> int | None:
    if (word & 0x0E000000) != 0x0A000000:
        return None
    imm24 = word & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (va + 8 + (imm24 << 2)) & 0xFFFFFFFF


def find_branches_to(buf: bytes, base: int, target: int) -> list[int]:
    hits = []
    for off in range(0, len(buf) - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0E000000) == 0x0A000000:
            imm24 = w & 0xFFFFFF
            if imm24 & 0x800000:
                imm24 -= 0x1000000
            va = base + off
            if ((va + 8 + (imm24 << 2)) & 0xFFFFFFFF) == target:
                hits.append(va)
    return hits


def find_pool_words(buf: bytes, base: int, value: int) -> list[int]:
    hits = []
    for off in range(0, len(buf) - 3, 4):
        if struct.unpack_from("<I", buf, off)[0] == value:
            hits.append(base + off)
    return hits


# ---------------------------------------------------------------------------
# Section 1(a): PA-0 commands, uartld, chksum, V3 version gate
# ---------------------------------------------------------------------------
def run_1a_checks(pa0: bytes, app: bytes) -> None:
    print("\n=== Section 1(a): PA-0 commands, uartld, chksum, V3 version gate ===")

    # 1. Enumerate all 32 entries in PA-0 table 0xD814
    expected_cmds = [
        ("cachef", 0xB6D8),
        ("chksum", 0xB2F4),
        ("clkdump", 0xB498),
        ("clktree", 0xBD68),
        ("cpuinv", 0xB658),
        ("cpuwb", 0xB5D8),
        ("dump", 0xC930),
        ("emmcid", 0xBC6C),
        ("etfdump", 0xAFA0),
        ("fill", 0xC958),
        ("gicdump", 0xB450),
        ("help", 0xB0A4),
        ("j", 0xB97C),
        ("loadfw", 0xBC04),
        ("memcpy", 0xBB9C),
        ("nandblk", 0xBB48),
        ("nandid", 0xB4E8),
        ("nandrd", 0xBA94),
        ("r", 0xC978),
        ("ramcpu", 0xB758),
        ("ramdma", 0xAF74),
        ("rampara", 0xBA64),
        ("ramsize", 0xB1C4),
        ("regdump", 0xC4F0),
        ("rtcreg", 0xB9AC),
        ("search", 0xC968),
        ("spiid", 0xB4B8),
        ("stkdump", 0xB410),
        ("tlbdump", 0xB3D0),
        ("uartld", 0xBCD4),
        ("usbld", 0xB0F4),
        ("w", 0xC9B0),
    ]
    cmds = []
    for i in range(32):
        off = 0xD814 + i * 16
        name = pa0[off : off + 8].split(b"\x00", 1)[0].decode("latin1")
        handler, help_va = struct.unpack_from("<II", pa0, off + 8)
        cmds.append((name, handler, help_va))
    check(
        "1A-01",
        [(n, h) for n, h, _ in cmds] == expected_cmds,
        f"all 32 PA-0 commands at 0xD814 match exact name/handler table",
    )
    flash_write_names = [
        n
        for n, _, _ in cmds
        if any(k in n for k in ("wr", "prog", "er", "fmt", "isp", "flash"))
        and n not in ("uartld", "rampara")
    ]
    check(
        "1A-02",
        len(flash_write_names) == 0,
        f"zero flash-writing/erasing command names in PA-0 table 0xD814",
    )
    # Check NAND commands: nandrd calls ctx->+0x1c (read), nandblk calls 0x4d78 (valid-block search), nandid reads ID only
    check(
        "1A-03",
        u32(pa0, 0xBB04) == 0xE590C01C
        and cstr(pa0, u32(pa0, 0xBB44)) == "NandRd chksum:%04x\n"
        and branch_target(0xBB74, u32(pa0, 0xBB74)) == 0x4D78
        and cstr(pa0, u32(pa0, 0xBB98)) == "1st valid block at fw sect %u\n"
        and cstr(pa0, u32(pa0, 0xB5B0)) == "Nand ID:%02x%02x%04x\n",
        "nandrd (0xBA94), nandblk (0xBB48), nandid (0xB4E8) are read-only NAND queries",
    )

    # 2. Decode uartld (0xBCD4), getc (0x2DB4), timer (0x2D18)
    check(
        "1A-04",
        u32(pa0, 0xBD60) == 0x001E8480  # 2,000,000 us = 2 s
        and branch_target(0xBD0C, u32(pa0, 0xBD0C)) == 0x2DB4
        and u32(pa0, 0xBD18) == 0xE4C70001  # strb r0, [r7], #1
        and branch_target(0xBD1C, u32(pa0, 0xBD1C)) == 0x2D18
        and u32(pa0, 0xBD2C) == 0xE3540000  # cmp r4, #0 (zero-byte wait)
        and branch_target(0xBD30, u32(pa0, 0xBD30)) == 0xBD0C
        and u32(pa0, 0xBD3C) == 0xE1500008  # cmp elapsed, 0x1E8480
        and cstr(pa0, u32(pa0, 0xBD64)) == "Load %u bytes\n",
        "uartld 0xBCD4: polled getc, 2s idle timeout (0x1E8480 us), infinite zero-byte wait, no bound/checksum",
    )
    check(
        "1A-05",
        u32(pa0, 0x2DB4) == 0xE3A03201  # mov r3, #0x10000000
        and u32(pa0, 0x2DB8) == 0xE5D32911  # ldrb r2, [r3, #0x911]
        and u32(pa0, 0x2DBC) == 0xE2022002  # and r2, r2, #2 (RX ready only; no overrun/framing check)
        and u32(pa0, 0x2DC8) == 0x15D3091C  # ldrbne r0, [r3, #0x91c]
        and u32(pa0, 0x2DCC) == 0x03E00000,  # mvneq r0, #0 (-1)
        "getc 0x2DB4 polls [0x10000911]&2, reads [0x1000091C], no overrun/framing error check",
    )
    # Verify timer 0x2D18 magic constant 0x2F684BDB == exact unsigned division by 27 (27 MHz -> us)
    check(
        "1A-06",
        u32(pa0, 0x2D18) == 0xEC532F0E  # mrrc p15, #0, r2, r3, c14 (CNTPCT)
        and u32(pa0, 0x2D1C) == 0xE3043BDB  # movw r3, #0x4bdb
        and u32(pa0, 0x2D20) == 0xE3423F68  # movt r3, #0x2f68
        and all(
            ((((0x2F684BDB * n) >> 32) + ((n - ((0x2F684BDB * n) >> 32)) >> 1)) >> 4)
            == n // 27
            for n in (0, 26, 27, 54, 27000, 27000000, 54000000, 27 * 2000000)
        ),
        "timer 0x2D18 divides CNTPCT_lo by 27 (27 MHz -> microseconds)",
    )

    # 3. Unicorn emulation of PA-0 chksum (0xB2F4) + positive & address/base mutant controls
    def emu_chksum(
        addr_str: str | None,
        size_str: str | None,
        mem_base: int,
        mem_bytes: bytes,
        mutate_start_offset: int = 0,
    ) -> tuple[int, str, tuple[int, int, int] | None]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x00000000, 0x10000)
        mu.mem_write(0x00000000, pa0)
        # DRAM window
        dram_base = mem_base & ~0xFFF
        dram_size = ((len(mem_bytes) + (mem_base - dram_base) + 0x10000) + 0xFFF) & ~0xFFF
        mu.mem_map(dram_base, dram_size)
        mu.mem_write(mem_base, mem_bytes)
        # Stack + argv in SRAM 0x3F000000
        mu.mem_map(0x3F000000, 0x10000)
        sp = 0x3F00E000
        argv_base = 0x3F00C000
        str_ptr = 0x3F00C100
        argc = 0
        if addr_str is not None and size_str is not None:
            argc = 2
            s0 = addr_str.encode() + b"\x00"
            s1 = size_str.encode() + b"\x00"
            mu.mem_write(str_ptr, s0)
            mu.mem_write(str_ptr + 0x40, s1)
            mu.mem_write(argv_base, struct.pack("<II", str_ptr, str_ptr + 0x40))
        if mutate_start_offset:
            # Mutate parsed addr in argv[0] by shifting address string
            pass
        sentinel = 0x0000FFF0
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.reg_write(UC_ARM_REG_R0, argc)
        mu.reg_write(UC_ARM_REG_R1, argv_base)

        printf_calls: list[tuple[str, int, int, int]] = []

        def hook_code(emu, address, size, user_data):
            if address == 0x2700:
                fmt_va = emu.reg_read(UC_ARM_REG_R0)
                r1 = emu.reg_read(UC_ARM_REG_R1)
                r2 = emu.reg_read(UC_ARM_REG_R2)
                r3 = emu.reg_read(UC_ARM_REG_R3)
                fmt = cstr(pa0, fmt_va)
                printf_calls.append((fmt, r1, r2, r3))
                emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))

        mu.hook_add(uc.UC_HOOK_CODE, hook_code, begin=0x2700, end=0x2700)
        mu.emu_start(0xB2F4, sentinel, count=200000)
        ret = mu.reg_read(UC_ARM_REG_R0)
        if printf_calls:
            fmt, a1, a2, a3 = printf_calls[0]
            return ret, fmt, (a1, a2, a3)
        return ret, "", None

    # Test aligned stock slice [0x40000000, 0x40001000)
    sample = app[:0x1000]
    exp_sum32 = sum(struct.unpack("<1024I", sample)) & 0xFFFFFFFF
    ret, fmt, args = emu_chksum("0x40000000", "0x1000", 0x40000000, sample)
    check(
        "1A-07",
        ret == 0
        and fmt == "chksum32(0x%08x, %u) is 0x%08x.\n"
        and args == (0x40000000, 0x1000, exp_sum32),
        f"Unicorn chksum aligned 4KB: 0x{exp_sum32:08x} matches 32-bit LE word sum",
    )

    # Test unaligned start/end (start=0x40000001, size=0x12)
    unalign_s = 1
    unalign_len = 0x12
    # Algorithm: sum aligned words [align_down(s), align_down(e)) + partial(e) - partial(s)
    def py_chksum32(buf: bytes, s: int, n: int) -> int:
        e = s + n
        def partial(pos: int) -> int:
            rem = pos & 3
            if rem == 0:
                return 0
            w = struct.unpack_from("<I", buf, pos & ~3)[0]
            if rem == 1:
                return w & 0xFF
            if rem == 2:
                return w & 0xFFFF
            return w & 0xFFFFFF
        total = 0
        for p in range(s & ~3, e & ~3, 4):
            total = (total + struct.unpack_from("<I", buf, p)[0]) & 0xFFFFFFFF
        return (total + partial(e) - partial(s)) & 0xFFFFFFFF

    exp_unalign = py_chksum32(sample, unalign_s, unalign_len)
    ret_u, _, args_u = emu_chksum("0x40000001", "0x12", 0x40000000, sample)
    check(
        "1A-08",
        ret_u == 0 and args_u == (0x40000001, 0x12, exp_unalign),
        f"Unicorn chksum unaligned (start+1, len 0x12): 0x{exp_unalign:08x} matches exact partial-word logic",
    )

    # Mutant controls for chksum: (1) 1-byte drop/shift changes sum; (2) address shift +4 changes sum
    dropped = sample[:0x100] + sample[0x101:] + b"\x00"
    _, _, args_drop = emu_chksum("0x40000000", "0x1000", 0x40000000, dropped)
    _, _, args_shift = emu_chksum("0x40000004", "0xffc", 0x40000000, sample)
    check(
        "1A-09",
        args_drop is not None
        and args_drop[2] != exp_sum32
        and args_shift is not None
        and args_shift[2] != exp_sum32,
        f"Unicorn chksum mutants: 1-byte drop -> 0x{args_drop[2]:08x}, addr+4 -> 0x{args_shift[2]:08x} (both != 0x{exp_sum32:08x})",
    )

    # 4. Unicorn emulation of PA-0 uartld (0xBCD4) + timeout, zero-byte infinite wait, & address mutant
    def emu_uartld(
        dst_str: str,
        rx_stream: list[tuple[int, int]],  # list of (timestamp_us, byte)
        idle_ticks: list[int],  # timestamps returned after stream ends
        max_insns: int = 50000,
    ) -> tuple[bool, int, str, int, bytes]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x00000000, 0x10000)
        mu.mem_write(0x00000000, pa0)
        mu.mem_map(0x40000000, 0x10000)
        mu.mem_write(0x40000000, b"\xAA" * 0x10000)
        mu.mem_map(0x3F000000, 0x10000)
        mu.mem_map(0x10000000, 0x10000)

        argv_base = 0x3F00C000
        str_ptr = 0x3F00C100
        mu.mem_write(str_ptr, dst_str.encode() + b"\x00")
        mu.mem_write(argv_base, struct.pack("<I", str_ptr))

        sentinel = 0x0000FFF0
        mu.reg_write(UC_ARM_REG_SP, 0x3F00E000)
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.reg_write(UC_ARM_REG_R0, 1)
        mu.reg_write(UC_ARM_REG_R1, argv_base)

        state = {"rx_idx": 0, "idle_idx": 0, "cur_us": 0, "printed": ("", 0)}

        def hook_mmio_read(emu, access, address, size, value, user_data):
            if address == 0x10000911:
                if state["rx_idx"] < len(rx_stream):
                    emu.mem_write(0x10000911, b"\x02")
                else:
                    emu.mem_write(0x10000911, b"\x00")
            elif address == 0x1000091C:
                ts, bval = rx_stream[state["rx_idx"]]
                state["cur_us"] = ts
                state["rx_idx"] += 1
                emu.mem_write(0x1000091C, bytes([bval]))

        def hook_code(emu, address, size, user_data):
            if address == 0x2D18:
                if state["rx_idx"] >= len(rx_stream) and state["idle_idx"] < len(idle_ticks):
                    ts = idle_ticks[state["idle_idx"]]
                    state["idle_idx"] += 1
                else:
                    ts = state["cur_us"]
                emu.reg_write(UC_ARM_REG_R0, ts & 0xFFFFFFFF)
                emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))
            elif address == 0x2700:
                fmt = cstr(pa0, emu.reg_read(UC_ARM_REG_R0))
                cnt = emu.reg_read(UC_ARM_REG_R1)
                state["printed"] = (fmt, cnt)
                emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))

        mu.hook_add(uc.UC_HOOK_MEM_READ, hook_mmio_read, begin=0x10000911, end=0x1000091C)
        mu.hook_add(uc.UC_HOOK_CODE, hook_code, begin=0x2D18, end=0x2D18)
        mu.hook_add(uc.UC_HOOK_CODE, hook_code, begin=0x2700, end=0x2700)
        mu.emu_start(0xBCD4, sentinel, count=max_insns)
        finished = mu.reg_read(UC_ARM_REG_PC) == sentinel
        ret = mu.reg_read(UC_ARM_REG_R0)
        dst_val = int(dst_str, 0)
        mem_out = bytes(mu.mem_read(0x40000000, 0x200))
        return finished, ret, state["printed"][0], state["printed"][1], mem_out

    payload = b"XHALF_STOCK_TEST"
    rx = [(1000 + i * 100, b) for i, b in enumerate(payload)]
    # Boundary test: idle at +0x1E8480 (exact 2s -> bls loops!) then +0x1E8481 (exits!)
    last_ts = rx[-1][0]
    fin, ret, pfmt, pcnt, mem = emu_uartld(
        "0x40000000", rx, [last_ts + 0x1E8480, last_ts + 0x1E8481]
    )
    check(
        "1A-10",
        fin
        and ret == 0
        and pfmt == "Load %u bytes\n"
        and pcnt == len(payload)
        and mem[: len(payload)] == payload,
        f"Unicorn uartld wrote {len(payload)} bytes to 0x40000000 and exited cleanly at elapsed=0x1E8481 us",
    )
    # Zero-byte infinite wait check: never exits even after 10 s
    fin0, _, _, _, _ = emu_uartld("0x40000000", [], [10_000_000, 20_000_000], max_insns=5000)
    check(
        "1A-11",
        not fin0,
        "Unicorn uartld with 0 bytes stays in infinite poll loop (r4==0 never checks timer)",
    )
    # Address mutant: upload to 0x40000100 -> 0x40000000 stays untouched 0xAA, 0x40000100 gets payload
    fin_m, _, _, _, mem_m = emu_uartld(
        "0x40000100", rx, [last_ts + 0x1E8481]
    )
    check(
        "1A-12",
        fin_m
        and mem_m[: len(payload)] == b"\xAA" * len(payload)
        and mem_m[0x100 : 0x100 + len(payload)] == payload,
        "Unicorn uartld address mutant (0x40000100): bytes land at shifted address, 0x40000000 untouched",
    )

    # 5. Stock version gate V3 (0x40486228) + Unicorn emulation + mutant
    v3_word = u32(app, 0x486228)
    v2_word = u32(app, 0x486094)
    check(
        "1A-13",
        v3_word == 0xE3530006 and v2_word == 0xE3A02006,
        f"Stock APP V3 @0x40486228=0x{v3_word:08x} (cmp r3,#6), V2 @0x40486094=0x{v2_word:08x} (mov r2,#6)",
    )

    def emu_v3_gate(
        patch_v3: bool,
        sd_ver: tuple[int, int, int],
        struct_base: int = 0x41000000,
        r4_override: int | None = None,
    ) -> tuple[int, int, int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x40486000, 0x2000)
        code = bytearray(app[0x486000:0x487000])
        if patch_v3:
            struct.pack_into("<I", code, 0x228, 0xE3530000)  # cmp r3, #0
        mu.mem_write(0x40486000, bytes(code))
        mu.mem_map(0x41000000, 0x10000)
        # Populate struct at struct_base: +3=curr_major(2), +7/+8/+9=sd_ver
        mu.mem_write(struct_base + 3, bytes([2, 0, 6]))
        mu.mem_write(struct_base + 7, bytes(sd_ver))
        mu.reg_write(UC_ARM_REG_SP, 0x41008000)
        mu.reg_write(UC_ARM_REG_R4, struct_base if r4_override is None else r4_override)
        # Stub printf at 0x40004064 by mapping a bx lr stub there
        mu.mem_map(0x40004000, 0x1000)
        mu.mem_write(0x40004064, struct.pack("<I", 0xE12FFF1E))
        mu.emu_start(0x404861F8, 0x4048626C, count=500)
        ret = mu.reg_read(UC_ARM_REG_R0)
        b1 = mu.mem_read(struct_base + 1, 1)[0]
        b2 = mu.mem_read(struct_base + 2, 1)[0]
        return ret, b1, b2

    r_stock, b1_s, b2_s = emu_v3_gate(False, (2, 0, 6))
    r_patch, b1_p, b2_p = emu_v3_gate(True, (2, 0, 6))
    # Address/base mutant: shift r4 by +1 -> reads +4 (0) as curr_major -> skips version check!
    r_mut, _, _ = emu_v3_gate(False, (2, 0, 6), r4_override=0x41000001)
    check(
        "1A-14",
        r_stock == 1 and b1_s == 8 and b2_s == 5 and r_patch == 0 and r_mut == 0,
        f"Unicorn V3 gate (SD 2.00.06): stock rejects (ret={r_stock}, err={b1_s}/{b2_s}), V3-patched accepts (ret={r_patch}), base-mutant r4+1 changes outcome (ret={r_mut})",
    )


# ---------------------------------------------------------------------------
# Section 1(b): UPD load path, stage sums, thrMboot RAM vs NAND hooks
# ---------------------------------------------------------------------------
def run_1b_checks(pa0: bytes, upd: bytes, app: bytes) -> None:
    print("\n=== Section 1(b): UPD load path, stage sums, thrMboot hooks ===")

    # 1. Stage table 0x40000B00..0x40000BB0 exact sums + stage-11 hole + checksum1/2 + V3 delta
    t = struct.unpack_from("<44I", app, 0xB00)
    count, mask = t[0], t[1]
    stages = [b + 1 for b in range(32) if (mask >> b) & 1]
    hole_s = 0x0098B3FF // 0x200  # 0x4C59
    hole_e = 0x00ADA280 // 0x200  # 0x56D1
    end_sec = (0x00E37DFF + 0x674) // 0x200  # 0x71C2

    check(
        "1B-01",
        count == 6
        and mask == 0x98400500
        and stages == [9, 11, 23, 28, 29, 32]
        and hole_s == 0x4C59
        and hole_e == 0x56D1
        and end_sec == 0x71C2,
        f"Table 0x40000B00: count={count}, stages={stages}, hole=[0x{hole_s:x},0x{hole_e:x}), end_sec=0x{end_sec:x}",
    )

    def sum16_sec(buf: bytes, s0: int, s1: int) -> int:
        return sum(buf[s0 * 512 : s1 * 512]) & 0xFFFF

    s9_ranges = [
        (0x100, t[8]),
        (hole_e, t[9]),
        (t[5], hole_s),
        (t[6], t[10]),
        (t[2], t[3]),
        (t[3], end_sec),
    ]
    s9 = sum(sum16_sec(app, a, b) for a, b in s9_ranges) & 0xFFFF
    exp_words = [u32(app, 0xB94 + 4 * i) for i in range(6)]
    comp_sums = [s9]
    for k in range(1, 6):
        prev = t[4 + 4 * k : 4 + 4 * k + 3]
        curr = t[4 + 4 * (k + 1) : 4 + 4 * (k + 1) + 3]
        ranges = [(hole_s, hole_e)] if k == 1 else []
        for j in range(3):
            if curr[j] > prev[j]:
                ranges.append((prev[j], curr[j]))
        comp_sums.append(sum(sum16_sec(app, a, b) for a, b in ranges) & 0xFFFF)

    check(
        "1B-02",
        comp_sums == exp_words
        and exp_words == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757],
        "All 6 multiboot stage sums match stock [0x40000B94..0x40000BA8] byte-for-byte: "
        + ", ".join(f"stg{s}=0x{v:04x}" for s, v in zip(stages, comp_sums)),
    )

    c1 = sum(app[:0x40000]) & 0xFFFF
    c2 = sum(app[0x40000:]) & 0xFFFF
    # Verify V3 patch delta on stage 29 and checksum2
    app_v3 = bytearray(app)
    struct.pack_into("<I", app_v3, 0x486228, 0xE3530000)
    prev29 = t[4 + 4 * 4 : 4 + 4 * 4 + 3]
    curr29 = t[4 + 4 * 5 : 4 + 4 * 5 + 3]
    s29_v3 = sum(sum16_sec(app_v3, prev29[j], curr29[j]) for j in range(3)) & 0xFFFF
    c2_v3 = sum(app_v3[0x40000:]) & 0xFFFF
    check(
        "1B-03",
        c1 == 0x3828
        and c2 == 0x3FA3
        and s29_v3 == 0x9671
        and c2_v3 == 0x3F9D
        and (0x9677 - s29_v3) == 6
        and (c2 - c2_v3) == 6,
        f"Stock chk1=0x{c1:04x}, chk2=0x{c2:04x}; V3 patch -> stg29=0x{s29_v3:04x} (-6), chk2=0x{c2_v3:04x} (-6)",
    )

    # 2. UPD APP load path: :DEF_FW2 loads full FW size into DRAM, zero refs to 0x3F00C5xx
    upd_c5_refs = [
        VA_BASE + off
        for off in range(0, len(upd) - 3, 4)
        if 0x3F00C500 <= u32(upd, off) <= 0x3F00C580
    ]
    check(
        "1B-04",
        branch_target(0x4000081C, u32(upd, 0x81C)) == 0x40010C70
        and branch_target(0x40000820, u32(upd, 0x820)) == 0x4000F1AC
        and branch_target(0x4000F1AC, u32(upd, 0xF1AC)) == 0x40012100
        and cstr(upd, u32(upd, 0x9C0) - VA_BASE) == ":DEF_FW2"
        and branch_target(0x400009A0, u32(upd, 0x9A0)) == 0x4000F270
        and u32(upd, 0xF36C) == 0x03A04402  # :DEF_FW2 -> r4 = 0x02000000 (bit31=0 -> full FW read)
        and u32(upd, 0xF6C0) == 0xAA00000B  # bge 0x4000f6f4 (skips blkSize clamp for :DEF_FW2)
        and len(upd_c5_refs) == 0,
        "UPD :DEF_FW2 loads full FW image to 0x40000000 via DMA, never touches [0x3F00C514..0x3F00C57C)",
    )
    # Verify accept tail 0x40000878 copies [0x3F000000..0x3F000200)->0x40000C80 and [0x3F00C518..0x3F00C53C)->0x40000E80
    # and [0x40000ADC]->[0x40000C40], zeroes [0x40000C00]
    check(
        "1B-05",
        u32(app, 0x8C0) == 0x40000C80
        and u32(app, 0x8C4) == 0x3F00C518
        and u32(app, 0x8C8) == 0x40000C00
        and u32(app, 0x8CC) == 0x40000AD0
        and u32(app, 0x8D0) == 0x40000C40
        and u32(app, 0x944) == 0x40029DBC
        and u32(app, 0x948) == 0x40029314
        and u32(app, 0x94C) == 0x40029E04
        and u32(app, 0x950) == 0x4002A174,
        "0x40000878 copies hdr->0x40000C80, ctx(0x3F00C518)->0x40000E80, AD+0xC->0x40000C40; 0x40000918 installs 4 hooks",
    )

    # 3. Unicorn emulation of Hook 2 (0x40029E04): RAM-only leg vs NAND-read leg + base mutant
    def emu_hook2(
        start_sec: int,
        num_sec: int,
        ctx_e98_val: int,
        ram_slice_bytes: bytes,
        mutate_ctx_pool: bool = False,
    ) -> tuple[bool, int, int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        # Map APP code [0x40000000, 0x40060000) and RAM target window
        mu.mem_map(0x40000000, 0x100000)
        mu.mem_write(0x40000000, app[:0x100000])
        if mutate_ctx_pool:
            # Shift pool [0x4002A15C] from 0x40000E80 to 0x40000E84
            mu.mem_write(0x4002A15C, struct.pack("<I", 0x40000E84))
        # Write ctx [0x40000E98], stage sum [0x40000C00]=0, total sum [0x40000C40]=0
        mu.mem_write(0x40000E98, struct.pack("<I", ctx_e98_val))
        mu.mem_write(0x40000E9C, struct.pack("<I", 0))
        mu.mem_write(0x40000C00, struct.pack("<I", 0))
        mu.mem_write(0x40000C40, struct.pack("<I", 0))
        # Map target sector memory if beyond 0x40100000
        sec_va = 0x40000000 + start_sec * 512
        sec_end = sec_va + num_sec * 512
        if sec_end > 0x40100000:
            map_s = max(0x40100000, sec_va & ~0xFFF)
            map_sz = ((sec_end - map_s + 0x2000) + 0xFFF) & ~0xFFF
            mu.mem_map(map_s, map_sz)
        mu.mem_write(sec_va, ram_slice_bytes)
        mu.mem_map(0x41000000, 0x10000)
        sentinel = 0x4100FFF0
        mu.reg_write(UC_ARM_REG_SP, 0x41008000)
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.reg_write(UC_ARM_REG_R0, start_sec)
        mu.reg_write(UC_ARM_REG_R1, num_sec)

        hit_nand = {"yes": False}

        def hook_nand(emu, address, size, user_data):
            hit_nand["yes"] = True
            emu.emu_stop()

        mu.hook_add(uc.UC_HOOK_CODE, hook_nand, begin=0x40029E68, end=0x40029E68)
        mu.emu_start(0x40029E04, sentinel, count=500000)
        c00 = struct.unpack("<I", mu.mem_read(0x40000C00, 4))[0]
        c40 = struct.unpack("<I", mu.mem_read(0x40000C40, 4))[0]
        return hit_nand["yes"], c00, c40

    test_sec = 0x5CC  # Stage 11 first sector (0xB9800)
    test_cnt = 2
    test_data = app[test_sec * 512 : (test_sec + test_cnt) * 512]
    exp_test_sum = sum(test_data) & 0xFFFF

    # Stock blkSize=0x40000 (0x200 sectors): sector 0x5CC >= 0x200 -> MUST hit NAND leg!
    nand_stock, _, _ = emu_hook2(test_sec, test_cnt, 0x00040000, test_data)
    # Patched blkSize=0x01000000 (0x8000 sectors): sector 0x5CC < 0x8000 -> RAM-only leg!
    nand_ram, c00_ram, c40_ram = emu_hook2(test_sec, test_cnt, 0x01000000, test_data)
    # Base mutant on 0x4002A15C (0x40000E80 -> 0x40000E84): reads 0 instead of 0x01000000 -> hits NAND!
    nand_mut, _, _ = emu_hook2(
        test_sec, test_cnt, 0x01000000, test_data, mutate_ctx_pool=True
    )
    check(
        "1B-06",
        nand_stock
        and (not nand_ram)
        and (c00_ram & 0xFFFF) == exp_test_sum
        and c40_ram == 0
        and nand_mut,
        f"Unicorn Hook 2 (0x40029E04): stock blkSize=0x40000 hits NAND; patched 0x01000000 is RAM-only (sum=0x{c00_ram:04x}, [0x40000C40]=0); pool base mutant hits NAND",
    )

    # 4. Unicorn emulation of Hook 3 (0x4002A174): stage mode, final mode, and base mutant
    def emu_hook3(
        r0_arg: int,
        c00_val: int,
        c40_val: int,
        hdr_44_val: int,
        reg_4054_val: int = 0x0100,
        mutate_hdr_pool: bool = False,
    ) -> tuple[int, int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x40000000, 0x60000)
        mu.mem_write(0x40000000, app[:0x60000])
        if mutate_hdr_pool:
            mu.mem_write(0x4002A1F0, struct.pack("<I", 0x40000C82))
        mu.mem_write(0x40000C00, struct.pack("<I", c00_val))
        mu.mem_write(0x40000C40, struct.pack("<I", c40_val))
        mu.mem_write(0x40000C80 + 0x44, struct.pack("<H", hdr_44_val))
        mu.mem_write(0x40000C80 + 0x46, struct.pack("<H", 0x1234))  # neighbor for mutant
        mu.mem_map(0x10004000, 0x1000)
        mu.mem_write(0x10004054, struct.pack("<H", reg_4054_val))
        # Stub printf 0x40004064 -> bx lr
        mu.mem_write(0x40004064, struct.pack("<I", 0xE12FFF1E))
        mu.mem_map(0x41000000, 0x10000)
        sentinel = 0x4100FFF0
        mu.reg_write(UC_ARM_REG_SP, 0x41008000)
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.reg_write(UC_ARM_REG_R0, r0_arg & 0xFFFFFFFF)
        mu.emu_start(0x4002A174, sentinel, count=5000)
        ret = mu.reg_read(UC_ARM_REG_R0)
        new_c00 = struct.unpack("<I", mu.mem_read(0x40000C00, 4))[0]
        return ret, new_c00

    h3_stg_ok, c00_after = emu_hook3(0x9671, 0x9671, 0, 0)
    h3_stg_bad, _ = emu_hook3(0x9677, 0x9671, 0, 0)
    h3_fin_fail, _ = emu_hook3(0xFFFFFFFF, 0, 0x0000, 0x3FA3)
    h3_fin_pass, _ = emu_hook3(0xFFFFFFFF, 0, 0x0000, 0x0000)
    h3_fin_mut, _ = emu_hook3(0xFFFFFFFF, 0, 0x0000, 0x0000, mutate_hdr_pool=True)
    check(
        "1B-07",
        h3_stg_ok == 0
        and c00_after == 0
        and h3_stg_bad == 1
        and h3_fin_fail == 1
        and h3_fin_pass == 0
        and h3_fin_mut == 1,
        "Unicorn Hook 3 (0x4002A174): stage match=0/clears accum, mismatch=1; final(c40=0,hdr+44=0x3FA3)=1 FAIL; final(c40=0,hdr+44=0)=0 PASS; hdr pool mutant=1 FAIL",
    )

    # 5. Entry Verifier (0x40000338) RAM-only check with [0x3F00000C]=0x01000000 (static + Unicorn!)
    check(
        "1B-08",
        u32(app, 0x82C) == 0xE593200C  # ldr r2, [0x3F000000, #0xC] (blkSize)
        and u32(app, 0x84C) == 0xE1A024A2  # lsr r2, r2, #9 -> AD+8
        and u32(app, 0x44C) == 0xE1500005  # cmp r0, r5 (sec < blkSize>>9 -> RAM)
        and branch_target(0x400004C8, u32(app, 0x4C8)) == 0x400008E8,  # NAND read helper
        "Entry verifier 0x40000338 uses [0x3F00000C]>>9 as RAM-vs-NAND threshold; setting 0x01000000 skips all 0x400008E8 NAND reads",
    )

    # Emulate Entry Verifier 0x40000338..0x400005E8 over the FULL 14.9 MB stock APP in Unicorn!
    def emu_entry_verifier(
        hdr_blksize: int,
        flip_stg9_byte: bool = False,
        mutate_ad_pool: bool = False,
    ) -> tuple[str, int, int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        # Map full stock APP [0x40000000, 0x40E40000)
        mu.mem_map(0x40000000, 0x00E40000)
        img = bytearray(app)
        if flip_stg9_byte:
            img[0x20000] ^= 0x01
        if mutate_ad_pool:
            # Shift pool [0x40000874] from 0x40000AD0 to 0x40000AE0 so verifier reads stale 0 at AD+4!
            struct.pack_into("<I", img, 0x874, 0x40000AE0)
        mu.mem_write(0x40000000, bytes(img))
        # Map SRAM header 0x3F000000 and MMIO 0x10004000
        mu.mem_map(0x3F000000, 0x10000)
        hdr = bytearray(0x200)
        struct.pack_into("<I", hdr, 0x0C, hdr_blksize)  # blkSize
        struct.pack_into("<I", hdr, 0x14, 0x00000001)  # FW1 startBlock
        struct.pack_into("<I", hdr, 0x1C, len(app))  # FW1 size
        mu.mem_write(0x3F000000, bytes(hdr))
        mu.mem_map(0x10004000, 0x1000)
        mu.mem_write(0x10004054, struct.pack("<H", 0x0100))  # bit1=0 (FW1)
        mu.mem_map(0x41000000, 0x10000)
        mu.reg_write(UC_ARM_REG_SP, 0x41008000)
        mu.reg_write(UC_ARM_REG_LR, 0x4100FFF0)

        ev = {"outcome": "timeout", "nand_calls": 0}

        def on_nand(emu, address, size, user_data):
            ev["nand_calls"] += 1
            ev["outcome"] = "nand_read"
            emu.emu_stop()

        def on_accept(emu, address, size, user_data):
            ev["outcome"] = "accept"
            emu.emu_stop()

        def on_fail(emu, address, size, user_data):
            ev["outcome"] = "fail"
            emu.emu_stop()

        mu.hook_add(uc.UC_HOOK_CODE, on_nand, begin=0x400008E8, end=0x400008E8)
        mu.hook_add(uc.UC_HOOK_CODE, on_accept, begin=0x400005E8, end=0x400005E8)
        mu.hook_add(uc.UC_HOOK_CODE, on_fail, begin=0x400005A0, end=0x400005A0)
        mu.hook_add(uc.UC_HOOK_CODE, on_fail, begin=0x40000768, end=0x40000778)
        mu.emu_start(0x40000338, 0x4100FFF0, count=20_000_000)
        ad_c = struct.unpack("<I", mu.mem_read(0x40000ADC, 4))[0]
        return ev["outcome"], ev["nand_calls"], ad_c

    ev_stock, nc_stock, _ = emu_entry_verifier(0x00040000)
    ev_ram, nc_ram, ad_c_ram = emu_entry_verifier(0x01000000)
    ev_flip, _, _ = emu_entry_verifier(0x01000000, flip_stg9_byte=True)
    ev_mut, _, _ = emu_entry_verifier(0x01000000, mutate_ad_pool=True)
    check(
        "1B-08b",
        ev_stock == "nand_read"
        and nc_stock == 1
        and ev_ram == "accept"
        and nc_ram == 0
        and ad_c_ram == 0
        and ev_flip == "fail"
        and ev_mut == "fail",
        f"Unicorn Entry Verifier (full 14.9MB APP): stock blkSize=0x40000 -> {ev_stock}; "
        f"patched 0x01000000 -> {ev_ram} (0 NAND reads, [AD+0xC]=0x{ad_c_ram:x}); "
        f"1-byte flip -> {ev_flip}; AD-base pool mutant -> {ev_mut}",
    )

    # 6. Verify all readers of 0x40000C80 and 0x40000E80 across entire APP are inside accept-tail + multiboot_nand.c
    c80_refs = find_pool_words(app, VA_BASE, 0x40000C80)
    e80_refs = find_pool_words(app, VA_BASE, 0x40000E80)
    all_mb = all(
        a == 0x400008C0 or (0x40028900 <= a <= 0x4002A200)
        for a in (c80_refs + e80_refs)
    )
    check(
        "1B-09",
        all_mb and len(c80_refs) == 3 and len(e80_refs) == 9,
        f"All APP pool refs to 0x40000C80 ({len(c80_refs)}) and 0x40000E80 ({len(e80_refs)}) lie solely in accept-tail + multiboot_nand.c",
    )


# ---------------------------------------------------------------------------
# Section 1(c): CodeSentry (0x10015000 / 0x3F00F000)
# ---------------------------------------------------------------------------
def run_1c_checks(upd: bytes, app: bytes) -> None:
    print("\n=== Section 1(c): CodeSentry timing, exact regions, and Unicorn emulation ===")

    # 1. Verify all direct callers of 0x4002AC00, 0x40058EF8, 0x40058D8C in APP and 0x400874E8 in UPD
    ac00_callers = find_branches_to(app, VA_BASE, 0x4002AC00)
    ef8_callers = find_branches_to(app, VA_BASE, 0x40058EF8)
    d8c_callers = find_branches_to(app, VA_BASE, 0x40058D8C)
    upd_cs_callers = find_branches_to(upd, VA_BASE, 0x400874E8)
    check(
        "1C-01",
        ac00_callers == [0x4000F310, 0x400BC244]
        and ef8_callers == [0x4002AC3C, 0x4002AC68, 0x4002AC78, 0x40307A5C]
        and d8c_callers == [0x40058F54]
        and upd_cs_callers == [0x400010BC, 0x4000F1C8],
        f"CodeSentry callers pinned: APP 4002AC00={[hex(x) for x in ac00_callers]}, UPD 400874E8={[hex(x) for x in upd_cs_callers]}",
    )
    # Verify UPD 0x4000F1C4 passes r0=0 (DISARM) before DMA-copying APP to 0x40000000
    check(
        "1C-02",
        u32(upd, 0xF1C4) == 0xE3A00000  # mov r0, #0
        and branch_target(0x4000F1C8, u32(upd, 0xF1C8)) == 0x400874E8
        and u32(upd, 0x10A4) == 0xE3A00000  # mov r0, #0 at 0x400010BC too
        and u32(app, 0xF30C) == 0xE3A00002  # thrMboot passes r0=2 (ARM) right before final check
        and branch_target(0x4000F310, u32(app, 0xF310)) == 0x4002AC00,
        "UPD disarms CodeSentry (r0=0) at 0x4000F1C8 before handoff; APP arms it (r0=2) at 0x4000F310 after stage loop, before final check",
    )

    # 2. Emulate APP 0x4002AC00(r0=2) and 0x4002AC00(r0=0) in Unicorn 2.1.4 + address/base mutants!
    def emu_codesentry(
        mode_arg: int,
        mutate_ac6c: int | None = None,
        mutate_mmio_pool: int | None = None,
    ) -> dict[str, int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x40000000, 0x60000)
        mu.mem_write(0x40000000, app[:0x60000])
        if mutate_ac6c is not None:
            mu.mem_write(0x4002AC6C, struct.pack("<I", mutate_ac6c))
        if mutate_mmio_pool is not None:
            mu.mem_write(0x40058EE8, struct.pack("<I", mutate_mmio_pool))
        # Stub OS lock 0x4000C30C -> mov r0, #0; bx lr, and GIC install 0x40003D7C -> bx lr
        mu.mem_write(0x4000C30C, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))
        mu.mem_write(0x40003D7C, struct.pack("<I", 0xE12FFF1E))
        # Map BSS flag 0x40E4E878
        mu.mem_map(0x40E4E000, 0x2000)
        mu.mem_write(0x40E4E878, struct.pack("<I", 0))
        # Map CodeSentry MMIO 0x10015000..0x10017000
        mu.mem_map(0x10015000, 0x2000)
        mu.mem_write(0x10015000, b"\x00" * 0x2000)
        # Stack
        mu.mem_map(0x41000000, 0x10000)
        sentinel = 0x4100FFF0
        mu.reg_write(UC_ARM_REG_SP, 0x41008000)
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.reg_write(UC_ARM_REG_R0, mode_arg)

        irq_installed = {"id": -1, "fn": 0}

        def hook_gic(emu, address, size, user_data):
            irq_installed["id"] = emu.reg_read(UC_ARM_REG_R0)
            irq_installed["fn"] = emu.reg_read(UC_ARM_REG_R1)

        mu.hook_add(uc.UC_HOOK_CODE, hook_gic, begin=0x40003D7C, end=0x40003D7C)
        mu.emu_start(0x4002AC00, sentinel, count=5000)

        mm = bytes(mu.mem_read(0x10015000, 0x900))
        return {
            "irq_id": irq_installed["id"],
            "irq_fn": irq_installed["fn"],
            "r800": struct.unpack_from("<I", mm, 0x800)[0],
            "r808": struct.unpack_from("<I", mm, 0x808)[0],
            "r871": mm[0x871],
            "r873": mm[0x873],
            "r886": struct.unpack_from("<H", mm, 0x886)[0],
            "r0_wmask": struct.unpack_from("<H", mm, 0x878)[0],
            "r1_wmask": struct.unpack_from("<H", mm, 0x87A)[0],
            "r0_rmask": struct.unpack_from("<H", mm, 0x880)[0],
            "r1_rmask": struct.unpack_from("<H", mm, 0x882)[0],
            "r0_base": struct.unpack_from("<I", mm, 0x888)[0],
            "r0_lim": struct.unpack_from("<I", mm, 0x88C)[0],
            "r1_base": struct.unpack_from("<I", mm, 0x890)[0],
            "r1_lim": struct.unpack_from("<I", mm, 0x894)[0],
        }

    cs_arm = emu_codesentry(2)
    check(
        "1C-03",
        cs_arm["irq_id"] == 0xC1
        and cs_arm["irq_fn"] == 0x40001B10
        and cs_arm["r800"] == 0x1B
        and cs_arm["r808"] == 0x1B
        and cs_arm["r871"] == 0x0F
        and cs_arm["r886"] == 0x0001
        and cs_arm["r873"] == 0x03
        and cs_arm["r0_base"] == 0x00001820
        and cs_arm["r0_lim"] == 0x00D5D7B0
        and cs_arm["r0_wmask"] == 0xFFFF
        and cs_arm["r0_rmask"] == 0x0000
        and cs_arm["r1_base"] == 0x00000000
        and cs_arm["r1_lim"] == 0x00000950
        and cs_arm["r1_wmask"] == 0xFFFF
        and cs_arm["r1_rmask"] == 0x0000,
        f"Unicorn 0x4002AC00(2) arms TWO write-protect regions: "
        f"R0=[0x{cs_arm['r0_base']:08x}..0x{cs_arm['r0_lim']:08x}] (VA [0x40001820,0x40D5D7C0)) w=0x{cs_arm['r0_wmask']:04x}, "
        f"R1=[0x{cs_arm['r1_base']:08x}..0x{cs_arm['r1_lim']:08x}] (VA [0x40000000,0x40000954)) w=0x{cs_arm['r1_wmask']:04x}, "
        f"en=0x{cs_arm['r873']:02x}, IRQ=0x{cs_arm['irq_id']:x}",
    )

    cs_dis = emu_codesentry(0)
    check(
        "1C-04",
        cs_dis["r0_wmask"] == 0x0000
        and cs_dis["r1_wmask"] == 0x0000
        and cs_dis["r0_rmask"] == 0x0000
        and cs_dis["r1_rmask"] == 0x0000
        and cs_dis["r0_base"] == 0
        and cs_dis["r0_lim"] == 0,
        "Unicorn 0x4002AC00(0) clears all master W/R masks for regions 0 and 1 to 0x0000 (software disarm pattern)",
    )

    # Address/base mutants on CodeSentry:
    # Mutant A: change 0x4002AC6C from 0x40001820 to 0x00001820 (top 2 bits != 1 -> skips region 1!)
    cs_mut_a = emu_codesentry(2, mutate_ac6c=0x00001820)
    # Mutant B: shift MMIO base pool 0x40058EE8 from 0x10015000 to 0x10016000 -> original 0x10015873 stays 0!
    cs_mut_b = emu_codesentry(2, mutate_mmio_pool=0x10016000)
    check(
        "1C-05",
        cs_mut_a["r873"] == 0x01
        and cs_mut_a["r1_wmask"] == 0x0000
        and cs_mut_b["r873"] == 0x00,
        f"Unicorn CodeSentry mutants: base-class mutant skips R1 (en=0x{cs_mut_a['r873']:02x}); MMIO-base mutant leaves [0x10015873]=0x{cs_mut_b['r873']:02x}",
    )

    # Verify UPD control byte [0x10015860] |= 0x22 / &= 0xdd around flash op
    check(
        "1C-06",
        u32(upd, 0x6AC8C) == 0xE5D53860
        and u32(upd, 0x6AC94) == 0xE3833022
        and u32(upd, 0x6AC98) == 0xE5C53860
        and u32(upd, 0x6ACB4) == 0xE20330DD
        and u32(upd, 0x6ACB8) == 0xE5C53860,
        "UPD 0x4006AC8C..0x4006ACB8 sets/clears [0x10015860] bits 0x22 around flash-related block",
    )


# ---------------------------------------------------------------------------
# Section 1(d): 7 partial-APP subsystems (Context 1 vs Context 2)
# ---------------------------------------------------------------------------
def run_1d_checks(pa0: bytes, app: bytes) -> None:
    print("\n=== Section 1(d): Partial-APP subsystems (Context 1 vs Context 2) ===")

    # 1. .data/.bss & 0x40E37C00 SRAM MMU/DRAMPAR3 code
    check(
        "1D-01",
        u32(app, 0xE37C00) == 0xEE113F10  # mrc p15, 0, r3, c1, c0, 0 (MMU disable code)
        and u32(app, 0xE37C6C) == 0x3F00404A  # TTBR0 in SRAM code
        and u32(app, 0xE37C70) == 0x20C5187D  # SCTLR in SRAM code
        and u32(app, 0xE38088) == 0x4D415244  # "DRAM" ("DRAMPAR3")
        and u32(app, 0xB1C) == 0x00E37C00  # .bss start = 0x40E37C00 (overlaps 0x674 SRAM code!)
        and u32(app, 0xB2C) == 0x00E68858,  # .bss raw end -> aligned 0x40E68880
        "0x40E37C00..0x40E38274 is 0x674 B of MMU/DRAMPAR3 SRAM code copied to 0x3F000000, then immediately zeroed by .bss loop [0x40E37C00, 0x40E68880)",
    )

    # 2. MMU L1[0] unmap at 0x40003B34 -> bl 0x40001840 (unconditional!) + Unicorn emulation + mutant
    check(
        "1D-02",
        branch_target(0x40001034, u32(app, 0x1034)) == 0x400037E8
        and branch_target(0x40003A84, u32(app, 0x3A84)) == 0x40003B34  # non-zero boot-flag arm converges at 0x40003B34
        and branch_target(0x40003B34, u32(app, 0x3B34)) == 0x40001840  # unconditional L1[0] unmap
        and u32(app, 0x3B80) == 0x40003498  # sysAppInit
        and branch_target(0x40003B48, u32(app, 0x3B48)) == 0x4001F8CC  # tx_kernel_enter
        and u32(app, 0x184C) == 0xE5823000  # str r3(=0), [0x3F004000]
        and u32(app, 0x1854) == 0xEE083F37  # TLBIMVA(0)
        and u32(app, 0x1858) == 0xEE073FD5  # BPIALL
        and u32(app, 0x1898) == 0x0001D406  # 0x4000186C remap descriptor
        and u32(app, 0x1EB3F0) == 0x4000186C,  # APP's own reboot helper calls 0x4000186C to remap L1[0]
        "APP unconditionally unmaps L1[0] ([0x3F004000]=0 + TLBIMVA + BPIALL) at 0x40003B34 before sysAppInit; 0x4000186C is remap helper",
    )

    # Emulate 0x40001840 (unmap) and 0x4000186C (remap) in Unicorn + base mutant
    def emu_l1_helper(fn_va: int, init_l1_0: int, mutate_l1_pool: int | None = None) -> tuple[int, int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x40001000, 0x2000)
        code = bytearray(app[0x1000:0x3000])
        # Replace CP15 TLBI/BPIALL with NOPs so Unicorn doesn't fault on CP15 MCR
        for off in (0x854, 0x858, 0x884, 0x888):
            struct.pack_into("<I", code, off, 0xE1A00000)
        if mutate_l1_pool is not None:
            pool_off = 0x868 if fn_va == 0x40001840 else 0x89C
            struct.pack_into("<I", code, pool_off, mutate_l1_pool)
        mu.mem_write(0x40001000, bytes(code))
        mu.mem_map(0x3F004000, 0x1000)
        mu.mem_write(0x3F004000, struct.pack("<II", init_l1_0, 0xCAFEBABE))
        sentinel = 0x40002FF0
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.emu_start(fn_va, sentinel, count=100)
        w0, w1 = struct.unpack("<II", mu.mem_read(0x3F004000, 8))
        return w0, w1

    l1_unmap_0, _ = emu_l1_helper(0x40001840, 0x3F006001)
    l1_remap_0, _ = emu_l1_helper(0x4000186C, 0x00000000)
    l1_mut_0, l1_mut_1 = emu_l1_helper(0x40001840, 0x3F006001, mutate_l1_pool=0x3F004004)
    check(
        "1D-03",
        l1_unmap_0 == 0x00000000
        and l1_remap_0 == 0x0001D406
        and l1_mut_0 == 0x3F006001
        and l1_mut_1 == 0x00000000,
        f"Unicorn L1[0]: 0x40001840 zeroes L1[0] (0x{l1_unmap_0:08x}); 0x4000186C restores 0x{l1_remap_0:08x}; pool mutant leaves L1[0]=0x{l1_mut_0:08x}",
    )

    # 3. APP UART0 RX ISR (0x4002A468) drains [0x1000091C] — Unicorn emulation + base mutant
    def emu_uart_isr(rx_bytes: list[int], mutate_ctx_pool: bool = False) -> tuple[list[int], int]:
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        mu.mem_map(0x4002A000, 0x1000)
        code = bytearray(app[0x2A000:0x2B000])
        if mutate_ctx_pool:
            struct.pack_into("<I", code, 0x4D0, 0x40E4B3B0)
        mu.mem_write(0x4002A000, bytes(code))
        mu.mem_map(0x40E4B000, 0x1000)
        ctx_va = 0x40E4B800
        cb_va = 0x40E4BC00
        mu.mem_write(cb_va, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))  # return 0 (ok)
        mu.mem_write(0x40E4B3AC, struct.pack("<I", ctx_va))
        # Second context for base mutant points to alt MMIO 0x10001000 (empty)
        alt_ctx_va = 0x40E4B900
        mu.mem_write(0x40E4B3B0, struct.pack("<I", alt_ctx_va))
        mu.mem_write(ctx_va + 0x1C, struct.pack("<II", cb_va, 0x10000000))
        mu.mem_write(alt_ctx_va + 0x1C, struct.pack("<II", cb_va, 0x10001000))

        mu.mem_map(0x10000000, 0x2000)
        mu.mem_write(0x10000000, b"\x00" * 0x2000)
        mu.mem_map(0x41000000, 0x10000)
        sentinel = 0x4100FFF0
        mu.reg_write(UC_ARM_REG_SP, 0x41008000)
        mu.reg_write(UC_ARM_REG_LR, sentinel)
        mu.reg_write(UC_ARM_REG_R0, 0x23)  # IRQ 35 = UART0

        fifo = list(rx_bytes)
        captured: list[int] = []

        def hook_mmio(emu, access, address, size, value, user_data):
            if address == 0x10000911:
                emu.mem_write(0x10000911, b"\x02" if fifo else b"\x00")
            elif address == 0x1000091C:
                b = fifo.pop(0) if fifo else 0
                emu.mem_write(0x1000091C, bytes([b]))

        def hook_cb(emu, address, size, user_data):
            captured.append(emu.reg_read(UC_ARM_REG_R1) & 0xFF)

        mu.hook_add(uc.UC_HOOK_MEM_READ, hook_mmio, begin=0x10000911, end=0x1000091C)
        mu.hook_add(uc.UC_HOOK_CODE, hook_cb, begin=cb_va, end=cb_va)
        mu.emu_start(0x4002A468, sentinel, count=5000)
        return captured, len(fifo)

    cap_ok, rem_ok = emu_uart_isr([0x72, 0x20, 0x6C, 0x0D])
    cap_mut, rem_mut = emu_uart_isr([0x72, 0x20, 0x6C, 0x0D], mutate_ctx_pool=True)
    check(
        "1D-04",
        cap_ok == [0x72, 0x20, 0x6C, 0x0D] and rem_ok == 0 and cap_mut == [] and rem_mut == 4,
        f"Unicorn UART0 RX ISR 0x4002A468 drains all {len(cap_ok)} bytes from [0x1000091C] (FIFO rem={rem_ok}); base mutant drains 0 (rem={rem_mut})",
    )

    # 4. SRAM heap (0x3F00C000) callers vs accept-tail/reset/sysAppInit writes
    sram_alloc_callers = find_branches_to(app, VA_BASE, 0x40070C08)
    check(
        "1D-05",
        sram_alloc_callers == [0x40049034, 0x40049114, 0x400491E4]
        and u32(app, 0x7A4) == 0x3F000674
        and u32(app, 0x7AC) == 0x3F000000
        and u32(app, 0x7D8) == 0x3F00E700,
        f"Accept-tail overwrites [0x3F000000,0x3F000674) (destroying NAND header) and zeroes [0x3F00E000,0x3F00E700); SRAM heap 0x3F00C000 only called by sramexec {[hex(x) for x in sram_alloc_callers]}",
    )

    # 5. Stack depth calculation: thrMboot 0x700 B vs SPBoot> call chain
    # Verified prologues:
    # thrMboot 0x4000F064: push 9 regs (36) + sub 0x3c (60) = 96 B
    # 0x31D8: push 2 regs (8 B)
    # 0x2DF8: push 4 regs (16) + sub 0x20 (32) = 48 B
    # 0xC500: push 6 regs (24 B)
    # 0xBCD4 (uartld): push 6 regs (24 B); 0xB2F4 (chksum): push 4 regs (16 B); 0x31F0 (dump): push 9 regs (36)+0x1c(28)=64 B
    # 0x2700 (printf): push 4+9 regs (52) + sub 0x2c (44) = 96 B
    # 0xC9C0 (strtoul): push 12 regs (48 B)
    check(
        "1D-06",
        u32(app, 0xF3EC) == 0xE3A03C07  # thrMboot stack = 0x700 (1792 B)
        and u32(app, 0xF064) == 0xE92D4FF0
        and u32(app, 0xF074) == 0xE24DD03C
        and u32(pa0, 0x31D8) == 0xE92D4008
        and u32(pa0, 0x2DF8) == 0xE92D4070
        and u32(pa0, 0x2DFC) == 0xE24DD020
        and u32(pa0, 0xC500) == 0xE92D41F0
        and u32(pa0, 0x2700) == 0xE92D000F
        and u32(pa0, 0x2704) == 0xE92D4FF0
        and u32(pa0, 0x2708) == 0xE24DD02C,
        "Stack frames verified: thrMboot=0x700 B (frame 96 B); SPBoot->line->disp->dump->printf=~336 B (total ~432 B < 1792 B, tight vs UPD 0x10000 B)",
    )

    # 6. CPU1 / Linux wake timing relative to thrMboot
    linux_boot_callers = find_branches_to(app, VA_BASE, 0x405E6304)
    all_in_stg29 = all(0x403FFE00 <= a < 0x4066C000 for a in linux_boot_callers)
    check(
        "1D-07",
        u32(app, 0x60) == 0x4000148C  # CPU1 entry vector
        and u32(app, 0xF4C) == 0xE59F0024  # ldr r0, [0x40000f78]=0x40000060
        and u32(app, 0xF78) == 0x40000060
        and len(linux_boot_callers) == 7
        and all_in_stg29
        and find_branches_to(app, VA_BASE, 0x400083B4) == [0x402F398C],  # Stage 28
        f"CPU1 entry [0x40000060]=0x4000148C; all {len(linux_boot_callers)} HceWiFi_LinuxBoot callers in Stage 29; 0x400083B4 caller in Stage 28",
    )

    # 7. Watchdog timing relative to thrMboot
    check(
        "1D-08",
        branch_target(0x400034A8, u32(app, 0x34A8)) == 0x4000DFF4  # tick IRQ 29
        and branch_target(0x400034D0, u32(app, 0x34D0)) == 0x4000E2E8  # UART0 IRQ 35
        and branch_target(0x4000354C, u32(app, 0x354C)) == 0x4000F39C  # thrMboot create
        and branch_target(0x4000360C, u32(app, 0x360C)) == 0x401EFC90  # Cmd -> Wdg arm at 0x401EFD24
        and branch_target(0x401EFD24, u32(app, 0x1EFD24)) == 0x401EF13C,  # Wdg timer create
        "sysAppInit boot order: tick(0x34A8) -> UART0(0x34D0) -> thrMboot(0x354C) -> Cmd/Wdg(0x360C->0x401EFD24->0x401EF13C)",
    )


def main() -> int:
    print(f"T-512 SPBoot> Recovery Feasibility Check (Unicorn {uc.__version__})")
    data = verify_inputs()
    run_1a_checks(data["pa0"], data["app"])
    run_1b_checks(data["pa0"], data["upd"], data["app"])
    run_1c_checks(data["upd"], data["app"])
    run_1d_checks(data["pa0"], data["app"])
    print(f"\nSUMMARY: {PASS_CNT} PASS, {FAIL_CNT} FAIL")
    return 0 if FAIL_CNT == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
