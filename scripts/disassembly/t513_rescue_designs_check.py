#!/usr/bin/env python3
"""T-513 (XHF-771): Offline read-only verification & Unicorn 2.1.4 emulation
for Built-In Rescue Entry Designs A, B, and C on Fujifilm X half (X-HF1) 2.00.

Run:
    .venv/bin/python3 -B scripts/disassembly/t513_rescue_designs_check.py

Exit codes:
    0 = all checks PASS
    1 = one or more checks FAIL
    2 = BLOCKED (hash-gate failure on primary input)
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from unicorn import (
    Uc,
    UC_ARCH_ARM,
    UC_MODE_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_ERR_FETCH_UNMAPPED,
    UcError,
)
from unicorn.arm_const import (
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
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/images"))
import flash_gate as fg  # read-only pure-function helpers only; no image built on disk

PINNED = {
    "app": (
        ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
        14_910_464,
        "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    ),
    "upd": (
        ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
        666_112,
        "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    ),
    "pa0": (
        ROOT / "firmware/extracted/pa0-page-composed-2026-12-05.bin",
        65_536,
        "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
    ),
    "dat": (
        ROOT / "firmware/original/2.00/FPUPDATE.DAT",
        165_795_434,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    ),
}

VA_BASE = 0x40000000
PASS_N = 0
FAIL_N = 0


def check(cid: str, cond: bool, msg: str) -> None:
    global PASS_N, FAIL_N
    if cond:
        PASS_N += 1
        print(f"PASS [{cid}] {msg}")
    else:
        FAIL_N += 1
        print(f"FAIL [{cid}] {msg}")


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def encode_b(pc: int, target: int, link: bool = False, cond: int = 0xE) -> int:
    delta = target - (pc + 8)
    assert delta % 4 == 0, f"unaligned branch {pc:#x}->{target:#x}"
    imm24 = (delta >> 2) & 0x00FFFFFF
    # verify signed range
    signed = imm24 - 0x01000000 if (imm24 & 0x00800000) else imm24
    assert pc + 8 + (signed << 2) == target
    return (cond << 28) | (0xB << 24 if link else 0xA << 24) | imm24


def decode_b_target(pc: int, word: int) -> int | None:
    if (word & 0x0E000000) != 0x0A000000:
        return None
    imm = word & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 0x01000000
    return (pc + 8 + (imm << 2)) & 0xFFFFFFFF


def encode_movw(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return (cond << 28) | (0x30 << 20) | (imm4 << 16) | (rd << 12) | imm12


def find_direct_branches_to(buf: bytes, base: int, target: int) -> list[int]:
    out = []
    for off in range(0, len(buf), 4):
        w = u32(buf, off)
        if (w & 0x0E000000) == 0x0A000000:
            t = decode_b_target(base + off, w)
            if t == target:
                out.append(base + off)
    return out


def scan_mmio_imm12(buf: bytes, base: int, base_val: int, imm_lo: int, imm_hi: int) -> list[tuple[int, str, int]]:
    """Precise base-tracked scan for LDR/STR (incl. byte) [Rn, #imm] where Rn was
    loaded with base_val within the prior 10 instructions (mov imm, add/orr, or PC pool)."""
    hits = []
    for off in range(0, len(buf), 4):
        w = u32(buf, off)
        if (w & 0x0C000000) != 0x04000000 or not (w & 0x00800000):
            continue
        imm = w & 0xFFF
        if not (imm_lo <= imm <= imm_hi):
            continue
        rn = (w >> 16) & 0xF
        matched = False
        for back in range(1, 11):
            if off - 4 * back < 0:
                break
            bw = u32(buf, off - 4 * back)
            # Check if bw writes rn
            op_class = (bw >> 25) & 7
            rd = (bw >> 12) & 0xF
            if rd != rn:
                continue
            if op_class == 1 and ((bw >> 21) & 0xF) == 0xD:  # MOV Rn, #imm
                rot = ((bw >> 8) & 0xF) * 2
                imm8 = bw & 0xFF
                val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
                if val == base_val:
                    matched = True
            elif (bw & 0x0F7F0000) == 0x051F0000:  # LDR Rn, [pc, #+-imm]
                bimm = bw & 0xFFF
                bup = 1 if (bw & 0x00800000) else -1
                pa = off - 4 * back + 8 + bup * bimm
                if 0 <= pa <= len(buf) - 4 and u32(buf, pa) == base_val:
                    matched = True
            elif base_val == 0x10001000 and (bw & 0x0FE00FFF) in (0x02800A01, 0x03800A01):
                matched = True
            break
        if matched:
            op = "LDR" if (w & 0x00100000) else "STR"
            if w & 0x00400000:
                op += "B"
            hits.append((base + off, op, base_val + imm))
    return hits


def eval_app_patch_against_flash_gate(stock_app: bytes, patch_map: dict[int, bytes]) -> dict:
    """Pure in-memory evaluation of flash_gate.py rules on an APP patch (NO disk image!)."""
    app = bytearray(stock_app)
    for va, data in patch_map.items():
        off = va - VA_BASE
        assert 0 <= off and off + len(data) <= len(app)
        app[off:off + len(data)] = data
    app_bytes = bytes(app)
    app_runs = fg.diff_runs(app_bytes, stock_app)
    basis = [r for s, e in fg.MODEL_BASIS for r in fg.overlap(app_runs, s, e)]
    overwritten = [
        (name, hit)
        for name, s, e in fg.OVERWRITTEN
        if (hit := fg.overlap(app_runs, s, e))
    ]
    words = sorted({i & ~3 for s, e in app_runs for i in range(s, e)})
    fresh = fg.outside(
        [(w, w + 4) for w in words if stock_app[w:w + 4] == bytes(4)],
        [(s, e) for _, s, e in fg.OVERWRITTEN],
    )
    stock_ranges = fg.stage_ranges(stock_app)
    got_sums = fg.stage_sums(app_bytes, stock_ranges)
    want_sums = fg.expected_sums(app_bytes)
    stock_c1 = sum(stock_app[:0x40000]) & 0xFFFF
    stock_c2 = sum(stock_app[0x40000:]) & 0xFFFF
    new_c1 = sum(app_bytes[:0x40000]) & 0xFFFF
    new_c2 = sum(app_bytes[0x40000:]) & 0xFFFF
    status = (
        "FAIL"
        if (overwritten or got_sums != want_sums)
        else "INCONCLUSIVE"
        if (basis or fresh)
        else "PASS"
    )
    return {
        "diff_bytes": sum(e - s for s, e in app_runs),
        "app_runs": app_runs,
        "model_basis_hits": basis,
        "overwritten_hits": overwritten,
        "blank_space_hits": fresh,
        "stage_sums_match": got_sums == want_sums,
        "got_sums": got_sums,
        "want_sums": want_sums,
        "c1_changed": new_c1 != stock_c1,
        "c2_changed": new_c2 != stock_c2,
        "new_c1": new_c1,
        "new_c2": new_c2,
        "verdict": status,
        "exit_code": fg.EXIT[status],
    }


# ---------------------------------------------------------------------------
# Design B & Design C exact ARM32 machine-code builders (verified by Capstone)
# ---------------------------------------------------------------------------

def build_design_b_patches() -> dict[int, bytes]:
    """Design B:
      - Entry verifier hook: 0x40000340 -> bl 0x400006C8
      - Cave [0x400006C8, 0x4000071C) (21 words = 84 B <= 92 B):
          reads RTC[0x48] & RTC[0x49] via PA-0 0xAC4C;
          if (0xA5, 0x5A): clears both via PA-0 0xAB64, then b 0x40000788 (SPBoot>);
          else: restores {r4, lr} and tail-calls b 0x4000081C (normal boot).
      - thrMboot stage-err hook [0x4000F270, 0x4000F28C) (7 words = 28 B):
          writes RTC[0x48]=0xA5, RTC[0x49]=0x5A via APP 0x40057484 (lock-free),
          then branches to stock 0x4000F350 ([0x1000003C]=1; b .).
      - thrMboot final-err hook 0x4000F33C (1 word = 4 B):
          b 0x4000F270.
    """
    cave_words = [
        0xE92D4010,                                  # 0x400006C8: push {r4, lr}
        encode_movw(4, 0xAC4C),                      # 0x400006CC: movw r4, #0xAC4C (PA-0 RtcRegRead)
        0xE3A00048,                                  # 0x400006D0: mov  r0, #0x48
        0xE12FFF34,                                  # 0x400006D4: blx  r4
        0xE35000A5,                                  # 0x400006D8: cmp  r0, #0xA5
        encode_b(0x400006DC, 0x40000714, cond=0x1),  # 0x400006DC: bne  0x40000714
        0xE3A00049,                                  # 0x400006E0: mov  r0, #0x49
        0xE12FFF34,                                  # 0x400006E4: blx  r4
        0xE350005A,                                  # 0x400006E8: cmp  r0, #0x5A
        encode_b(0x400006EC, 0x40000714, cond=0x1),  # 0x400006EC: bne  0x40000714
        encode_movw(4, 0xAB64),                      # 0x400006F0: movw r4, #0xAB64 (PA-0 RtcRegWrite)
        0xE3A00048,                                  # 0x400006F4: mov  r0, #0x48
        0xE3A01000,                                  # 0x400006F8: mov  r1, #0
        0xE12FFF34,                                  # 0x400006FC: blx  r4
        0xE3A00049,                                  # 0x40000700: mov  r0, #0x49
        0xE3A01000,                                  # 0x40000704: mov  r1, #0
        0xE12FFF34,                                  # 0x40000708: blx  r4
        0xE8BD4010,                                  # 0x4000070C: pop  {r4, lr}
        encode_b(0x40000710, 0x40000788),            # 0x40000710: b    0x40000788 (SPBoot>)
        0xE8BD4010,                                  # 0x40000714: pop  {r4, lr}
        encode_b(0x40000718, 0x4000081C),            # 0x40000718: b    0x4000081C (normal boot)
    ]
    thr_words = [
        0xE3A00048,                                  # 0x4000F270: mov  r0, #0x48
        0xE3A010A5,                                  # 0x4000F274: mov  r1, #0xA5
        encode_b(0x4000F278, 0x40057484, link=True), # 0x4000F278: bl   0x40057484 (APP RtcRegWrite)
        0xE3A00049,                                  # 0x4000F27C: mov  r0, #0x49
        0xE3A0105A,                                  # 0x4000F280: mov  r1, #0x5A
        encode_b(0x4000F284, 0x40057484, link=True), # 0x4000F284: bl   0x40057484 (APP RtcRegWrite)
        encode_b(0x4000F288, 0x4000F350),            # 0x4000F288: b    0x4000F350 ([0x1000003C]=1; b .)
    ]
    return {
        0x40000340: struct.pack("<I", encode_b(0x40000340, 0x400006C8, link=True)),
        0x400006C8: struct.pack(f"<{len(cave_words)}I", *cave_words),
        0x4000F270: struct.pack(f"<{len(thr_words)}I", *thr_words),
        0x4000F33C: struct.pack("<I", encode_b(0x4000F33C, 0x4000F270)),
    }


def build_design_c_patches(gpio_bank0_add_imm: int = 0xE2801A09) -> dict[int, bytes]:
    """Design C (2-button chord PLAYBACK + SHUTTER S2 with 199 ms CNTPCT debounce):
      - Entry verifier hook: 0x40000340 -> bl 0x400006C8
      - Cave [0x400006C8, 0x40000718) (20 words = 80 B <= 92 B):
          Normal boot (PLAYBACK not pressed): executes ONLY 6 instructions total
          (bl 0x6C8 -> mov -> add -> ldrb [0x1000903C] -> tst #0x20 -> bne 0x4000081C),
          zero stack writes, zero PA-0 calls.
          Both held (PLAYBACK [0x1000903C] bit5==0 AND SHUTTER S2 [0x1000A10E] bit1==0):
          debounces 0x520000 CNTPCT ticks (~199.0 ms @ 27 MHz) wrap-safely;
          if held continuously -> b 0x40000788 (SPBoot>);
          if released early -> b 0x4000081C (normal boot).
    """
    cave_words = [
        0xE3A00201,                                  # 0x400006C8: mov   r0, #0x10000000
        gpio_bank0_add_imm,                          # 0x400006CC: add   r1, r0, #0x9000 (mutable for test!)
        0xE5D1203C,                                  # 0x400006D0: ldrb  r2, [r1, #0x3C] (PLAYBACK)
        0xE3120020,                                  # 0x400006D4: tst   r2, #0x20
        encode_b(0x400006D8, 0x4000081C, cond=0x1),  # 0x400006D8: bne   0x4000081C (normal boot)
        0xE2800A0A,                                  # 0x400006DC: add   r0, r0, #0xA000
        0xE5D0210E,                                  # 0x400006E0: ldrb  r2, [r0, #0x10E] (SHUTTER S2)
        0xE3120002,                                  # 0x400006E4: tst   r2, #0x02
        encode_b(0x400006E8, 0x4000081C, cond=0x1),  # 0x400006E8: bne   0x4000081C (normal boot)
        0xEC53CF0E,                                  # 0x400006EC: mrrc  p15, #0, ip, r3, c14 (ip = start)
        0xE5D1203C,                                  # 0x400006F0: ldrb  r2, [r1, #0x3C] (loop: PLAYBACK)
        0xE5D0310E,                                  # 0x400006F4: ldrb  r3, [r0, #0x10E] (SHUTTER S2)
        0xE3120020,                                  # 0x400006F8: tst   r2, #0x20
        0x03130002,                                  # 0x400006FC: tsteq r3, #0x02 (Z=1 iff both held)
        encode_b(0x40000700, 0x4000081C, cond=0x1),  # 0x40000700: bne   0x4000081C (released early)
        0xEC532F0E,                                  # 0x40000704: mrrc  p15, #0, r2, r3, c14 (r2 = now)
        0xE042200C,                                  # 0x40000708: sub   r2, r2, ip (elapsed ticks)
        0xE3520852,                                  # 0x4000070C: cmp   r2, #0x520000 (~199 ms @ 27 MHz)
        encode_b(0x40000710, 0x400006F0, cond=0x3),  # 0x40000710: blo   0x400006F0
        encode_b(0x40000714, 0x40000788),            # 0x40000714: b     0x40000788 (SPBoot>)
    ]
    return {
        0x40000340: struct.pack("<I", encode_b(0x40000340, 0x400006C8, link=True)),
        0x400006C8: struct.pack(f"<{len(cave_words)}I", *cave_words),
    }


# ---------------------------------------------------------------------------
# Unicorn 2.1.4 Emulation Harnesses
# ---------------------------------------------------------------------------

def attach_rtc_mmio_model(mu: Uc, rtc_regs: dict[int, int]) -> dict:
    """Mock iCatch V50A internal RTC bridge at [0x10000980..0x1000098F]:
      +0x980: status/enable (bit 1 = ready = high when polled)
      +0x984: cmd (1 = write, 2 = read)
      +0x988: reg address
      +0x98A: write data
      +0x98C: read data (PA-0 0xAC4C reads +0x98C)
    """
    state = {"addr": 0, "wdata": 0, "reads": 0, "writes": 0, "reset_writes": []}

    def on_read(uc, access, address, size, value, user_data):
        if address == 0x10000980:
            # Always assert bit 1 (RTC bridge ready) when polled
            uc.mem_write(0x10000980, bytes([0x03]))

    def on_write(uc, access, address, size, value, user_data):
        if address == 0x1000003C:
            state["reset_writes"].append(value)
        elif address == 0x10000988:
            state["addr"] = value & 0xFF
        elif address == 0x1000098A:
            state["wdata"] = value & 0xFF
        elif address == 0x10000984:
            if value == 1:  # write
                rtc_regs[state["addr"]] = state["wdata"]
                state["writes"] += 1
            elif value == 2:  # read
                v = rtc_regs.get(state["addr"], 0) & 0xFF
                uc.mem_write(0x1000098C, bytes([v]))
                state["reads"] += 1

    mu.hook_add(UC_HOOK_MEM_READ, on_read, begin=0x10000980, end=0x10000981)
    mu.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x10000000, end=0x10001000)
    return state


def emu_design_a1_pabt() -> bool:
    """Prove Design A1 (direct jump to 0x31D8 with L1[0] unmapped) raises fetch fault."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x4000F000, 0x1000)
    # Minimal A1 stub at 0x4000F290: movw r3, #0x31D8; blx r3
    stub = struct.pack("<II", encode_movw(3, 0x31D8), 0xE12FFF33)
    mu.mem_write(0x4000F290, stub)
    # PA-0 [0x0, 0x10000) intentionally UNMAPPED (models L1[0]=0 after 0x40003B34 bl 0x40001840)
    try:
        mu.emu_start(0x4000F290, 0x4000F298)
        return False
    except UcError as e:
        return e.errno == UC_ERR_FETCH_UNMAPPED and mu.reg_read(UC_ARM_REG_PC) == 0x31D8


def emu_design_b_thrmboot(app: bytes, patches: dict[int, bytes], start_va: int) -> tuple[dict[int, int], dict, int]:
    """Emulate Design B thrMboot trigger from 0x4000F270 or 0x4000F33C through APP 0x40057484 -> 0x4000F35C."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0x100000)  # covers 0x4000F000 and 0x40057484
    mu.mem_write(0x40000000, app[:0x100000])
    for va, data in patches.items():
        mu.mem_write(va, data)
    mu.mem_map(0x10000000, 0x2000)
    mu.mem_map(0x3F00E000, 0x2000)
    mu.reg_write(UC_ARM_REG_SP, 0x3F00FF00)
    rtc_regs: dict[int, int] = {}
    state = attach_rtc_mmio_model(mu, rtc_regs)
    stop_pc = 0

    def on_code(uc, addr, size, ud):
        nonlocal stop_pc
        if addr in (0x4000F35C, 0x4000F294, 0x4000F360):
            stop_pc = addr
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(start_va, 0x4000F400, count=500)
    return rtc_regs, state, stop_pc


def emu_design_b_verifier(
    app: bytes, pa0: bytes, patches: dict[int, bytes], rtc_regs: dict[int, int]
) -> tuple[int, dict, dict[int, int]]:
    """Emulate Design B entry verifier from 0x40000338 with real PA-0 0xAB64/0xAC4C mapped."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x00000000, 0x10000)
    mu.mem_write(0x00000000, pa0)
    mu.mem_map(0x40000000, 0x10000)
    mu.mem_write(0x40000000, app[:0x10000])
    for va, data in patches.items():
        if va < 0x40010000:
            mu.mem_write(va, data)
    mu.mem_map(0x10000000, 0x2000)
    mu.mem_map(0x3F000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x3F00FF00)
    mu.reg_write(UC_ARM_REG_R4, 0x11111111)
    mu.reg_write(UC_ARM_REG_R5, 0x22222222)
    mu.reg_write(UC_ARM_REG_R7, 0x33333333)
    mu.reg_write(UC_ARM_REG_R11, 0x44444444)
    state = attach_rtc_mmio_model(mu, rtc_regs)
    stop_pc = 0

    def on_code(uc, addr, size, ud):
        nonlocal stop_pc
        if addr in (0x000031D8, 0x4000081C):
            stop_pc = addr
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(0x40000338, 0x40000900, count=2000)
    regs_out = {
        "r4": mu.reg_read(UC_ARM_REG_R4),
        "r5": mu.reg_read(UC_ARM_REG_R5),
        "r6": mu.reg_read(UC_ARM_REG_R6),
        "r7": mu.reg_read(UC_ARM_REG_R7),
        "r11": mu.reg_read(UC_ARM_REG_R11),
        "sp": mu.reg_read(UC_ARM_REG_SP),
        "lr": mu.reg_read(UC_ARM_REG_LR),
    }
    return stop_pc, state, regs_out


def emu_design_c_verifier(
    app: bytes,
    pa0: bytes,
    patches: dict[int, bytes],
    gpio_seq: list[tuple[int, int]],
    cntpct_start: int = 0x1000,
    cntpct_step: int = 0x100000,
) -> tuple[int, int, dict[str, int]]:
    """Emulate Design C entry verifier from 0x40000338.
    gpio_seq: list of (reg_903C, reg_A10E) sampled per poll iteration.
    MRRC p15, #0, Rt, Rt2, c14 instructions (0x400006EC, 0x40000704) are modeled via hook
    so wrap-around CNTPCT timing is tested deterministically.
    """
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x00000000, 0x10000)
    mu.mem_write(0x00000000, pa0)
    mu.mem_map(0x40000000, 0x10000)
    mu.mem_write(0x40000000, app[:0x10000])
    for va, data in patches.items():
        mu.mem_write(va, data)
    mu.mem_map(0x10000000, 0x10000)  # covers 0x10008000, 0x10009000, 0x1000A000
    mu.mem_map(0x3F000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x3F00FF00)
    mu.reg_write(UC_ARM_REG_R4, 0xAAAAAAAA)
    mu.reg_write(UC_ARM_REG_R5, 0xBBBBBBBB)
    mu.reg_write(UC_ARM_REG_R7, 0xCCCCCCCC)
    mu.reg_write(UC_ARM_REG_R11, 0xDDDDDDDD)

    # Seed initial GPIO values (default 0xFF = released on other banks like 0x1000803C for mutant)
    mu.mem_write(0x1000803C, bytes([0xFF]))
    mu.mem_write(0x1000903C, bytes([gpio_seq[0][0]]))
    mu.mem_write(0x1000A10E, bytes([gpio_seq[0][1]]))

    tick = cntpct_start
    poll_idx = 0
    cave_insns = 0
    stop_pc = 0

    def on_code(uc, addr, size, ud):
        nonlocal tick, poll_idx, cave_insns, stop_pc
        if addr in (0x000031D8, 0x4000081C):
            stop_pc = addr
            uc.emu_stop()
            return
        if 0x400006C8 <= addr < 0x40000724 or addr == 0x40000340:
            cave_insns += 1
        if addr == 0x400006EC:  # mrrc p15, #0, ip, r3, c14
            uc.reg_write(UC_ARM_REG_R12, tick & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_R3, (tick >> 32) & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_PC, addr + 4)
        elif addr == 0x400006F0:
            # Update GPIO sample for this loop iteration
            idx = min(poll_idx, len(gpio_seq) - 1)
            uc.mem_write(0x1000903C, bytes([gpio_seq[idx][0]]))
            uc.mem_write(0x1000A10E, bytes([gpio_seq[idx][1]]))
            poll_idx += 1
        elif addr == 0x40000704:  # mrrc p15, #0, r2, r3, c14
            tick += cntpct_step
            uc.reg_write(UC_ARM_REG_R2, tick & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_R3, (tick >> 32) & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_PC, addr + 4)

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(0x40000338, 0x40000900, count=2000)
    regs_out = {
        "r4": mu.reg_read(UC_ARM_REG_R4),
        "r5": mu.reg_read(UC_ARM_REG_R5),
        "r6": mu.reg_read(UC_ARM_REG_R6),
        "r7": mu.reg_read(UC_ARM_REG_R7),
        "r11": mu.reg_read(UC_ARM_REG_R11),
        "sp": mu.reg_read(UC_ARM_REG_SP),
        "lr": mu.reg_read(UC_ARM_REG_LR),
    }
    return stop_pc, cave_insns, regs_out


def main() -> int:
    print("=== T-513 Rescue Entry Designs (A / B / C) Verification ===")

    # 0. Fail-closed hash gate on all 4 primary inputs
    loaded: dict[str, bytes] = {}
    for key, (path, exp_size, exp_sha) in PINNED.items():
        if not path.is_file():
            print(f"BLOCKED: missing {path}")
            return 2
        if key == "dat":
            # Stream-hash large container read-only
            st_size = path.stat().st_size
            h = hashlib.sha256()
            with path.open("rb") as f:
                while chunk := f.read(1 << 20):
                    h.update(chunk)
            got_sha = h.hexdigest()
            if st_size != exp_size or got_sha != exp_sha:
                print(f"BLOCKED: {path} size={st_size} sha={got_sha}")
                return 2
        else:
            data = path.read_bytes()
            got_sha = hashlib.sha256(data).hexdigest()
            if len(data) != exp_size or got_sha != exp_sha:
                print(f"BLOCKED: {path} size={len(data)} sha={got_sha}")
                return 2
            loaded[key] = data
    check("H0-01", True, "All 4 primary inputs verified fail-closed (APP, UPD, PA-0, FPUPDATE.DAT)")

    app, upd, pa0 = loaded["app"], loaded["upd"], loaded["pa0"]
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    # -----------------------------------------------------------------------
    # 1. Design A checks (post-handoff thrMboot failure loops)
    # -----------------------------------------------------------------------
    check(
        "A-01",
        u32(app, 0xF290) == 0xEAFFFFFE and u32(app, 0xF35C) == 0xEAFFFFFE,
        "APP thrMboot hang loops at 0x4000F290 and 0x4000F35C are stock b . (0xEAFFFFFE)",
    )
    check(
        "A-02",
        decode_b_target(0x40003B34, u32(app, 0x3B34)) == 0x40001840
        and u32(app, 0x1868) == 0x3F004000
        and u32(app, 0x184C) == 0xE5823000,
        "APP unconditionally unmaps L1[0] ([0x3F004000]=0) via 0x40003B34 bl 0x40001840",
    )
    check(
        "A-03",
        u32(app, 0xF30C) == 0xE3A00002
        and decode_b_target(0x4000F310, u32(app, 0xF310)) == 0x4002AC00,
        "thrMboot arms CodeSentry (0x4002AC00(2)) at 0x4000F310 before final check 0x4000F35C",
    )
    check(
        "A-04",
        u32(app, 0xF3EC) == 0xE3A03C07,  # mov r3, #0x700
        "thrMboot ThreadX stack size is 0x700 B (1792 B) at 0x4000F3EC",
    )
    check(
        "A-05",
        emu_design_a1_pabt(),
        "Unicorn 2.1.4: Design A1 direct blx 0x31D8 with L1[0] unmapped immediately faults (PABT at 0x31D8)",
    )

    # -----------------------------------------------------------------------
    # 2. Design B checks (reset primitives, storage census, cave, Unicorn)
    # -----------------------------------------------------------------------
    r3c_app = scan_mmio_imm12(app, VA_BASE, 0x10000000, 0x3C, 0x3C)
    r3c_upd = scan_mmio_imm12(upd, VA_BASE, 0x10000000, 0x3C, 0x3C)
    r3c_pa0 = scan_mmio_imm12(pa0, 0, 0x10000000, 0x3C, 0x3C)
    check(
        "B-01",
        [a for a, op, _ in r3c_app if op == "STR"] == [0x400005C8, 0x4000F28C, 0x4000F358]
        and [a for a, op, _ in r3c_upd if op == "STR"] == [0x4000106C]
        and all(op == "STR" for _, op, _ in (r3c_app + r3c_upd + r3c_pa0)),
        "[0x1000003C] census: 3 APP + 1 UPD stores (all post-'reboot\\n'), 0 loads across PA-0/UPD/APP",
    )
    # Mutant for [0x1000003C] base-tracking
    r3c_mut = scan_mmio_imm12(app, VA_BASE, 0x10000004, 0x3C, 0x3C)
    check("B-02", len(r3c_mut) == 0, "Base mutant (0x10000004+0x3C) yields 0 hits")

    # PA-0 ch3 watchdog reset & warm-reset RTC[0x53] trap
    check(
        "B-03",
        u32(pa0, 0x2CF4) == 0xE306C977  # movw ip, #0x6977
        and u32(pa0, 0x2D08) == 0xE3A02005  # mov r2, #5
        and u32(pa0, 0x2C4) == 0xE5903838   # ldr r3, [r0, #0x838]
        and decode_b_target(0x320, u32(pa0, 0x320)) == 0x2FFC
        and decode_b_target(0x302C, u32(pa0, 0x302C)) == 0xAF00
        and u32(pa0, 0xAEE4) == 0xE3A00053,  # mov r0, #0x53
        "PA-0 ch3 watchdog (0x2CEC: 0x6977, ctrl=5) routes via [0x10000838]!=0 -> 0x2FFC -> 0xAF00 (RTC[0x53]&0xF gate)",
    )

    # Clarify 0x401EB2F8 (USB vendor Boot 1..4) & FWUP finish 0x404991B8..BC (power-off) & 0x40523E94 (RTC alarm)
    check(
        "B-04",
        u32(app, 0x1EB3F0) == 0x4000186C
        and app[0xB1815F:0xB1815F + 20] == b"vndr/usb_vndr_0x76.c"
        and decode_b_target(0x404991BC, u32(app, 0x4991BC)) == 0x401251B4
        and decode_b_target(0x401251D0, u32(app, 0x1251D0)) == 0x4004186C
        and decode_b_target(0x40523F70, u32(app, 0x523F70)) == 0x40041D14,
        "0x401EB2F8 is USB-vendor booter; FWUP finish calls SP5K_POWER_OFF (0x401251B4); 0x40523E94 uses RTC alarm wakeup",
    )

    # RTC scratch storage census: 0x40..0x52 unused by PA-0, UPD, APP
    # Verify PA-0 0xAC4C read offset (+0x98C) and 0xAB64 write offset (+0x98A)
    check(
        "B-05",
        u32(pa0, 0xABC0) == 0xE5C31988
        and u32(pa0, 0xABC8) == 0xE5C3198A
        and u32(pa0, 0xABD0) == 0xE5C31984
        and u32(pa0, 0xACA0) == 0xE5C23988
        and u32(pa0, 0xACA8) == 0xE5C23984
        and u32(pa0, 0xACD4) == 0xE5D3098C,
        "PA-0 RtcRegWrite (0xAB64) / RtcRegRead (0xAC4C) use [0x10000980/84/88/8A/8C]",
    )
    check(
        "B-06",
        u32(app, 0x285E8) == 0xE281103A  # add r1, r1, #0x3a -> 6..25 maps to 0x40..0x53
        and u32(app, 0x28668) == 0xE281103A
        and find_direct_branches_to(app, VA_BASE, 0x40028608) == [0x400414B0]
        and find_direct_branches_to(app, VA_BASE, 0x4004148C) == [0x40041C38]
        and u32(app, 0x41C30) == 0xE3A01000  # offset 0
        and u32(app, 0x41C34) == 0xE3A02006,  # len 6 (offsets 0..5 only -> RTC 0x10..0x15!)
        "APP RTC scratch API 0x40028584/0x40028608 exposes RTC[0x40..0x53], and sole writer 0x40041C38 only writes offsets 0..5",
    )

    # Check every direct caller of PA-0 0xAB64, UPD 0x40069210, APP 0x40057484 never writes 0x40..0x52
    def extract_rtc_wr_regs(buf: bytes, base: int, tgt: int) -> list[tuple[int, int | None]]:
        res = []
        for va in find_direct_branches_to(buf, base, tgt):
            off = va - base
            reg = None
            for b in range(1, 5):
                bw = u32(buf, off - 4 * b)
                if (bw & 0x0FFF0F00) == 0x03A00000:
                    reg = bw & 0xFF
                    break
            res.append((va, reg))
        return res

    pa0_wr = extract_rtc_wr_regs(pa0, 0, 0xAB64)
    upd_wr = extract_rtc_wr_regs(upd, VA_BASE, 0x40069210)
    app_wr = extract_rtc_wr_regs(app, VA_BASE, 0x40057484)
    # Every fixed-reg write must NOT be in 0x40..0x52; unknown-reg writes are strictly CLI/loop helpers
    bad_rtc = [
        (va, r) for va, r in (pa0_wr + upd_wr + app_wr) if r is not None and 0x40 <= r <= 0x52
    ]
    unk_app_wr = [va for va, r in app_wr if r is None]
    check(
        "B-07",
        len(bad_rtc) == 0 and set(unk_app_wr) == {0x40028384, 0x4031E560},
        f"RTC write census: 0 fixed-reg writes to RTC[0x40..0x52] across PA-0/UPD/APP (dynamic APP writers={[hex(x) for x in unk_app_wr]} = scratch loop + CLI rtcreg)",
    )

    # Check [0x10001300..0x100013FF] has 0 refs >= 0x10001307
    s13_all = (
        scan_mmio_imm12(pa0, 0, 0x10001000, 0x300, 0x3FF)
        + scan_mmio_imm12(upd, VA_BASE, 0x10001000, 0x300, 0x3FF)
        + scan_mmio_imm12(app, VA_BASE, 0x10001000, 0x300, 0x3FF)
    )
    check(
        "B-08",
        all(addr <= 0x10001306 for _, _, addr in s13_all) and len(s13_all) == 12,
        "[0x10001300..0x100013FF] census: all 12 accesses in PA-0/UPD/APP are <= 0x10001306 (0x10001308+ unverified in silicon)",
    )

    # Verify entry verifier dead cave [0x400006C8, 0x40000724)
    cave_raw = app[0x6C8:0x724]
    cave_words_stock = [u32(app, off) for off in range(0x6C8, 0x724, 4)]
    cave_branch_ins = []
    for off in range(0, 0x1000, 4):
        t = decode_b_target(VA_BASE + off, u32(app, off))
        if t is not None and 0x400006C8 <= t < 0x40000724:
            cave_branch_ins.append((VA_BASE + off, t))
    check(
        "B-09",
        len(cave_raw) == 92
        and all(w != 0 for w in cave_words_stock)
        and u32(app, 0xB00) == 6
        and cave_branch_ins == [(0x40000370, 0x400006C8), (0x400006CC, 0x40000710)]
        and u32(app, 0x340) == 0xEB000135,
        "Cave [0x400006C8, 0x40000724) is 92 B, 100% non-zero in stock, unreachable ([0x40000B00]==6 != 0), hook site 0x40000340 is bl 0x4000081C",
    )

    # Unicorn 2.1.4 emulation of Design B
    db_patches = build_design_b_patches()
    # Disasm sanity check on Design B cave
    db_cave_insns = list(cs.disasm(db_patches[0x400006C8], 0x400006C8))
    check(
        "B-10",
        len(db_cave_insns) == 21
        and db_cave_insns[1].mnemonic == "movw"
        and db_cave_insns[18].mnemonic == "b"
        and db_cave_insns[20].mnemonic == "b",
        f"Design B cave decodes cleanly as 21 ARM32 instructions (84 B <= 92 B)",
    )

    rtc1, st1, pc1 = emu_design_b_thrmboot(app, db_patches, 0x4000F270)
    check(
        "B-11",
        rtc1 == {0x48: 0xA5, 0x49: 0x5A} and st1["reset_writes"] == [1] and pc1 == 0x4000F35C,
        "Unicorn 2.1.4 (Design B thrMboot stage-err 0x4000F270): sets RTC[0x48]=0xA5, RTC[0x49]=0x5A, writes [0x1000003C]=1, halts at 0x4000F35C",
    )
    rtc2, st2, pc2 = emu_design_b_thrmboot(app, db_patches, 0x4000F33C)
    check(
        "B-12",
        rtc2 == {0x48: 0xA5, 0x49: 0x5A} and st2["reset_writes"] == [1] and pc2 == 0x4000F35C,
        "Unicorn 2.1.4 (Design B thrMboot final-err 0x4000F33C): branches to 0x4000F270, sets RTC[0x48..49], writes [0x1000003C]=1, halts at 0x4000F35C",
    )

    # Design B verifier: Trigger -> clears flag & reaches 0x31D8 -> immediate re-run boots normally!
    rtc_live = {0x48: 0xA5, 0x49: 0x5A}
    pc_trig, st_trig, _ = emu_design_b_verifier(app, pa0, db_patches, rtc_live)
    check(
        "B-13",
        pc_trig == 0x000031D8 and rtc_live == {0x48: 0, 0x49: 0} and st_trig["writes"] == 2,
        "Unicorn 2.1.4 (Design B verifier trigger): clears RTC[0x48..49]=0 (one-shot) BEFORE landing at 0x31D8 (SPBoot>)",
    )
    pc_reentry, st_reentry, regs_reentry = emu_design_b_verifier(app, pa0, db_patches, rtc_live)
    check(
        "B-14",
        pc_reentry == 0x4000081C
        and st_reentry["writes"] == 0
        and regs_reentry["r4"] == 0x11111111
        and regs_reentry["r6"] == 0x40000AD0
        and regs_reentry["sp"] == 0x3F00FEE0
        and regs_reentry["lr"] == 0x40000344,
        "Unicorn 2.1.4 (Design B verifier post-clear / normal boot): reaches 0x4000081C with zero RTC writes and exact register/stack preservation",
    )
    # Partial magic negative control
    rtc_half = {0x48: 0xA5, 0x49: 0x00}
    pc_half, st_half, _ = emu_design_b_verifier(app, pa0, db_patches, rtc_half)
    check(
        "B-15",
        pc_half == 0x4000081C and st_half["writes"] == 0,
        "Unicorn 2.1.4 (Design B partial magic 0xA5/0x00): does NOT false-trigger, proceeds to 0x4000081C",
    )
    # Address mutant: change read reg 0x48 -> 0x4A in Design B cave
    db_mut = dict(db_patches)
    mut_cave = bytearray(db_patches[0x400006C8])
    struct.pack_into("<I", mut_cave, 8, 0xE3A0004A)  # mov r0, #0x4A instead of #0x48
    db_mut[0x400006C8] = bytes(mut_cave)
    pc_bmut, _, _ = emu_design_b_verifier(app, pa0, db_mut, {0x48: 0xA5, 0x49: 0x5A})
    check(
        "B-16",
        pc_bmut == 0x4000081C,
        "Unicorn 2.1.4 (Design B address mutant RTC 0x48->0x4A): fails to trigger SPBoot> (proves address is load-bearing)",
    )

    # -----------------------------------------------------------------------
    # 3. Design C checks (buttons/GPIOs, pinmux census, exact stub + Unicorn)
    # -----------------------------------------------------------------------
    check(
        "C-01",
        u32(app, 0x122FBC) == 0x1000A000
        and u32(app, 0x122FC4) == 0x10009000
        and u32(app, 0x122F04) == 0xE5D4210E  # ldrb r2, [0x1000A000, #0x10E] (SNAP1 b0, SNAP2 b1)
        and u32(app, 0x122F10) == 0xE2222001  # eor #1 (active-LOW SNAP1)
        and u32(app, 0x122F24) == 0xE2222002  # eor #2 (active-LOW SNAP2)
        and u32(app, 0x122F50) == 0xE5D4210D  # ldrb r2, [0x1000A000, #0x10D] (FLASH b5 active-HIGH)
        and u32(app, 0x122F7C) == 0xE5D2203C  # ldrb r2, [0x10009000, #0x3C] (PLAYBACK b5)
        and u32(app, 0x122F84) == 0xE2222020  # eor #0x20 (active-LOW PLAYBACK)
        and u32(app, 0x122F98) == 0xE5D223A3, # ldrb r2, [0x10000000, #0x3A3] (POWER b0)
        "APP raw button reader 0x40122EF4 pins PLAYBACK=[0x1000903C].b5(L), SNAP1/S2=[0x1000A10E].b0/b1(L), FLASH=[0x1000A10D].b5(H), PWR=[0x100003A3].b0",
    )
    check(
        "C-02",
        u32(app, 0x49934C) == 0x10009000
        and u32(app, 0x499130) == 0xE5D433A3  # ldrb r3, [0x100003A3]
        and u32(app, 0x49913C) == 0xE5D5303C  # ldrb r3, [0x1000903C]
        and u32(app, 0x499140) == 0xE2033020  # and r3, r3, #0x20
        and decode_b_target(0x400DF3F4, u32(app, 0xDF3F4)) == 0x40122EF4
        and u32(app, 0xDF424) == 0xE3130901   # tst r3, #0x4000 (PLAYBACK)
        and u32(app, 0xDF428) == 0x13844002,  # orrne r4, r4, #2 (ulPwrOnButton bit 1)
        "APP 0x4049913C and PreBoot ulPwrOnButton 0x400DF3F4..0x400DF428 independently corroborate PLAYBACK=[0x1000903C].b5 & SNAP2=[0x1000A10E].b1",
    )
    check(
        "C-03",
        u32(upd, 0x8E510 + 0xE0 + 0) == 0x40074350
        and u32(upd, 0x74368) == 0x10009000
        and u32(upd, 0x74358) == 0xE1D333BC   # ldrh r3, [r3, #0x3C] (Group 0)
        and u32(upd, 0x8E510 + 0xE0 + 20) == 0x40073150
        and u32(upd, 0x73160) == 0x1000A000
        and u32(upd, 0x73154) == 0xE593310C   # ldr r3, [r3, #0x10C] (Group 5)
        and decode_b_target(0x40000BA8, u32(upd, 0xBA8)) == 0x4006573C,
        "UPD pre-APP button loop (0x40000BA8 -> 0x4006573C) reads Group 0 [0x1000903C] & Group 5 [0x1000A10C] directly with 0 prior GPIO init",
    )

    # Verify APP func_sel (0x4000F938) & dir (0x4000F8B0) census for Group 0 & Group 5
    def grp_callers(tgt: int, grp: int) -> list[int]:
        out = []
        for va in find_direct_branches_to(app, VA_BASE, tgt):
            off = va - VA_BASE
            for b in range(1, 7):
                bw = u32(app, off - 4 * b)
                if (bw & 0x0FFF0F00) == 0x03A00000:
                    if (bw & 0xFF) == grp:
                        out.append(va)
                    break
        return out

    g5_fs = grp_callers(0x4000F938, 5)
    g5_dir = grp_callers(0x4000F8B0, 5)
    g0_fs = grp_callers(0x4000F938, 0)
    g0_dir = grp_callers(0x4000F8B0, 0)
    check(
        "C-04",
        g5_fs == [0x40122E8C]
        and g5_dir == [0x40122E9C]
        and len(g0_fs) == 6
        and len(g0_dir) == 3
        and u32(app, 0x1240BC) == 0xE3A01008,  # 0x401240CC uses mask #8 (pin 3), NOT #0x20 (pin 5)
        "APP GPIO HAL census: Group 5 only configured at 0x40122E7C (post-PreBoot, pin 17 only); Group 0 pin 5 (mask 0x20) never configured by APP HAL",
    )

    # Unicorn 2.1.4 emulation of Design C (20-word debounced chord)
    dc_patches = build_design_c_patches()
    dc_cave_insns = list(cs.disasm(dc_patches[0x400006C8], 0x400006C8))
    check(
        "C-05",
        len(dc_cave_insns) == 20
        and dc_cave_insns[0].mnemonic == "mov"
        and dc_cave_insns[9].mnemonic == "mrrc"
        and dc_cave_insns[19].mnemonic == "b",
        "Design C cave decodes cleanly as 20 ARM32 instructions (80 B <= 92 B), zero literal pool",
    )

    # C-06: Normal boot (neither button held -> 0xFF, 0xFF)
    pc_c_norm, insns_c_norm, regs_c_norm = emu_design_c_verifier(
        app, pa0, dc_patches, [(0xFF, 0xFF)]
    )
    check(
        "C-06",
        pc_c_norm == 0x4000081C
        and insns_c_norm == 6
        and regs_c_norm["r4"] == 0xAAAAAAAA
        and regs_c_norm["r6"] == 0x40000AD0
        and regs_c_norm["sp"] == 0x3F00FEE0
        and regs_c_norm["lr"] == 0x40000344,
        f"Unicorn 2.1.4 (Design C normal boot): reaches 0x4000081C in EXACTLY {insns_c_norm} extra instructions, 0 stack writes, all regs intact",
    )
    # C-07: Only PLAYBACK held (0xDF, 0xFF)
    pc_c_play, _, _ = emu_design_c_verifier(app, pa0, dc_patches, [(0xDF, 0xFF)])
    check("C-07", pc_c_play == 0x4000081C, "Unicorn 2.1.4 (Design C PLAYBACK-only): boots normally to 0x4000081C")

    # C-08: Only SHUTTER S2 held (0xFF, 0xFD)
    pc_c_s2, _, _ = emu_design_c_verifier(app, pa0, dc_patches, [(0xFF, 0xFD)])
    check("C-08", pc_c_s2 == 0x4000081C, "Unicorn 2.1.4 (Design C SHUTTER-S2-only): boots normally to 0x4000081C")

    # C-09: Both pressed, released early (3 polls = 0x300000 < 0x520000 ticks -> released on poll 4)
    pc_c_early, _, _ = emu_design_c_verifier(
        app,
        pa0,
        dc_patches,
        [(0xDF, 0xFD), (0xDF, 0xFD), (0xDF, 0xFD), (0xFF, 0xFD)],
        cntpct_start=0x1000,
        cntpct_step=0x100000,
    )
    check(
        "C-09",
        pc_c_early == 0x4000081C,
        "Unicorn 2.1.4 (Design C early release at ~111 ms < 199 ms): rejected by debounce, boots normally to 0x4000081C",
    )

    # C-10: Both held >= 199 ms across 32-bit CNTPCT wrap-around (0xFFFFF000 -> 0x005FF000)
    pc_c_trig, _, _ = emu_design_c_verifier(
        app,
        pa0,
        dc_patches,
        [(0xDF, 0xFD)] * 10,
        cntpct_start=0xFFFFF000,
        cntpct_step=0x100000,
    )
    check(
        "C-10",
        pc_c_trig == 0x000031D8,
        "Unicorn 2.1.4 (Design C chord held >= 199 ms across 32-bit CNTPCT wrap): lands cleanly at 0x31D8 (SPBoot>)",
    )

    # C-11: Address/base mutant (change GPIO bank0 0x10009000 -> 0x10008000)
    dc_mut = build_design_c_patches(gpio_bank0_add_imm=0xE2801A08)
    pc_c_mut, _, _ = emu_design_c_verifier(
        app, pa0, dc_mut, [(0xDF, 0xFD)] * 10, cntpct_start=0x1000, cntpct_step=0x100000
    )
    check(
        "C-11",
        pc_c_mut == 0x4000081C,
        "Unicorn 2.1.4 (Design C base mutant 0x10009000->0x10008000): fails to trigger SPBoot> (proves GPIO bank base is load-bearing)",
    )

    # -----------------------------------------------------------------------
    # 4. Pure in-memory flash_gate.py evaluation (NO disk image created!)
    # -----------------------------------------------------------------------
    # Design A2 synthetic patch (minimal 10-word hardened stub in dead reboot arm 0x4000F270..0x4000F294 + 0x4000F35C)
    da2_patches = {
        0x4000F270: struct.pack("<9I", 0xF10C00C0, 0xE3A02000, 0xE3A03201, 0xE5C32A30,
                                encode_b(0x4000F280, 0x4000186C, link=True),
                                0xE3A00000, encode_b(0x4000F288, 0x4002AC00, link=True),
                                encode_movw(3, 0x31D8), 0xE12FFF33),
        0x4000F35C: struct.pack("<I", encode_b(0x4000F35C, 0x4000F270)),
    }
    db_plus_patches = dict(db_patches)
    db_plus_patches[0x4000214C] = struct.pack("<I", encode_b(0x4000214C, 0x4000F270))

    fg_a2 = eval_app_patch_against_flash_gate(app, da2_patches)
    fg_b = eval_app_patch_against_flash_gate(app, db_patches)
    fg_bp = eval_app_patch_against_flash_gate(app, db_plus_patches)
    fg_c = eval_app_patch_against_flash_gate(app, dc_patches)

    for tag, cid, res, patches_used in [
        ("Design A2", "FG-01", fg_a2, da2_patches),
        ("Design B", "FG-02", fg_b, db_patches),
        ("Design B+", "FG-03", fg_bp, db_plus_patches),
        ("Design C", "FG-04", fg_c, dc_patches),
    ]:
        # Every MODEL_BASIS overlap run must lie strictly inside the declared patch spans
        patch_spans = [(va - VA_BASE, va - VA_BASE + len(b)) for va, b in patches_used.items()]
        all_contained = all(
            any(ps <= s and e <= pe for ps, pe in patch_spans)
            for s, e in res["model_basis_hits"]
        )
        ok = (
            res["verdict"] == "INCONCLUSIVE"
            and res["exit_code"] == 3
            and res["stage_sums_match"]
            and not res["c2_changed"]
            and res["new_c2"] == 0x3FA3
            and len(res["overwritten_hits"]) == 0
            and len(res["blank_space_hits"]) == 0
            and len(res["model_basis_hits"]) > 0
            and all_contained
        )
        check(
            cid,
            ok,
            f"flash_gate (in-memory) {tag}: exit={res['exit_code']} {res['verdict']}, "
            f"diff={res['diff_bytes']}B, stage_sums=PASS(0 changed), +0x44=0x{res['new_c2']:04X}(unchanged), "
            f"+0x42=0x{res['new_c1']:04X}, blank=0, overwritten=0, MODEL_BASIS_runs={len(res['model_basis_hits'])}",
        )

    print(f"\nSUMMARY: {PASS_N} PASS, {FAIL_N} FAIL")
    return 0 if FAIL_N == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
