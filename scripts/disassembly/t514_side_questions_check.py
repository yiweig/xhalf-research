#!/usr/bin/env python3
"""T-514 (XHF-772) deterministic offline static verification script.

Verifies primary firmware bytes for:
  - Side Question 1: Forced NAND load failure at power-on (Windows A, B, C)
  - Side Question 2: Interrupted flash (exact on-camera updater erase/write/commit order)
  - Positive controls and address/base mutant controls (in-memory only)

Read-only. Fails closed (exit 2) on any primary input size or SHA-256 mismatch.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

sys.dont_write_bytecode = True

import capstone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VA_BASE = 0x40000000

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
    "fpupdate": (
        "firmware/original/2.00/FPUPDATE.DAT",
        165795434,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    ),
}

MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)


def sha256_file(path: str) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def load_verified_inputs() -> dict[str, bytes]:
    loaded: dict[str, bytes] = {}
    for key, (rel, exp_size, exp_sha) in INPUTS.items():
        full = os.path.join(ROOT, rel)
        if not os.path.isfile(full):
            print(f"BLOCKED: missing input {rel}")
            sys.exit(2)
        size, digest = sha256_file(full)
        if size != exp_size or digest != exp_sha:
            print(
                f"BLOCKED: hash/size mismatch on {rel}: "
                f"got ({size}, {digest}), expected ({exp_size}, {exp_sha})"
            )
            sys.exit(2)
        if key != "fpupdate":
            with open(full, "rb") as f:
                loaded[key] = f.read()
        else:
            loaded[key] = full.encode("utf-8")
        print(f"HASH OK  {key:8s} size={size:10d} sha256={digest}")
    return loaded


def u32(buf: bytes | bytearray, base: int, addr: int) -> int:
    return struct.unpack_from("<I", buf, addr - base)[0]


def decode_b_bl(buf: bytes | bytearray, base: int, addr: int) -> tuple[int, bool, int]:
    """Return (cond, is_link, target) for an A32 B/BL instruction."""
    w = u32(buf, base, addr)
    assert (w & 0x0E000000) == 0x0A000000, f"not B/BL at {addr:#x}: {w:#010x}"
    cond = (w >> 28) & 0xF
    link = bool((w >> 24) & 1)
    imm24 = w & 0x00FFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    target = addr + 8 + (imm24 << 2)
    return cond, link, target


def decode_ldr_lit(buf: bytes | bytearray, base: int, addr: int) -> tuple[int, int]:
    """Return (pool_addr, literal_value) for an A32 LDR Rt, [pc, #+/-imm12]."""
    w = u32(buf, base, addr)
    assert (w & 0x0F7F0000) == 0x051F0000, f"not LDR lit at {addr:#x}: {w:#010x}"
    imm12 = w & 0xFFF
    up = bool((w >> 23) & 1)
    pool = addr + 8 + (imm12 if up else -imm12)
    val = u32(buf, base, pool)
    return pool, val


def dis1(buf: bytes | bytearray, base: int, addr: int) -> str:
    insns = list(MD.disasm(bytes(buf[addr - base : addr - base + 4]), addr))
    assert len(insns) == 1, f"capstone failed at {addr:#x}"
    return f"{insns[0].mnemonic} {insns[0].op_str}".strip()


def find_direct_branches(buf: bytes | bytearray, base: int, target: int) -> list[int]:
    hits = []
    for off in range(0, len(buf), 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0E000000) == 0x0A000000:
            imm = w & 0x00FFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if base + off + 8 + (imm << 2) == target:
                hits.append(base + off)
    return hits


def find_cp15_mcr(
    buf: bytes | bytearray, base: int, crn: int, crm: int, opc1: int, opc2: int
) -> list[int]:
    hits = []
    for off in range(0, len(buf), 4):
        w = struct.unpack_from("<I", buf, off)[0]
        # MCR p15, opc1, Rt, CRn, CRm, opc2: cond 1110 opc1(3) 0 CRn(4) Rt(4) 1111 opc2(3) 1 CRm(4)
        if (w & 0x0F100F10) == 0x0E000F10:
            w_opc1 = (w >> 21) & 7
            w_crn = (w >> 16) & 0xF
            w_opc2 = (w >> 5) & 7
            w_crm = w & 0xF
            if (w_crn, w_crm, w_opc1, w_opc2) == (crn, crm, opc1, opc2):
                hits.append(base + off)
    return hits


class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, cid: str, cond: bool, detail: str) -> None:
        if cond:
            self.passed += 1
            print(f"PASS  {cid:14s}  {detail}")
        else:
            self.failed += 1
            print(f"FAIL  {cid:14s}  {detail}")


# ---------------------------------------------------------------------------
# Pure helper predicates (reused by both primary checks and mutant controls)
# ---------------------------------------------------------------------------

def check_pa0_nand_fw2_inverted_branch(pa0: bytes | bytearray) -> bool:
    """PA-0 0xD28..0xD30 checks [hdr+0x20] with BNE 0xC70 (cond=1), unlike SPI/eSD/eMMC BEQ."""
    w_ldr = u32(pa0, 0, 0xD28)
    w_cmp = u32(pa0, 0, 0xD2C)
    cond, link, tgt = decode_b_bl(pa0, 0, 0xD30)
    return w_ldr == 0xE5953020 and w_cmp == 0xE3530000 and cond == 1 and (not link) and tgt == 0xC70


def check_pa0_dram_unmapped_before_1b68(pa0: bytes | bytearray) -> bool:
    """PA-0 0x4EC sets TTBCR=0x22 (N=2, PD1=1 -> >=0x40000000 faults) and 0x65C switches to 0x21."""
    w_ttbcr_init = u32(pa0, 0, 0x5F4)
    w_mcr_init = u32(pa0, 0, 0x5F8)
    w_ttbcr_dram = u32(pa0, 0, 0x6D4)
    w_mcr_dram = u32(pa0, 0, 0x6D8)
    return (
        w_ttbcr_init == 0xE3A03022
        and w_mcr_init == 0xEE023F50
        and w_ttbcr_dram == 0xE3A03021
        and w_mcr_dram == 0xEE023F50
    )


def check_app_damage_fw1_guard_enabled(app: bytes | bytearray) -> bool:
    """Setup_FwUpgradeProcess 0x40485E18..0x40485E20 calls 0x400BBF50(sel=0x15, val=1) -> 0x405EFDBC."""
    w_sel = u32(app, VA_BASE, 0x40485E18)
    w_val = u32(app, VA_BASE, 0x40485E1C)
    cond, link, tgt = decode_b_bl(app, VA_BASE, 0x40485E20)
    _, _, tgt_sel15 = decode_b_bl(app, VA_BASE, 0x400BC3F0)
    return (
        w_sel == 0xE3A00015
        and w_val == 0xE3A01001
        and cond == 0xE
        and link
        and tgt == 0x400BBF50
        and tgt_sel15 == 0x405EFDBC
    )


def check_fw1_updater_slot_base(app: bytes | bytearray) -> bool:
    """0x405EF548 and 0x405EF584 both load global slot base 0x413E4684 from pool 0x405EF610."""
    p1, v1 = decode_ldr_lit(app, VA_BASE, 0x405EF548)
    p2, v2 = decode_ldr_lit(app, VA_BASE, 0x405EF584)
    return p1 == 0x405EF610 and p2 == 0x405EF610 and v1 == 0x413E4684 and v2 == 0x413E4684


def check_op3_dual_copy_order(app: bytes | bytearray) -> bool:
    """op-3 0x400C8154..0x400C8190 writes backup copy (phase^1) first, then active copy (phase)."""
    _, l1, t1 = decode_b_bl(app, VA_BASE, 0x400C8154)
    w_and1 = u32(app, VA_BASE, 0x400C8158)
    w_eor = u32(app, VA_BASE, 0x400C815C)
    _, l2, t2 = decode_b_bl(app, VA_BASE, 0x400C8168)
    _, l3, t3 = decode_b_bl(app, VA_BASE, 0x400C8180)
    w_and2 = u32(app, VA_BASE, 0x400C8184)
    _, l4, t4 = decode_b_bl(app, VA_BASE, 0x400C8190)
    return (
        l1 and t1 == 0x40057DCC
        and w_and1 == 0xE2000001
        and w_eor == 0xE2205001
        and l2 and t2 == 0x400C7394
        and l3 and t3 == 0x40057DCC
        and w_and2 == 0xE2005001
        and l4 and t4 == 0x400C7394
    )


def main() -> int:
    data = load_verified_inputs()
    pa0 = data["pa0"]
    upd = data["upd"]
    app = data["app"]
    fpupdate_path = data["fpupdate"].decode("utf-8")

    c = Checker()

    # =======================================================================
    # SIDE QUESTION 1: Forced NAND Load Failure at Power-On
    # =======================================================================
    print("\n--- Side Question 1: PA-0 & UPD Forced NAND Load Failure ---")

    # 1. PA-0 reset -> MMU setup (0x4EC), VBAR never written, DRAM unmapped until 0x1B68 -> 0x65C
    _, l_mmu, t_mmu = decode_b_bl(pa0, 0, 0x2B4)
    c.check("SQ1-01", l_mmu and t_mmu == 0x4EC, f"PA-0 reset 0x2B4 calls MMU init 0x4EC ({dis1(pa0, 0, 0x2B4)})")

    _, l1_0 = decode_ldr_lit(pa0, 0, 0x534)
    _, l1_sram = decode_ldr_lit(pa0, 0, 0x5CC)
    _, ttbr0 = decode_ldr_lit(pa0, 0, 0x5FC)
    _, sctlr = decode_ldr_lit(pa0, 0, 0x610)
    c.check(
        "SQ1-02",
        l1_0 == 0x3F006001
        and l1_sram == 0x3F006401
        and ttbr0 == 0x3F00404A
        and sctlr == 0x20C5187D
        and u32(pa0, 0, 0x4FC) == 0xE3051615
        and check_pa0_dram_unmapped_before_1b68(pa0),
        f"PA-0 0x4EC maps PA-0(L1[0]={l1_0:#x}, L2=0x5615) & SRAM({l1_sram:#x}), SCTLR={sctlr:#x}, TTBCR=0x22->0x21 in 0x65C",
    )

    vbar_writes_pa0 = find_cp15_mcr(pa0, 0, crn=12, crm=0, opc1=0, opc2=0)
    ttbcr_writes_pa0 = find_cp15_mcr(pa0, 0, crn=2, crm=0, opc1=0, opc2=2)
    c.check(
        "SQ1-03",
        vbar_writes_pa0 == [] and ttbcr_writes_pa0 == [0x5F8, 0x6D8],
        f"PA-0 VBAR MCR writes={vbar_writes_pa0} (none); TTBCR MCR writes={[hex(x) for x in ttbcr_writes_pa0]}",
    )

    # 2. PA-0 0xD9C -> 0x1324 bl 0xBA4 (NAND arm), backup header retry, convergence to 0x1340 -> 0xF28 -> 0x31D8
    _, l_nand, t_nand = decode_b_bl(pa0, 0, 0x1324)
    cond_fail, l_fail, t_fail = decode_b_bl(pa0, 0, 0x132C)
    c.check(
        "SQ1-04",
        l_nand and t_nand == 0xBA4 and cond_fail == 1 and (not l_fail) and t_fail == 0x1340,
        f"PA-0 0x1324 bl 0xBA4; non-zero return branches 0x132C bne 0x1340",
    )

    # Inside 0xBA4: geometry retry 0x53EC, header copy 0 (0xC28) & backup copy 1 (0xC64) BEFORE 0x1B68 (0xC48)
    _, l_53ec, t_53ec = decode_b_bl(pa0, 0, 0xBFC)
    _, l_h0, t_h0 = decode_b_bl(pa0, 0, 0xC28)
    _, l_h1, t_h1 = decode_b_bl(pa0, 0, 0xC64)
    _, l_dram, t_dram = decode_b_bl(pa0, 0, 0xC48)
    w_h0_arg = u32(pa0, 0, 0xC24)  # mov r1, #0
    w_h1_arg = u32(pa0, 0, 0xC60)  # mov r1, #1
    cond_h1_ok, _, t_h1_ok = decode_b_bl(pa0, 0, 0xC6C)
    c.check(
        "SQ1-05",
        l_53ec and t_53ec == 0x53EC
        and l_h0 and t_h0 == 0x5040 and w_h0_arg == 0xE3A01000
        and l_h1 and t_h1 == 0x5040 and w_h1_arg == 0xE3A01001
        and cond_h1_ok == 0 and t_h1_ok == 0xC34
        and l_dram and t_dram == 0x1B68
        and u32(pa0, 0, 0xC70) == 0xE3A00001,
        "PA-0 0xBA4 tries 0x53EC, then 0x5040(copy 0) & backup 0x5040(copy 1); both fail -> return 1 (0xC70) BEFORE 0x1B68",
    )

    # 0x5040 copy 1 adds one block (blkSize >> 9) and re-scans valid block 0x4D78
    c.check(
        "SQ1-06",
        u32(pa0, 0, 0x5084) == 0xE3540001
        and u32(pa0, 0, 0x5098) == 0xE08334A2
        and decode_b_bl(pa0, 0, 0x50A0) == (0xE, True, 0x4D78)
        and u32(pa0, 0, 0x50D4) == 0xE30B3EEF
        and u32(pa0, 0, 0x5104) == 0xE3530032,
        "PA-0 0x5040 copy 1 advances by blkSize>>9 + 0x4D78; validates 0xBEEF (+8) and sum16 (+0x40, low byte 0x32)",
    )

    # 0x1B68 tail sets [0x3F00C4D0]=1 and calls 0x1B50 -> 0x65C (DRAM MMU map); rampara 0xBA64 tails to 0x1B68
    _, dram_flag_addr = decode_ldr_lit(pa0, 0, 0x21D8)
    c.check(
        "SQ1-07",
        dram_flag_addr == 0x3F00C4D0
        and decode_b_bl(pa0, 0, 0x21E4) == (0xE, True, 0x1B50)
        and decode_b_bl(pa0, 0, 0x21EC) == (0xE, True, 0x65C)
        and decode_b_bl(pa0, 0, 0xBA88) == (0xE, False, 0x1B68),
        "PA-0 0x1B68 tail sets [0x3F00C4D0]=1, calls 0x1B50 + 0x65C(dram_mb); rampara 0xBA64 tails to 0x1B68(addr, 0)",
    )

    # Window B: 0x5208 load after 0x1B68, +0x42/+0x44 checks, and inverted FW2 fallback branch at 0xD30
    c.check(
        "SQ1-08",
        decode_b_bl(pa0, 0, 0xD0C) == (0xE, True, 0x5208)
        and u32(pa0, 0, 0x52BC) == 0x13A03042
        and u32(pa0, 0, 0x533C) == 0xE2873C02
        and u32(pa0, 0, 0x5340) == 0xE12FFF33
        and u32(pa0, 0, 0x5368) == 0x13A03044
        and check_pa0_nand_fw2_inverted_branch(pa0)
        and decode_b_bl(pa0, 0, 0x1074) == (0, False, 0x1340)
        and decode_b_bl(pa0, 0, 0x11D4) == (0, False, 0x1340)
        and decode_b_bl(pa0, 0, 0x12FC) == (0, False, 0x1340),
        "PA-0 0x5208 checks +0x42 -> blx dst+0x200 -> +0x44; NAND 0xD30 BNE 0xC70 is inverted vs SPI/eSD/eMMC BEQ -> always fails to 0x1340",
    )

    # PA-0 0x1340 watchdog convergence + 0xAF00 / 0xAF1C / 0x2CEC decode + prescaler cross-check
    c.check(
        "SQ1-09",
        decode_b_bl(pa0, 0, 0x1340) == (0xE, True, 0xAF00)
        and decode_b_bl(pa0, 0, 0x1348) == (0, False, 0xF28)
        and decode_b_bl(pa0, 0, 0x134C) == (0xE, True, 0xAF1C)
        and decode_b_bl(pa0, 0, 0x1350) == (0xE, False, 0xF28)
        and decode_b_bl(pa0, 0, 0xF28) == (0xE, True, 0x31D8),
        "PA-0 0x1340: bl 0xAF00; if !=0 bl 0xAF1C; b 0xF28 -> bl 0x31D8 (SPBoot>)",
    )

    c.check(
        "SQ1-10",
        decode_b_bl(pa0, 0, 0xAF08) == (0xE, True, 0xAED8)
        and u32(pa0, 0, 0xAEE4) == 0xE3A00053
        and u32(pa0, 0, 0xAF10) == 0xE210000F
        and u32(pa0, 0, 0xAF2C) == 0xE1A04223  # lsr r4, r3, #4
        and u32(pa0, 0, 0xAF38) == 0x82433001  # subhi r3, r3, #1
        and decode_b_bl(pa0, 0, 0xAF4C) == (0xE, True, 0xAEC0)
        and u32(pa0, 0, 0xAF50) == 0xE3A01FFA  # mov r1, #0x3e8 (1000)
        and u32(pa0, 0, 0xAF54) == 0xE0010491  # mul r1, r1, r4
        and u32(pa0, 0, 0xAF58) == 0xE3A00003  # mov r0, #3 (ch 3)
        and decode_b_bl(pa0, 0, 0xAF5C) == (0xE, True, 0x2CEC),
        "PA-0 0xAF00/0xAF1C: RTC[0x53] low-nibble gate & decrement; high-nibble * 1000 -> 0x2CEC(ch=3, 1000*r4)",
    )

    # 0x2CEC timer ch3 writes + 27 MHz prescaler cross-check in APP 0x4002A200 + APP disarm 0x401EF12C
    _, app_ns_const = decode_ldr_lit(app, VA_BASE, 0x4002A204)
    _, app_clk_const = decode_ldr_lit(app, VA_BASE, 0x4002A210)
    prescaler_1ms = (app_clk_const // (app_ns_const // 1_000_000)) - 1
    c.check(
        "SQ1-11",
        u32(pa0, 0, 0x2CF4) == 0xE306C977  # movw ip, #0x6977
        and prescaler_1ms == 0x6977
        and u32(pa0, 0, 0x2D00) == 0xE5C30A00  # strb r0(=0), [r3, #0xa00]
        and u32(pa0, 0, 0x2D04) == 0xE183C0B2  # strh ip(=0x6977), [r3, r2(=0xa02)]
        and u32(pa0, 0, 0x2D0C) == 0xE5831A04  # str r1, [r3, #0xa04]
        and u32(pa0, 0, 0x2D08) == 0xE3A02005  # mov r2, #5
        and u32(pa0, 0, 0x2D10) == 0xE5C32A00  # strb r2(=5), [r3, #0xa00]
        and u32(app, VA_BASE, 0x401EF12C) == 0xE5C32A30,  # APP Wdg pause: strb r2(=0), [0x10000A30]
        f"PA-0 0x2CEC writes 0x10000A30=0, +A32=0x6977 (={app_clk_const}/1000-1 -> 1ms tick), +A34=1000*r4, +A30=5; disarm=[0x10000A30]:=0",
    )

    # Window C: UPD APP-load error path (never enters 0x31D8; stays alive in ThreadX with Cmd + USB ISP)
    _, cb_addr = decode_ldr_lit(upd, VA_BASE, 0x40000C68)
    _, def_fw2_ptr = decode_ldr_lit(upd, VA_BASE, 0x40000994)
    def_fw2_str = upd[def_fw2_ptr - VA_BASE : def_fw2_ptr - VA_BASE + 8]
    upd_31d8_words = [
        VA_BASE + off
        for off in range(0, len(upd), 4)
        if struct.unpack_from("<I", upd, off)[0] == 0x31D8
    ]
    c.check(
        "SQ1-12",
        cb_addr == 0x40000888
        and decode_b_bl(upd, VA_BASE, 0x40000C6C) == (0xE, True, 0x4000E558)
        and decode_b_bl(upd, VA_BASE, 0x400009A0) == (0xE, False, 0x4000F270)
        and def_fw2_str == b":DEF_FW2"
        and decode_b_bl(upd, VA_BASE, 0x40001398) == (0xE, False, 0x400007F4)
        and decode_b_bl(upd, VA_BASE, 0x40000814) == (0xE, True, 0x40009CA0)
        and decode_b_bl(upd, VA_BASE, 0x4000081C) == (0xE, True, 0x40010C70)
        and decode_b_bl(upd, VA_BASE, 0x40000820) == (0xE, True, 0x4000F1AC)
        and decode_b_bl(upd, VA_BASE, 0x4000F1AC) == (0xE, False, 0x40012100)
        and upd_31d8_words == [],
        "UPD registers 0x40000888->:DEF_FW2->0x4000F270, spawns Cmd(0x40009CA0) + USB(0x40010C70/0x40012100); 0 refs to 0x31D8",
    )

    # UPD 0x4000F270 error returns + op-4(0xE/0xF) sum16 = (hdr+0x42 + hdr+0x44) & 0xFFFF
    c.check(
        "SQ1-13",
        decode_b_bl(upd, VA_BASE, 0x4000FAE8) == (0xE, True, 0x4006B108)
        and decode_b_bl(upd, VA_BASE, 0x4000FB08) == (0xE, False, 0x4000FBD8)
        and decode_b_bl(upd, VA_BASE, 0x4000FB20) == (0xE, False, 0x4000FBDC)
        and u32(upd, VA_BASE, 0x4000FAD0) == 0xE3540000  # cmp r4, #0 (skips sum16 for :MB_FW* r4<0)
        and u32(upd, VA_BASE, 0x4002DFF4) == 0xE1D404B2  # ldrh r0, [r4, #0x42]
        and u32(upd, VA_BASE, 0x4002DFF8) == 0xE1D434B4  # ldrh r3, [r4, #0x44]
        and u32(upd, VA_BASE, 0x4002E008) == 0xE0800003  # add r0, r0, r3
        and u32(upd, VA_BASE, 0x4002E00C) == 0xE6FF0070,  # uxth r0, r0
        "UPD 0x4000F270 returns non-zero on read/checksum fail (no SPBoot>); op-4(0xE) expects (+0x42 + +0x44)&0xFFFF; :MB_FW* skips check",
    )

    # =======================================================================
    # SIDE QUESTION 2: Interrupted Flash (On-Camera Updater Erase/Write/Commit)
    # =======================================================================
    print("\n--- Side Question 2: FPUPDATE.DAT & On-Camera Updater Sequence ---")

    # 1. Stock 2.00 FPUPDATE.DAT structure
    with open(fpupdate_path, "rb") as f:
        hdr0 = f.read(0x200)
        fsize, hdr1_off, hdr2_off, fw1_off, rawc_off, hdr3_off, dram_off, fw2_off = (
            struct.unpack_from("<8I", hdr0, 0x10)
        )
        f.seek(hdr1_off)
        hdr1 = f.read(0x100)
        f.seek(hdr2_off)
        hdr2 = f.read(0x200)
        f.seek(rawc_off)
        rawc_magic = f.read(10)
        f.seek(hdr3_off)
        hdr3 = f.read(0x950)
        f.seek(dram_off)
        dram_magic = f.read(8)

    storage_type = struct.unpack_from("<I", hdr1, 0x20)[0]
    r4_228 = struct.unpack_from("<I", hdr1, 0x70)[0]
    verify_flag = struct.unpack_from("<I", hdr1, 0x80)[0]
    auto_pwroff = struct.unpack_from("<I", hdr1, 0x90)[0]
    update_fw2 = struct.unpack_from("<I", hdr1, 0xA0)[0]
    rsv_a, rsv_b, rsv_c = struct.unpack_from("<3I", hdr1, 0x74)
    hdr2_cnt = struct.unpack_from("<I", hdr2, 0x10)[0]
    h2_0 = bytes(b ^ 0x7A for b in hdr2[0x20:0xA0])
    h2_1 = bytes(b ^ 0x7A for b in hdr2[0xA0:0x120])
    h2_0_off, h2_0_sz = struct.unpack_from("<II", h2_0, 0x70)
    h2_1_off, h2_1_sz = struct.unpack_from("<II", h2_1, 0x70)
    hdr3_cnt = struct.unpack_from("<I", hdr3, 0x10)[0]
    hdr3_first = hdr3[0x20:0x90].split(b"\x00")[0]

    c.check(
        "SQ2-01",
        hdr0[:14] == b"SUNP BURN FILE"
        and fsize == 0x09E1D16A
        and hdr1_off == 0x000A2C00
        and hdr2_off == 0x000A3C00
        and rawc_off == 0x082A3D20
        and fw1_off == 0x08FE3D20
        and hdr3_off == 0x09E1C120
        and dram_off == 0x09E1CA70
        and fw2_off == 0
        and (hdr3_off - fw1_off) == 0xE38400
        and (fw1_off - rawc_off) == 0xD40000
        and (fsize - dram_off) == 0x6FA,
        "FPUPDATE.DAT HDR0 offsets: UPD=[0x200,0xA2C00), DiskA+B, rawC=0xD40000, FW1=APP(0xE38400), HDR3, DRAMPAR3=0x6FA, FW2=0",
    )

    c.check(
        "SQ2-02",
        storage_type == 5
        and r4_228 == 0
        and verify_flag == 1
        and auto_pwroff == 0
        and update_fw2 == 0
        and (rsv_a, rsv_b, rsv_c) == (0x7800000, 0xA00000, 0x4000000)
        and hdr2_cnt == 2
        and (h2_0_off, h2_0_sz) == (0xA3D20, 0x7800000)
        and (h2_1_off, h2_1_sz) == (0x78A3D20, 0xA00000)
        and rawc_magic == b"firstburn\n"
        and hdr3_cnt == 21
        and hdr3_first == b"A:\\RO_RES\\COLD.BIN"
        and dram_magic == b"DRAMPAR3",
        "FPUPDATE.DAT HDR1/2/3/rawC/DRAMPAR3: Nand(5), verify=1, updateFw2=0, DiskA=120MiB, DiskB=10MiB, rawC=firstburn, 21 HDR3 backup files",
    )

    # 2. Entry from SetupMenu confirm OK -> Setup_FwUpgradeProcess -> CardUpdate (with bit 1 damage guard!)
    c.check(
        "SQ2-03",
        decode_b_bl(app, VA_BASE, 0x404990E0) == (0xE, True, 0x40485D00)
        and u32(app, VA_BASE, 0x40485E00) == 0xE3A01006  # backup drive 6 = H: (RAMDisk)
        and u32(app, VA_BASE, 0x40485E04) == 0xE3A00014
        and decode_b_bl(app, VA_BASE, 0x40485E08) == (0xE, True, 0x400BBF50)
        and decode_b_bl(app, VA_BASE, 0x400BC3C8) == (0xE, True, 0x405F94D0)
        and u32(app, VA_BASE, 0x40485E0C) == 0xE3A01000  # bit 0 = 0
        and u32(app, VA_BASE, 0x40485E10) == 0xE3A00013
        and decode_b_bl(app, VA_BASE, 0x40485E14) == (0xE, True, 0x400BBF50)
        and decode_b_bl(app, VA_BASE, 0x400BC3AC) == (0xE, True, 0x405EFD9C)
        and check_app_damage_fw1_guard_enabled(app)
        and decode_b_bl(app, VA_BASE, 0x40485E70) == (0xE, True, 0x405ADE18)
        and decode_b_bl(app, VA_BASE, 0x405ADE50) == (0xE, False, 0x405F9B04)
        and decode_b_bl(app, VA_BASE, 0x405F9B94) == (0xE, True, 0x405F9794)
        and decode_ldr_lit(app, VA_BASE, 0x405F99F4)[1] == 0x405EFDDC,
        "Confirm OK -> 0x40485D00 sets backup=H:(6), bit0=0, bit1=1 (damage FW1 checksum1 guard!) -> 0x405EFDDC",
    )

    # 3. CardUpdate (0x405EFDDC) top-level sequence: damage -> op-0/op-1/format -> FW1 -> (FW2 skip) -> DiskA/B -> rawC -> op-7 -> restore HDR3 -> restore FW1 checksum1
    c.check(
        "SQ2-04",
        u32(app, VA_BASE, 0x405F0178) == 0xE3130002  # tst [0x413E4684+8], #2
        and u32(app, VA_BASE, 0x405F01CC) == 0xE2812002  # add r2, r1, #2 (damage +2)
        and u32(app, VA_BASE, 0x405F01FC) == 0xE2833002  # add r3, r3, #2
        and u32(app, VA_BASE, 0x405F0200) == 0xE12FFF3C  # blx ip (op-3 damage before any erase)
        and u32(app, VA_BASE, 0x405F028C) == 0xE3A00000  # op-0 (nandRsvSizeChk)
        and u32(app, VA_BASE, 0x405F02BC) == 0xE3A00001  # op-1 (nandRsvHeaderAlloc)
        and decode_b_bl(app, VA_BASE, 0x405F02DC) == (0xE, True, 0x405EF038)  # format A:
        and decode_b_bl(app, VA_BASE, 0x405F02F0) == (0xE, True, 0x405EF038)  # format B:
        and decode_b_bl(app, VA_BASE, 0x405F0300) == (0xE, True, 0x405EF098)  # format C:
        and u32(app, VA_BASE, 0x405F03D4) == 0xE3A00000  # mov r0, #0 (FW1)
        and decode_b_bl(app, VA_BASE, 0x405F03E4) == (0xE, True, 0x405EF18C)  # update Firmware1
        and u32(app, VA_BASE, 0x405F0414) == 0xE3550001  # cmp [r4+0x234], #1 (FW2 skipped when 0)
        and u32(app, VA_BASE, 0x405F1548) == 0xE3A00007  # op-7 (DRAMPAR3)
        and u32(app, VA_BASE, 0x405F17C8) == 0xE3130002  # tst [0x413E4684+8], #2
        and u32(app, VA_BASE, 0x405F1828) == 0xE3A00003  # op-3 restore FW1 checksum1
        and u32(app, VA_BASE, 0x405F1834) == 0xE597300C  # ldr r3, [0x413E4684+0xc] (saved true checksum1)
        and u32(app, VA_BASE, 0x405F1838) == 0xE12FFF3C,
        "CardUpdate order: backup->damage(+2)->op0/op1/fmtA,B,C->FW1->(FW2 skip)->DiskA/B->rawC->op7->restoreHDR3->restore(+0x42)",
    )

    # Confirm CardUpdate never loads [r4+0x14] (hdr1Off / UPD boundary) to write UPD
    r4_14_loads_in_cu = [
        VA_BASE + off
        for off in range(0x5EFDDC, 0x5F19E0, 4)
        if (struct.unpack_from("<I", app, off)[0] & 0x0FFF0FFF) == 0x05940014
    ]
    c.check(
        "SQ2-05",
        r4_14_loads_in_cu == [],
        f"CardUpdate [0x405EFDDC, 0x405F19E0) has 0 loads of [r4, #0x14] (UPD [0x200,0xA2C00) never written)",
    )

    # 4. Inside FW1 updater 0x405EF18C: op-2 (no erase), sequential bottom-to-top op-6 + op-5, then damaged op-3
    c.check(
        "SQ2-06",
        u32(app, VA_BASE, 0x405EF274) == 0xE3A00002  # op-2 (nandFwAlloc)
        and u32(app, VA_BASE, 0x405EF2A0) == 0xE58D300C  # offset [sp,#0xc] = 0
        and u32(app, VA_BASE, 0x405EF3AC) == 0xE3A00006  # op-6 (nandFwWrite)
        and u32(app, VA_BASE, 0x405EF484) == 0xE3A00005  # op-5 (nandFwRead verify)
        and u32(app, VA_BASE, 0x405EF52C) == 0xE0822006  # offset += chunk_len (ascending)
        and u32(app, VA_BASE, 0x405EF550) == 0xE3120002  # tst [0x413E4684+8], #2
        and u32(app, VA_BASE, 0x405EF564) == 0xE28A4002  # add r4, sl, #2 (keep damaged)
        and u32(app, VA_BASE, 0x405EF568) == 0xE583A00C  # save true checksum1 at +0xc
        and check_fw1_updater_slot_base(app)
        and u32(app, VA_BASE, 0x405EF5A0) == 0xE3A00003,  # op-3 commit (with damaged +0x42)
        "0x405EF18C: op-2 alloc -> ascending op-6 write + op-5 verify -> saves true sl, commits op-3 with +0x42 = sl+2",
    )

    # 5. NAND dispatcher 0x400BD434 ops & per-block erase-then-write inside op-6 (0x400C704C)
    c.check(
        "SQ2-07",
        decode_b_bl(app, VA_BASE, 0x400BD4C8) == (0xE, True, 0x400C6838)  # op-0
        and decode_b_bl(app, VA_BASE, 0x400BD4D8) == (0xE, True, 0x400C7930)  # op-1
        and decode_b_bl(app, VA_BASE, 0x400BD4E8) == (0xE, True, 0x400C6DEC)  # op-2
        and decode_b_bl(app, VA_BASE, 0x400BD4F8) == (0xE, True, 0x400C808C)  # op-3
        and decode_b_bl(app, VA_BASE, 0x400BD518) == (0xE, True, 0x400C6F2C)  # op-5
        and decode_b_bl(app, VA_BASE, 0x400BD528) == (0xE, True, 0x400C704C)  # op-6
        and decode_b_bl(app, VA_BASE, 0x400BD538) == (0xE, True, 0x400C7F14),  # op-7
        "NAND dispatcher 0x400BD434 maps ops 0/1/2/3/5/6/7 -> C6838/C7930/C6DEC/C808C/C6F2C/C704C/C7F14",
    )

    # op-2 (0x400C6DEC) has zero blx (no device erase), while op-6 (0x400C704C) erases then writes each block sequentially
    op2_blx = [
        VA_BASE + off
        for off in range(0xC6DEC, 0xC6F1C, 4)
        if (struct.unpack_from("<I", app, off)[0] & 0x0FFFFFF0) == 0x012FFF30
    ]
    c.check(
        "SQ2-08",
        op2_blx == []
        and u32(app, VA_BASE, 0x400C7084) == 0xE590C030  # [dev+0x30] write -> [sp,#0x10]
        and u32(app, VA_BASE, 0x400C7090) == 0xE590C034  # [dev+0x34] erase -> [sp,#0x14]
        and u32(app, VA_BASE, 0x400C71B8) == 0xE59DC014  # load erase fn
        and u32(app, VA_BASE, 0x400C71BC) == 0xE12FFF3C  # erase single block
        and u32(app, VA_BASE, 0x400C7228) == 0xE59DC010  # load write fn
        and u32(app, VA_BASE, 0x400C722C) == 0xE12FFF3C  # program single block
        and u32(app, VA_BASE, 0x400C7254) == 0xE2833001,  # block++ ascending
        "op-2 (0x400C6DEC) has 0 blx (no upfront erase); op-6 (0x400C704C) erases then writes 1 block at a time ascending",
    )

    # 6. op-1 preserves damaged +0x42 when partition sizes match; op-7 skips write if DRAMPAR3 same; op-3 dual-copy commit
    c.check(
        "SQ2-09",
        u32(app, VA_BASE, 0x400C7B98) == 0xE1D524B2  # op-1 copy +0x42
        and u32(app, VA_BASE, 0x400C7B9C) == 0xE1C424B2
        and decode_b_bl(app, VA_BASE, 0x400C7FAC) == (0xE, False, 0x400C805C)  # op-7 Same -> skip commit
        and check_op3_dual_copy_order(app)
        and u32(app, VA_BASE, 0x400C73B4) == 0xE30B3EEF  # commit 0xBEEF check
        and u32(app, VA_BASE, 0x400C76EC) == 0xE3800032  # commit +0x40 low byte 0x32
        and u32(app, VA_BASE, 0x400C787C) == 0xE12FFF3C  # commit erase
        and u32(app, VA_BASE, 0x400C78B4) == 0xE12FFF3C,  # commit write 0x20 sectors
        "op-1 preserves +0x42 on equal layout; op-7 skips if Same; op-3 commits backup (phase^1) then active (phase) via 0x400C7394",
    )

    # 7. Stage-9 block coverage and checksums
    s9_ranges = [
        (0x020000, 0x0B9800),
        (0x93DA00, 0x98B200),
        (0xADA200, 0xAEE000),
        (0xD5D600, 0xD66400),
        (0xE37A00, 0xE38400),
    ]
    s9_blks = sorted({b for s, e in s9_ranges for b in range(s // 0x40000, (e - 1) // 0x40000 + 1)})
    total_blks = (len(app) + 0x3FFFF) // 0x40000
    s9_sum = sum(sum(app[s:e]) for s, e in s9_ranges) & 0xFFFF
    exp_s9 = u32(app, VA_BASE, 0x40000B94)
    c1 = sum(app[:0x40000]) & 0xFFFF
    c2 = sum(app[0x40000:]) & 0xFFFF
    c.check(
        "SQ2-10",
        total_blks == 57
        and s9_blks == [0, 1, 2, 36, 37, 38, 43, 53, 56]
        and s9_sum == exp_s9 == 0x8E05
        and c1 == 0x3828
        and c2 == 0x3FA3
        and ((c1 + c2) & 0xFFFF) == 0x77CB,
        f"APP=57 blocks (0..56); Stage9 covers 9 blocks {s9_blks} (48 uncovered); sum={s9_sum:#06x}; c1={c1:#06x}, c2={c2:#06x}",
    )

    # =======================================================================
    # POSITIVE & ADDRESS/BASE MUTANT CONTROLS (in-memory only)
    # =======================================================================
    print("\n--- Positive & Address/Base Mutant Controls ---")

    # Positive control: APP 0x400007F0 literal 0x31D8 and 0x400BC3F0 direct BL to 0x405EFDBC
    app_31d8 = u32(app, VA_BASE, 0x400007F0)
    bit1_callers = find_direct_branches(app, VA_BASE, 0x405EFDBC)
    c.check(
        "CTRL-POS",
        app_31d8 == 0x31D8 and bit1_callers == [0x400BC3F0],
        f"Positive controls: APP[0x400007F0]={app_31d8:#x}, direct callers of 0x405EFDBC={[hex(x) for x in bit1_callers]}",
    )

    # Mutant 1: PA-0 0xD30 BNE -> BEQ
    m_pa0 = bytearray(pa0)
    struct.pack_into("<I", m_pa0, 0xD30, 0x0AFFFFCE)
    c.check(
        "MUT-01",
        not check_pa0_nand_fw2_inverted_branch(m_pa0),
        "Mutant PA-0 0xD30 BNE->BEQ caught (check fails)",
    )

    # Mutant 2: PA-0 0x5F4 TTBCR init #0x22 -> #0x21
    m_pa0 = bytearray(pa0)
    struct.pack_into("<I", m_pa0, 0x5F4, 0xE3A03021)
    c.check(
        "MUT-02",
        not check_pa0_dram_unmapped_before_1b68(m_pa0),
        "Mutant PA-0 0x5F4 TTBCR #0x22->#0x21 caught (check fails)",
    )

    # Mutant 3: APP 0x40485E1C damage-guard val #1 -> #0 (and selector #0x15 -> #0x13)
    m_app = bytearray(app)
    struct.pack_into("<I", m_app, 0x40485E1C - VA_BASE, 0xE3A01000)
    m3_val_caught = not check_app_damage_fw1_guard_enabled(m_app)
    m_app = bytearray(app)
    struct.pack_into("<I", m_app, 0x40485E18 - VA_BASE, 0xE3A00013)
    m3_sel_caught = not check_app_damage_fw1_guard_enabled(m_app)
    c.check(
        "MUT-03",
        m3_val_caught and m3_sel_caught,
        "Mutants APP 0x40485E1C val #1->#0 and 0x40485E18 sel #0x15->#0x13 both caught",
    )

    # Mutant 4 (address/base mutant): APP pool 0x405EF610 base 0x413E4684 -> 0x413E4694
    m_app = bytearray(app)
    struct.pack_into("<I", m_app, 0x405EF610 - VA_BASE, 0x413E4694)
    c.check(
        "MUT-04",
        not check_fw1_updater_slot_base(m_app),
        "Address/base mutant pool 0x405EF610 0x413E4684->0x413E4694 caught (check fails)",
    )

    # Mutant 5: APP op-3 0x400C815C eor r5, r0, #1 -> mov r5, r0 (breaks dual-copy backup-first order)
    m_app = bytearray(app)
    struct.pack_into("<I", m_app, 0x400C815C - VA_BASE, 0xE1A05000)
    c.check(
        "MUT-05",
        not check_op3_dual_copy_order(m_app),
        "Mutant op-3 0x400C815C eor->mov (same-copy overwrite) caught (check fails)",
    )

    print(f"\nSUMMARY: {c.passed} PASS, {c.failed} FAIL")
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
