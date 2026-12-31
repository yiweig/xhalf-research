#!/usr/bin/env python3
"""Fresh, hash-gated T-473 validation of the T-472 C1 re-site.

Read-only: does not import xhalf, the T-472 harness, or any builder module.
Requires Python 3.12, capstone, and clang. No firmware or artifact is written.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT = Path(__file__).resolve().parents[1]
APP_PATH = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BLOB_PATH = ROOT / "build/payloads/t472-c1-blob-212.bin"
COMBINED_PATH = ROOT / "build/payloads/t472-c1-resite-216.bin"
MANIFEST_PATH = ROOT / "build/payloads/t472-manifest.json"
HARNESS_PATH = ROOT / "scripts/patches/t472_c1_resite.py"
REPORT_PATH = ROOT / "research/patches/T-472-c1-resite.md"
LOG_PATH = ROOT / "research/captures/2026-12-30-uart-boot1-3word-bss-crash.log"

PINS = {
    APP_PATH: (14_910_464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    BLOB_PATH: (212, "fd06dacfd7959ae290cb2c4ef92d2acb591fabb4bca9897201eb8e8e0ab8cce2"),
    COMBINED_PATH: (216, "838fbb16024c5ac03e30b0d1bad15fe497c8c4a6c4654744b3d3e1cac5f7f421"),
    MANIFEST_PATH: (None, "c4abc4caf07ab33e276c23f95ca1415b43c49473e7415c34661fdb07f3a4ed8c"),
    HARNESS_PATH: (None, "4d91dbbe3c3328bac8dbf48d6cae7005f41eb748aaaaf95a60d97f85ad19fa8c"),
    REPORT_PATH: (None, "d892c1de06a285e26f7bea14f93eb2f9f46a3d407bbd523ad75159b8a47932d8"),
}
BASE = 0x40000000
SITE = 0x4020F76C
STOCK = 0x402093CC
CAVE = 0x4093DB1C
BLOB_END = 0x4093DBF0
CAVE_END = 0x4093E000
OLD = 0x40E38274
PB_DRAW = 0x405621D4
SCREEN = 0x40E66958
PB_BASE = 0x40E0F514
CFG = 0x41200000
PB = 0x41301000
BOOT = {
    0: 5, 1: 14, 2: 0, 3: 0x40E65930, 4: 1, 5: 1, 6: 0, 7: 0x40D65418,
    8: 0xBF1CA335, 9: 0, 10: 0x418531C0, 11: 0, 12: 0x00A0000E,
    13: 0x41854068, 14: 0x404BE9E4,
}

PASS = 0
FAIL = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    print(("PASS" if ok else "FAIL"), name, detail)
    if ok:
        PASS += 1
    else:
        FAIL += 1


def digest(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sign_extend(x: int, n: int) -> int:
    return (x ^ (1 << (n - 1))) - (1 << (n - 1))


def arm_branch_target(word: int, va: int) -> int:
    assert ((word >> 25) & 7) == 5 and ((word >> 28) & 15) != 15
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def capstone_one(md: Cs, word: int, va: int):
    ins = list(md.disasm(struct.pack("<I", word), va, count=1))
    if len(ins) != 1:
        raise RuntimeError(f"undecoded {word:#010x} at {va:#x}")
    return ins[0]


class Memory:
    def __init__(self, data: bytes):
        self.data = bytearray(data)
        self.overlay: dict[int, int] = {}
        self.writes: list[tuple[int, int, str]] = []
        self.reads: list[tuple[int, int]] = []

    def read(self, addr: int, size: int) -> bytes:
        self.reads.append((addr, size))
        out = bytearray()
        for a in range(addr, addr + size):
            out.append(self.data[a - BASE] if BASE <= a < BASE + len(self.data)
                       else self.overlay.get(a, 0))
        return bytes(out)

    def write(self, addr: int, blob: bytes, tag: str) -> None:
        self.writes.append((addr, len(blob), tag))
        for i, b in enumerate(blob):
            a = addr + i
            if BASE <= a < BASE + len(self.data):
                self.data[a - BASE] = b
            else:
                self.overlay[a] = b

    def u8(self, a: int) -> int:
        return self.read(a, 1)[0]

    def u16(self, a: int) -> int:
        return struct.unpack("<H", self.read(a, 2))[0]

    def u32(self, a: int) -> int:
        return struct.unpack("<I", self.read(a, 4))[0]

    def w8(self, a: int, v: int, tag: str) -> None:
        self.write(a, bytes([v & 255]), tag)

    def w32(self, a: int, v: int, tag: str) -> None:
        self.write(a, struct.pack("<I", v & 0xFFFFFFFF), tag)


def setup_mem(stock: bytes, blob: bytes, site_word: int, lo: int, hi: int,
              screen: int = 0x2050, mode: int = 5, pb_ptr: int = PB,
              family: int = 0x8000, screen_override_addr: int | None = None,
              pbslot: bool = True, pb_base_mutant_decoy: bool = False) -> Memory:
    m = Memory(stock)
    m.w32(SITE, site_word, "patch")
    m.write(CAVE, blob, "patch")
    # Simulate the accept-tail zero-fill after patch placement. The code cave is
    # outside this range; old T-455 cave is inside it.
    lo_off = lo - BASE
    hi_off = min(hi, BASE + len(stock)) - BASE
    if hi_off > lo_off:
        m.data[lo_off:hi_off] = b"\0" * (hi_off - lo_off)
    assert m.read(CAVE, len(blob)) == blob
    assert m.read(OLD, 212) == b"\0" * 212
    # Runtime variables, intentionally written after startup zeroing.
    scr_addr = screen_override_addr if screen_override_addr is not None else SCREEN
    m.write(scr_addr, struct.pack("<H", screen), "runtime")
    m.w32(PB_BASE, CFG, "runtime")
    m.w32(PB_BASE + 8, pb_ptr if pbslot else 0, "runtime")
    if pb_base_mutant_decoy:
        m.w32(PB_BASE + 4, 0x41201000, "runtime")
    m.w8(CFG + 0x886, mode, "runtime")
    if pbslot and pb_ptr == PB:
        blk = bytearray(0x200)
        struct.pack_into("<H", blk, 6, family & 0xFFFF)
        m.write(PB, bytes(blk), "runtime")
    m.writes.clear()
    return m


def condition_ok(cc: int, f: tuple[int, int, int, int]) -> bool:
    n, z, c, v = f
    return {
        # Capstone's ARM_CC_INVALID=0, EQ=1, NE=2, ..., LE=14, AL=15.
        0: False, 1: z == 1, 2: z == 0, 3: c == 1, 4: c == 0, 5: n == 1,
        6: n == 0, 7: v == 1, 8: v == 0, 9: c == 1 and z == 0,
        10: c == 0 or z == 1, 11: n == v, 12: n != v,
        13: z == 0 and n == v, 14: z == 1 or n != v, 15: True,
    }[cc]


def regno(md: Cs, reg_id: int) -> int:
    name = md.reg_name(reg_id)
    aliases = {"sp": 13, "lr": 14, "pc": 15, "ip": 12}
    if name in aliases:
        return aliases[name]
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    raise RuntimeError(f"unsupported register {name!r}")


class CPU:
    def __init__(self, mem: Memory, md: Cs, regs: dict[int, int], flags):
        self.mem, self.md = mem, md
        self.r = [0] * 16
        for i, v in regs.items():
            self.r[i] = v & 0xFFFFFFFF
        self.flags = flags
        self.trace: list[tuple[int, str, str]] = []
        self.bl_targets: list[int] = []
        self.call_snapshot = None

    def sub_flags(self, a: int, b: int):
        res = (a - b) & 0xFFFFFFFF
        n = res >> 31
        z = int(res == 0)
        c = int((a & 0xFFFFFFFF) >= (b & 0xFFFFFFFF))
        v = int(bool(((a ^ b) & (a ^ res)) & 0x80000000))
        self.flags = (n, z, c, v)

    def step(self, pc: int):
        ins = capstone_one(self.md, self.mem.u32(pc), pc)
        self.trace.append((pc, ins.mnemonic, ins.op_str))
        if not condition_ok(ins.cc, self.flags):
            return pc + 4
        ops = ins.operands
        mnem = ins.mnemonic
        # A32 push/pop alias has each listed register as a separate operand.
        if mnem == "push":
            regs = sorted(regno(self.md, o.reg) for o in ops if o.type == ARM_OP_REG)
            newsp = (self.r[13] - 4 * len(regs)) & 0xFFFFFFFF
            for i, r in enumerate(regs):
                self.mem.w32(newsp + 4 * i, self.r[r], "cpu")
            self.r[13] = newsp
        elif mnem == "pop":
            regs = sorted(regno(self.md, o.reg) for o in ops if o.type == ARM_OP_REG)
            oldsp = self.r[13]
            for i, r in enumerate(regs):
                self.r[r] = self.mem.u32(oldsp + 4 * i)
            self.r[13] = (oldsp + 4 * len(regs)) & 0xFFFFFFFF
        elif mnem in ("mov", "movw", "movt"):
            rd = regno(self.md, ops[0].reg)
            val = self.r[regno(self.md, ops[1].reg)] if ops[1].type == ARM_OP_REG else ops[1].imm
            if mnem == "movt":
                val = (self.r[rd] & 0xFFFF) | ((val & 0xFFFF) << 16)
            elif mnem == "movw":
                val &= 0xFFFF
            self.r[rd] = val & 0xFFFFFFFF
        elif mnem == "lsr":
            rd = regno(self.md, ops[0].reg)
            src = self.r[regno(self.md, ops[1].reg)]
            sh = ops[2].imm
            self.r[rd] = (src >> sh) & 0xFFFFFFFF
        elif mnem == "cmp":
            a = self.r[regno(self.md, ops[0].reg)]
            b = self.r[regno(self.md, ops[1].reg)] if ops[1].type == ARM_OP_REG else ops[1].imm
            self.sub_flags(a, b)
        elif mnem in ("add", "sub"):
            rd, rn = regno(self.md, ops[0].reg), regno(self.md, ops[1].reg)
            b = self.r[regno(self.md, ops[2].reg)] if ops[2].type == ARM_OP_REG else ops[2].imm
            self.r[rd] = ((self.r[rn] + b) if mnem == "add" else (self.r[rn] - b)) & 0xFFFFFFFF
        elif mnem in ("ldr", "ldrb", "ldrh", "strb"):
            rd = regno(self.md, ops[0].reg)
            memop = ops[1]
            base = regno(self.md, memop.mem.base)
            addr = (self.r[base] + memop.mem.disp) & 0xFFFFFFFF
            if mnem == "ldr":
                self.r[rd] = self.mem.u32(addr)
            elif mnem == "ldrh":
                self.r[rd] = self.mem.u16(addr)  # zero extend
            elif mnem == "ldrb":
                self.r[rd] = self.mem.u8(addr)  # zero extend
            else:
                self.mem.w8(addr, self.r[rd], "cpu")
        elif mnem in ("b", "bl"):
            target = ops[0].imm & 0xFFFFFFFF
            if mnem == "bl":
                self.r[14] = (pc + 4) & 0xFFFFFFFF
                self.bl_targets.append(target)
                self.call_snapshot = self.r.copy()
            return target
        elif mnem == "bx":
            return self.r[regno(self.md, ops[0].reg)]
        else:
            raise RuntimeError(f"unsupported instruction {pc:#x}: {mnem} {ins.op_str}")
        return pc + 4

    def run(self, start: int, stop: set[int], limit: int = 500):
        pc = start
        for _ in range(limit):
            if pc in stop:
                return "STOP", pc
            if pc == PB_DRAW:
                # Call boundary: record the true call interface, then emulate
                # an AAPCS callee that clobbers caller-saved regs and returns.
                self.call_snapshot = self.r.copy()
                ret = self.r[14]
                for r in (0, 1, 2, 3, 12):
                    self.r[r] = (0xDEAD0000 | (r << 4) | 0x5A) & 0xFFFFFFFF
                self.r[15] = ret
                pc = ret
                continue
            pc = self.step(pc)
        return "LIMIT", pc


def branch_word(pc: int, target: int, link: bool = False) -> int:
    delta = target - (pc + 8)
    assert delta % 4 == 0 and -(1 << 25) <= delta < (1 << 25)
    return (0xEB000000 if link else 0xEA000000) | ((delta >> 2) & 0xFFFFFF)


def asm_text() -> str:
    return r"""
.syntax unified
.text
.globl cave
cave:
 push {r0, r1, r2, lr}
 movw r0, #0x5950
 movt r0, #0x40e6
 movw r2, #0x1008
 ldrh r1, [r0, r2]
 movw r2, #0x2050
 cmp r1, r2
 bne fallback
 movw r0, #0xf514
 movt r0, #0x40e0
 ldr r1, [r0]
 ldrb r1, [r1, #0x886]
 cmp r1, #5
 bne fallback
 ldr r0, [r0, #8]
 cmp r0, #0
 beq fallback
 mov r1, r0
 lsr r1, r1, #20
 movw r2, #0x413
 cmp r1, r2
 bne fallback
 ldrh r1, [r0, #6]
 movw r2, #0x8000
 cmp r1, r2
 beq pass
 cmp r1, #0x310
 beq pass
 cmp r1, #0x500
 beq pass
 movw r2, #0x501
 cmp r1, r2
 beq pass
 add r2, r2, #1
 cmp r1, r2
 beq pass
 add r2, r2, #1
 cmp r1, r2
 beq pass
 b fallback
pass:
 sub sp, sp, #0x1a8
 mov r1, #0
 strb r1, [sp, #0xc0]
 mov r1, #0x29
 strb r1, [sp, #0x1a0]
 mov r0, #1
 mov r1, sp
 bl 0x405621d4
 add sp, sp, #0x1a8
 pop {r0, r1, r2, lr}
 bx lr
fallback:
 pop {r0, r1, r2, lr}
 b 0x402093cc
"""


def elf_text(path: Path) -> bytes:
    b = path.read_bytes()
    assert b[:4] == b"\x7fELF"
    # ELF32 little-endian section table fields.
    shoff = struct.unpack_from("<I", b, 32)[0]
    entsize, nsects, stridx = struct.unpack_from("<HHH", b, 46)
    sections = [struct.unpack_from("<IIIIIIIIII", b, shoff + i * entsize) for i in range(nsects)]
    str_off, str_size = sections[stridx][4], sections[stridx][5]
    strings = b[str_off:str_off + str_size]
    for sec in sections:
        name, off, size = sec[0], sec[4], sec[5]
        end = strings.find(b"\0", name)
        if strings[name:end] == b".text":
            return b[off:off + size]
    raise RuntimeError("clang ELF .text section absent")


def decode_disasm_controls(md: Cs, stock: bytes):
    def d(va):
        return capstone_one(md, struct.unpack_from("<I", stock, va - BASE)[0], va)
    # (a) address-generating references to blob, and (c) direct branch refs
    load_refs, addr_refs, branches, branch_mask_targets = [], [], [], []
    for off in range(0, len(stock) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", stock, off)[0]
        if ((word >> 25) & 7) == 5 and (word >> 28) != 15:
            target = arm_branch_target(word, va)
            branch_mask_targets.append((va, target, word))
        ins = list(md.disasm(stock[off:off + 4], va, count=1))
        if not ins:
            continue
        ins = ins[0]
        if ins.mnemonic in ("b", "bl", "blx") and ins.group(CS_GRP_JUMP):
            targetops = [o.imm & 0xFFFFFFFF for o in ins.operands if o.type == ARM_OP_IMM]
            if targetops and CAVE <= targetops[0] < BLOB_END:
                branches.append((va, targetops[0], ins.mnemonic, word))
        for op in ins.operands:
            if op.type == ARM_OP_MEM and md.reg_name(op.mem.base) == "pc":
                if ins.mnemonic in ("ldr", "ldrb", "ldrh", "ldrd"):
                    target = (va + 8 + op.mem.disp) & 0xFFFFFFFF
                    if CAVE <= target < BLOB_END:
                        load_refs.append((va, target, ins.mnemonic, word))
            if op.type == ARM_OP_REG and ins.mnemonic == "adr":
                pass
        # ADR pseudo and ADD/SUB with PC base + immediate are address calculations.
        if ins.mnemonic == "adr" and len(ins.operands) > 1 and ins.operands[-1].type == ARM_OP_IMM:
            target = ins.operands[-1].imm & 0xFFFFFFFF
            if CAVE <= target < BLOB_END:
                addr_refs.append((va, target, "adr", word))
        if ins.mnemonic in ("add", "sub") and len(ins.operands) >= 3:
            if ins.operands[1].type == ARM_OP_REG and md.reg_name(ins.operands[1].reg) == "pc" and ins.operands[2].type == ARM_OP_IMM:
                imm = ins.operands[2].imm
                target = (va + 8 + (imm if ins.mnemonic == "add" else -imm)) & 0xFFFFFFFF
                if CAVE <= target < BLOB_END:
                    addr_refs.append((va, target, ins.mnemonic + "-pc", word))
    raw_hits = []
    for off in range(0, len(stock) - 3):
        v = struct.unpack_from("<I", stock, off)[0]
        if CAVE <= v < BLOB_END:
            raw_hits.append((BASE + off, v, "plain"))
        elif CAVE <= (v & ~1) < BLOB_END and v & 1:
            raw_hits.append((BASE + off, v, "thumb-bit"))
    target_hits = [(a, t, w) for a, t, w in branch_mask_targets if CAVE <= t < CAVE_END]
    return load_refs, addr_refs, branches, raw_hits, target_hits, d


def main() -> int:
    print("python=3.12; capstone=5.0.7; clang=/usr/bin/clang (expected)")
    # Hash gates precede all analysis. Manifest values must agree with prompt pins.
    files = {}
    for path, (size, want) in PINS.items():
        blob = path.read_bytes()
        got = digest(blob)
        if size is not None and len(blob) != size:
            raise SystemExit(f"STOP size mismatch {path}: {len(blob)} != {size}")
        if got != want:
            raise SystemExit(f"STOP hash mismatch {path}: {got} != {want}")
        files[path] = blob
        print(f"IDENTITY {path.relative_to(ROOT)} bytes={len(blob)} sha256={got} PASS")
    stock, blob, combined = files[APP_PATH], files[BLOB_PATH], files[COMBINED_PATH]
    manifest = json.loads(files[MANIFEST_PATH])
    assert manifest["slice"]["sha256"] == digest(stock)
    assert manifest["blob"]["sha256"] == digest(blob)
    assert manifest["combined_216"]["sha256"] == digest(combined)
    assert len(stock) == 0xE38400

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    words = list(struct.unpack("<53I", blob))
    # Identity and branch arithmetic: independent field arithmetic and Capstone.
    patched_site = struct.unpack_from("<I", combined)[0]
    site_ins = capstone_one(md, patched_site, SITE)
    stock_site = struct.unpack_from("<I", stock, SITE - BASE)[0]
    stock_ins = capstone_one(md, stock_site, SITE)
    check("new site B decode dual", site_ins.mnemonic == "b" and site_ins.operands[0].imm == CAVE
          and arm_branch_target(patched_site, SITE) == CAVE, f"{patched_site:#010x} {site_ins.mnemonic} {site_ins.op_str}")
    check("stock site B target", stock_site == 0xEAFFE716 and stock_ins.mnemonic == "b"
          and stock_ins.operands[0].imm == STOCK and arm_branch_target(stock_site, SITE) == STOCK,
          f"{stock_site:#010x} -> {stock_ins.op_str}")

    decoded = list(md.disasm(blob, CAVE))
    check("all 53 cave words Capstone A32 decoded", len(decoded) == 53, f"count={len(decoded)}")
    pc_targets = {}
    for idx, target in ((47, 0x405621D4), (52, STOCK)):
        w = words[idx]
        arithmetic = arm_branch_target(w, CAVE + idx * 4)
        ins = decoded[idx]
        check(f"blob word {idx} dual branch target", arithmetic == target and ins.operands[0].imm == target,
              f"{w:#010x} {ins.mnemonic} {arithmetic:#x}")
        pc_targets[idx] = arithmetic

    # Re-assemble the input source text independently; apply only the two stated
    # relocation fixups (clang's local branch labels remain resolved by clang).
    clang = "/usr/bin/clang"
    with tempfile.TemporaryDirectory(prefix="t473-") as td:
        src, obj = Path(td) / "c1.s", Path(td) / "c1.o"
        src.write_text(asm_text())
        cp = subprocess.run([clang, "-target", "armv7-unknown-unknown", "-c", "-x", "assembler",
                            str(src), "-o", str(obj)], text=True, capture_output=True)
        if cp.returncode:
            raise SystemExit(f"clang assemble failed: {cp.stderr}")
        assembled = list(struct.unpack("<53I", elf_text(obj)))
    assembled[47] = branch_word(CAVE + 47 * 4, PB_DRAW, True)
    assembled[52] = branch_word(CAVE + 52 * 4, STOCK)
    differing = [(i, f"{a:08x}", f"{b:08x}") for i, (a, b) in enumerate(zip(assembled, words)) if a != b]
    check("fresh clang assembly + two relocations equals blob word-for-word",
          assembled == words and len(assembled) == 53, f"diffs={differing}")

    cave_stock = stock[CAVE - BASE:CAVE_END - BASE]
    check("stock cave run zero/hash", len(cave_stock) == 1252 and not any(cave_stock)
          and digest(cave_stock) == "c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0",
          f"len={len(cave_stock)} sha256={digest(cave_stock)}")
    preceding_pool = struct.unpack_from("<I", stock, 0x4093DB18 - BASE)[0]
    lit = capstone_one(md, struct.unpack_from("<I", stock, 0x4093DADC - BASE)[0], 0x4093DADC)
    pool_target = 0x4093DADC + 8 + lit.operands[1].mem.disp
    check("preceding LDR literal uses final pool slot at cave-4",
          preceding_pool == 0x40E37BEC and pool_target == 0x4093DB18,
          f"pool={pool_target:#x} value={preceding_pool:#x}")

    load_refs, addr_refs, branches, raw_hits, target_hits, d = decode_disasm_controls(md, stock)
    check("no Capstone PC-relative LDR/LDRD to blob", not load_refs, f"count={len(load_refs)}")
    check("no Capstone ADR/ADD/SUB PC-immediate to blob", not addr_refs, f"count={len(addr_refs)}")
    check("no direct B/BL/BLX target into blob", not branches, f"count={len(branches)}")
    check("raw 32-bit pointer / pointer|1 census has no blob-range hits",
          not raw_hits, f"count={len(raw_hits)}")
    check("sole branch-mask target into whole cave is expected data word",
          target_hits == [(0x40BF48C0, 0x4093DF0C, struct.unpack_from("<I", stock, 0x40BF48C0 - BASE)[0])],
          f"count={len(target_hits)} " + repr([(hex(a), hex(t), f"{w:#010x}") for a, t, w in target_hits]))

    # Accept-tail BSS bounds independently derived from table data + decoded ops.
    accept_addrs = [0x40000684 + 4 * i for i in range(13)]
    accept = [capstone_one(md, struct.unpack_from("<I", stock, a - BASE)[0], a) for a in accept_addrs]
    wlo_addr, whi_addr = 0x40000B1C, 0x40000B2C
    wlo = struct.unpack_from("<I", stock, wlo_addr - BASE)[0]
    whi = struct.unpack_from("<I", stock, whi_addr - BASE)[0]
    lo, hi = BASE + wlo, BASE + ((whi + 0x3F) & ~0x3F)
    check("accept tail decoded zero loop and source table words",
          accept[0].mnemonic == "ldr" and accept[0].operands[1].mem.base == 11
          and accept[10].mnemonic == "str" and (wlo, whi, lo, hi) ==
          (0x00E37C00, 0x00E68858, 0x40E37C00, 0x40E68880),
          f"words=({wlo:#x},{whi:#x}) bounds=[{lo:#x},{hi:#x})")
    check("blob and site outside derived BSS", not (lo <= CAVE < hi) and not (lo <= SITE < hi))
    lo_mut = struct.unpack_from("<I", stock, (wlo_addr + 4) - BASE)[0]
    hi_mut = struct.unpack_from("<I", stock, (whi_addr + 4) - BASE)[0]
    check("BSS table address/base mutants +4 bite",
          (BASE + lo_mut, BASE + ((whi + 0x3F) & ~0x3F)) != (lo, hi)
          and (lo, BASE + ((hi_mut + 0x3F) & ~0x3F)) != (lo, hi),
          f"start mutant={BASE+lo_mut:#x}, end mutant={BASE+((hi_mut+0x3f)&~0x3f):#x}")

    # Capstone's regs_write omits explicit destination operands in this version;
    # regs_access includes both. Record both and independently classify writes.
    cap_access_writes, prop_writes, explicit_writes = set(), set(), set()
    pushlists, poplists, bls = [], [], []
    for ins in decoded:
        prop_writes.update(md.reg_name(r) for r in ins.regs_write)
        _, wr = ins.regs_access()
        cap_access_writes.update(md.reg_name(r) for r in wr)
        m = ins.mnemonic
        if m == "push":
            pushlists.append(tuple(sorted(regno(md, o.reg) for o in ins.operands if o.type == ARM_OP_REG)))
            explicit_writes.add("sp")
        elif m == "pop":
            poplists.append(tuple(sorted(regno(md, o.reg) for o in ins.operands if o.type == ARM_OP_REG)))
            explicit_writes.update(md.reg_name(o.reg) for o in ins.operands if o.type == ARM_OP_REG)
            explicit_writes.add("sp")
        elif m in ("mov", "movw", "movt", "ldr", "ldrb", "ldrh", "lsr", "add", "sub"):
            explicit_writes.add(md.reg_name(ins.operands[0].reg))
        elif m == "bl":
            explicit_writes.update(("lr", "pc"))
            bls.append(ins.address)
        elif m == "bx" or (m.startswith("b") and m != "bl"):
            explicit_writes.add("pc")
        elif m in ("strb", "cmp"):
            pass
        else:
            raise RuntimeError(f"unclassified blob instruction {m} {ins.op_str}")
    check("ABI static writes only r0-r2,sp,lr,pc", explicit_writes <= {"r0", "r1", "r2", "sp", "lr", "pc"}
          and "r3" not in explicit_writes and "ip" not in explicit_writes
          and not (explicit_writes & {f"r{i}" for i in range(4, 12)}),
          f"own={sorted(explicit_writes)} capstone_regs_access={sorted(cap_access_writes)} regs_write_property={sorted(prop_writes)}")
    check("single BL and identical push/pop saved list",
          len(bls) == 1 and pushlists == [(0, 1, 2, 14)] and poplists == [(0, 1, 2, 14), (0, 1, 2, 14)],
          f"BL={list(map(hex, bls))} push={pushlists} pop={poplists}")
    check("SP frame balanced 16+0x1A8=440 bytes",
          16 + 0x1A8 == 440 and 440 % 8 == 0
          and decoded[40].mnemonic == "sub" and decoded[40].operands[2].imm == 0x1A8
          and decoded[48].mnemonic == "add" and decoded[48].operands[2].imm == 0x1A8,
          f"frame=440 / aligned")

    # Flags: stock entry's first conditional follows CMP r1,#2; emulate under
    # each NZCV state and examine the exact first basic-block endpoint.
    block = [capstone_one(md, struct.unpack_from("<I", stock, STOCK - BASE + 4 * i)[0],
                          STOCK + 4 * i) for i in range(15)]
    cond_ins = [(i.address, i.mnemonic, i.op_str) for i in block if i.cc != 15]
    first_cmp = next(i for i, x in enumerate(block) if x.mnemonic == "cmp")
    first_cond = next(i for i, x in enumerate(block) if x.cc != 15)
    check("stock first block CMP precedes first conditional branch",
          block[0].mnemonic == "push" and block[1].mnemonic == "cmp"
          and block[1].op_str == "r1, #2" and first_cmp < first_cond,
          f"first-cond={cond_ins[0]}")

    # A separate tiny executor for the stock first block, enough to prove the
    # return point and state invariant across the 16 NZCV inputs and seven r1s.
    invariant = True
    stops = set()
    for r1 in (0, 1, 2, 3, 4, 0x10, 0x11):
        outcomes = set()
        for bits in range(16):
            flags = ((bits >> 3) & 1, (bits >> 2) & 1, (bits >> 1) & 1, bits & 1)
            m = Memory(stock)
            regs = {1: r1, 2: 0, 13: 0x41854068, 14: 0x404BE9E4}
            cpu = CPU(m, md, regs, flags)
            status, endpc = cpu.run(STOCK, {0x40209400, 0x40209404}, 30)
            outcomes.add((status, endpc, cpu.r[5], cpu.r[7], cpu.r[13]))
        if len(outcomes) != 1:
            invariant = False
        stops.update(x[1] for x in outcomes)
    check("stock block invariant across all 112 NZCV/r1 runs",
          invariant and stops == {0x40209400, 0x40209404},
          f"runs=112 stop-PCs={sorted(hex(x) for x in stops)}")

    callers = [0x4041CDCC, 0x404BE70C, 0x404BE85C, 0x404BE9E0]
    caller_records = []
    for blva in callers:
        after = blva + 4
        insns = []
        for k in range(24):
            insns.append(capstone_one(md, struct.unpack_from("<I", stock, after - BASE + 4*k)[0], after+4*k))
        setters = []
        consumers = []
        for i, ins in enumerate(insns):
            # CMP/CMN/TST/TEQ always write NZCV; data-processing S forms do too.
            if ins.mnemonic in ("cmp", "cmn", "tst", "teq") or ins.update_flags:
                setters.append(i)
            if ins.cc not in (14, 15):
                consumers.append(i)
        firstset = setters[0] if setters else None
        firstcons = consumers[0] if consumers else None
        caller_records.append((after, firstset, firstcons,
                               (insns[firstset].mnemonic if firstset is not None else None),
                               (insns[firstcons].mnemonic if firstcons is not None else None)))
    callers_ok = all(c is None or (s is not None and s < c) for _a, s, c, _sm, _cm in caller_records)
    check("four direct callers have a flag setter before first conditional",
          callers_ok, repr([(hex(a), s, c, sm, cm) for a, s, c, sm, cm in caller_records]))

    # Post-zeroing emulation from the patched site. Include negative controls
    # for narrow loads: the interpreter explicitly zero-extends LDRB/LDRH.
    patched_site_word = branch_word(SITE, CAVE)
    fallback = []
    for screen in (0x2010, 0):
        m = setup_mem(stock, blob, patched_site_word, lo, hi, screen=screen)
        cpu = CPU(m, md, BOOT, (1, 0, 0, 0))  # CPSR 0x8000001f: N=1,Z=C=V=0
        status, pc = cpu.run(SITE, {STOCK, BOOT[14]})
        frame = [(BOOT[13] - 16 + 4*i, 4, "cpu") for i in range(4)]
        frame_ok = len(m.writes) == 4 and all((a, n, t) in frame for a, n, t in m.writes)
        vals = [m.u32(BOOT[13] - 16 + 4*i) for i in range(4)]
        frame_ok &= vals == [BOOT[0], BOOT[1], BOOT[2], BOOT[14]]
        regs_ok = all(cpu.r[i] == BOOT[i] for i in range(15))
        clean = status == "STOP" and pc == STOCK and regs_ok and not cpu.bl_targets and frame_ok
        fallback.append(clean)
        check(f"post-zero boot fallback screen={screen:#06x}",
              clean, f"status={status} pc={pc:#x} BL={cpu.bl_targets} writes={m.writes}")

    # Verify the handoff stock block against all NZCV conditions already above;
    # active case checks interface to a clobbering callee, not its implementation.
    m = setup_mem(stock, blob, patched_site_word, lo, hi, screen=0x2050, mode=5,
                  pb_ptr=PB, family=0x8000)
    cpu = CPU(m, md, BOOT, (1, 0, 0, 0))
    status, pc = cpu.run(SITE, {STOCK, BOOT[14]})
    snap = cpu.call_snapshot
    active_ok = (status == "STOP" and pc == BOOT[14] and cpu.bl_targets == [PB_DRAW]
                 and snap is not None and snap[0] == 1 and snap[1] == BOOT[13] - 440
                 and m.u8(snap[1] + 0xC0) == 0 and m.u8(snap[1] + 0x1A0) == 0x29
                 and cpu.r[14] == BOOT[14] and cpu.r[13] == BOOT[13])
    check("active mode5/family8000 calls PB_Draw once with expected ABI scratch args",
          active_ok, f"status={status} pc={pc:#x} BL={list(map(hex,cpu.bl_targets))} "
          f"args={(snap[0],snap[1]) if snap else None} stack={cpu.r[13]:#x}")

    refusal_specs = [
        ("screen=0x2051", dict(screen=0x2051)),
        ("pb=0", dict(screen=0x2050, pbslot=False)),
        ("wild section", dict(screen=0x2050, pb_ptr=0x41001000)),
        ("family=0x1234", dict(screen=0x2050, family=0x1234)),
        ("mode=6", dict(screen=0x2050, mode=6)),
    ]
    refusal_results = []
    for name, kw in refusal_specs:
        m = setup_mem(stock, blob, patched_site_word, lo, hi, **kw)
        cpu = CPU(m, md, BOOT, (1, 0, 0, 0))
        status, pc = cpu.run(SITE, {STOCK, BOOT[14]})
        ok = (status == "STOP" and pc == STOCK and not cpu.bl_targets
              and all(cpu.r[i] == BOOT[i] for i in range(15))
              and len(m.writes) == 4)
        if name == "wild section":
            ok &= all(not (a < 0x41001008 and 0x41001006 < a + n) for a, n in m.reads)
        refusal_results.append(ok)
        check(f"refusal {name} falls back with state restored", ok,
              f"status={status} pc={pc:#x} BL={cpu.bl_targets} writes={len(m.writes)}")

    # Required mutants: mutants are applied to bytecode, starting with the
    # passing active state; address/base mutations must fail the intended path.
    def changed(idx: int, clear: int, bits: int) -> bytes:
        w = words[idx]
        new = (w & ~clear) | bits
        out = bytearray(blob)
        struct.pack_into("<I", out, idx*4, new)
        return bytes(out)

    mutant_results = []
    address_mutants = [
        ("screen base +4", changed(1, 0xFFF, 0x954), dict()),
        ("screen offset +2", changed(3, 0xFFF, 0x00A), dict()),
        ("PB base +4", changed(8, 0xFFF, 0x518), dict(pb_base_mutant_decoy=True)),
        ("slot offset +4", changed(14, 0xFFF, 0x00C), dict()),
        ("mode offset +1", changed(11, 0xFFF, 0x887), dict()),
        ("family constant 0x8001", changed(23, 0xFFF, 0x001), dict()),
        ("mode comparator #6", changed(12, 0xFFF, 0x006), dict()),
    ]
    for name, mutblob, kw in address_mutants:
        m = setup_mem(stock, mutblob, patched_site_word, lo, hi, screen=0x2050,
                      mode=5, pb_ptr=PB, family=0x8000, **kw)
        cpu = CPU(m, md, BOOT, (1, 0, 0, 0))
        status, pc = cpu.run(SITE, {STOCK, BOOT[14]})
        bitten = not (status == "STOP" and pc == BOOT[14] and cpu.bl_targets == [PB_DRAW])
        mutant_results.append((name, bitten))
        check(f"address/base mutant bites: {name}", bitten,
              f"status={status} pc={pc:#x} BL={list(map(hex,cpu.bl_targets))}")

    marker_blob = changed(43, 0xFFF, 0x02A)
    m = setup_mem(stock, marker_blob, patched_site_word, lo, hi)
    cpu = CPU(m, md, BOOT, (1, 0, 0, 0))
    status, pc = cpu.run(SITE, {STOCK, BOOT[14]})
    marker_bites = (cpu.call_snapshot is not None and
                    m.u8(cpu.call_snapshot[1] + 0x1A0) == 0x2A)
    check("marker mutant produces wrong 0x2a call marker", marker_bites,
          f"status={status} call-marker={m.u8(cpu.call_snapshot[1]+0x1a0) if cpu.call_snapshot else None}")

    no_lr = bytearray(blob)
    for idx in (0, 49):
        w = struct.unpack_from("<I", no_lr, idx*4)[0]
        struct.pack_into("<I", no_lr, idx*4, w & ~(1 << 14))
    m = setup_mem(stock, bytes(no_lr), patched_site_word, lo, hi)
    cpu = CPU(m, md, BOOT, (1, 0, 0, 0))
    status, pc = cpu.run(SITE, {STOCK, BOOT[14]}, 200)
    lr_bites = not (status == "STOP" and pc == BOOT[14] and cpu.r[14] == BOOT[14])
    check("LR no-save mutant fails to return to entry LR", lr_bites,
          f"status={status} pc={pc:#x} lr={cpu.r[14]:#x}")

    x127_word = branch_word(SITE, OLD)
    m = setup_mem(stock, blob, x127_word, lo, hi)
    cpu = CPU(m, md, BOOT, (1, 0, 0, 0))
    status, pc = cpu.run(SITE, {STOCK, BOOT[14]}, 100)
    x127_bites = not cpu.bl_targets and pc > OLD and status == "LIMIT"
    check("X127 site-to-zeroed-old-cave mutant zero-slides; no blob call", x127_bites,
          f"status={status} pc={pc:#x} oldword={m.u32(OLD):#x}")

    # Integrity attribution (ranges cited, not re-decoded from stage machinery).
    entry_ranges = [(0x20000, 0xB9800), (0xADA200, 0xAEE000),
                    (0x93DA00, 0x98B200), (0xD5D600, 0xD66400),
                    (0xE37A00, 0xE37C00), (0xE37C00, 0xE38400)]
    site_off, cave_off = SITE - BASE, CAVE - BASE
    stage28_prev = struct.unpack_from("<I", stock, 0x40000B40 - BASE)[0]
    stage28_end = struct.unpack_from("<I", stock, 0x40000B50 - BASE)[0]
    site_stage28 = stage28_prev * 512 <= site_off < stage28_end * 512
    site_entries = [i+1 for i,(a,b) in enumerate(entry_ranges) if a <= site_off < b]
    cave_entries = [i+1 for i,(a,b) in enumerate(entry_ranges) if a <= cave_off < b]
    check("cited ranges: site is stage28 A-band only, cave entry range3 only",
          site_stage28 and not site_entries and cave_entries == [3],
          f"site={site_off:#x} stage28=[{stage28_prev*512:#x},{stage28_end*512:#x}) "
          f"site-entry={site_entries} cave={cave_off:#x} entry={cave_entries}")
    stage_words = [struct.unpack_from("<I", stock, 0x40000B94 - BASE + i*4)[0] for i in range(6)]
    check("expected stage words at 0x40000B94..0x40000BA8", stage_words ==
          [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757],
          repr([hex(x) for x in stage_words]))

    # Verify live log critical fields (raw text is primary, not used as code).
    log = LOG_PATH.read_text(errors="replace")
    log_lines = [line for line in log.splitlines() if any(key in line for key in
                 ("Program dead @[40e38584]", "(epc)40e38584", "(r0 )00000005",
                  "(r1 )0000000e", "(r3 )40e65930", "(r12)00a0000e",
                  "404be9e4", "strLabel = Show PreView"))]
    check("boot1 log contains crash state and pre-death Show Preview record",
          all(x in log for x in ("Program dead @[40e38584]", "(r0 )00000005",
                                 "(r1 )0000000e", "(r3 )40e65930",
                                 "(r12)00a0000e", "(lr )404be9e4", "strLabel = Show PreView")),
          repr(log_lines))

    # Audit the original test logic without executing it.
    harness = files[HARNESS_PATH].decode()
    is_setter_defect = 'rstrip("eqnecsccmiplvchi ls".replace(" ", ""))' in harness
    check("harness caller-setter predicate contains suspect rstrip-char-set implementation",
          is_setter_defect, f"present={is_setter_defect}")

    print(f"\nT-473 fresh verifier: {PASS} PASS, {FAIL} FAIL")
    print("Caveats: PB_Draw is modeled only as an AAPCS caller-saved clobbering return; "
          "converter and leaf drawer are not interpreted.")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
