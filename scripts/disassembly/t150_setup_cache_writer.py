#!/usr/bin/env python3
"""T-150 — who writes the 8-byte USB setup cache at 0x40FC7CEA..0x40FC7CF2?

Read-only, offline, deterministic.  Fails closed on the APP slice SHA-256 and
size.  Every cited instruction word is asserted from raw little-endian bytes;
Capstone 5.0.7 is used only to decode operands for the census, and the census
methodology is stated in the report.

Question (T-148 C10 / T-150): the UVC completion path at 0x401BCD10 reads
bRequest/wValue/wIndex/wLength from [0x40FC7C0C+0xde .. +0xe5].  Who writes it?

Findings asserted here:
  A. The writer is `memcpy(dst=0x40FC7CEA, src=r6, len=8)` at 0x401BCBC0,
     inside 0x401BC540 (`vndr/usb_uvc.c`).  0x40008B8C is a textbook ARM
     memcpy (dst=r0, src=r1, len=r2).
  B. On the class-OUT path r6 still holds the function's entry argument r0
     (the setup-packet pointer): MOV r6,r0 at 0x401BC550; the `add r6,...`
     at 0x401BC604 is only on the IN fall-through that the OUT `bge` skips.
  C. Provenance: USB IRQ callback id 0 (0x401DF3D0) copies the 8 setup bytes
     from EP0 FIFO 0x10005200 (or shadow 0x10005120) -> type 4 / queue 0 ->
     USBCONTROL 0x401E0D18 -> usb_dev_req.c 0x401E941C -> class request
     0x401B9AE8 copies the same 8 bytes -> type 0xE / queue 1 -> USBTARGET
     0x401BA030 -> stub 0x401BA0C0 (`[target+0x40]`) -> target 4 handler
     0x402E0EC4 -> 0x401BC540 -> memcpy into the cache.
  D. Whole-slice store census: no other instruction writes
     [0x40FC7CEA,0x40FC7CF2).  Adjacent single-byte writers (+0xdd, +0xe6)
     are detected and are outside the cache.

Exit 0 iff every check passes.
"""

from __future__ import annotations

import struct
import sys

# Import the shared loader only; never copy its decoders.
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_ANALYSIS = os.path.normpath(os.path.join(_HERE, "..", "analysis"))
if _ANALYSIS not in sys.path:
    sys.path.insert(0, _ANALYSIS)
import xhalf  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402
from capstone.arm import (  # noqa: E402
    ARM_OP_MEM, ARM_OP_REG, ARM_OP_IMM, ARM_REG_PC,
    ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R6,
    ARM_REG_R12, ARM_REG_LR,
    ARM_INS_STR, ARM_INS_STRB, ARM_INS_STRH, ARM_INS_STRD,
    ARM_INS_STM, ARM_INS_STMIB, ARM_INS_STMDA, ARM_INS_STMDB,
    ARM_INS_LDR, ARM_INS_MOV, ARM_INS_MOVW, ARM_INS_MOVT,
    ARM_INS_ADD, ARM_INS_SUB, ARM_INS_B, ARM_INS_BL, ARM_INS_BLX, ARM_INS_BX,
    ARM_INS_POP, ARM_INS_LDM, ARM_INS_LDMIB, ARM_INS_LDMDA, ARM_INS_LDMDB,
    ARM_CC_AL, ARM_CC_INVALID,
)

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

# The cache: object base 0x40FC7C0C + 0xde .. +0xe5 (8 bytes), end-exclusive.
CACHE_OBJ = 0x40FC7C0C
CACHE_LO = CACHE_OBJ + 0xDE  # 0x40FC7CEA
CACHE_HI = CACHE_OBJ + 0xE6  # 0x40FC7CF2
assert CACHE_LO == 0x40FC7CEA and CACHE_HI == 0x40FC7CF2

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILURES.append(f"{name}: {detail}")
        print(f"FAIL  {name}  {detail}")


def main() -> int:
    sl = xhalf.load_slice("app")
    blob = sl.read(0, sl.size)

    def u32(va: int) -> int:
        off = sl.va_to_off(va)
        return struct.unpack_from("<I", blob, off)[0]

    def lit_at(va: int) -> int | None:
        off = va - sl.va_base
        if 0 <= off <= sl.size - 4:
            return struct.unpack_from("<I", blob, off)[0]
        return None

    # ------------------------------------------------------------------
    # 0. Provenance
    # ------------------------------------------------------------------
    check("T150-C0a slice size", sl.size == APP_SIZE, f"{sl.size}")
    check("T150-C0b slice sha256", sl.sha256 == APP_SHA256, sl.sha256)

    # ------------------------------------------------------------------
    # 1. Exact instruction words (raw little-endian assertions)
    # ------------------------------------------------------------------
    WORDS = {
        # constructor head / OUT-path entry
        0x401BC540: 0xE92D4FF0,  # push {r4-r11,lr}
        0x401BC550: 0xE1A06000,  # mov r6,r0          <- r6 = setup ptr
        0x401BC5E4: 0xE1D620D0,  # ldrsb r2,[r6]      <- b0
        0x401BC5F4: 0xAA000168,  # bge 0x401BCB9C     <- OUT path
        0x401BC604: 0xE0816402,  # add r6,r1,r2,lsl#8 (IN fall-through only)
        # OUT path: state=3, memcpy(cache, setup, 8)
        0x401BCBA4: 0xE59F21BC,  # ldr r2,=0x40D79270
        0x401BCBA8: 0xE3A01003,  # mov r1,#3
        0x401BCBAC: 0xE5C2123F,  # strb r1,[r2,#0x23f]  state=3
        0x401BCBB0: 0xE59F31E8,  # ldr r3,=0x40008B8C   (memcpy)
        0x401BCBB4: 0xE1A01006,  # mov r1,r6            src = setup
        0x401BCBB8: 0xE3A02008,  # mov r2,#8            len = 8
        0x401BCBBC: 0xE59F01E0,  # ldr r0,=0x40FC7CEA   dst = cache
        0x401BCBC0: 0xE12FFF33,  # blx r3               memcpy(cache,setup,8)
        0x401BCBC4: 0xE3A00001,  # mov r0,#1            (channel 1)
        0x401BCBD0: 0xE59F31C4,  # ldr r3,=0x401E0EA0
        0x401BCBD4: 0xE12FFF33,  # blx r3               submit receive
        # memcpy prologue/body
        0x40008B8C: 0xE92D4001,  # push {r0,lr}
        0x40008BAC: 0xE8B11070,  # ldm r1!,{r4,r5,r6,ip}  <- src = r1
        0x40008BB0: 0xE8A01070,  # stm r0!,{r4,r5,r6,ip}  <- dst = r0
        0x40008BDC: 0xE2522001,  # subs r2,r2,#1          <- len = r2
        # completion / post site
        0x401BCBDC: 0xE59F0188,  # ldr r0,=0x40FC7C0C
        0x401BCBE0: 0xE5D010DF,  # ldrb r1,[r0,#0xdf]   bRequest
        0x401BCBE4: 0xE5D030E0,  # ldrb r3,[r0,#0xe0]   wValue lo
        0x401BCBF8: 0xE5D060E5,  # ldrb r6,[r0,#0xe5]   wLength hi
        0x401BCBFC: 0xE590C0D8,  # ldr ip,[r0,#0xd8]    pSR
        0x401BCC00: 0xE5D000DE,  # ldrb r0,[r0,#0xde]   b0
        0x401BCD10: 0xE59FC080,  # ldr ip,=0x401C16CC   dispatcher
        # target-4 registration (both +0x2c and +0x40 get 0x402E0EC4)
        0x402E0F1C: 0xE92D401F,  # push {r0-r4,lr}
        0x402E0F40: 0xE3A00004,  # mov r0,#4
        0x402E0F44: 0xE59F101C,  # ldr r1,=0x402E0EA4
        0x402E0F48: 0xE1A03002,  # mov r3,r2
        0x402E0F4C: 0xE59FC018,  # ldr ip,=0x401BA258
        0x402E0F50: 0xE12FFF3C,  # blx ip
        # registrar slots
        0x401BA258: 0xE59FC030,  # ldr ip,=0x40FC7B78
        0x401BA25C: 0xE78C1100,  # str r1,[ip,r0,lsl#2]
        0x401BA264: 0xE5803040,  # str r3,[r0,#0x40]
        0x401BA26C: 0xE580202C,  # str r2,[r0,#0x2c]
        0x401BA288: 0xE5803054,  # str r3,[r0,#0x54]
        # type-0xE stub -> [target+0x40]
        0x401BA0C0: 0xE59F3084,  # ldr r3,=0x40FC7B78
        0x401BA0C4: 0xE5D31014,  # ldrb r1,[r3,#0x14]
        0x401BA0CC: 0xE5933040,  # ldr r3,[r3,#0x40]
        # class-request forwarder 0x401B9AE8 -> type 0xE / queue 1
        0x401B9AE8: 0xE92D4010,  # push {r4,lr}
        0x401B9AFC: 0xE3A0300E,  # mov r3,#0xE
        0x401B9B04: 0xE1C030B0,  # strh r3,[r0]
        0x401B9B10: 0xE7D40003,  # ldrb r0,[r4,r3]   setup[i]
        0x401B9B14: 0xE7C20003,  # strb r0,[r2,r3]   payload[i]
        0x401B9B24: 0xE59F300C,  # ldr r3,=0x401E0090
        0x401B9B28: 0xE3A00001,  # mov r0,#1          queue 1
        # usb_dev_req.c 0x401E941C: class => 0x401B9AE8
        0x401E941C: 0xE92D4073,  # push {r0,r1,r4,r5,r6,lr}
        0x401E9420: 0xE5D05000,  # ldrb r5,[r0]
        0x401E9428: 0xE2055060,  # and r5,r5,#0x60
        0x401E942C: 0xE3550020,  # cmp r5,#0x20
        0x401E9430: 0x0A000035,  # beq 0x401E950C
        0x401E9434: 0xE3550040,  # cmp r5,#0x40
        0x401E9438: 0x0A000035,  # beq 0x401E9514
        # queue-0 type-4 handler -> usb_dev_req
        0x401E0D18: 0xE5D33001,  # ldrb r3,[r3,#1]
        0x401E0D70: 0xE59F30D4,  # ldr r3,=0x401E941C
        0x401E0D74: 0xE9940003,  # ldmib r4,{r0,r1}   r0=msg[4] r1=msg[8]
        0x401E0D78: 0xE12FFF33,  # blx r3
        # setup callback id 0: copy 8 bytes -> type 4 / queue 0
        0x401DF3D0: 0xE92D4038,  # push {r3,r4,r5,lr}
        0x401DF3D4: 0xE3A00008,  # mov r0,#8
        0x401DF3E4: 0xE5904004,  # ldr r4,[r0,#4]
        0x401DF3E8: 0xE5D33008,  # ldrb r3,[r3,#8]
        0x401DF3F4: 0x159F30B4,  # ldrne r3,=0x40055F90
        0x401DF3F8: 0x059F30B4,  # ldreq r3,=0x40055F2C
        0x401DF400: 0xE3A01008,  # mov r1,#8
        0x401DF404: 0xE12FFF33,  # blx r3
        0x401DF42C: 0xE3A03004,  # mov r3,#4
        0x401DF430: 0xE1C530B0,  # strh r3,[r5]
        0x401DF438: 0xE59F307C,  # ldr r3,=0x401E0090
        0x401DF440: 0xE12FFF33,  # blx r3
        # setup copy B: count==8 -> EP0 FIFO +0x200
        0x40055F2C: 0xE59F2054,  # ldr r2,=0x10005000
        0x40055F30: 0xE3A03E41,  # mov r3,#0x410
        0x40055F34: 0xE19230B3,  # ldrh r3,[r2,r3]
        0x40055F3C: 0xE3530008,  # cmp r3,#8
        0x40055F50: 0xE5D21200,  # ldrb r1,[r2,#0x200]  EP0 FIFO
        0x40055F54: 0xE7C01003,  # strb r1,[r0,r3]      payload[i]
        # setup copy A: shadow 0x10005120
        0x40055F90: 0xE59F2028,  # ldr r2,=0x10005120
        0x40055F9C: 0xE7D2C003,  # ldrb ip,[r2,r3]
        0x40055FA0: 0xE7C0C003,  # strb ip,[r0,r3]
        # EP0 data-stage drain (contrast: +0x410/+0x200)
        0x40056048: 0xE59FC04C,  # ldr ip,=0x10005000
        0x4005604C: 0xE3A03E41,  # mov r3,#0x410
        0x40056054: 0xE19C30B3,  # ldrh r3,[ip,r3]
        0x40056084: 0xE5DC1200,  # ldrb r1,[ip,#0x200]
        0x40056088: 0xE7C01002,  # strb r1,[r0,r2]
        # callback installer
        0x40008F28: 0xE92D40F8,  # push {r3,r4,r5,r6,r7,lr}
        # type-10 EP3 notification (alternative, NOT the cache path)
        0x401DF95C: 0xE92D4037,  # push {r0,r1,r2,r4,r5,lr}
        0x401DF990: 0xE5843008,  # str r3,[r4,#8]
    }

    for va, expect in sorted(WORDS.items()):
        got = u32(va)
        check(f"T150-C1 word {va:#010x}", got == expect, f"got {got:08x} want {expect:08x}")

    # Literal pools that name the writer and the cache.
    check("T150-C2a pool 0x401BCDA0 = memcpy", lit_at(0x401BCDA0) == 0x40008B8C,
          hex(lit_at(0x401BCDA0) or 0))
    check("T150-C2b pool 0x401BCDA4 = cache", lit_at(0x401BCDA4) == CACHE_LO,
          hex(lit_at(0x401BCDA4) or 0))
    check("T150-C2c pool 0x401E0E4C = usb_dev_req", lit_at(0x401E0E4C) == 0x401E941C,
          hex(lit_at(0x401E0E4C) or 0))
    check("T150-C2d pool 0x401DF4A8 = alloc", lit_at(0x401DF4A8) == 0x401BD1FC,
          hex(lit_at(0x401DF4A8) or 0))
    check("T150-C2e pool 0x401DF4B0 = copyA", lit_at(0x401DF4B0) == 0x40055F90,
          hex(lit_at(0x401DF4B0) or 0))
    check("T150-C2f pool 0x401DF4B4 = copyB", lit_at(0x401DF4B4) == 0x40055F2C,
          hex(lit_at(0x401DF4B4) or 0))

    # Registration: 0x402E0F1C registers 0x402E0EC4 at +0x40 (and +0x2c).
    reg = {
        "r2(0x402E0F20)": lit_at(0x402E0F5C),
        "r3(0x402E0F24)": lit_at(0x402E0F60),
        "arg2(0x402E0F2C)": lit_at(0x402E0F64),
        "arg1(0x402E0F44)": lit_at(0x402E0F68),
        "registrar(0x402E0F4C)": lit_at(0x402E0F6C),
    }
    check("T150-C3a target4 arg2 = 0x402E0EC4", reg["arg2(0x402E0F2C)"] == 0x402E0EC4,
          hex(reg["arg2(0x402E0F2C)"] or 0))
    check("T150-C3b target4 arg1 = 0x402E0EA4", reg["arg1(0x402E0F44)"] == 0x402E0EA4,
          hex(reg["arg1(0x402E0F44)"] or 0))
    check("T150-C3c registrar = 0x401BA258", reg["registrar(0x402E0F4C)"] == 0x401BA258,
          hex(reg["registrar(0x402E0F4C)"] or 0))

    # ------------------------------------------------------------------
    # 2. Whole-slice store census
    #
    # Methodology (stated in the report):
    #   * ARM A32, every 4-byte-aligned word of the slice is decoded with
    #     Capstone 5.0.7 (detail on).  Undecodable words are treated as a
    #     barrier and clear the local constant map.
    #   * Basic-block leaders are the slice start, every immediate branch/
    #     call target, and the word after every control transfer/return.
    #     The constant map is cleared at each leader, so the census is a
    #     block-local forward constant propagation (a standard, conservative
    #     over-approximation; see blind spots in the report).
    #   * Constant producers: LDR-literal to PC, MOV/MOVW/MOVT immediate,
    #     ADD/SUB immediate.
    #   * Stores: STR/STRB/STRH/STRD/STM* in both immediate-offset and
    #     register-offset forms.  Effective address is computed when base
    #     (and index) are known; otherwise the store is reported unresolved.
    #   * Calls: BL/BLX arguments r0-r3 are checked, which is how a
    #     memcpy-style writer is detected (the T-148 scan missed it because
    #     it only looked for store opcodes).
    # ------------------------------------------------------------------
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    n_words = sl.size // 4

    STORE_IDS = {ARM_INS_STR, ARM_INS_STRB, ARM_INS_STRH, ARM_INS_STRD,
                 ARM_INS_STM, ARM_INS_STMIB, ARM_INS_STMDA, ARM_INS_STMDB}
    LDM_IDS = {ARM_INS_LDM, ARM_INS_LDMIB, ARM_INS_LDMDA, ARM_INS_LDMDB, ARM_INS_POP}
    FLOW_IDS = {ARM_INS_B, ARM_INS_BL, ARM_INS_BLX, ARM_INS_BX}

    def dec(off: int):
        va = sl.va_base + off
        got = list(md.disasm(blob[off:off + 4], va))
        return got[0] if got else None

    def dec_va(va: int):
        return dec(sl.va_to_off(va))

    CALLER_SAVED = {ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3,
                    ARM_REG_R12, ARM_REG_LR}

    # --- pass 1: branch targets ----------------------------------------
    # Only *targets* of branches/calls are hard leaders (unknown incoming
    # constant state).  The word after a BL is a return point, not a leader:
    # AAPCS callee-saved registers survive a call, so the constant map is
    # carried across a BL with only caller-saved registers invalidated.
    branch_targets: set[int] = {sl.va_base}
    for i in range(n_words):
        ins = dec(i * 4)
        if ins is None:
            continue
        if ins.id in FLOW_IDS and ins.id != ARM_INS_BX and ins.operands:
            last = ins.operands[-1]
            if last.type == ARM_OP_IMM:
                tgt = last.imm
                if sl.va_base <= tgt < sl.va_base + sl.size:
                    branch_targets.add(tgt)

    # --- pass 2: block-local constant propagation -----------------------
    const: dict[int, int] = {}
    object_stores: list[tuple[int, str, int, str]] = []   # (va, mn, ea_or_-1, note)
    cache_store_hits: list[tuple[int, str, str]] = []
    call_hits: list[tuple[int, str, str]] = []
    OBJECT_WINDOW = (0x40FC7000, 0x40FC9000)

    for i in range(n_words):
        off = i * 4
        va = sl.va_base + off
        ins = dec(off)
        if ins is None:
            const.clear()
            continue
        if va in branch_targets:
            const.clear()
        ops = ins.operands
        written: set[int] = set()

        # --- constant producers -------------------------------------
        if (ins.id == ARM_INS_LDR and len(ops) >= 2
                and ops[1].type == ARM_OP_MEM
                and ops[1].mem.base == ARM_REG_PC):
            v = lit_at(va + 8 + ops[1].mem.disp)
            if v is not None:
                const[ops[0].reg] = v
                written.add(ops[0].reg)
        elif ins.id in (ARM_INS_MOV, ARM_INS_MOVW, ARM_INS_MOVT) and \
                len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
            dst = ops[0].reg
            if ins.id == ARM_INS_MOVW:
                const[dst] = ops[1].imm & 0xFFFF
            elif ins.id == ARM_INS_MOVT:
                const[dst] = (const.get(dst, 0) & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
            else:
                const[dst] = ops[1].imm
            written.add(dst)
        elif ins.id in (ARM_INS_ADD, ARM_INS_SUB) and len(ops) == 3:
            a, b = ops[1], ops[2]
            if a.type == ARM_OP_REG and b.type == ARM_OP_IMM:
                av = const.get(a.reg)
                if av is not None:
                    const[ops[0].reg] = av + b.imm if ins.id == ARM_INS_ADD else av - b.imm
                    written.add(ops[0].reg)

        # --- stores --------------------------------------------------
        if ins.id in STORE_IDS and ops:
            base = idx = None
            disp = 0
            for o in ops:
                if o.type == ARM_OP_MEM:
                    base, disp, idx = o.mem.base, o.mem.disp, o.mem.index
                    break
            if base is not None:
                bv = const.get(base)
                if bv is not None and OBJECT_WINDOW[0] <= bv < OBJECT_WINDOW[1]:
                    if idx:
                        iv = const.get(idx)
                        if iv is not None:
                            ea = bv + disp + iv
                            object_stores.append((va, ins.mnemonic, ea, "reg-idx"))
                        else:
                            object_stores.append((va, ins.mnemonic, -1,
                                                  f"UNRESOLVED reg-idx base={bv:#x}"))
                    else:
                        ea = bv + disp
                        object_stores.append((va, ins.mnemonic, ea, "imm"))

        # --- call arguments (catches memcpy-style writers) -----------
        # For BLX reg, operand 0 is the target function, so only r0-r2 are
        # arguments; for BL / BLX immediate, r0-r3 are arguments.
        if ins.id in (ARM_INS_BL, ARM_INS_BLX):
            is_reg_blx = (ins.id == ARM_INS_BLX and ops and ops[0].type == ARM_OP_REG)
            args = ([ARM_REG_R0, ARM_REG_R1, ARM_REG_R2] if is_reg_blx
                    else [ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3])
            for rr in args:
                v = const.get(rr)
                if v is not None and CACHE_LO <= v < CACHE_HI:
                    name = {ARM_REG_R0: 0, ARM_REG_R1: 1,
                            ARM_REG_R2: 2, ARM_REG_R3: 3}[rr]
                    call_hits.append((va, ins.mnemonic, f"arg r{name}={v:#x}"))

        # --- invalidation / control flow -----------------------------
        try:
            _, wregs = ins.regs_access()
        except Exception:
            wregs = []
        for rr in wregs:
            if rr not in written:
                const.pop(rr, None)

        if ins.id in (ARM_INS_BL, ARM_INS_BLX):
            # AAPCS: caller-saved registers are clobbered, callee-saved
            # (r4-r11) survive.
            for rr in CALLER_SAVED:
                const.pop(rr, None)
        elif ins.id == ARM_INS_BX:
            const.clear()
        elif ins.id == ARM_INS_B and ins.cc in (ARM_CC_AL, ARM_CC_INVALID):
            const.clear()
        elif ARM_REG_PC in wregs and ins.id not in (ARM_INS_LDR,):
            # indirect return/jump (pop {..,pc}, ldm ..,{..,pc}, mov pc,..)
            const.clear()

    if os.environ.get("T150_DEBUG"):
        for x in object_stores:
            if 0x4031D000 <= x[0] < 0x4031E000:
                print("DBG obj_store", hex(x[0]), x[1], hex(x[2]) if x[2] >= 0 else x[2], x[3])
        print("DBG 0x4031DA40 in branch_targets", 0x4031DA40 in branch_targets)

    # Resolved direct/computed stores into the cache (must be none).
    for va, mn, ea, note in object_stores:
        if ea >= 0 and CACHE_LO <= ea < CACHE_HI:
            cache_store_hits.append((va, mn, note))
    check("T150-C4a no direct/computed store writes the cache",
          len(cache_store_hits) == 0, repr(cache_store_hits[:8]))

    check("T150-C4b the only cache pointer passed to a call is at 0x401BCBC0",
          len(call_hits) == 1 and call_hits[0][0] == 0x401BCBC0,
          repr(call_hits[:8]))
    if call_hits:
        check("T150-C4c that call argument is the cache start",
              call_hits[0][2] == "arg r0=0x40fc7cea", call_hits[0][2])

    # The object-store census must have resolved the memcpy destination's
    # object neighbours and the adjacent single-byte writers.
    resolved = {(va, ea) for va, mn, ea, note in object_stores}
    check("T150-C5a census resolves the adjacent +0xe6 writer (0x4031D77C)",
          (0x4031D77C, 0x40FC7CF2) in resolved,
          repr([r for r in resolved if r[0] == 0x4031D77C][:4]))
    check("T150-C5b census resolves the adjacent +0xdd writer (0x4031DA50)",
          (0x4031DA50, 0x40FC7CE9) in resolved,
          repr([r for r in resolved if r[0] == 0x4031DA50][:4]))
    check("T150-C5c census resolves the +0xdd writer at 0x401BC6C4",
          (0x401BC6C4, 0x40FC7CE9) in resolved,
          repr([r for r in resolved if r[0] == 0x401BC6C4][:4]))
    # Report the unresolved computed stores for audit (not failures by themselves).
    unresolved = [x for x in object_stores if x[2] < 0]
    print(f"# object-store census: {len(object_stores)} resolved, "
          f"{len(unresolved)} unresolved (computed index)")
    for x in unresolved[:12]:
        print(f"#   unresolved store at {x[0]:#010x} {x[1]} {x[3]}")

    # ------------------------------------------------------------------
    # 3. Argument/pointer assertions for the writer and the producers
    # ------------------------------------------------------------------
    # 0x40055F2C reads 8 bytes from 0x10005000+0x200 (EP0 FIFO), not +0x208 (EP3).
    check("T150-C6a setup copy B uses EP0 FIFO +0x200",
          u32(0x40055F50) == 0xE5D21200 and u32(0x40055F30) == 0xE3A03E41,
          f"{u32(0x40055F50):08x} {u32(0x40055F30):08x}")
    # 0x40056048 (EP0 data stage) uses +0x410/+0x200: contrast, not the setup source.
    check("T150-C6b EP0 data drain uses +0x410/+0x200",
          u32(0x4005604C) == 0xE3A03E41 and u32(0x40056084) == 0xE5DC1200,
          f"{u32(0x4005604C):08x} {u32(0x40056084):08x}")
    # 0x401B9AE8 copies exactly 8 bytes (cmp r3,#8).
    check("T150-C6c class forwarder copies 8 bytes",
          u32(0x401B9B18) == 0xE2833001 and u32(0x401B9B1C) == 0xE3530008,
          f"{u32(0x401B9B18):08x} {u32(0x401B9B1C):08x}")
    # 0x401DF3D0 copies exactly 8 bytes.
    check("T150-C6d setup callback copies 8 bytes",
          u32(0x401DF3D4) == 0xE3A00008 and u32(0x401DF400) == 0xE3A01008,
          f"{u32(0x401DF3D4):08x} {u32(0x401DF400):08x}")
    # Queue ids: setup callback -> queue 0; class forwarder -> queue 1.
    check("T150-C6e setup callback posts queue 0", u32(0x401DF434) == 0xE3A00000,
          f"{u32(0x401DF434):08x}")
    check("T150-C6f class forwarder posts queue 1", u32(0x401B9B28) == 0xE3A00001,
          f"{u32(0x401B9B28):08x}")

    # memcpy orientation: r1 is the source (ldm r1!), r0 the destination (stm r0!).
    check("T150-C6g memcpy(src=r1,dst=r0,len=r2)",
          u32(0x40008BAC) == 0xE8B11070 and u32(0x40008BB0) == 0xE8A01070,
          f"{u32(0x40008BAC):08x} {u32(0x40008BB0):08x}")

    # ------------------------------------------------------------------
    # 3b. Mechanical control-flow checks for the writer's source register
    # ------------------------------------------------------------------
    # The OUT path is [0x401BC540,0x401BC5F4) then [0x401BCB9C,0x401BCBC0).
    # In that path the only write to r6 must be `mov r6,r0` at 0x401BC550;
    # the `add r6,...` at 0x401BC604 is on the IN fall-through the bge skips.
    out_path_r6_writes: list[int] = []
    for va in list(range(0x401BC540, 0x401BC5F4, 4)) + list(range(0x401BCB9C, 0x401BCBC0, 4)):
        ins = dec_va(va)
        if ins is None:
            continue
        try:
            _, wregs = ins.regs_access()
        except Exception:
            wregs = []
        if ARM_REG_R6 in wregs:
            out_path_r6_writes.append(va)
    check("T150-C8a OUT-path r6 write is only mov r6,r0 at 0x401BC550",
          out_path_r6_writes == [0x401BC550], repr(out_path_r6_writes))

    bge = dec_va(0x401BC5F4)
    check("T150-C8b bge at 0x401BC5F4 targets 0x401BCB9C",
          bge is not None and bge.id == ARM_INS_B and bge.operands[-1].type == ARM_OP_IMM
          and bge.operands[-1].imm == 0x401BCB9C,
          repr(bge.operands[-1].imm) if bge else "no insn")
    check("T150-C8c add r6 (0x401BC604) is in the skipped IN fall-through",
          0x401BC5F4 <= 0x401BC604 < 0x401BCB9C,
          "0x401BC604 must lie between the bge and its target")

    # Dispatch tables: type 0xE -> 0x401BA0C0 on queue 1; type 4 -> 0x401E0D18 on queue 0.
    check("T150-C8d USBTARGET type 0xE entry = 0x401BA0C0",
          lit_at(0x401BA080) == 0x401BA0C0, hex(lit_at(0x401BA080) or 0))
    check("T150-C8e USBCONTROL type 4 entry = 0x401E0D18",
          lit_at(0x401E0C50) == 0x401E0D18, hex(lit_at(0x401E0C50) or 0))
    # Callback id 0 = 0x401DF3D0 is installed in USB init.
    check("T150-C8f USB init installs callback id 0 = 0x401DF3D0",
          lit_at(0x401E06E0) == 0x401DF3D0, hex(lit_at(0x401E06E0) or 0))

    # ------------------------------------------------------------------
    # 4. Range boundaries (end-exclusive) and object field layout
    # ------------------------------------------------------------------
    check("T150-C7a cache [0x40FC7CEA,0x40FC7CF2) is 8 bytes",
          CACHE_HI - CACHE_LO == 8, f"{CACHE_HI - CACHE_LO}")
    check("T150-C7b post-site reads map to cache offsets",
          u32(0x401BCBE0) == 0xE5D010DF  # +0xdf bRequest
          and u32(0x401BCBE4) == 0xE5D030E0  # +0xe0 wValue lo
          and u32(0x401BCBF4) == 0xE5D040E4  # +0xe4 wLength lo
          and u32(0x401BCBF8) == 0xE5D060E5,  # +0xe5 wLength hi
          "post-site field reads")

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print(f"\nPASS {PASS}  FAIL {FAIL}")
    if FAIL:
        print("failures:")
        for f in FAILURES:
            print("  -", f)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
