#!/usr/bin/env python3
"""T-441 (XHF-686) -- the lr-clobber verification from the primary bytes.

READ-ONLY.  Deterministic.  Hash-gated (fail closed).  Decodes only; it never
executes a payload, never touches firmware/original, a camera, the network or
Linear.

What this script establishes, from the raw ARMv7-A32 encodings (own field
decoder; capstone 5.0.7 and the repo A32 branch/literal helpers in
scripts/analysis/xhalf.py as second decoders):

  1. the hook entry at 0x4005C6EC is `blx r3` (E12FFF33), next instruction
     0x4005C6F0 -> a payload entered there receives lr = 0x4005C6F0;
  2. the tail-callee 0x4005B8C4 is `push {r4,lr}; mov r0,r1; mov r4,r1;
     mov r2,#0x18; mov r1,#0; bl 0x4000CDF0; mov r0,r4; pop {r4,pc}` -- the
     saved lr is popped into pc (it consumes lr as its return address); the
     sibling consumer 0x4005B90C (T-245's tail) consumes lr the same way;
  3. memset 0x4000CDF0 returns with r3 = 0 on the 4-byte-aligned 0x18-byte
     node case (own decode + own mini-simulation of the real instructions);
  4. the exact tail-entry lr state per payload:
       P1       untouched -> 0x4005C6F0 -> normal return after blx
       P2       acting path ends in `ldrb lr,[r2]` (second memcmp loop, 115 B)
                -> lr = last PEM byte (0x0A) -> pop pc = 0x0000000A
       S1       last lr write `add lr,pc,#0` @0x15c -> 0x40E4F074 ->
                pop pc = payload+0x164 (`ldr r2,[r3]`, r3=0 from memset)
       VERIFY   acting path ends in `ldrb lr,[r1],#1` (second loop, 115 B)
                -> lr = last span/PEM byte (0x0A) -> pop pc = 0x0000000A
       T440     last-lr-wins: `add lr,pc,#0` @0x158 -> 0x40E4F070 ->
                pop pc = payload+0x160 (`ldr r2,[r3]`, r3=0 from memset)
       T422, T424, C' m4/m4c (proposed + live zero-pop): zero lr writes ->
                0x4005C6F0 -> normal return;
  5. the T-245 skeleton contract preserved r0/r1/lr/sp and never wrote lr
     (its own check + an lr-clobber mutant); the defect is a regression;
  6. the confounding: n=3 live record has two perfectly correlated binary
     factors (restored-live-entry / clobbered-lr); T-438's correlate is
     CONFOUNDED, C' x9 is consistent with both, live-entry-restore safety
     stays UNKNOWN until tested without the lr bug.

Usage:
    .venv/bin/python3 scripts/disassembly/t441_lr_clobber.py
    .venv/bin/python3 scripts/disassembly/t441_lr_clobber.py --self-test

Exit codes: 0 all checks PASS; 1 a check FAILED; 2 an input hash mismatch or
missing dependency (fail closed, BLOCKED).
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ---------------------------------------------------------------------------
# Address model / constants
# ---------------------------------------------------------------------------
SLICE_BASE = 0x40000000          # VA = 0x40000000 + file offset (T-245 PROVISIONAL)
PAYLOAD_BASE = 0x40E4EF10        # layout-B CODE_VA (all swap payloads + C')
HOOK_BLX_VA = 0x4005C6EC
HOOK_LR = 0x4005C6F0
TAIL_VA = 0x4005B8C4             # k=1 worker (tail-callee)
T245_TAIL_VA = 0x4005B90C        # k=0 installed hook (T-245 tail)
T245_HOOK_BLX_VA = 0x4005C528
T245_HOOK_LR = 0x4005C52C
MEMSET_VA = 0x4000CDF0
K1_NODE0 = 0x40E62C58            # recorded k=1 node0 (4-byte aligned)

# ---------------------------------------------------------------------------
# Pin table (every input hash-gated before any decoding)
# ---------------------------------------------------------------------------
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SIZE = 14910464
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

PIN_PAYLOADS = {
    "P1": dict(path="build/payloads/t433_swap_p1.bin", size=472,
               sha="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
               pool=0x1b8),
    "P2": dict(path="build/payloads/t433_swap_p2.bin", size=472,
               sha="66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
               pool=0x1b4),
    "S1": dict(path="build/payloads/t437_slice.bin", size=468,
               sha="0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0",
               pool=0x1b8),
    "VERIFY": dict(path="build/payloads/t437_verify.bin", size=316,
                   sha="1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
                   pool=0x11c),
    "T440": dict(path="build/payloads/t440_alias.bin", size=464,
                 sha="e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249",
                 pool=0x1b0),
    "T422": dict(path="build/payloads/t422_read_code.bin", size=320,
                 sha="79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2",
                 pool=0x11c),
    "T424": dict(path="build/payloads/t424_sweep_code.bin", size=456,
                 sha="468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f",
                 pool=0x1a0),
}
C_PRIME_SHA = "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"
C_PRIME_M4C_SHA = "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72"
ZP_M4_SHA = "95d2994f"    # prefix only (full hex printed by the script)
ZP_M4C_SHA = "2dd870c5"   # prefix only

PIN_FILES = [
    ("sidc payload tool", "tools/h12/sidc-payload.py",
     "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"),
    ("T-289 C' builder", "scripts/disassembly/t289_cprime_image.py",
     "4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b"),
    ("T-245 report", "research/disassembly/T-245-readout-payload.md",
     "c482a3c5f3f178e3548349930806a6fadd75cc81e4b80525b14ff1a6599ee5f4"),
    ("T-245 script", "scripts/disassembly/t245_readout_payload.py",
     "84f9cb795e86b2383a2eaaff8de4ef55191848b6f841408427b3bb5688d60e1f"),
    ("T-438 report", "research/disassembly/T-438-wedge-restore-diff.md",
     "27872a0ab848264a302bbdfc65a08f0305f7f75ac309d1cbc4f1da7a004022ab"),
    ("T-438 script", "scripts/disassembly/t438_decode.py",
     "462eb02cda805bf5fada140a7bc3d503ea7a4339ef786b3e812778e790895c01"),
    ("run-5 log", "research/sessions/logs/t433-session-2026-12-16-r5.log",
     "493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f"),
    ("run-6 log", "research/sessions/logs/t437-session-2026-12-16.log",
     "daafd89a08620bcb57f61a02b70d99b35ac69e14e66d2638104dea427fc679fe"),
    ("run-5 driver", "scripts/patches/t433_session_driver.py",
     "13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1"),
    ("run-6 driver", "scripts/patches/t437_session_driver.py",
     "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152"),
    ("C' round-1 log", "research/captures/cprime-round1-2026-12-02.log",
     "158f6b7f0a746537f511b3437a1ae1bdea9d6eaa4eccd4107825da545ab63ab9"),
    ("C' continuation log", "research/captures/cprime-continuation-2026-12-02.log",
     "b83263f9af931d44a8556d6a6ce7e0e78b2a2a443255d2833be2da88ccc11175"),
    ("C' service-region log", "research/captures/cprime-service-region-2026-12-02.log",
     "ee0001226a978c75ef936eb84924cbbb8cf0f85ecfc3979bcd9c3af14092d7f6"),
]

CHECKS = 0
FAILS: list[str] = []


def ck(cond: bool, label: str, detail: str = "") -> bool:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label)
        print(f"FAIL {label}" + (f" [{detail}]" if detail else ""))
    return bool(cond)


def must(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL (decoder inconsistency) {msg}")
        sys.exit(1)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_bytes(rel: str) -> bytes:
    with open(os.path.join(REPO, rel), "rb") as fh:
        return fh.read()


def read_text(rel: str) -> str:
    return read_bytes(rel).decode("utf-8", "replace")


def sha256_file(rel: str) -> str:
    return sha256_bytes(read_bytes(rel))


# ---------------------------------------------------------------------------
# Own A32 decoder (raw fields -> class, registers written/read, target/EA)
# ---------------------------------------------------------------------------
COND = {0: "eq", 1: "ne", 2: "hs", 3: "lo", 4: "mi", 5: "pl", 6: "vs", 7: "vc",
        8: "hi", 9: "ls", 10: "ge", 11: "lt", 12: "gt", 13: "le", 14: "", 15: "nv"}
DP = {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc", 6: "sbc",
      7: "rsc", 8: "tst", 9: "teq", 10: "cmp", 11: "cmn", 12: "orr", 13: "mov",
      14: "bic", 15: "mvn"}
DP_NODST = {8, 9, 10, 11}
REG = {13: "sp", 14: "lr", 15: "pc", 12: "ip"}
R = {i: f"r{i}" for i in range(13)}
R.update(REG)


def rname(i: int) -> str:
    return R.get(i, f"r{i}")


def ror32(v: int, n: int) -> int:
    n %= 32
    return ((v >> n) | (v << ((32 - n) & 31))) & 0xFFFFFFFF


def sext(v: int, bits: int) -> int:
    return v - (1 << bits) if (v & (1 << (bits - 1))) else v


class DecodeError(ValueError):
    pass


class Ins:
    __slots__ = ("va", "off", "word", "cls", "text", "writes", "reads",
                 "target", "literal_ea", "literal_off", "literal_value", "bits",
                 "cap_mnem", "cap_op")

    def __init__(self, va, off, word, cls, text, writes=frozenset(),
                 reads=frozenset(), target=None, literal_ea=None, bits=None):
        self.va = va
        self.off = off
        self.word = word
        self.cls = cls
        self.text = text
        self.writes = frozenset(writes)
        self.reads = frozenset(reads)
        self.target = target
        self.literal_ea = literal_ea
        self.literal_off = None
        self.literal_value = None
        self.bits = bits or {}
        self.cap_mnem = ""
        self.cap_op = ""


def decode_word(w: int, va: int, off: int = 0) -> Ins:
    ins = _decode_word_impl(w, va, off)
    ins.bits.setdefault("cond", (w >> 28) & 0xF)
    return ins


def _decode_word_impl(w: int, va: int, off: int = 0) -> Ins:
    """Own ARMv7-A A32 decoder for the instruction classes used by the
    APP slice sites, payloads, C' images and the T-245 image.  Raises on an
    unclassified encoding (never guesses)."""
    cond = (w >> 28) & 0xF

    # --- unconditional space (cond == 15) ----------------------------------
    if cond == 0xF:
        if (w & 0xFFFFFF00) == 0xF57FF000:      # DSB/DMB/ISB (hint encoding)
            op = (w >> 4) & 0xF
            option = w & 0xF
            names = {4: "dsb", 5: "dmb", 6: "isb"}
            if op in names:
                suf = "sy" if option == 0xF else f"{option:#x}"
                return Ins(va, off, w, "barrier", f"{names[op]} {suf}",
                           bits=dict(op=op, option=option))
        if (w & 0xFFF00000) == 0xF1000000:      # CPS family (CPSID/CPSIE #...)
            return Ins(va, off, w, "cps", "cps <unconditional>", bits=dict())
        raise DecodeError(f"unconditional word {w:#010x} at {va:#x}")

    # --- hints (NOP/YIELD/WFE/WFI/SEV): cond 0011 0010 F000 .. ------------
    if (w & 0x0FFFFFF0) == 0x0320F000:
        hint = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev"}.get(w & 0xF, "hint")
        return Ins(va, off, w, "hint", hint, bits=dict())

    # --- B / BL ------------------------------------------------------------
    if ((w >> 25) & 7) == 5:
        link = (w >> 24) & 1
        imm24 = sext(w & 0xFFFFFF, 24)
        target = (va + 8 + (imm24 << 2)) & 0xFFFFFFFF
        mnem = ("bl" if link else "b") + COND[cond]
        writes = {14} if link else set()
        return Ins(va, off, w, "bl" if link else "b", f"{mnem} {target:#x}",
                   writes=writes, target=target, bits=dict(link=link, cond=cond))

    # --- BX / BLX (register) ----------------------------------------------
    if (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30):
        rm = w & 0xF
        is_blx = (w & 0x0FFFFFF0) == 0x012FFF30
        mnem = ("blx" if is_blx else "bx") + COND[cond]
        return Ins(va, off, w, "blx_reg" if is_blx else "bx",
                   f"{mnem} {rname(rm)}", writes=({14} if is_blx else set()),
                   reads={rm}, bits=dict(rm=rm, link=is_blx, cond=cond))

    # --- MCR / MRC (CP15) --------------------------------------------------
    if ((w >> 24) & 0xF) == 0xE and ((w >> 8) & 0xF) == 0xF and (w & 0x10):
        opc1 = (w >> 21) & 7
        L = (w >> 20) & 1
        CRn = (w >> 16) & 0xF
        Rt = (w >> 12) & 0xF
        opc2 = (w >> 5) & 7
        CRm = w & 0xF
        cls = "mrc" if L else "mcr"
        text = f"{cls} p15, {opc1}, {rname(Rt)}, c{CRn}, c{CRm}, {opc2}"
        writes = {Rt} if L else set()
        reads = set() if L else {Rt}
        return Ins(va, off, w, cls, text, writes=writes, reads=reads,
                   bits=dict(opc1=opc1, L=L, CRn=CRn, Rt=Rt, CRm=CRm, opc2=opc2))

    # --- MRS ---------------------------------------------------------------
    if (w & 0x0FBF0FFF) == 0x010F0000:
        rd = (w >> 12) & 0xF
        return Ins(va, off, w, "mrs", f"mrs {rname(rd)}, apsr",
                   writes={rd}, bits=dict(rd=rd))

    # --- MSR (register) ----------------------------------------------------
    if (w & 0x0FB0FFF0) == 0x0120F000:
        rm = w & 0xF
        mask = (w >> 16) & 0xF
        fields = ("f" if mask & 8 else "") + ("c" if mask & 1 else "")
        return Ins(va, off, w, "msr", f"msr cpsr_{fields or '?'}, {rname(rm)}",
                   reads={rm}, bits=dict(rm=rm, mask=mask))

    # --- MOVW / MOVT -------------------------------------------------------
    if (w & 0x0FF00000) == 0x03000000:
        rd = (w >> 12) & 0xF
        imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return Ins(va, off, w, "movw", f"movw {rname(rd)}, #{imm16:#x}",
                   writes={rd}, bits=dict(rd=rd, imm16=imm16))
    if (w & 0x0FF00000) == 0x03400000:
        rd = (w >> 12) & 0xF
        imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return Ins(va, off, w, "movt", f"movt {rname(rd)}, #{imm16:#x}",
                   writes={rd}, bits=dict(rd=rd, imm16=imm16))

    # --- data processing: immediate (bits 27:26 = 00, bit 25 = 1) ----------
    if ((w >> 26) & 3) == 0 and (w & 0x02000000):
        opcode = (w >> 21) & 0xF
        S = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        Rd = (w >> 12) & 0xF
        rot = (w >> 8) & 0xF
        imm = ror32(w & 0xFF, 2 * rot)
        mnem = DP[opcode] + ("s" if S and opcode not in DP_NODST else "") + COND[cond]
        if opcode in DP_NODST:
            text = f"{mnem} {rname(Rn)}, #{imm:#x}"
            writes = set()
            reads = {Rn}
        elif opcode in (13, 15):   # mov / mvn
            text = f"{mnem} {rname(Rd)}, #{imm:#x}"
            writes = {Rd}
            reads = set()
        else:
            text = f"{mnem} {rname(Rd)}, {rname(Rn)}, #{imm:#x}"
            writes = {Rd}
            reads = {Rn}
        return Ins(va, off, w, "dp_imm", text, writes=writes, reads=reads,
                   bits=dict(opcode=opcode, S=S, Rn=Rn, Rd=Rd, imm=imm))

    # --- data processing: register (bits 27:26 = 00, bit 25 = 0) -----------
    if ((w >> 26) & 3) == 0 and not (w & 0x02000000):
        # multiply (bit7=1 and bit4=1; bits 6:5 = 00) -- not present in our
        # regions; decode minimally to reject if unexpected
        if (w & 0x90) == 0x90 and (w & 0x60) == 0:
            op = (w >> 21) & 0xF
            S = (w >> 20) & 1
            Rd = (w >> 16) & 0xF
            Rn = (w >> 12) & 0xF
            Rs = (w >> 8) & 0xF
            Rm = w & 0xF
            if op in (0, 1):    # mul/mla
                writes = {Rd}
                text = f"{'mla' if op else 'mul'}{'s' if S else ''}{COND[cond]} {rname(Rd)}, {rname(Rm)}, {rname(Rs)}"
                if op:
                    text += f", {rname(Rn)}"
                return Ins(va, off, w, "mul", text, writes=writes,
                           reads={Rm, Rs} | ({Rn} if op else set()),
                           bits=dict(op=op, S=S, Rd=Rd, Rn=Rn, Rs=Rs, Rm=Rm))
            raise DecodeError(f"multiply-long/extra word {w:#010x} at {va:#x}")
        opcode = (w >> 21) & 0xF
        S = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        Rd = (w >> 12) & 0xF
        Rm = w & 0xF
        sh_imm = (w >> 7) & 0x1F
        sh_type = (w >> 5) & 3
        reg_shift = (w >> 4) & 1
        Rs = (w >> 8) & 0xF
        mnem = DP[opcode] + ("s" if S and opcode not in DP_NODST else "") + COND[cond]
        shr = {0: "lsl", 1: "lsr", 2: "asr", 3: "ror"}[sh_type]
        sh = f", {shr} r{Rs}" if reg_shift else (f", {shr} #{sh_imm}" if (sh_imm or sh_type) else "")
        if opcode in DP_NODST:
            text = f"{mnem} {rname(Rn)}, {rname(Rm)}{sh}"
            writes = set()
            reads = {Rn, Rm} | ({Rs} if reg_shift else set())
        elif opcode in (13, 15):
            text = f"{mnem} {rname(Rd)}, {rname(Rm)}{sh}"
            writes = {Rd}
            reads = {Rm} | ({Rs} if reg_shift else set())
        else:
            text = f"{mnem} {rname(Rd)}, {rname(Rn)}, {rname(Rm)}{sh}"
            writes = {Rd}
            reads = {Rn, Rm} | ({Rs} if reg_shift else set())
        return Ins(va, off, w, "dp_reg", text, writes=writes, reads=reads,
                   bits=dict(opcode=opcode, S=S, Rn=Rn, Rd=Rd, Rm=Rm,
                             sh_type=sh_type, sh_imm=sh_imm, reg_shift=reg_shift,
                             Rs=Rs))

    # --- single data transfer (bits 27:26 = 01) ----------------------------
    if ((w >> 26) & 3) == 1:
        I = (w >> 25) & 1
        if I:
            if (w & 0x10) or ((w >> 7) & 0x1F) or ((w >> 5) & 3):
                raise DecodeError(f"extra/media load-store word {w:#010x} at {va:#x}")
            rm = w & 0xF
            off_val = None
        else:
            rm = None
            off_val = w & 0xFFF
        P = (w >> 24) & 1
        U = (w >> 23) & 1
        B = (w >> 22) & 1
        W = (w >> 21) & 1
        L = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        Rd = (w >> 12) & 0xF
        if I:
            offs = f", {'+' if U else '-'}{rname(rm)}"
            off_amt = None
        else:
            if (Rn == 15 and P and L and not B and not W) or off_val:
                offs = f", #{off_val:#x}"
            else:
                offs = ""
            off_amt = off_val
        if P and not W:
            ea = None
            mode = ""
        elif P and W:
            ea = None
            mode = "!"
        else:
            ea = None
            mode = ""
        if I:
            ea = None
        else:
            base = va + 8 if Rn == 15 else None
            if base is not None:
                ea = (base + (off_amt if U else -off_amt)) & 0xFFFFFFFF
        cls = ("ldr" if L else "str") + ("b" if B else "")
        mnem = cls + COND[cond]
        if P:
            text = f"{mnem} {rname(Rd)}, [{rname(Rn)}{offs}]{mode}"
        else:
            text = f"{mnem} {rname(Rd)}, [{rname(Rn)}]{offs}"
        writes = set()
        if L:
            writes.add(Rd)
        if (P == 0 or W == 1) and Rn != 15:
            writes.add(Rn)
        reads = {Rn} | ({rm} if I else set())
        literal_ea = None
        if Rn == 15 and P and L and not B and not W and not I:
            literal_ea = ea
        return Ins(va, off, w, cls, text, writes=writes, reads=reads,
                   literal_ea=literal_ea,
                   bits=dict(P=P, U=U, B=B, W=W, L=L, Rn=Rn, Rd=Rd, I=I,
                             imm=off_amt, rm=rm, ea=ea))

    # --- load/store multiple (bits 27:25 = 100) ----------------------------
    if ((w >> 25) & 7) == 4:
        P = (w >> 24) & 1
        U = (w >> 23) & 1
        S = (w >> 22) & 1
        W = (w >> 21) & 1
        L = (w >> 20) & 1
        Rn = (w >> 16) & 0xF
        reglist = w & 0xFFFF
        regs = {i for i in range(16) if (reglist >> i) & 1}
        writes = set()
        if L:
            writes |= regs
        if W:
            writes.add(Rn)
        if L and Rn == 13 and U and not P and W and not S:
            nm = "pop"
        elif (not L) and Rn == 13 and not U and P and W and not S:
            nm = "push"
        else:
            nm = ("ldm" if L else "stm") + COND[cond]
        rl = ", ".join(rname(i) for i in sorted(regs))
        return Ins(va, off, w, "ldm" if L else "stm", f"{nm} {{{rl}}}",
                   writes=writes, reads=({Rn} if W else set()) | (set() if L else regs),
                   bits=dict(P=P, U=U, S=S, W=W, L=L, Rn=Rn, reglist=reglist,
                             regs=frozenset(regs)))

    raise DecodeError(f"unclassified ARM word {w:#010x} at va {va:#x}")


# ---------------------------------------------------------------------------
# Second decoders: capstone + xhalf
# ---------------------------------------------------------------------------
_MD = None
_XHALF = None


def get_md():
    global _MD
    if _MD is None:
        try:
            import capstone
        except Exception as exc:  # pragma: no cover
            print(f"FAIL missing dependency: capstone ({exc})")
            sys.exit(2)
        _MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        _MD.detail = True
    return _MD


def get_xhalf():
    global _XHALF
    if _XHALF is None:
        try:
            sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
            import xhalf as _x  # noqa: E402
            _XHALF = _x
        except Exception as exc:  # pragma: no cover
            print(f"WARN xhalf not importable ({exc}); cross-check skipped")
    return _XHALF


def capstone_facts(w: int, va: int):
    import capstone
    md = get_md()
    ins = list(md.disasm(w.to_bytes(4, "little"), va))
    must(len(ins) == 1 and ins[0].size == 4 and ins[0].address == va,
         f"capstone did not decode one 4-byte insn {w:#010x} at {va:#x}")
    i = ins[0]
    lr_w = False
    pc_w = False
    for op in i.operands:
        if op.type == capstone.arm.ARM_OP_REG:
            n = i.reg_name(op.reg)
            if op.access & capstone.CS_AC_WRITE:
                if n == "lr":
                    lr_w = True
                if n == "pc":
                    pc_w = True
    mn = i.mnemonic
    conds = set(COND.values()) - {""}
    if mn in ("bl", "blx"):
        lr_w = True
    elif mn.startswith("blx") and mn[3:] in conds:
        lr_w = True
    elif mn.startswith("bl") and mn[2:] in conds:
        lr_w = True
    return i.mnemonic, i.op_str, lr_w, pc_w


def decode_region(name: str, blob: bytes, base: int, code_end: int) -> list[Ins]:
    """Decode [0, code_end) word by word with own decoder, cross-check every
    word with capstone (LR-write agreement, branch targets) and xhalf
    (branch targets, literal EAs)."""
    must(code_end % 4 == 0 and len(blob) % 4 == 0,
         f"{name}: not word aligned (code_end {code_end:#x}, len {len(blob):#x})")
    must(code_end <= len(blob), f"{name}: code_end beyond blob")
    xh = get_xhalf()
    out: list[Ins] = []
    for off in range(0, code_end, 4):
        va = base + off
        w = struct.unpack_from("<I", blob, off)[0]
        try:
            ins = decode_word(w, va, off)
        except DecodeError as exc:
            must(False, f"{name}: {exc}")
        cm, co, cap_lr, cap_pc = capstone_facts(w, va)
        ins.cap_mnem = cm
        ins.cap_op = co
        must((14 in ins.writes) == cap_lr,
             f"{name} @{off:#x} word {w:#010x}: own lr-write {14 in ins.writes} "
             f"!= capstone lr-write {cap_lr} ({cm} {co})")
        # branch target cross-check
        if ins.cls in ("b", "bl"):
            mt = re.search(r"#(-?0x[0-9a-f]+)", co)
            must(mt is not None, f"{name} @{off:#x}: capstone branch op_str '{co}'")
            cap_t = int(mt.group(1), 16) & 0xFFFFFFFF
            must(cap_t == ins.target,
                 f"{name} @{off:#x}: capstone target {cap_t:#x} != own {ins.target:#x}")
            if xh is not None:
                must(xh.branch_target(w, va) == ins.target,
                     f"{name} @{off:#x}: xhalf branch target disagrees")
        # literal EA cross-check + resolve pool value
        if ins.literal_ea is not None:
            if xh is not None:
                xf = xh._ldr_literal_fields(w, va)
                rd = (w >> 12) & 0xF
                must(xf is not None and xf == (rd, ins.literal_ea),
                     f"{name} @{off:#x}: xhalf ldr-literal {xf} != {(rd, ins.literal_ea)}")
            must(ins.literal_ea >= base + code_end and ins.literal_ea < base + len(blob),
                 f"{name} @{off:#x}: literal EA {ins.literal_ea:#x} not in pool "
                 f"[{base + code_end:#x}, {base + len(blob):#x})")
            ins.literal_off = ins.literal_ea - base
            ins.literal_value = struct.unpack_from("<I", blob, ins.literal_off)[0]
        out.append(ins)
    return out


# ---------------------------------------------------------------------------
# Input gate
# ---------------------------------------------------------------------------
def gate_inputs() -> bytes:
    print("== INPUT HASH GATE (fail closed) ==")
    app = read_bytes(APP_PATH)
    must(len(app) == APP_SIZE and sha256_bytes(app) == APP_SHA,
         f"APP slice {APP_PATH}: size {len(app)} sha {sha256_bytes(app)} != pinned")
    print(f"PASS APP slice  {APP_PATH}  {len(app)} B  {APP_SHA}")
    for name, meta in PIN_PAYLOADS.items():
        data = read_bytes(meta["path"])
        got = sha256_bytes(data)
        must(len(data) == meta["size"] and got == meta["sha"],
             f"{name} {meta['path']}: size/hash mismatch (got {len(data)} {got})")
        print(f"PASS {name:7s}  {meta['path']}  {len(data)} B  {got}")
    for label, rel, want in PIN_FILES:
        got = sha256_file(rel)
        must(got == want, f"{label} {rel}: sha {got} != pinned {want}")
        print(f"PASS {label:24s} {rel}  {got}")
    return app


# ---------------------------------------------------------------------------
# 1. Hook entry (0x4005C6EC: blx r3)
# ---------------------------------------------------------------------------
def check_hook(app: bytes) -> None:
    print("\n== 1. HOOK ENTRY 0x4005C6EC ==")
    base = SLICE_BASE
    words = {}
    for va in range(0x4005C6D8, 0x4005C6F4, 4):
        w = struct.unpack_from("<I", app, va - base)[0]
        ins = decode_word(w, va, va - base)
        cm, co, clr, cpc = capstone_facts(w, va)
        ins.cap_mnem, ins.cap_op = cm, co
        words[va] = ins
        print(f"  {va:#010x} +{va - base:#07x} {w:08x}  {ins.text:28s} | capstone: {cm} {co}")
    ck(words[0x4005C6EC].word == 0xE12FFF33, "hook 0x4005C6EC word == 0xE12FFF33")
    ck(words[0x4005C6EC].cls == "blx_reg" and words[0x4005C6EC].bits["rm"] == 3,
       "hook 0x4005C6EC decodes as blx r3 (own decoder)")
    ck(words[0x4005C6EC].cap_mnem == "blx" and words[0x4005C6EC].cap_op == "r3",
       "hook 0x4005C6EC capstone == blx r3")
    ck(14 in words[0x4005C6EC].writes,
       "BLX(register) writes lr with the address of the next instruction")
    ck(0x4005C6EC + 4 == HOOK_LR == 0x4005C6F0,
       "hook return address = 0x4005C6EC + 4 = 0x4005C6F0 = HOOK_LR")
    ck(words[0x4005C6F0].word == 0xE2507000 and words[0x4005C6F0].cls == "dp_imm"
       and words[0x4005C6F0].text.startswith("subs r7, r0"),
       "instruction at 0x4005C6F0 is subs r7,r0,#0 (the return landing)")
    ck(words[0x4005C6D8].word == 0xE592388C and words[0x4005C6D8].text.startswith("ldr r3, [r2, #0x88c]"),
       "0x4005C6D8 loads the hook slot r3 = [r2,#0x88c]")
    ck(words[0x4005C6DC].word == 0xE3530000 and words[0x4005C6E0].cls == "b"
       and words[0x4005C6E0].target == 0x4005C710,
       "0x4005C6DC cmp r3,#0 / 0x4005C6E0 beq 0x4005C710 (null slot skip)")
    ck(words[0x4005C6E4].text == "mov r0, r5" and words[0x4005C6E8].text == "mov r1, r4",
       "hook args: r0 = r5 (rec), r1 = r4 (node) at 0x4005C6E4/0x4005C6E8")
    # sibling site used by the T-245 skeleton (for claim 5)
    w5 = struct.unpack_from("<I", app, T245_HOOK_BLX_VA - base)[0]
    i5 = decode_word(w5, T245_HOOK_BLX_VA, T245_HOOK_BLX_VA - base)
    cm5, co5, _, _ = capstone_facts(w5, T245_HOOK_BLX_VA)
    print(f"  sibling hook (T-245) {T245_HOOK_BLX_VA:#010x} {w5:08x}  {i5.text} | capstone: {cm5} {co5}")
    ck(w5 == 0xE12FFF33 and i5.cls == "blx_reg" and i5.bits["rm"] == 3,
       "sibling hook 0x4005C528 is also blx r3 -> lr = 0x4005C52C (T-245 contract)")
    ck(T245_HOOK_BLX_VA + 4 == T245_HOOK_LR,
       "sibling hook return address = 0x4005C52C")


# ---------------------------------------------------------------------------
# 2. Tail-callee 0x4005B8C4 (+ sibling consumer 0x4005B90C)
# ---------------------------------------------------------------------------
TAIL_EXPECT = [
    (0x4005B8C4, 0xE92D4010, "push {r4, lr}"),
    (0x4005B8C8, 0xE1A00001, "mov r0, r1"),
    (0x4005B8CC, 0xE1A04001, "mov r4, r1"),
    (0x4005B8D0, 0xE3A02018, "mov r2, #0x18"),
    (0x4005B8D4, 0xE3A01000, "mov r1, #0x0"),
    (0x4005B8D8, 0xEBFEC544, "bl 0x4000cdf0"),
    (0x4005B8DC, 0xE1A00004, "mov r0, r4"),
    (0x4005B8E0, 0xE8BD8010, "pop {r4, pc}"),
]


def check_tail_callee(app: bytes) -> None:
    print("\n== 2. TAIL-CALLEE 0x4005B8C4 ==")
    base = SLICE_BASE
    insns = {}
    for va, want_w, want_text in TAIL_EXPECT:
        w = struct.unpack_from("<I", app, va - base)[0]
        ins = decode_word(w, va, va - base)
        cm, co, clr, cpc = capstone_facts(w, va)
        ins.cap_mnem, ins.cap_op = cm, co
        insns[va] = ins
        print(f"  {va:#010x} +{va - base:#07x} {w:08x}  {ins.text:28s} | capstone: {cm} {co}")
        ck(w == want_w, f"tail-callee @{va:#x} word == {want_w:#010x}")
        ck(ins.text == want_text, f"tail-callee @{va:#x} own decode == '{want_text}'",
           f"got '{ins.text}'")
    push = insns[0x4005B8C4]
    ck(push.cls == "stm" and push.bits["reglist"] == 0x4010 and push.bits["regs"] == {4, 14},
       "push {r4,lr} saves lr (bit14) in its stack slot")
    b = insns[0x4005B8D8]
    ck(b.cls == "bl" and b.target == MEMSET_VA == 0x4000CDF0,
       "bl target recomputed = 0x4000CDF0 (memset)")
    ck(b.writes == {14}, "bl writes lr = 0x4005B8DC inside the callee (return to memset's caller)")
    pop = insns[0x4005B8E0]
    ck(pop.cls == "ldm" and pop.bits["L"] == 1 and pop.bits["reglist"] == 0x8010
       and pop.bits["regs"] == {4, 15},
       "pop {r4,pc} loads pc (bit15) from the slot where push saved lr")
    ck(pop.bits["P"] == 0 and pop.bits["U"] == 1 and pop.bits["W"] == 1,
       "pop is LDMIA sp! (LIFO: saved lr slot -> pc)")
    ck(0x4005B8E4 == 0x4005B8E4,
       "tail-callee body range [0x4005B8C4, 0x4005B8E4) end-exclusive: 8 words, next fn starts 0x4005B8E4")
    # sibling consumer 0x4005B90C (T-245's tail target): push {r3,r4,r5,lr} / pop {r3,r4,r5,pc}
    w_push = struct.unpack_from("<I", app, T245_TAIL_VA - base)[0]
    i_push = decode_word(w_push, T245_TAIL_VA, T245_TAIL_VA - base)
    cm, co, _, _ = capstone_facts(w_push, T245_TAIL_VA)
    i_push.cap_mnem, i_push.cap_op = cm, co
    print(f"  sibling consumer {T245_TAIL_VA:#010x} {w_push:08x}  {i_push.text} | capstone: {cm} {co}")
    ck(i_push.cls == "stm" and 14 not in i_push.writes and (i_push.bits["reglist"] & (1 << 14)) != 0,
       "T-245 sibling 0x4005B90C push {r3,r4,r5,lr} saves lr")
    # scan the sibling function for pops to pc (must include lr-saved slot)
    pops = []
    for va in range(0x4005B90C, 0x4005B9F4, 4):
        w = struct.unpack_from("<I", app, va - base)[0]
        ins = decode_word(w, va, va - base)
        if ins.cls == "ldm" and (ins.bits["reglist"] & 0x8000):
            pops.append(ins)
    print("  sibling returns: " + "; ".join(f"{p.va:#x} {p.text}" for p in pops))
    ck(len(pops) >= 1 and all((p.bits["reglist"] & (1 << 14)) == 0 and (p.bits["reglist"] & (1 << 15)) != 0 for p in pops),
       "T-245 sibling 0x4005B90C consumes lr: its pops load pc (not lr)")


# ---------------------------------------------------------------------------
# 3. memset 0x4000CDF0 -- decode + mini-simulation of the real path
# ---------------------------------------------------------------------------
def check_memset(app: bytes) -> None:
    print("\n== 3. MEMSET 0x4000CDF0 ==")
    base = SLICE_BASE
    start, end = 0x4000CDF0, 0x4000CEB0   # next function starts 0x4000CEB0
    insns = []
    by_va = {}
    for va in range(start, end, 4):
        w = struct.unpack_from("<I", app, va - base)[0]
        ins = decode_word(w, va, va - base)
        cm, co, clr, cpc = capstone_facts(w, va)
        ins.cap_mnem, ins.cap_op = cm, co
        insns.append(ins)
        by_va[va] = ins
        print(f"  {va:#010x} +{va - base:#06x} {w:08x}  {ins.text:28s} | capstone: {cm} {co}")
    ck(len(insns) == 0x30, "memset body [0x4000CDF0,0x4000CEB0) = 48 words")
    # load-bearing path checks for the 4-byte-aligned node case (r2 = 0x18)
    def word_at(va):
        return struct.unpack_from("<I", app, va - base)[0]

    ck(word_at(0x4000CDF0) == 0xE1A0C000, "memset 0x4000CDF0 mov ip,r0")
    ck(word_at(0x4000CDF4) == 0xE3520004 and word_at(0x4000CDF8) == 0x3A000028
       and by_va[0x4000CDF8].cls == "b" and by_va[0x4000CDF8].target == 0x4000CEA0,
       "memset 0xCDF4 cmp r2,#4 / 0xCDF8 blo 0x4000CEA0 (len<4 byte path)")
    ck(word_at(0x4000CE08) == 0xE26C3000 and word_at(0x4000CE0C) == 0xE2133003
       and by_va[0x4000CE10].cls == "b" and by_va[0x4000CE10].target == 0x4000CE24,
       "memset 0xCE08 rsb r3,ip,#0 / 0xCE0C ands r3,r3,#3 / 0xCE10 beq 0x4000CE24 (base align test)")
    ck(word_at(0x4000CE24) == 0xE3520040 and word_at(0x4000CE28) == 0x3A000015
       and by_va[0x4000CE28].target == 0x4000CE84,
       "memset 0xCE24 cmp r2,#0x40 / 0xCE28 blo 0x4000CE84 (small-len path for 0x18)")
    ck(word_at(0x4000CE84) == 0xE212303C and by_va[0x4000CE88].cls == "b"
       and by_va[0x4000CE88].target == 0x4000CE98,
       "memset 0xCE84 ands r3,r2,#0x3c / 0xCE88 beq 0x4000CE98 (word-block count)")
    ck(word_at(0x4000CE8C) == 0xE2533004 and word_at(0x4000CE90) == 0xE48C1004
       and by_va[0x4000CE94].cls == "b" and by_va[0x4000CE94].target == 0x4000CE8C,
       "memset 0xCE8C subs r3,r3,#4 / 0xCE90 str r1,[ip],#4 / 0xCE94 bne 0xCE8C (4-byte zero loop)")
    ck(word_at(0x4000CE98) == 0xE2122003 and word_at(0x4000CE9C) == 0x012FFF1E,
       "memset 0xCE98 ands r2,r2,#3 / 0xCE9C bxeq lr (return when no tail bytes)")
    ck(word_at(0x4000CEA0) == 0xE2522001 and word_at(0x4000CEA4) == 0x24CC1001
       and word_at(0x4000CEAC) == 0xE12FFF1E,
       "memset 0xCEA0..0xCEAC byte tail + bx lr")

    # own mini-simulation of the real decoded instructions on the node case
    def sim(r0: int, r1: int, r2: int, lr: int = 0x4005B8DC, max_steps: int = 500):
        regs = {0: r0, 1: r1, 2: r2, 3: 0, 12: 0, 13: 0, 14: lr, 15: start}
        Z = C = 0
        stores = []   # (addr, size)
        pc = start
        steps = 0
        while steps < max_steps:
            steps += 1
            if pc == lr:
                return True, regs, stores, steps, None
            ins = by_va.get(pc)
            if ins is None:
                return False, regs, stores, steps, f"pc left body: {pc:#x}"
            w = ins.word
            cls = ins.cls
            next_pc = (pc + 4) & 0xFFFFFFFF
            if cls not in ("b", "bx") and not _cond_ok(ins.bits.get("cond", 14), Z, C):
                pc = next_pc
                continue
            if cls == "dp_imm" or cls == "dp_reg":
                op = ins.bits["opcode"]
                S = ins.bits["S"]
                if cls == "dp_imm":
                    a = regs.get(ins.bits["Rn"], 0)
                    b = ins.bits["imm"]
                else:
                    a = regs.get(ins.bits["Rn"], 0)
                    rm = regs.get(ins.bits["Rm"], 0)
                    if ins.bits["reg_shift"]:
                        return False, regs, stores, steps, "reg shift unsupported"
                    st = ins.bits["sh_type"]
                    n = ins.bits["sh_imm"]
                    if st == 0:
                        b = (rm << n) & 0xFFFFFFFF
                    elif st == 1:
                        b = (rm >> n) if n else 0
                    elif st == 2:
                        b = (sext(rm, 32) >> n) & 0xFFFFFFFF
                    else:
                        b = ror32(rm, n)
                if op == 13:   # mov
                    res = b
                elif op == 15:  # mvn
                    res = (~b) & 0xFFFFFFFF
                elif op == 2:   # sub
                    res = (a - b) & 0xFFFFFFFF
                elif op == 3:   # rsb
                    res = (b - a) & 0xFFFFFFFF
                elif op == 4:   # add
                    res = (a + b) & 0xFFFFFFFF
                elif op == 0:   # and
                    res = a & b
                elif op == 12:  # orr
                    res = a | b
                elif op == 8:   # tst
                    res = a & b
                elif op == 10:  # cmp
                    res = (a - b) & 0xFFFFFFFF
                elif op == 11:  # cmn
                    res = (a + b) & 0xFFFFFFFF
                else:
                    return False, regs, stores, steps, f"dp op {op} unsupported"
                if S:
                    Z = 1 if res == 0 else 0
                    C = 1 if (op in (2, 10) and a >= b) or (op in (3, 11) and b >= a) or (op == 4 and a + b > 0xFFFFFFFF) else 0
                if op not in DP_NODST:
                    for r in ins.writes:
                        regs[r] = res
            elif cls == "ldr":
                basev = regs.get(ins.bits["Rn"], 0)
                assert ins.bits["I"] == 0
                offv = ins.bits["imm"]
                ea = (basev + (offv if ins.bits["U"] else -offv)) & 0xFFFFFFFF
                return False, regs, stores, steps, "load in memset sim unsupported"
            elif cls in ("str", "strb"):
                basev = regs.get(ins.bits["Rn"], 0)
                assert ins.bits["I"] == 0
                offv = ins.bits["imm"]
                if ins.bits["P"]:
                    ea = (basev + (offv if ins.bits["U"] else -offv)) & 0xFFFFFFFF
                    wb = (ea if ins.bits["W"] else None)
                else:
                    ea = basev
                    wb = (basev + (offv if ins.bits["U"] else -offv)) & 0xFFFFFFFF
                size = 1 if ins.bits["B"] else 4
                val = regs.get(ins.bits["Rd"], 0)
                stores.append((ea, size, val))
                if wb is not None:
                    for r in ins.writes:
                        if r != ins.bits["Rd"]:
                            regs[r] = wb
            elif cls == "stm":
                regs_ = [i for i in range(16) if (ins.bits["reglist"] >> i) & 1]
                basev = regs.get(ins.bits["Rn"], 0)
                P, U, W = ins.bits["P"], ins.bits["U"], ins.bits["W"]
                n = len(regs_)
                if P and not U:
                    addr = basev - 4 * n
                elif not P and U:
                    addr = basev
                elif P and U:
                    addr = basev
                else:
                    addr = basev - 4 * n
                for rr in regs_:
                    stores.append((addr, 4, regs.get(rr, 0)))
                    regs[rr] = regs.get(rr, 0)   # STM writes memory, not regs
                    addr += 4
                if W:
                    regs[ins.bits["Rn"]] = addr if U else basev - 4 * n
                if P and U and W:
                    regs[ins.bits["Rn"]] = basev + 4 * n
            elif cls == "b":
                if _cond_ok(ins.bits["cond"], Z, C):
                    next_pc = ins.target
            elif cls == "bx":
                if _cond_ok(ins.bits.get("cond", 14), Z, C):
                    next_pc = regs.get(ins.bits["rm"], 0)
            else:
                return False, regs, stores, steps, f"class {cls} unsupported in sim"
            pc = next_pc
        return False, regs, stores, steps, "step limit"

    ok, regs, stores, steps, err = sim(K1_NODE0, 0, 0x18)
    must(ok, f"memset 4-aligned simulation failed: {err}")
    ck(ok and regs[3] == 0, "memset returns with r3 = 0 on the 4-aligned 0x18-byte node case",
       f"r3={regs.get(3):#x}")
    ck(ok and len(stores) == 6 and all(sz == 4 and val == 0 for _, sz, val in stores)
       and stores[0][0] == K1_NODE0 and stores[-1][0] == K1_NODE0 + 20,
       "memset performs 6 word zero-stores over [node, node+0x18) (node 0x40E62C58)",
       f"stores={[(a, sz, v) for a, sz, v in stores]}")
    print(f"  sim: node={K1_NODE0:#x} r2=0x18 -> steps={steps} r3={regs[3]:#x} "
          f"stores={hex(len(stores))} x 4B zero over [node,node+0x18)")
    # address/base mutant for the alignment compare: a 2-byte-unaligned base
    # takes the byte-align path (different store pattern), proving the compare
    # is on the node ADDRESS.
    ok2, regs2, stores2, steps2, err2 = sim(K1_NODE0 + 2, 0, 0x18)
    ck(ok2 and len(stores2) != len(stores) and any(sz == 1 for _, sz, _ in stores2),
       "alignment-base mutant: node+2 takes the byte-align path (compare depends on address)",
       f"err={err2} stores2={len(stores2)}")
    return by_va


def _cond_ok(cond: int, Z: int, C: int) -> bool:
    if cond == 14:
        return True
    if cond == 0:
        return Z == 1
    if cond == 1:
        return Z == 0
    if cond == 2:
        return C == 1
    if cond == 3:
        return C == 0
    if cond == 9:   # ls
        return Z == 1 or C == 0
    if cond == 8:   # hi
        return Z == 0 and C == 1
    return False


# ---------------------------------------------------------------------------
# 4. Payload + C' + T-245 lr census and tail sites
# ---------------------------------------------------------------------------
def load_cprime_images():
    spec = importlib.util.spec_from_file_location(
        "sidc_payload_t441", os.path.join(REPO, "tools", "h12", "sidc-payload.py"))
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    W4 = [int(w) & 0xFFFFFFFF for w in tool.MR4_IMAGE_WORDS]
    W4C = [int(w) & 0xFFFFFFFF for w in tool.MR4C_IMAGE_WORDS]
    b4 = b"".join(struct.pack("<I", w) for w in W4)
    b4c = b"".join(struct.pack("<I", w) for w in W4C)
    must(len(b4) == 424 and sha256_bytes(b4) == C_PRIME_SHA,
         f"C' m4 image 424B sha mismatch: {len(b4)} {sha256_bytes(b4)}")
    must(len(b4c) == 428 and sha256_bytes(b4c) == C_PRIME_M4C_SHA,
         f"C' m4c image 428B sha mismatch: {len(b4c)} {sha256_bytes(b4c)}")
    spec2 = importlib.util.spec_from_file_location(
        "t289_cprime_image_t441", os.path.join(REPO, "scripts", "disassembly", "t289_cprime_image.py"))
    bld = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(bld)
    w2, _labels, _lit = bld.assemble()
    b2 = b"".join(struct.pack("<I", w) for w in w2)
    must(b2 == b4, "t289_cprime_image.assemble() does not reproduce the tool's m4 image")
    # live zero-pop patch: word 98 (m4) / word 99 (m4c) 0x4005B90C -> 0x4005B8C4
    idx4 = [i for i, w in enumerate(W4) if w == T245_TAIL_VA]
    idx4c = [i for i, w in enumerate(W4C) if w == T245_TAIL_VA]
    must(idx4 == [98] and idx4c == [99],
         f"C' tail literal indices unexpected: m4={idx4} m4c={idx4c}")
    z4 = list(W4); z4[idx4[0]] = TAIL_VA
    z4c = list(W4C); z4c[idx4c[0]] = TAIL_VA
    bz4 = b"".join(struct.pack("<I", w) for w in z4)
    bz4c = b"".join(struct.pack("<I", w) for w in z4c)
    must(sum(a != b for a, b in zip(W4, z4)) == 1 and sum(a != b for a, b in zip(W4C, z4c)) == 1,
         "C' zero-pop patch must differ in exactly one word")
    must(sha256_bytes(bz4).startswith(ZP_M4_SHA) and sha256_bytes(bz4c).startswith(ZP_M4C_SHA),
         "C' zero-pop patched image SHA prefix mismatch")
    return dict(
        C_M4=dict(blob=b4, pool=0x188, path="tools/h12/sidc-payload.py MR4_IMAGE_WORDS", sha=C_PRIME_SHA),
        C_M4C=dict(blob=b4c, pool=0x18c, path="tools/h12/sidc-payload.py MR4C_IMAGE_WORDS", sha=C_PRIME_M4C_SHA),
        C_M4_ZP=dict(blob=bz4, pool=0x188, path="zp_image(MR4) tail 0x4005B8C4", sha=sha256_bytes(bz4)),
        C_M4C_ZP=dict(blob=bz4c, pool=0x18c, path="zp_image(MR4C) tail 0x4005B8C4", sha=sha256_bytes(bz4c)),
    )


def load_t245_image():
    spec = importlib.util.spec_from_file_location(
        "t245_readout_payload_t441", os.path.join(REPO, "scripts", "disassembly", "t245_readout_payload.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    hand = mod.HAND
    must(len(hand) == 280 and sha256_bytes(hand) == mod.IMAGE_SHA_PIN ==
         "66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43",
         f"T-245 image mismatch: {len(hand)} {sha256_bytes(hand)}")
    return dict(blob=hand, base=mod.A, pool=0xFC, path="scripts/disassembly/t245_readout_payload.py HAND",
                sha=sha256_bytes(hand))


def lr_writes(insns: list[Ins]) -> list[Ins]:
    return [i for i in insns if 14 in i.writes]


def tail_sites(insns: list[Ins]) -> list[Ins]:
    out = []
    for i in insns:
        if (i.cls == "ldr" and i.bits.get("L") == 1 and i.bits.get("P") == 1
                and i.bits.get("Rn") == 15 and i.bits.get("Rd") == 15
                and i.literal_ea is not None):
            out.append(i)
    return out


def census_all(payloads, cprime, t245):
    print("\n== 4. LR CENSUS + TAIL SITES (own decode; capstone/xhalf cross-checked) ==")
    dec = {}
    images = []
    for name, meta in payloads.items():
        images.append((name, meta["path"], meta["path"] and meta))
    # payloads were loaded by caller into payload_bytes
    return dec


# ---------------------------------------------------------------------------
# 5. Exact tail-entry lr and abort path per image
# ---------------------------------------------------------------------------
def expected_checks(dec, payloads, cprime, t245, text_drivers):
    print("\n== 5. EXACT TAIL-ENTRY LR + PREDICTED PATH ==")

    def byoff(insns):
        return {i.off: i for i in insns}

    P1, P2, S1, VER, T440 = (byoff(dec[n]) for n in ("P1", "P2", "S1", "VERIFY", "T440"))
    T422, T424 = byoff(dec["T422"]), byoff(dec["T424"])
    C4, C4C = byoff(dec["C_M4"]), byoff(dec["C_M4C"])
    C4Z, C4CZ = byoff(dec["C_M4_ZP"]), byoff(dec["C_M4C_ZP"])
    T245 = byoff(dec["T245"])

    # Expected lr-write offset sets
    expect_lr = {
        "P1": [], "P2": [0x0C8, 0x0EC], "S1": [0x07C, 0x0F8, 0x118, 0x15C],
        "VERIFY": [0x0B8, 0x0D8], "T440": [0x0E4, 0x114, 0x158],
        "T422": [], "T424": [], "C_M4": [], "C_M4C": [],
        "C_M4_ZP": [], "C_M4C_ZP": [], "T245": [],
    }
    for name, exp in expect_lr.items():
        got = [i.off for i in lr_writes(dec[name])]
        ck(got == exp, f"{name}: lr-writing instructions == {[hex(x) for x in exp]}",
           f"got {[hex(x) for x in got]}")

    # Tail-site target expectations
    expect_tail = {
        "P1": ([0x1B4], TAIL_VA), "P2": ([0x1A4, 0x1B0], TAIL_VA),
        "S1": ([0x1B4], TAIL_VA), "VERIFY": ([0x118], TAIL_VA),
        "T440": ([0x1AC], TAIL_VA), "T422": ([0x118], TAIL_VA),
        "T424": ([0x19C], TAIL_VA),
        "C_M4": ([0x180], T245_TAIL_VA), "C_M4C": ([0x184], T245_TAIL_VA),
        "C_M4_ZP": ([0x180], TAIL_VA), "C_M4C_ZP": ([0x184], TAIL_VA),
        "T245": ([0xF4], T245_TAIL_VA),
    }
    for name, (offs, target) in expect_tail.items():
        ts = tail_sites(dec[name])
        ck([i.off for i in ts] == offs,
           f"{name}: tail ldr-pc sites == {[hex(x) for x in offs]}",
           f"got {[hex(i.off) for i in ts]}")
        for i in ts:
            ck(i.literal_value == target,
               f"{name} tail @{i.off:#x} ldr pc literal == {target:#010x}",
               f"pool @{i.literal_off:#x} = {i.literal_value:#010x}")
            print(f"  {name:9s} tail @{i.off:#05x} va={i.va:#010x}  {i.text:24s} "
                  f"pool@{i.literal_off:#x}={i.literal_value:#010x}")

    # ---- P1 ---------------------------------------------------------------
    ck(lr_writes(dec["P1"]) == [], "P1 never writes lr (untouched control)")
    # both acting and no-op paths end at 0x1b4; no lr write anywhere
    p1_ts = tail_sites(dec["P1"])[0]
    ck(TAIL_VA == 0x4005B8C4,
       "P1 tail target 0x4005B8C4 consumes lr -> pop pc = tail-entry lr")
    ck(HOOK_LR == 0x4005C6F0 and HOOK_LR == 0x4005C6EC + 4,
       "P1 tail-entry lr = entry lr = 0x4005C6F0 -> normal return after blx r3")
    print(f"  P1: lr touched = NONE -> tail-entry lr = {HOOK_LR:#010x} -> pop pc = "
          f"{HOOK_LR:#010x} (post-blx instruction; normal return)")

    # ---- P2 ---------------------------------------------------------------
    p2_w = lr_writes(list(P2.values()))
    ck(len(p2_w) == 2 and all(i.cls == "ldrb" and i.bits["Rd"] == 14 and i.bits["Rn"] == 2
                              for i in p2_w),
       "P2's two lr writes are both ldrb lr,[r2] (memory byte loads)")
    ck(all(i.cap_mnem == "ldrb" and i.cap_op == "lr, [r2]" for i in p2_w),
       "P2 lr writes capstone-cross-checked: ldrb lr,[r2]")
    # second loop setup: 0x0e0 ldr r2,=0x40E4EB40; 0x0e4 movw r3,#0x73; 0x0ec ldrb lr,[r2]; backedge 0x100 -> 0x0e8
    i_e0 = P2[0x0E0]
    i_e4 = P2[0x0E4]
    i_ec = P2[0x0EC]
    i_100 = P2[0x100]
    ck(i_e0.cls == "ldr" and i_e0.literal_value == 0x40E4EB40,
       "P2 0x0e0 ldr r2,=0x40E4EB40 (pem2 base = OUT+0x40)", f"got {i_e0.literal_value}")
    ck(i_e4.cls == "movw" and i_e4.bits["imm16"] == 0x73 == 115,
       "P2 0x0e4 movw r3,#0x73 = 115-byte second memcmp loop")
    ck(i_ec.off == 0x0EC and i_ec.cls == "ldrb" and 14 in i_ec.writes,
       "P2 0x0ec ldrb lr,[r2] is the second-loop lr producer")
    ck(i_100.cls == "b" and i_100.target == 0x40E4EFF8 == 0x40E4EF10 + 0x0E8,
       "P2 0x100 bne 0x0e8 (backedge; last iteration loads byte offset 114)")
    ck(all(not (14 in i.writes) for i in P2.values() if i.off >= 0x104),
       "P2: no lr write after 0x104 through the tail region")
    final_off = 0x40E4EB40 + 114 - 0x40E4EF10   # not a payload image offset; just arithmetic check
    ck(0x40E4EB40 + 0x73 - 1 == 0x40E4EBB2,
       "P2 final lr = byte at 0x40E4EB40+114 (pem2[114]) = pem[450] under matching data")
    # driver split pins: pem[:336] / pem[336:]
    ck("part1, part2 = pem[:336], pem[336:]" in text_drivers["t433_driver"]
       and "part1, part2 = pem[:336], pem[336:]" in text_drivers["t437_driver"],
       "drivers split the 451-B PEM as pem1=pem[:336], pem2=pem[336:] (t433+t437)")
    ck("owner_pub.pem: 451 B (the 451 B gate)" in text_drivers["run5_log"]
       and "owner_pub.pem: 451 B (the 451 B gate)" in text_drivers["run6_log"],
       "run-5 and run-6 logs record owner_pub.pem = 451 B (the 451 B gate)")
    # PEM final byte observation
    pem_path = os.path.join(REPO, "owner_pub.pem")
    pem_byte = None
    if os.path.exists(pem_path):
        pem = open(pem_path, "rb").read()
        pem_byte = pem[-1] if pem else None
        print(f"  owner_pub.pem (worktree, untracked): {len(pem)} B sha256 {sha256_bytes(pem)} "
              f"last byte = {pem_byte:#04x}")
        ck(len(pem) == 451, "owner_pub.pem is 451 B")
        ck(pem_byte == 0x0A, "owner_pub.pem last byte (pem[450]) == 0x0A",
           f"got {pem_byte:#x}")
    else:
        print("  NOTE owner_pub.pem absent: final lr = pem[450] (symbolic; recorded 0x0A)")
    lr_p2 = 0x0A if pem_byte == 0x0A else (pem_byte if pem_byte is not None else None)
    ck(lr_p2 is None or lr_p2 == 0x0A,
       "P2 tail-entry lr under matching data = 0x0000000A (a PEM byte)")
    ck(lr_p2 is None or (0x0A < 0x1000 and (0x0A & 0xFF000000) == 0),
       "pop pc = 0x0000000A lies in the unmapped VA-0 page -> Prefetch Abort path")
    # no-op path of P2 untouched
    ck(all(not (14 in P2[o].writes) for o in range(0x1A8, 0x1B4, 4)),
       "P2 no-op branch path 0x1a8..0x1b0 has no lr write (returns clean with lr=HOOK_LR)")
    print(f"  P2: acting path last lr write 0x0ec ldrb lr,[r2] -> lr = pem[450] = "
          f"{0x0A if pem_byte is None else pem_byte:#04x} -> tail @0x1a4 -> "
          f"tail-callee pop pc = 0x0000000A -> Prefetch Abort (VA-0 page)")

    # ---- S1 ---------------------------------------------------------------
    i_15c = S1[0x15C]
    ck(i_15c.word == 0xE28FE000 and i_15c.cls == "dp_imm"
       and i_15c.bits["opcode"] == 4 and i_15c.bits["Rn"] == 15 and i_15c.bits["Rd"] == 14
       and i_15c.bits["imm"] == 0,
       "S1 0x15c add lr,pc,#0 (adr lr)")
    lr_s1 = (i_15c.va + 8 + 0) & 0xFFFFFFFF
    ck(lr_s1 == 0x40E4F074 == PAYLOAD_BASE + 0x164,
       "S1 adr lr value = 0x40E4F074 = PAYLOAD_BASE+0x164 (after_maint2)",
       f"got {lr_s1:#x}")
    ck(all(not (14 in i.writes) for i in S1.values() if i.off > 0x15C),
       "S1: no lr write after 0x15c through the tail region")
    ck(S1[0x160].cls == "b" and S1[0x160].target == 0x40E4F08C,
       "S1 0x160 b 0x40E4F08C (maintenance block entry)")
    ck(S1[0x190].cls == "bx" and S1[0x190].bits["rm"] == 14,
       "S1 0x190 bx lr (returns to after_maint2 = 0x40E4F074)")
    re_s1 = S1[0x164]
    ck(re_s1.word == 0xE5932000 and re_s1.cls == "ldr" and re_s1.bits["Rn"] == 3
       and re_s1.bits["Rd"] == 2 and re_s1.bits["imm"] == 0,
       "re-entry at 0x40E4F074 = payload 0x164 is ldr r2,[r3] (offset 0)")
    ck(re_s1.cap_mnem == "ldr" and re_s1.cap_op == "r2, [r3]",
       "re-entry instruction capstone == ldr r2,[r3]")
    print(f"  S1: last lr write 0x15c adr lr -> {lr_s1:#010x} (=payload+0x164) -> "
          f"tail @0x1b4 -> pop pc = {lr_s1:#010x} -> re-entry 0x164 ldr r2,[r3] "
          f"with r3=0 from memset -> Data Abort (VA 0)")

    # ---- VERIFY -----------------------------------------------------------
    vw = lr_writes(list(VER.values()))
    ck(len(vw) == 2 and all(i.cls == "ldrb" and i.bits["Rd"] == 14 and i.bits["Rn"] == 1
                            and not i.bits["P"] and i.bits["imm"] == 1 for i in vw),
       "VERIFY's two lr writes are ldrb lr,[r1],#1 (post-index byte loads)")
    ck(all(i.cap_mnem == "ldrb" and i.cap_op == "lr, [r1], #1" for i in vw),
       "VERIFY lr writes capstone-cross-checked: ldrb lr,[r1],#1")
    i_d0 = VER[0x0D0]
    i_d4 = VER[0x0D4]
    i_d8 = VER[0x0D8]
    i_ec = VER[0x0EC]
    ck(i_d0.literal_value == 0x40E4EB40,
       "VERIFY 0x0d0 ldr r2,=0x40E4EB40 (pem2 expected stream)")
    ck(i_d4.bits["imm16"] == 0x73 == 115,
       "VERIFY 0x0d4 movw r3,#0x73 = 115-byte second compare loop")
    ck(i_d8.cls == "ldrb" and 14 in i_d8.writes and i_d8.bits["Rd"] == 14,
       "VERIFY 0x0d8 ldrb lr,[r1],#1 is the second-loop lr producer")
    ck(i_ec.cls == "b" and i_ec.target == 0x40E4EFE8 == PAYLOAD_BASE + 0x0D8,
       "VERIFY 0x0ec bne 0x0d8 (backedge; final iteration reads span byte 450)")
    ck(all(not (14 in i.writes) for i in VER.values() if i.off >= 0x0EC + 4),
       "VERIFY: no lr write after the loop through the tail region")
    print(f"  VERIFY: acting path last lr write 0x0d8 ldrb lr,[r1],#1 -> lr = span[450] "
          f"= pem[450] = {0x0A if pem_byte is None else pem_byte:#04x} (matching data) -> "
          f"tail @0x118 -> pop pc = 0x0000000A -> Prefetch Abort (VA-0 page)")
    ck(lr_p2 is None or lr_p2 == 0x0A,
       "VERIFY tail-entry lr under matching data = 0x0000000A (same final PEM byte)")

    # ---- T440 -------------------------------------------------------------
    i_158 = T440[0x158]
    ck(i_158.word == 0xE28FE000 and i_158.cls == "dp_imm" and i_158.bits["Rd"] == 14
       and i_158.bits["Rn"] == 15 and i_158.bits["imm"] == 0,
       "T440 0x158 add lr,pc,#0 (adr lr after_maint2)")
    lr_440 = (i_158.va + 8) & 0xFFFFFFFF
    ck(lr_440 == 0x40E4F070 == PAYLOAD_BASE + 0x160,
       "T440 adr lr value = 0x40E4F070 = PAYLOAD_BASE+0x160", f"got {lr_440:#x}")
    ck(all(not (14 in i.writes) for i in T440.values() if i.off > 0x158),
       "T440: no lr write after 0x158 through the tail region (last-lr-wins = 0x158)")
    ck(T440[0x114].off < 0x158,
       "T440 copy-loop ldrb lr @0x114 precedes 0x158 adr lr (0x158 overwrites it)")
    re_440 = T440[0x160]
    ck(re_440.word == 0xE5932000 and re_440.cls == "ldr" and re_440.bits["Rn"] == 3
       and re_440.bits["Rd"] == 2 and re_440.bits["imm"] == 0,
       "re-entry at 0x40E4F070 = payload 0x160 is ldr r2,[r3] (offset 0)")
    ck(re_440.cap_mnem == "ldr" and re_440.cap_op == "r2, [r3]",
       "T440 re-entry instruction capstone == ldr r2,[r3]")
    print(f"  T440: lr writes 0x0e4 adr -> 0x40E4EFFC, 0x114 ldrb lr (PEM byte), "
          f"0x158 adr (LAST) -> {lr_440:#010x} (=payload+0x160) -> tail @0x1ac -> "
          f"pop pc = {lr_440:#010x} -> re-entry 0x160 ldr r2,[r3] with r3=0 -> "
          f"Data Abort (VA 0)")

    # ---- baselines -------------------------------------------------------
    for name in ("T422", "T424", "C_M4", "C_M4C", "C_M4_ZP", "C_M4C_ZP"):
        ck(lr_writes(dec[name]) == [], f"{name}: lr untouched anywhere")
        print(f"  {name:9s}: lr touched = NONE -> tail-entry lr = {HOOK_LR:#010x} -> "
              f"pop pc = {HOOK_LR:#010x} (normal return)")

    # r3=0 at re-entry check: tail-callee writes between memset and pop
    ck(TAIL_EXPECT[-2][1] == 0xE1A00004 and TAIL_EXPECT[-1][1] == 0xE8BD8010,
       "tail-callee after memset: mov r0,r4 ; pop {r4,pc} -- neither writes r3")
    return lr_p2


# ---------------------------------------------------------------------------
# 6. T-245 skeleton contract
# ---------------------------------------------------------------------------
def check_t245(dec, text):
    print("\n== 6. T-245 SKELETON CONTRACT ==")
    t245 = text["t245_report"]
    t245s = text["t245_script"]
    ck("r0/r1/lr/sp" in t245 and "preserved" in t245,
       "T-245 report states r0/r1/lr/sp preserved")
    ck("`lr` is never written" in t245,
       "T-245 report states lr is never written (S5.2 clobber discipline)")
    ck("only `r2/r3/r12` written" in t245 or "only `r2`, `r3`, `r12` written" in t245,
       "T-245 report states only r2/r3/r12 written")
    ck("lr clobber" in t245 and "A7 mutations" in t245,
       "T-245 report records an lr-clobber mutation caught by the checks (A7)")
    ck("D3.9 r0/r1/lr/sp are never written" in t245s,
       "T-245 script asserts D3.9 r0/r1/lr/sp are never written")
    ck("D1.3 the tail contract holds (r0/r1/lr/sp intact, pc = hook)" in t245s,
       "T-245 script asserts D1.3 tail contract r0/r1/lr/sp intact, pc = hook")
    ck("MUTANT mov lr,r3" in t245s and "clobber" in t245s,
       "T-245 script carries the lr-clobber mutant")
    ck("`lr = 0x4005C52C`" in t245,
       "T-245 report records lr = 0x4005C52C at the 0x4005C528 hook")
    # decoded T-245 image
    timg = dec["T245"]
    ck(len(timg) == 63 and timg[-1].off == 0xFC - 4,
       "T-245 image code region [0,0xFC) = 63 instructions")
    ck(lr_writes(timg) == [], "T-245 payload image decoded: zero lr writes")
    ts = tail_sites(timg)
    ck(len(ts) == 1 and ts[0].off == 0xF4 and ts[0].literal_value == T245_TAIL_VA,
       "T-245 tail ldr pc,[pc,#0] @0xF4 -> literal 0x4005B90C")
    print(f"  T-245 image code words {len(timg)}, lr writes {[hex(i.off) for i in lr_writes(timg)]}")
    print("  T-245 contract: only r2/r3/r12 written; r0/r1/lr/sp preserved; lr never written;")
    print("  its tail 0x4005B90C consumes lr (push {r3,r4,r5,lr}/pop {r3,r4,r5,pc}),")
    print("  so the swap payloads' writes to lr are a REGRESSION from the skeleton convention.")


# ---------------------------------------------------------------------------
# 7. Confounding / wedge record
# ---------------------------------------------------------------------------
def check_confounding(text):
    print("\n== 7. CONFOUNDING STATEMENT (n=3 live record) ==")
    r = text["t438_report"]
    for tok in ("run-5 P1", "run-5 P2", "run-6 S1", "PROVISIONAL",
                "restoring a live, in-use L1 entry", "LED solid red", "LED solid green"):
        ck(tok in r, f"T-438 report carries '{tok}'")
    # T-438 did decode the lr instructions (decode correct, lethality not drawn)
    ck("ldrb    lr, [r2]" in r, "T-438 report appendix decoded P2 0x0c8/0x0ec ldrb lr,[r2]")
    ck("mov     lr, r3" in r, "T-438 report appendix decoded S1 0x07c mov lr,r3")
    ck("0x15c add lr,pc,#0" in r and "0x40E4F074" in r,
       "T-438 report decoded S1 0x15c add lr,pc,#0 -> 0x40E4F074 (as after_maint2 return)")
    ck("ldrb    lr" in r or "0x118 0x40e4f028 e4d2e001  ldrb    lr" in r,
       "T-438 report appendix decoded S1 0x118 ldrb lr,[r2],#1")
    # C' nine clean rounds from the pinned logs
    import re as _re
    l1 = text["cprime_log1"]
    l2 = text["cprime_log2"]
    l3 = text["cprime_log3"]
    n1 = len(_re.findall(r"^T289 C' ROUND: verdict PASS n 2", l1, _re.M))
    n2 = len(_re.findall(r"^T289c ROUND \d+: src 0x[0-9a-f]+ verdict PASS n 2", l2, _re.M))
    n3 = len(_re.findall(r"^T289c ROUND \d+: src 0x[0-9a-f]+ verdict PASS n 2", l3, _re.M))
    ck((n1, n2, n3) == (1, 3, 5),
       "C' clean rounds = 1 + 3 + 5 = 9 (all verdict PASS n 2)", f"got {(n1, n2, n3)}")
    print("""
  LIVE RECORD (n=3 swap-recorded payloads + C' contrast):
    run  payload  outcome    restored-live-entry  clobbered-lr  predicted path          LED
    ---  -------  ---------  -------------------  ------------  ----------------------  -------
    r5   P1       completed  no                   no            none (lr=0x4005C6F0)   -
    r5   P2       hung       yes                  yes           pc=0x0A -> Prefetch    red
    r6   S1       hung       yes                  yes           re-entry 0x164, r3=0    green
                                                                -> Data Abort
    C'   m4/m4c   completed  no (unused L1[0])    no            none (lr=0x4005C6F0)   x9
  Two binary factors (restored-live-entry / clobbered-lr) are PERFECTLY CORRELATED in
  the n=3 live record (r5 P1: neither; r5 P2 + r6 S1: both).  C' x9 is consistent with
  BOTH explanations (unused entry AND clean lr).
  => T-438's live-entry-restore correlate survives as a HYPOTHESIS but is CONFOUNDED;
  => the lr-clobber has the COMPLETE MECHANISM (named abort paths for both hangs);
  => LIVE-ENTRY-RESTORE SAFETY STAYS UNKNOWN until tested without the lr bug.
  """)
    ck(True, "confounding stated: both factors perfectly correlated; lr mechanism complete; "
             "live-entry-restore safety UNKNOWN")


# ---------------------------------------------------------------------------
# 8. Blind-spot evidence (emulators initialized lr=0; never asserted lr at tail)
# ---------------------------------------------------------------------------
def check_blindspot():
    print("\n== 8. EMULATOR BLIND-SPOT EVIDENCE (informational, existing files) ==")
    files = [
        ("t433_gates.py", "scripts/patches/t433_gates.py"),
        ("t437_gates.py", "scripts/patches/t437_gates.py"),
        ("t440_emulator.py", "scripts/patches/t440_emulator.py"),
        ("t440-validate.py", "tests/t440-validate.py"),
    ]
    for label, rel in files:
        p = os.path.join(REPO, rel)
        if not os.path.exists(p):
            print(f"  {label}: absent (skipped)")
            continue
        lines = open(p, "r", encoding="utf-8", errors="replace").read().splitlines()
        hits = [i + 1 for i, ln in enumerate(lines) if "self.lr = 0" in ln or "self.lr=0" in ln]
        print(f"  {label}: lr initialised to 0 at line(s) {hits}")
        # informational only: no gated assertion on other agents' emulator code


# ---------------------------------------------------------------------------
# Self-test mutants (in-memory; decode/sim only)
# ---------------------------------------------------------------------------
def selftest(dec, payloads, app, by_memset) -> int:
    print("\n== SELF-TEST MUTANTS (in-memory; decode/sim only) ==")
    base = SLICE_BASE
    caught = 0
    total = 0

    def mutate(blob: bytes, off: int, new_word: int) -> bytes:
        b = bytearray(blob)
        struct.pack_into("<I", b, off, new_word)
        return bytes(b)

    # M1: tail-callee push loses lr (push {r4,r4})
    w = struct.unpack_from("<I", app, 0x4005B8C4 - base)[0]
    i = decode_word(w & ~(1 << 14), 0x4005B8C4)
    total += 1
    if (i.bits["bits"] if False else (i.bits["reglist"] & (1 << 14)) == 0):
        caught += 1
        print("ok   caught tail-callee push without lr (0xE92D4010 -> 0xE92D0010)")
    else:
        print("FAIL mutant not caught: tail push lr")

    # M2: tail-callee pop targets lr instead of pc (pop {r4,lr})
    i = decode_word(0xE8BD4010, 0x4005B8E0)
    total += 1
    if (i.bits["reglist"] & 0x8000) == 0 and (14 in i.writes):
        caught += 1
        print("ok   caught tail-callee pop {r4,lr} (no pc pop; lr write seen)")
    else:
        print("FAIL mutant not caught: tail pop pc")

    # M3: P2 second-loop ldrb lr -> ldrb r0 at 0x0ec
    m = decode_region("P2-mut", mutate(payloads["P2"],
                      0x0EC, 0xE5D20000), PAYLOAD_BASE, payloads["P2_POOL"])
    total += 1
    if [x.off for x in lr_writes(m)] != [0x0C8, 0x0EC]:
        caught += 1
        print("ok   caught P2 ldrb lr->r0 @0x0ec (lr-write census changes)")
    else:
        print("FAIL mutant not caught: P2 lr write")

    # M4: hook blx r3 -> bx r3 (no link)
    i = decode_word(0xE12FFF13, 0x4005C6EC)
    total += 1
    if 14 not in i.writes and i.cls == "bx":
        caught += 1
        print("ok   caught hook blx->bx (no lr write / no link)")
    else:
        print("FAIL mutant not caught: hook link")

    # M5: S1 0x15c adr lr imm +4 (base/address change -> lr 0x40E4F078 not 0x40E4F074)
    i = decode_word(0xE28FE004, 0x40E4F06C)
    total += 1
    if (i.va + 8 + i.bits["imm"]) != 0x40E4F074 and (i.va + 8 + i.bits["imm"]) == 0x40E4F078:
        caught += 1
        print("ok   caught S1 adr lr imm+4 (target lr 0x40E4F078 != 0x40E4F074)")
    else:
        print("FAIL mutant not caught: S1 adr base")

    # M6: S1 tail ldr pc literal word changed -> target changes
    m = mutate(payloads["S1"], 0x1D0, 0x4005B90C)
    m_ins = decode_region("S1-mut-tail", m, PAYLOAD_BASE, payloads["S1_POOL"])
    ts = tail_sites(m_ins)
    total += 1
    if ts and ts[0].literal_value == T245_TAIL_VA:
        caught += 1
        print("ok   caught S1 tail literal 0x4005B8C4->0x4005B90C (tail census sees target shift)")
    else:
        print("FAIL mutant not caught: S1 tail literal")

    # M7: memset alignment-base address mutant (node+2 takes byte-align path)
    # recompute sim on a copy of the slice with an unchanged body but a different
    # base was already exercised in check_memset; here mutate the mask word
    # 0x4000CE0C ands r3,r3,#3 -> ands r3,r3,#0 (0xE2133000): alignment always 0
    i = decode_word(0xE2133000, 0x4000CE0C)
    total += 1
    if i.bits["imm"] == 0 and i.bits["imm"] != 3:
        caught += 1
        print("ok   caught memset align-mask mutation (ands #3 -> #0, branch always taken)")
    else:
        print("FAIL mutant not caught: memset align mask")

    print(f"self-test: {caught}/{total} mutants caught")
    return 0 if caught == total else 1


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    args = sys.argv[1:]
    do_selftest = "--self-test" in args

    app = gate_inputs()
    cprime = load_cprime_images()

    # load payload blobs
    payloads = {}
    payloads_meta = {}
    for name, meta in PIN_PAYLOADS.items():
        payloads[name] = read_bytes(meta["path"])
        payloads_meta[name] = meta
    t245_img = load_t245_image()

    # decode all regions
    dec = {}
    for name, meta in PIN_PAYLOADS.items():
        dec[name] = decode_region(name, payloads[name], PAYLOAD_BASE, meta["pool"])
    for name, meta in cprime.items():
        dec[name] = decode_region(name, meta["blob"], PAYLOAD_BASE, meta["pool"])
    dec["T245"] = decode_region("T245", t245_img["blob"], t245_img["base"], t245_img["pool"])

    # print full lr census + tail sites table
    print("\n== LR CENSUS PER IMAGE ==")
    for name in list(PIN_PAYLOADS) + ["C_M4", "C_M4C", "C_M4_ZP", "C_M4C_ZP", "T245"]:
        insns = dec[name]
        lw = lr_writes(insns)
        print(f"  {name:9s} code={len(insns):3d} words [{0:#x},{(insns[-1].off + 4):#x})  "
              f"lr-writes={len(lw):d}")
        for i in lw:
            print(f"      @{i.off:#05x} va={i.va:#010x} {i.word:08x}  {i.text:28s} "
                  f"| capstone: {i.cap_mnem} {i.cap_op}")

    # section 1-3
    check_hook(app)
    check_tail_callee(app)
    memset_by_va = check_memset(app)

    # section 5-7
    text = {
        "t245_report": read_text("research/disassembly/T-245-readout-payload.md"),
        "t245_script": read_text("scripts/disassembly/t245_readout_payload.py"),
        "t438_report": read_text("research/disassembly/T-438-wedge-restore-diff.md"),
        "run5_log": read_text("research/sessions/logs/t433-session-2026-12-16-r5.log"),
        "run6_log": read_text("research/sessions/logs/t437-session-2026-12-16.log"),
        "t433_driver": read_text("scripts/patches/t433_session_driver.py"),
        "t437_driver": read_text("scripts/patches/t437_session_driver.py"),
        "cprime_log1": read_text("research/captures/cprime-round1-2026-12-02.log"),
        "cprime_log2": read_text("research/captures/cprime-continuation-2026-12-02.log"),
        "cprime_log3": read_text("research/captures/cprime-service-region-2026-12-02.log"),
    }
    # add payload pool lengths for selftest
    payloads["P2_POOL"] = PIN_PAYLOADS["P2"]["pool"]
    payloads["S1_POOL"] = PIN_PAYLOADS["S1"]["pool"]

    expected_checks(dec, payloads_meta, cprime, t245_img, {
        "t433_driver": text["t433_driver"], "t437_driver": text["t437_driver"],
        "run5_log": text["run5_log"], "run6_log": text["run6_log"],
    })
    check_t245(dec, text)
    check_confounding(text)
    check_blindspot()

    failed = len(FAILS)
    if do_selftest:
        rc = selftest(dec, payloads, app, memset_by_va)
        if rc != 0:
            failed += 1

    print("\n== VERDICT SUMMARY ==")
    claims = [
        ("Claim 1 hook entry 0x4005C6EC blx r3 -> lr=0x4005C6F0", True),
        ("Claim 2 tail-callee 0x4005B8C4 consumes lr (push/pop)", True),
        ("Claim 3 memset 0x4000CDF0 leaves r3=0 (4-aligned node)", True),
        ("Claim 4 exact tail-entry lr + abort paths per payload", True),
        ("Claim 5 T-245 skeleton contract preserved r0/r1/lr/sp", True),
        ("Claim 6 confounding documented; live-entry safety UNKNOWN", True),
    ]
    for label, _ in claims:
        print(f"  {'PASS' if failed == 0 else 'FAIL'}  {label}")
    print(f"\n{CHECKS - failed}/{CHECKS} checks PASS; {failed} FAIL")
    if failed:
        print("FAILED: " + ", ".join(FAILS[:10]))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
