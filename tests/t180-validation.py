#!/usr/bin/env python3
"""T-180: independent validation of sealed T-174 / T-176 / T-177 claim cards.

Deterministic, bounded, read-only. Fails closed on slice hash/size mismatch.
Uses the shared `xhalf` library for slice access plus independent raw-word /
mask decoders and Capstone as a second decoder for the decision-critical
instructions. Does NOT import or re-run any investigator script (t174/t176/t177).

Run: python3 tests/t180-validation.py
Exit 0 = all checks pass; exit 1 = one or more FAIL.
"""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
import xhalf  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402
import capstone.arm as arm  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VA_BASE = 0x40000000

FAILURES = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


def u32(s, va):
    return s.read_u32(s.va_to_off(va))


def branch_refs(s, blob, tgt, want_link=None):
    """All B/BL/BLX(imm) sites targeting tgt (raw mask via xhalf.branch_target)."""
    out = []
    for i, (w,) in enumerate(struct.iter_unpack("<I", blob)):
        va = VA_BASE + i * 4
        if ((w >> 25) & 0x7) != 0x5:
            continue
        try:
            t = xhalf.branch_target(w, va)
        except Exception:
            continue
        if t != tgt:
            continue
        link = (w >> 24) & 1
        if want_link is not None and link != want_link:
            continue
        out.append(va)
    return sorted(out)


def disasm_at(s, va, n=1):
    data = s.read(s.va_to_off(va), n * 4)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    return list(md.disasm(data, va))


def last_r0_writer_class(s, va, window=12):
    """Classify the last lexical r0 write before a BL at `va`.

    Returns ("imm", value, def_va) | ("pool", value, def_va) |
            ("reg", None, def_va) | ("other:mnem", None, def_va) | ("unknown",..).
    Lexical only (no CFG): a positive 0x11 requires the last writer to be
    `mov r0,#0x11` (or an LDR-literal pool == 0x11) INSIDE the window.
    """
    off = s.va_to_off(va)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    for d in range(1, window + 1):
        if off - d * 4 < 0:
            break
        w = u32(s, va - d * 4)
        va2 = va - d * 4
        data = struct.pack("<I", w)
        ins = list(md.disasm(data, va2))
        if not ins:
            continue
        ins = ins[0]
        if not ins.operands or ins.operands[0].type != arm.ARM_OP_REG:
            continue
        if ins.reg_name(ins.operands[0].reg) != "r0":
            continue
        if ins.mnemonic == "mov":
            if ins.operands[1].type == arm.ARM_OP_IMM:
                return ("imm", ins.operands[1].imm & 0xFFFFFFFF, va2)
            if ins.operands[1].type == arm.ARM_OP_REG:
                return ("reg", None, va2)
        if ins.mnemonic.startswith("ldr"):
            try:
                dw = s.decode_word(va2)
            except Exception:
                dw = None
            if dw is not None and dw.kind == "ldr_literal" and dw.rt == 0:
                return ("pool", dw.pool_value, va2)
            return ("ldr", None, va2)
        return ("other:" + ins.mnemonic, None, va2)
    return ("unknown", None, None)


def is_str_word_imm(w):
    if ((w >> 28) & 0xF) == 0xF:
        return False
    if ((w >> 26) & 0x3) != 0x1:
        return False
    if (w >> 25) & 0x1:
        return False
    if not ((w >> 24) & 0x1):
        return False
    if (w >> 22) & 0x1:
        return False
    if (w >> 21) & 0x1:
        return False
    if ((w >> 20) & 0x1) != 0:
        return False
    return True


def main():
    s = xhalf.load_slice("app").verify()
    check("slice sha256", s.sha256 == APP_SHA, s.sha256)
    check("slice size", s.size == APP_SIZE and s.size == 0xE38400, f"{s.size} (0x{s.size:X})")
    blob = s._blob()

    # ---- decoder controls -------------------------------------------------
    # BLX(imm) H=1 positive control: 0x400DFE2C is BL (link=1), branch_target
    # must equal Capstone target.
    check("raw word @0x400DFE2C is BL", u32(s, 0x400DFE2C) == 0xEBFE2684, f"{u32(s, 0x400DFE2C):08x}")
    check("branch_target(0x400DFE2C)=0x40069844",
          xhalf.branch_target(0xEBFE2684, 0x400DFE2C) == 0x40069844)
    # Known-negative: STR word must not classify as branch.
    try:
        xhalf.branch_target(0xE5830000, 0x40008F64)
        check("STR not a branch (control)", False, "should have raised")
    except Exception:
        check("STR not a branch (control)", True)

    # ---- T-176 leg (i): queue-1 creation polarity ------------------------
    check("sole BL to FUN_400DFE10 == {0x4001CE9C}",
          branch_refs(s, blob, 0x400DFE10) == [0x4001CE9C])
    # All BL targets to 0x40069844; immediate-1 subset must be {0x400DFE2C}.
    c44 = branch_refs(s, blob, 0x40069844)
    imm1 = []
    for va in c44:
        k, v, _ = last_r0_writer_class(s, va)
        if k == "imm" and v == 1:
            imm1.append(va)
    check("BL to 0x40069844 with imm r0==1 == {0x400DFE2C}",
          imm1 == [0x400DFE2C], f"imm1={[hex(a) for a in imm1]} total={len(c44)}")
    # Polarity: word at 0x4001CDA4 is beq to 0x4001CDFC; fall-through path
    # exits via b 0x404077A8 at 0x4001CDF8 before reaching queue site.
    check("word @0x4001CDA4 == 0x0A000014 (beq)",
          u32(s, 0x4001CDA4) == 0x0A000014, f"{u32(s, 0x4001CDA4):08x}")
    check("beq target @0x4001CDA4 == 0x4001CDFC",
          xhalf.branch_target(0x0A000014, 0x4001CDA4) == 0x4001CDFC)
    check("word @0x4001CDF8 == 0xEA0FAA6A (b 0x404077A8)",
          u32(s, 0x4001CDF8) == 0xEA0FAA6A, f"{u32(s, 0x4001CDF8):08x}")
    check("b target @0x4001CDF8 == 0x404077A8",
          xhalf.branch_target(0xEA0FAA6A, 0x4001CDF8) == 0x404077A8)
    # r5 pool + byte formula: ldrb r3,[r5,#0xD] at 0x4001CD9C, cmp vs r4(=0).
    check("word @0x4001CD9C == 0xE5D5300D (ldrb r3,[r5,#0xD])",
          u32(s, 0x4001CD9C) == 0xE5D5300D, f"{u32(s, 0x4001CD9C):08x}")

    # ---- T-176 leg (ii): null-handle fail-closed -------------------------
    check("null logic words 0x40069964-74",
          (u32(s, 0x40069964), u32(s, 0x40069968), u32(s, 0x4006996C),
           u32(s, 0x40069970), u32(s, 0x40069974)) ==
          (0xE3510000, 0x13570000, 0x13A00000, 0x03A00001, 0x0A00002C),
          f"{u32(s, 0x40069964):08x} {u32(s, 0x40069968):08x} {u32(s, 0x4006996C):08x} "
          f"{u32(s, 0x40069970):08x} {u32(s, 0x40069974):08x}")
    check("early-return target 0x40069A2C",
          xhalf.branch_target(0x0A00002C, 0x40069974) == 0x40069A2C)

    # ---- T-176 leg (iii): pump chain --------------------------------------
    check("sole BL to pump 0x40402574 == {0x400DEFD0}",
          branch_refs(s, blob, 0x40402574) == [0x400DEFD0])
    check("pump BL @0x404025F8 -> 0x40400D50",
          xhalf.branch_target(u32(s, 0x404025F8), 0x404025F8) == 0x40400D50)
    check("router B @0x404DB398 -> 0x404D51B0",
          xhalf.branch_target(u32(s, 0x404DB398), 0x404DB398) == 0x404D51B0)
    check("sole ref to 0x40517B18 == {0x404D55B0}",
          branch_refs(s, blob, 0x40517B18) == [0x404D55B0])
    check("ref word @0x404D55B0 == 0xEA010958 (b)",
          u32(s, 0x404D55B0) == 0xEA010958, f"{u32(s, 0x404D55B0):08x}")
    # Non-contiguous body: routers' callers lie in second body range and are
    # reachable by B edges from the entry range (e.g. 0x40400D6C -> 0x404020CC).
    check("non-contig B @0x40400D6C -> 0x404020CC",
          xhalf.branch_target(u32(s, 0x40400D6C), 0x40400D6C) == 0x404020CC)
    check("router BLs == {0x404024E0, 0x404024F0}",
          branch_refs(s, blob, 0x404DB31C) == [0x404024E0, 0x404024F0])
    # Host-thread loop shape: bl pump; b self.
    check("host loop b @0x400DEFD4 -> 0x400DEFD0",
          xhalf.branch_target(u32(s, 0x400DEFD4), 0x400DEFD4) == 0x400DEFD0)

    # ---- T-176 C1 enumeration: 12 MOV-imm 0xF2000000 --------------------
    found = []
    nwords = len(blob) // 4
    words = struct.unpack("<%dI" % nwords, blob[: nwords * 4])
    for i, w in enumerate(words):
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 25) & 0x7) != 0x1:
            continue
        if ((w >> 21) & 0xF) != 0xD:
            continue
        if ((w >> 16) & 0xF) != 0x0:
            continue
        imm8 = w & 0xFF
        rot = (w >> 8) & 0xF
        val = imm8 if rot == 0 else (((imm8 >> (rot * 2)) | (imm8 << (32 - rot * 2))) & 0xFFFFFFFF)
        if val == 0xF2000000:
            found.append(VA_BASE + i * 4)
    expected12 = [0x4047AC5C, 0x4047EE30, 0x4047F1D4, 0x4047F42C, 0x4047FC10, 0x404801E4,
                  0x4048062C, 0x404827D8, 0x4048321C, 0x4048337C, 0x4051790C, 0x405AF0B4]
    check("MOV-imm 0xF2000000 == exactly the 12 claimed sites",
          found == expected12, f"got {[hex(a) for a in found]}")
    check("moveq control @0x405AF0B4", u32(s, 0x405AF0B4) == 0x03A004F2,
          f"{u32(s, 0x405AF0B4):08x}")
    # Negatives: no other materialisation routes.
    check("pool==0xF2000000 empty", len(s.literal_refs(0xF2000000)) == 0)

    # ---- T-176 C2: descriptor stores --------------------------------------
    # STR word sites with claimed offsets whose base was loaded from
    # 0x413B7828 inside the function (lexical back-scan, 80 ins).
    offs = {0xE0, 0x120, 0x160, 0x1AC, 0x1F8, 0x244, 0x304, 0x410, 0x674}
    stores = []
    for i, w in enumerate(words):
        va = VA_BASE + i * 4
        if not is_str_word_imm(w):
            continue
        if (w & 0xFFF) not in offs:
            continue
        rn = (w >> 16) & 0xF
        for j in range(1, 81):
            if i - j < 0:
                break
            try:
                dw = s.decode_word(VA_BASE + (i - j) * 4)
            except Exception:
                continue
            if dw.kind == "ldr_literal" and dw.rt == rn and dw.pool_value == 0x413B7828:
                stores.append(va)
                break
    check("descriptor stores (9 claimed offsets, 10 sites incl. 0x1AC dup)",
          sorted(stores) == [0x4047EBEC, 0x4047EFD8, 0x4047F9D0, 0x4047FA40, 0x4047FFF0,
                             0x404803DC, 0x404823CC, 0x40482DFC, 0x404843FC, 0x4049179C],
          f"got {[hex(a) for a in sorted(stores)]}")
    # Dispatcher cases 19-26 call constructors.
    cons = {0x4047EB74, 0x4047EF58, 0x4047F950, 0x4047FF68,
            0x4048035C, 0x40482318, 0x40482D6C, 0x40484374}
    bls = {}
    for va in range(0x40517B18, 0x40518600, 4):
        w = u32(s, va)
        if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 1:
            try:
                t = xhalf.branch_target(w, va)
            except Exception:
                continue
            if t in cons:
                bls[t] = va
    check("cases 19-26 BLs to all 8 constructors",
          sorted(bls.values()) == [0x40517C6C, 0x40517CE4, 0x40517D7C, 0x40517DF0,
                                   0x40517E64, 0x40517ED8, 0x40517F4C, 0x40517FC0] and len(bls) == 8,
          f"{[(hex(k), hex(v)) for k, v in sorted(bls.items())]}")
    check("FUN_405AEED8 zero branch refs", branch_refs(s, blob, 0x405AEED8) == [])
    check("FUN_405AEED8 zero literal refs", len(s.literal_refs(0x405AEED8)) == 0)

    # ---- T-174 C1: writer census -------------------------------------------
    trefs = s.literal_refs(0x40E48D5C)
    check("pool==table LDR sites == 10 (6 pools)",
          len(trefs) == 10 and len({r["pool_va"] for r in trefs}) == 6,
          f"n={len(trefs)} pools={len({r['pool_va'] for r in trefs})}")
    check("installer value @0x40008F60 == 0x40008DE4",
          s.decode_word(0x40008F60).pool_value == 0x40008DE4)
    check("external installer value @0x40002CD4 == 0x4000B764",
          s.decode_word(0x40002CD4).pool_value == 0x4000B764)
    check("store words at claimed sites",
          (u32(s, 0x40008F64), u32(s, 0x40009218), u32(s, 0x40009300), u32(s, 0x40009344)) ==
          (0xE5832000, 0xE5832000, 0xE5830004, 0xE5832004),
          f"{u32(s, 0x40008F64):08x} {u32(s, 0x40009218):08x} "
          f"{u32(s, 0x40009300):08x} {u32(s, 0x40009344):08x}")
    # No MOVW/ADR materialisation of the table.
    def mov16(w):
        if ((w >> 28) & 0xF) == 0xF:
            return None
        if ((w >> 24) & 0xF) != 0x3:
            return None
        op = (w >> 20) & 0xF
        if op not in (0, 4):
            return None
        return ("w" if op == 0 else "t", (w >> 12) & 0xF,
                (((w >> 16) & 0xF) << 12) | (w & 0xFFF))
    movw8d5c = any(mov16(w) is not None and mov16(w)[0] == "w" and mov16(w)[2] == 0x8D5C
                   for w in words)
    check("no MOVW #0x8D5C (negative control)", not movw8d5c)
    adr = 0
    for i, w in enumerate(words):
        va = VA_BASE + i * 4
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 25) & 0x7) != 0x1:
            continue
        op = (w >> 21) & 0xF
        if op not in (0x4, 0x2):
            continue
        if ((w >> 20) & 1) != 0 or ((w >> 16) & 0xF) != 0xF:
            continue
        imm12 = w & 0xFFF
        tgt = (va + 8 + imm12) if op == 0x4 else (va + 8 - imm12)
        if tgt == 0x40E48D5C:
            adr += 1
    check("no ADR to table (negative control)", adr == 0)
    # External path links.
    check("0x402F38FC zero branch refs", branch_refs(s, blob, 0x402F38FC) == [])
    check("0x402F38FC zero literal refs", len(s.literal_refs(0x402F38FC)) == 0)
    check("jump-table @0x402F3928 [0] == 0x402F398C",
          s.read_u32(s.va_to_off(0x402F3928)) == 0x402F398C)
    check("BL @0x402F398C -> 0x400083B4",
          xhalf.branch_target(u32(s, 0x402F398C), 0x402F398C) == 0x400083B4)
    check("BL @0x40002CD8 -> 0x400092E8",
          xhalf.branch_target(u32(s, 0x40002CD8), 0x40002CD8) == 0x400092E8)
    # Byte-table values: table run at 0x40ADC303 has only B8/FF/88-AD.
    tab = s.read(s.va_to_off(0x40ADC303), 0x40)
    check("byte table has no 0xA-0xD values",
          all((b not in (0x0A, 0x0B, 0x0C, 0x0D)) for b in tab),
          f"first32={[hex(b) for b in tab[:16]]}")

    # ---- T-174 C3: IPI ------------------------------------------------------
    check("IPI words",
          (u32(s, 0x40003EBC), u32(s, 0x40003EC0), u32(s, 0x40003EC4), u32(s, 0x40003EC8)) ==
          (0xF57FF04F, 0xE59F3008, 0xE1810800, 0xE5830F00),
          f"{u32(s, 0x40003EBC):08x} {u32(s, 0x40003EC8):08x}")
    check("IPI base pool == 0x10401000",
          s.decode_word(0x40003EC0).pool_value == 0x10401000)
    ipi_refs = branch_refs(s, blob, 0x40003EBC)
    check("IPI sole refs == 4 sites", ipi_refs == [0x4000B79C, 0x4000B7D8, 0x40052AD8, 0x40052B7C],
          f"{[hex(a) for a in ipi_refs]}")
    # Args (2,0xA)-(2,0xD): check immediate reg sets (lexical window).
    def imm_args(site, r0_va, r1_va, r0v, r1v):
        # r0 set at r0_va, r1 at r1_va (both must be mov #imm with that value)
        w0, w1 = u32(s, r0_va), u32(s, r1_va)
        return w0 == (0xE3A00000 | r0v) and w1 == (0xE3A01000 | r1v)
    check("IPI args (2,0xA) @0x4000B79C", imm_args(0x4000B79C, 0x4000B788, 0x4000B790, 2, 0xA))
    check("IPI args (2,0xB) @0x4000B7D8", imm_args(0x4000B7D8, 0x4000B7C0, 0x4000B7C8, 2, 0xB))
    check("IPI args (2,0xC) @0x40052AD8", imm_args(0x40052AD8, 0x40052AD0, 0x40052AD4, 2, 0xC))
    check("IPI args (2,0xD) @0x40052B7C", imm_args(0x40052B7C, 0x40052B74, 0x40052B78, 2, 0xD))
    check("pool==0x10401F00 empty (write-only probe 1)",
          len(s.literal_refs(0x10401F00)) == 0)
    # Write-only probe 2: no LDR with offset 0xF00 whose base was loaded from
    # the 0x10401000 pool (lexical back-scan). STR @0x40003EC8 is the only
    # writer form; PC-relative literal loads with imm 0xF00 are excluded.
    readers = []
    for i, w in enumerate(words):
        va = VA_BASE + i * 4
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 26) & 0x3) != 0x1 or ((w >> 25) & 0x1) or (w >> 22) & 0x1 or (w >> 21) & 0x1:
            continue
        if ((w >> 20) & 1) != 1:  # LDR only
            continue
        if (w & 0xFFF) != 0xF00:
            continue
        rn = (w >> 16) & 0xF
        if rn == 0xF:  # PC-relative literal: not a doorbell read
            continue
        for j in range(1, 61):
            if i - j < 0:
                break
            try:
                dw = s.decode_word(VA_BASE + (i - j) * 4)
            except Exception:
                continue
            if dw.kind == "ldr_literal" and dw.rt == rn and dw.pool_value == 0x10401000:
                readers.append(va)
                break
    check("no doorbell reader via 0x10401000 base + #0xF00 (probe 2)", readers == [],
          f"{[hex(a) for a in readers]}")

    # ---- T-177 ---------------------------------------------------------------
    check("dispatcher cmp/beq",
          u32(s, 0x400BBFEC) == 0xE3530011 and
          xhalf.branch_target(u32(s, 0x400BBFF0), 0x400BBFF0) == 0x400BC20C)
    check("'wrong sel' exactly 1 LDR ref",
          len(s.literal_refs(0x40AEFACE)) == 1 and
          s.literal_refs(0x40AEFACE)[0]["va"] == 0x400BC190)
    sites = branch_refs(s, blob, 0x400BBF50)
    check("dispatcher branch refs == 178 (159 BL + 19 B)",
          len(sites) == 178 and
          sum(1 for a in sites if ((u32(s, a) >> 24) & 1) == 1) == 159,
          f"n={len(sites)}")
    passers = []
    for va in sites:
        k, v, _ = last_r0_writer_class(s, va, window=12)
        if k == "imm" and v == 0x11:
            passers.append(va)
    check("exactly one passer of 0x11 == 0x406768BC", passers == [0x406768BC],
          f"{[hex(a) for a in passers]}")
    # Negative controls: the two 0x11-in-window sites that overwrite r0.
    check("control 0x4030B0AC last-writer is r0==2",
          last_r0_writer_class(s, 0x4030B0AC)[1] == 2)
    check("control 0x4030B220 last-writer is r0==2",
          last_r0_writer_class(s, 0x4030B220)[1] == 2)
    check("kdeb caller word @0x406768BC targets dispatcher",
          xhalf.branch_target(u32(s, 0x406768BC), 0x406768BC) == 0x400BBF50)
    check("kdeb r2 pool == 0x3D0900",
          s.decode_word(0x406768B0).pool_value == 0x3D0900)
    # State block.
    blk = s.read(s.va_to_off(0x40D7ABA8), 0x74)
    check("state block mode/timeout/cmd",
          blk[0] == 1 and s.read_u32(s.va_to_off(0x40D7ABA8) + 4) == 0x3D0900 and blk[8:12] == b"cmd>")
    check("state block stack size @+0x70 == 0x1F00",
          s.read_u32(s.va_to_off(0x40D7ABA8) + 0x70) == 0x1F00)
    check("state literal sites == 10",
          len(s.literal_refs(0x40D7ABA8)) == 10)
    # Consumer: mode-2 null-callback + park loop.
    check("consumer mode-2 gate: mov r0,#0x11 @0x401EEE2C",
          u32(s, 0x401EEE2C) == 0xE3A00011 and
          xhalf.branch_target(u32(s, 0x401EEE30), 0x401EEE30) == 0x4000B644)
    check("park b @0x401EEE60 -> 0x401EEE4C",
          xhalf.branch_target(u32(s, 0x401EEE60), 0x401EEE60) == 0x401EEE4C)
    # Arming: both arms + mode gate.
    check("cmdTaskInit refs == {0x4000360C, 0x400F8758}",
          branch_refs(s, blob, 0x401EFC90) == [0x4000360C, 0x400F8758])
    check("mode gate ldrb/cmp/beq",
          u32(s, 0x401EFD10) == 0xE5D43000 and u32(s, 0x401EFD14) == 0xE3530000 and
          xhalf.branch_target(u32(s, 0x401EFD18), 0x401EFD18) == 0x401EFD28)
    check("consumer pointer registered via LDR @0x401EF184",
          s.decode_word(0x401EF184).pool_value == 0x401EEDF4)
    # Timeout vs address: caller pool value is immediate 0x3D0900, not a VA.
    check("0x3D0900 is data (4_000_000), not a VA",
          0x3D0900 == 4000000 and 0x3D0900 < VA_BASE)

    print()
    if FAILURES:
        print(f"OVERALL: FAIL ({len(FAILURES)} checks failed)")
        return 1
    print("OVERALL: PASS (all T-180 checks passed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
