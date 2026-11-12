#!/usr/bin/env python3
"""T-022: bounded, read-only audit of the CP15 c0,c0 selector and the
reset/AMP affinity gate in the 2.00 main app.

Claims under test (external review):
  C1  MRC p15,0,Rt,c0,c0,5 reads MPIDR; opc2=0 reads MIDR (ARM primary docs).
  C2  The words at VA 0x40000EC0, 0x40000F3C, 0x40001494 use opc2=5.
  C3  The #3 gate tests the low affinity/CPU-ID bits (not MIDR revision),
      giving a static zero-affinity ThreadX vs nonzero-affinity AMP selection.

This script NEVER writes, extracts, patches, executes or emulates firmware.
It reads the already-extracted main app once, hashes it, and decodes fields
and branch immediates from the raw words. No third-party disassembler is
required for the PASS/FAIL assertions; Capstone (if present) is used only to
print corroborating mnemonics.

Run:  python3 tests/t022-mpidr-audit.py
Exit: 0 = every assertion true; 1 = at least one assertion false.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

BIN = Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
SIZE = 14_910_464
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ORIG_START = 0x8FE3D20
BASE = 0x40000000  # H9a assumption only; branch offsets are base-invariant

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


def word(buf: bytes, foff: int) -> int:
    if foff < 0 or foff + 4 > len(buf):
        raise SystemExit(f"file offset 0x{foff:X} outside image")
    return struct.unpack_from("<I", buf, foff)[0]


def va(foff: int) -> int:
    return BASE + foff


def orig(foff: int) -> int:
    return ORIG_START + foff


def cp15_fields(w: int) -> dict | None:
    """Decode the A32 MRC/MCR (A1) encoding:
    cond(4) 1110 opc1(3) L(1) CRn(4) Rt(4) coproc(4) opc2(3) 1 CRm(4)."""
    if (w >> 28) != 0xE:          # only AL is used in these paths
        return None
    if ((w >> 24) & 0xF) != 0xE:  # MRC/MCR class
        return None
    if ((w >> 4) & 1) != 1:       # bit 4 is architecturally 1
        return None
    return {
        "opc1": (w >> 21) & 0x7,
        "L": (w >> 20) & 1,
        "crn": (w >> 16) & 0xF,
        "rt": (w >> 12) & 0xF,
        "coproc": (w >> 8) & 0xF,
        "opc2": (w >> 5) & 0x7,
        "crm": w & 0xF,
    }


def c0c0_name(d: dict) -> str:
    if not d or d["coproc"] != 15 or d["opc1"] != 0 or d["crn"] != 0 or d["crm"] != 0:
        return "not p15,0,c0,c0"
    # Cortex-A7 TRM: opc2=0 MIDR; 4 and 7 are documented MIDR aliases; 5 MPIDR.
    return {0: "MIDR", 4: "MIDR-alias", 5: "MPIDR", 7: "MIDR-alias"}.get(
        d["opc2"], f"c0,c0,opc2={d['opc2']}"
    )


def is_b(w: int) -> bool:
    # B/BL: cond (not 0b1111), bits[27:25]=0b101. Conditional branches keep
    # their condition in bits[31:28]; only the taken/not-taken sense changes.
    return (w >> 28) != 0xF and ((w >> 25) & 0x7) == 0b101


def b_target(w: int, at: int) -> tuple[int, bool]:
    """Return (target, link) for A32 B/BL; at is the VA of the instruction."""
    assert is_b(w)
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 1 << 24
    return at + 8 + (imm24 << 2), bool((w >> 24) & 1)


def bx_fields(w: int) -> dict | None:
    # BX: cond 0001 0010 1111 1111 1111 0001 Rm
    if (w & 0x0FFFFFF0) != 0x012FFF10:
        return None
    return {"cond": (w >> 28) & 0xF, "rm": w & 0xF}


def ldr_literal(w: int, at: int) -> tuple[int, int] | None:
    """LDR Rt,[pc,#imm12] -> (rt, va_of_literal)."""
    if (w >> 28) != 0xE or ((w >> 25) & 0x7) != 0b010:
        return None
    # P=1 (bit24), U=1 (bit23), B=0 (bit22), W=0 (bit21), L=1 (bit20)
    if not (
        ((w >> 24) & 1) == 1
        and ((w >> 23) & 1) == 1
        and ((w >> 22) & 1) == 0
        and ((w >> 21) & 1) == 0
        and ((w >> 20) & 1) == 1
    ):
        return None
    if ((w >> 16) & 0xF) != 0xF:     # Rn = pc
        return None
    return (w >> 12) & 0xF, at + 8 + (w & 0xFFF)


def string_at(buf: bytes, foff: int, n: int = 32) -> bytes:
    return buf[foff : foff + n].split(b"\x00", 1)[0]


def main() -> int:
    raw = BIN.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    print("T-022 CP15/MPIDR audit (read-only, no execution)")
    print(f"input      : {BIN}")
    print(f"size       : {len(raw)} (expected {SIZE})")
    print(f"sha256     : {digest}")
    print(f"original   : [0x{ORIG_START:X}, 0x{ORIG_START + len(raw):X})")
    check("input size", len(raw) == SIZE, f"{len(raw)}")
    check("input sha256", digest == SHA256, digest)

    # ---------------------------------------------------------------- C2
    # Tiny raw-byte audit: the three words named by the claim.
    expected = {
        0xEC0: 0xEE101FB0,   # mrc p15,0,r1,c0,c0,5
        0xF3C: 0xEE100FB0,   # mrc p15,0,r0,c0,c0,5
        0x1494: 0xEE103FB0,  # mrc p15,0,r3,c0,c0,5
    }
    print("\n== named words ==")
    for f, exp in expected.items():
        got = word(raw, f)
        d = cp15_fields(got)
        print(
            f"  f=0x{f:04X} VA=0x{va(f):08X} orig=0x{orig(f):08X} "
            f"word=0x{got:08X} expected=0x{exp:08X} "
            f"{'MRC' if d and d['L'] else 'MCR'} "
            f"p{d['coproc']},{d['opc1']},r{d['rt']},c{d['crn']},c{d['crm']},{d['opc2']} "
            f"-> {c0c0_name(d)}"
        )
        check(f"C2 word f=0x{f:X} == 0x{exp:08X}", got == exp, f"got 0x{got:08X}")
        check(
            f"C2 f=0x{f:X} selector is p15,opc1=0,CRn=c0,CRm=c0,opc2=5",
            bool(d)
            and d["coproc"] == 15
            and d["opc1"] == 0
            and d["crn"] == 0
            and d["crm"] == 0
            and d["opc2"] == 5
            and d["L"] == 1,
            repr(d),
        )

    # Whole-image census of MRC p15,0,<Rt>,c0,c0,<opc2>. A file is not a
    # runtime trace; this only shows which selector values the image encodes.
    census: dict[int, list[int]] = {}
    for f in range(0, len(raw) - 3, 4):
        d = cp15_fields(word(raw, f))
        if (
            d
            and d["L"] == 1
            and d["coproc"] == 15
            and d["opc1"] == 0
            and d["crn"] == 0
            and d["crm"] == 0
        ):
            census.setdefault(d["opc2"], []).append(f)
    print("\n== image census: MRC p15,0,Rt,c0,c0,opc2 ==")
    for opc2 in sorted(census):
        offs = census[opc2]
        near = [f for f in offs if f < 0x1800]
        print(
            f"  opc2={opc2} ({c0c0_name({'coproc':15,'opc1':0,'crn':0,'crm':0,'opc2':opc2})})"
            f": {len(offs)} occurrence(s); in [0,0x1800): "
            + (", ".join(f"0x{f:X}" for f in near) if near else "none")
        )
    check(
        "C1/C2 all three named words are opc2=5, none opc2=0",
        all(cp15_fields(word(raw, f))["opc2"] == 5 for f in expected),
        "",
    )
    check(
        "C3 no MIDR (opc2=0/4/7) read anywhere below f=0x1800",
        not [f for f in census.get(0, []) + census.get(4, []) + census.get(7, []) if f < 0x1800],
        "",
    )

    # ------------------------------------------------------------- gates
    print("\n== gate instructions ==")

    # Reset entry: vector word 0 branches to 0x40000EC0, which reads MPIDR.
    w_vec0 = word(raw, 0x0)
    t_vec0 = b_target(w_vec0, BASE)[0]
    print(f"  vector[0] f=0x0 word=0x{w_vec0:08X} b->0x{t_vec0:08X}")
    check("C3 reset vector word 0 targets 0x40000EC0", t_vec0 == va(0xEC0), f"0x{t_vec0:08X}")

    # Reset entry: MPIDR -> r1, then r1[1:0] used for the per-core stack.
    w_ec0 = word(raw, 0xEC0)
    w_ecc = word(raw, 0xECC)
    check("C3 reset entry reads MPIDR into r1", cp15_fields(w_ec0)["rt"] == 1, "")
    w_ed0 = word(raw, 0xED0)
    check(
        "C3 reset entry immediately tests r1,#3 (ands r1,r1,#3)",
        w_ecc == 0xE2111003,
        f"word 0x{w_ecc:08X} at f=0xECC",
    )
    # 0xE04DD581: SUB sp,sp,r1,LSL #11 (capstone corroborates). The reset code
    # consumes the tested affinity bits to displace the initial stack.
    check(
        "C3 reset entry uses r1 to offset sp (word 0xE04DD581)",
        w_ed0 == 0xE04DD581,
        f"word 0x{w_ed0:08X} at f=0xED0",
    )

    # The image's own helper/convention: MPIDR&3 returned by 0x40002BB4, and
    # two boot-path sites compare it to exactly 1. This is software convention,
    # not proof of the fitted core count or of runtime execution.
    w_2bb4, w_2bb8, w_2bbc = word(raw, 0x2BB4), word(raw, 0x2BB8), word(raw, 0x2BBC)
    w_3270, w_3274, w_3278 = word(raw, 0x3270), word(raw, 0x3274), word(raw, 0x3278)
    print(
        f"  0x2BB4={w_2bb4:08X} {w_2bb8:08X} {w_2bbc:08X} (MPIDR&3; bx lr); "
        f"0x3270..0x3278={w_3270:08X} {w_3274:08X} {w_3278:08X}"
    )
    check(
        "C3 0x40002BB4 is mrc p15,0,r0,c0,c0,5; and r0,r0,#3; bx lr",
        w_2bb4 == 0xEE100FB0 and w_2bb8 == 0xE2000003 and w_2bbc == 0xE12FFF1E,
        "",
    )
    check(
        "C3 boot site 0x3270 compares MPIDR&3 with exactly 1 (software convention)",
        w_3270 == 0xEE103FB0 and w_3274 == 0xE2033003 and w_3278 == 0xE3530001,
        "",
    )

    # Reset split: ands r0,r0,#3 / bne 0xF4C / b 0xF7C
    w_f40, w_f44, w_f48 = word(raw, 0xF40), word(raw, 0xF44), word(raw, 0xF48)
    t_f44 = b_target(w_f44, va(0xF44))[0]
    t_f48 = b_target(w_f48, va(0xF48))[0]
    print(
        f"  0xF3C MPIDR->r0; 0xF40=0x{w_f40:08X}; "
        f"0xF44 bne->0x{t_f44:08X}; 0xF48 b->0x{t_f48:08X}"
    )
    check("C3 0xF40 is ands r0,r0,#3", w_f40 == 0xE2100003, f"0x{w_f40:08X}")
    check("C3 0xF44 is BNE to 0xF4C (nonzero path)", w_f44 == 0x1A000000 and t_f44 == va(0xF4C), "")
    check("C3 0xF48 is B to 0xF7C (zero path)", w_f48 == 0xEA00000B and t_f48 == va(0xF7C), "")

    # Nonzero path: load hook word [0x40000060], bxne r0.
    w_f4c, w_f50, w_f54, w_f58 = (
        word(raw, 0xF4C),
        word(raw, 0xF50),
        word(raw, 0xF54),
        word(raw, 0xF58),
    )
    lit = ldr_literal(w_f4c, va(0xF4C))
    pool_slot = lit[1] if lit else -1
    hook_addr = word(raw, pool_slot - BASE) if lit else 0
    hook = word(raw, hook_addr - BASE) if hook_addr else 0
    print(
        f"  0xF4C ldr r0,[0x{pool_slot:08X}]=0x{hook_addr:08X}; "
        f"0xF50 ldr r0,[r0]=0x{hook:08X}; "
        f"0xF54 cmp r0,#0; 0xF58=0x{w_f58:08X} bxne r0"
    )
    check(
        "C3 0xF4C loads pool slot 0x40000F78",
        lit is not None and pool_slot == 0x40000F78,
        f"0x{pool_slot:X}",
    )
    check("C3 0xF50 is ldr r0,[r0]", w_f50 == 0xE5900000, f"0x{w_f50:08X}")
    check("C3 hook pointer word is 0x40000060", hook_addr == 0x40000060, f"0x{hook_addr:08X}")
    check("C3 [0x40000060] holds 0x4000148C (AMP entry)", hook == 0x4000148C, f"0x{hook:08X}")
    check("C3 0xF54 is cmp r0,#0", w_f54 == 0xE3500000, f"0x{w_f54:08X}")
    check(
        "C3 0xF58 is BXNE r0 (conditional indirect branch)",
        bx_fields(w_f58) == {"cond": 0x1, "rm": 0},
        f"0x{w_f58:08X}",
    )

    # Zero path tail.
    w_1030, w_1034 = word(raw, 0x1030), word(raw, 0x1034)
    t_1034 = b_target(w_1034, va(0x1034))[0]
    print(f"  0x1030=0x{w_1030:08X}; 0x1034 b->0x{t_1034:08X}")
    check("C3 zero-path tail 0x1030 is mov r0,#0xF", w_1030 == 0xE3A0000F, f"0x{w_1030:08X}")
    check("C3 zero-path tail branches to 0x400037E8", t_1034 == 0x400037E8, f"0x{t_1034:08X}")

    # AMP entry self-gate: tst r3,#3 / bne 0x14AC.
    w_1494, w_1498, w_149c = word(raw, 0x1494), word(raw, 0x1498), word(raw, 0x149C)
    t_149c = b_target(w_149c, va(0x149C))[0]
    print(
        f"  0x1494 MPIDR->r3; 0x1498=0x{w_1498:08X}; "
        f"0x149C bne->0x{t_149c:08X}"
    )
    check("C3 0x1498 is tst r3,#3", w_1498 == 0xE3130003, f"0x{w_1498:08X}")
    check(
        "C3 0x149C is BNE into AMP body 0x14AC (nonzero only)",
        w_149c == 0x1A000002 and t_149c == va(0x14AC),
        f"0x{t_149c:08X}",
    )

    # Non-AMP branch (fall-through at 0x14A0) loads an error string and
    # branches away; the AMP branch at 0x14AC loads the [CPU1] string.
    w_14a0, w_14ac = word(raw, 0x14A0), word(raw, 0x14AC)
    l_14a0 = ldr_literal(w_14a0, va(0x14A0))
    l_14ac = ldr_literal(w_14ac, va(0x14AC))
    s_ptr = word(raw, l_14ac[1] - BASE) if l_14ac else 0
    e_ptr = word(raw, l_14a0[1] - BASE) if l_14a0 else 0
    s_amp = string_at(raw, s_ptr - BASE, 48) if s_ptr else b""
    s_err = string_at(raw, e_ptr - BASE, 48) if e_ptr else b""
    print(f"  0x14A0 error string ptr -> 0x{e_ptr:08X} {s_err!r}")
    print(f"  0x14AC amp string ptr   -> 0x{s_ptr:08X} {s_amp!r}")
    check(
        "C3 zero/low path prints an error string, nonzero path names amp_boot_main",
        b"amp_boot_main" in s_amp and s_amp != s_err,
        f"{s_err!r} / {s_amp!r}",
    )

    # ------------------------------------------------- destination labels
    # Minimal independent corroboration that the zero path's target is the
    # RTOS/scheduler handoff chain (details validated in T-017/T-019).
    w_3b48 = word(raw, 0x3B48)
    t_3b48 = b_target(w_3b48, va(0x3B48))[0]
    v = [word(raw, 0x1F8CC + 4 * i) for i in range(3)]
    t_veneer = b_target(v[2], va(0x1F8D4))[0]
    print(
        f"  0x3B48 b->0x{t_3b48:08X}; veneer 0x1F8CC words "
        f"{' '.join(f'0x{x:08X}' for x in v)} -> b 0x{t_veneer:08X}"
    )
    check("C3 zero-path target 0x400037E8 branches to veneer 0x4001F8CC", t_3b48 == 0x4001F8CC, "")
    check(
        "C3 veneer stores r0 and branches to scheduler 0x40049D88",
        v[0] == 0xE59F3004 and v[1] == 0xE5830000 and t_veneer == 0x40049D88,
        "",
    )

    # ------------------------------------------------- negative controls
    print("\n== negative controls ==")
    nc1_ok = True
    for f in expected:
        for delta in (-1, 1, 2):
            w = word(raw, f + delta)
            d = cp15_fields(w)
            if d and d["opc2"] == 5 and d["coproc"] == 15 and d["crn"] == 0 and d["crm"] == 0:
                nc1_ok = False
    print(f"  NC1 shifted-by-1/2-byte reads do not reproduce the selector: {nc1_ok}")
    check("NC1 misaligned control", nc1_ok, "")

    synth = 0xEE100F10  # same MRC, Rt=r0, but opc2=000 (bits[7:5]=000)
    d_synth = cp15_fields(synth)
    print(
        f"  NC2 synthetic 0x{synth:08X} decodes as {c0c0_name(d_synth)}; "
        f"actual word 0x{expected[0xF3C]:08X} -> {c0c0_name(cp15_fields(expected[0xF3C]))}"
    )
    check(
        "NC2 synthetic opc2=0 decodes as MIDR and differs from actual",
        c0c0_name(d_synth) == "MIDR" and synth != expected[0xF3C],
        "",
    )

    # Base invariance: a base shift moves the numeric target by exactly the
    # same amount, so the gate sense (taken/not-taken) and relative distance
    # do not depend on 0x40000000.
    t0 = b_target(w_f44, 0xF44)[0]
    t0b = b_target(w_f44, BASE + 0xF44)[0]
    print(f"  NC3 base shift: target(base=0)=0x{t0:X}, target(base=0x40000000)=0x{t0b:X}")
    check("NC3 base-invariant branch offset", t0b - t0 == BASE, "")

    # Optional corroborating mnemonics (not used for any assertion).
    try:
        import capstone  # type: ignore

        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
        print("\n== capstone corroboration (informational only) ==")
        for f in (0xEC0, 0xECC, 0xED0, 0xF3C, 0xF40, 0xF44, 0xF48, 0xF4C, 0xF54, 0xF58,
                  0x1030, 0x1034, 0x1494, 0x1498, 0x149C):
            chunk = raw[f : f + 4]
            txt = "; ".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(chunk, va(f)))
            print(f"  0x{va(f):08X}: {txt}")
        print(f"  capstone {capstone.__version__}")
    except Exception as exc:  # pragma: no cover - informational only
        print(f"\n  (capstone corroboration unavailable: {exc})")

    # ------------------------------------------------------------ summary
    failed = [(n, d) for n, ok, d in CHECKS if not ok]
    print("\n== assertion summary ==")
    print(f"  {len(CHECKS) - len(failed)}/{len(CHECKS)} assertions passed")
    for n, d in failed:
        print(f"  FAIL: {n} ({d})")
    if failed:
        print("\nRESULT: FAIL")
        return 1
    print("\nRESULT: PASS (all scripted assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
