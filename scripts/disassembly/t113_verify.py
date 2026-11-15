#!/usr/bin/env python3
"""T-113 verification harness (read-only).

Checks the raw instruction bytes and decoded text behind the T-113 report.
Independent of the Ghidra index for strategy; uses xhalf for the hash-gated
slice and Capstone 5.0.7 as an independent A32 decoder.

Every range is a 4-byte instruction word at an explicit VA; the APP mapping is
VA = 0x40000000 + file_offset (PROVISIONAL base, inherited).

Run: python3 scripts/disassembly/t113_verify.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

PASS = 0
FAIL = 0


def check(ok, name, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}" + (f"  [{detail}]" if detail else ""))
    else:
        FAIL += 1
        print(f"FAIL {name}  [{detail}]")


def main():
    import hashlib

    sl = xhalf.load_slice("app")
    sl.verify()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def raw(va, n=4):
        return sl.read(sl.va_to_off(va), n)

    def dec(va):
        for ins in md.disasm(raw(va), va):
            return ins
        return None

    def word(va):
        return int.from_bytes(raw(va), "little")

    # ---- inputs -----------------------------------------------------------
    check(sl.sha256 == APP_SHA, "HASH-APP", sl.sha256)
    check(sl.size == 14_910_464, "SIZE-APP", hex(sl.size))
    idx_path = Path(xhalf.find_repo_root()) / "research/tooling/firmware-2.00-app-index.json"
    check(hashlib.sha256(idx_path.read_bytes()).hexdigest() == INDEX_SHA,
          "HASH-INDEX", str(idx_path))

    # ---- byte-level instruction assertions -------------------------------
    # (va, little-endian raw bytes as they appear in the file, mnemonic, op_str fragment)
    insns = [
        # CDSP state copy: [state+0xf0..0xfc] -> sp+0x78..0x84
        (0x40194004, "243096e5", "ldr", "r3, [r6, #0x24]"),
        (0x40194008, "78c08de2", "add", "ip, sp, #0x78"),
        (0x4019400c, "144193e5", "ldr", "r4, [r3, #0x114]"),
        (0x40194010, "f03083e2", "add", "r3, r3, #0xf0"),
        (0x40194014, "0f0093e8", "ldm", "r3, {r0, r1, r2, r3}"),
        (0x40194018, "0f008ce8", "stm", "ip, {r0, r1, r2, r3}"),
        (0x40194020, "ec61feeb", "bl", "#0x4012c7d8"),
        (0x40194020, "ec61feeb", "bl", "#0x4012c7d8"),
        # first gate (+0x140) and second gate (+0x148)
        (0x40194644, "403195e5", "ldr", "r3, [r5, #0x140]"),
        (0x4019464c, "c101000a", "beq", "#0x40194d58"),
        (0x40194e54, "482195e5", "ldr", "r2, [r5, #0x148]"),
        (0x40194e58, "000052e3", "cmp", "r2, #0"),
        (0x40194e5c, "0270a001", "moveq", "r7, r2"),
        (0x40194e60, "5d00000a", "beq", "#0x40194fdc"),
        # argument setup and call of the slot invoker
        (0x40194e88, "0400a0e1", "mov", "r0, r4"),
        (0x40194e8c, "78709de5", "ldr", "r7, [sp, #0x78]"),
        (0x40194e90, "e227ffeb", "bl", "#0x4015ee20"),
        (0x40194e94, "84309de5", "ldr", "r3, [sp, #0x84]"),
        (0x40194e98, "0020a0e1", "mov", "r2, r0"),
        (0x40194e9c, "00308de5", "str", "r3, [sp]"),
        (0x40194ea0, "043095e5", "ldr", "r3, [r5, #4]"),
        (0x40194ea4, "0710a0e1", "mov", "r1, r7"),
        (0x40194ea8, "04308de5", "str", "r3, [sp, #4]"),
        (0x40194eac, "083095e5", "ldr", "r3, [r5, #8]"),
        (0x40194eb0, "0400a0e1", "mov", "r0, r4"),
        (0x40194eb4, "08308de5", "str", "r3, [sp, #8]"),
        (0x40194eb8, "80309de5", "ldr", "r3, [sp, #0x80]"),
        (0x40194ebc, "6268ffeb", "bl", "#0x4016f04c"),
        # slot invoker body
        (0x4016f08c, "14108de2", "add", "r1, sp, #0x14"),
        (0x4016f090, "3c20a0e3", "mov", "r2, #0x3c"),
        (0x4016f094, "1499feeb", "bl", "#0x401154ec"),
        (0x4016f0b8, "c6f5feeb", "bl", "#0x4012c7d8"),
        (0x4016f114, "1620dde5", "ldrb", "r2, [sp, #0x16]"),
        (0x4016f118, "0110a0e3", "mov", "r1, #1"),
        (0x4016f11c, "29c5fdeb", "bl", "#0x400e05c8"),
        (0x4016f124, "1300cde5", "strb", "r0, [sp, #0x13]"),
        (0x4016f130, "3932dae5", "ldrb", "r3, [sl, #0x239]"),
        (0x4016f140, "48519a15", "ldrne", "r5, [sl, #0x148]"),
        (0x4016f144, "48519605", "ldreq", "r5, [r6, #0x148]"),
        (0x4016f164, "0d30a0e1", "mov", "r3, sp"),
        (0x4016f168, "0720a0e1", "mov", "r2, r7"),
        (0x4016f16c, "0810a0e1", "mov", "r1, r8"),
        (0x4016f170, "0400a0e1", "mov", "r0, r4"),
        (0x4016f174, "35ff2fe1", "blx", "r5"),
        # CFA derivation helper (bit1 -> xor 1, bit2 -> +2 mod 4)
        (0x400e05e0, "02008012", "addne", "r0, r0, #2"),
        (0x400e05e4, "03000012", "andne", "r0, r0, #3"),
        (0x400e05ec, "01002012", "eorne", "r0, r0, #1"),
        # registration of ViewCB_RawData into table[0]+0x148
        (0x404a5f14, "0110a0e3", "mov", "r1, #1"),
        (0x404a5f18, "c4209fe5", "ldr", "r2, [pc, #0xc4]"),
        (0x404a5f1c, "4d7ef3eb", "bl", "#0x40185858"),
        (0x401ad97c, "91fbfdeb", "bl", "#0x4012c7c8"),
        (0x401ad984, "05f19f97", "ldrls", "pc, [pc, r5, lsl #2]"),
        (0x401ad9fc, "484180e5", "str", "r4, [r0, #0x148]"),
        # ViewCB_RawData descriptor arithmetic + CFA table
        (0x4049f160, "1330d5e5", "ldrb", "r3, [r5, #0x13]"),
        (0x4049f164, "7f3003e2", "and", "r3, r3, #0x7f"),
        (0x4049f16c, "03f19f97", "ldrls", "pc, [pc, r3, lsl #2]"),
        (0x4049f1c8, "b230cde1", "strh", "r3, [sp, #2]"),
        (0x4049f1cc, "5bf001eb", "bl", "#0x4051b340"),
        (0x4049f1e8, "5f0102eb", "bl", "#0x4051f76c"),
        (0x4049f20c, "d6bbf8eb", "bl", "#0x402ce16c"),
        (0x4049f21c, "c15004eb", "bl", "#0x405b3528"),
        (0x4049f230, "4d0102eb", "bl", "#0x4051f76c"),
        # raw-save mode gate
        (0x4051f76c, "0c309fe5", "ldr", "r3, [pc, #0xc]"),
        (0x4051f770, "b437d3e1", "ldrh", "r3, [r3, #0x74]"),
        (0x4051f774, "000053e3", "cmp", "r3, #0"),
        (0x4051f778, "1eff2f01", "bxeq", "lr"),
        (0x4051f77c, "a3feffea", "b", "#0x4051f210"),
        # boot clone: memcpy(dst=table[4+i], src=table[i], 0x2a8)
        (0x4012c47c, "78309fe5", "ldr", "r3, [pc, #0x78]"),
        (0x4012c480, "aa2fa0e3", "mov", "r2, #0x2a8"),
        (0x4012c484, "040193e7", "ldr", "r0, [r3, r4, lsl #2]"),
        (0x4012c488, "bf71fbeb", "bl", "#0x40008b8c"),
        (0x40008bac, "7010b1e8", "ldm", "r1!, {r4, r5, r6, ip}"),
        (0x40008bb0, "7010a0e8", "stm", "r0!, {r4, r5, r6, ip}"),
        # rawBit getter reads bank B; setter writes bank A object 0
        (0x4015ee24, "6b36ffeb", "bl", "#0x4012c7d8"),
        (0x4015ee28, "f03190e5", "ldr", "r3, [r0, #0x1f0]"),
        (0x4015ee2c, "ec0090e5", "ldr", "r0, [r0, #0xec]"),
        (0x4015ee4c, "5d36ffeb", "bl", "#0x4012c7c8"),
        (0x4015ee50, "f04180e5", "str", "r4, [r0, #0x1f0]"),
    ]
    for va, expect_bytes, mn, frag in insns:
        ok = raw(va).hex() == expect_bytes
        ins = dec(va)
        ok2 = ins is not None and ins.mnemonic.startswith(mn) and frag in ins.op_str
        check(ok and ok2, f"WORD {va:#010x}",
              f"bytes={raw(va).hex()} expect={expect_bytes} "
              f"text='{ins.mnemonic if ins else '?'} {ins.op_str if ins else ''}'")

    # ---- branch targets recomputed mechanically --------------------------
    for site, target in [(0x40194020, 0x4012C7D8), (0x40194e90, 0x4015EE20),
                         (0x40194ebc, 0x4016F04C), (0x4016f094, 0x401154EC),
                         (0x4016f11c, 0x400E05C8), (0x404a5f1c, 0x40185858),
                         (0x401ad97c, 0x4012C7C8), (0x4049f1cc, 0x4051B340),
                         (0x4049f1e8, 0x4051F76C), (0x4049f20c, 0x402CE16C),
                         (0x4049f21c, 0x405B3528), (0x4049f230, 0x4051F76C),
                         (0x4012c488, 0x40008B8C), (0x4015ee24, 0x4012C7D8),
                         (0x4015ee4c, 0x4012C7C8)]:
        w = word(site)
        got = xhalf.branch_target(w, site)
        check(got == target, f"BLTGT {site:#010x}", f"got {got:#x} want {target:#x}")

    # ---- data words ------------------------------------------------------
    words = [
        (0x4049f174, 0x4049F184), (0x4049f178, 0x4049F194),
        (0x4049f17c, 0x4049F19C), (0x4049f180, 0x4049F1AC),
        (0x401ad98c, 0x401AD9F4), (0x401ad990, 0x401AD9FC),
        (0x404a5fe4, 0x4049F0C8),   # ViewCB_RawData literal in 0x404A5EAC pool
        (0x404a5d8c, 0x4049F0C8),   # wrapper 0x404A5D74 pool
        (0x4060f640, 0x4049F0C8),   # wrapper 0x4060F61C pool
    ]
    for va, want in words:
        check(word(va) == want, f"DATA {va:#010x}", f"got {word(va):#x} want {want:#x}")

    # CDSP event table record #1 (16 bytes at 0x40D737AC) and its head
    rec = [word(0x40D737AC + 4 * i) for i in range(4)]
    check(rec == [0x202, 0x285, 0x40193FF8, 0xFFFFFFFE], "DATA CDSP-record-1", str([hex(x) for x in rec]))
    check(word(0x40D7379C) == 0x200, "DATA CDSP-record-0-id", hex(word(0x40D7379C)))
    check(word(0x40D737A4) == 0x4019154C, "DATA CDSP-record-0-handler", hex(word(0x40D737A4)))

    # constructor initialises the per-object +0x148 slot to 0 (r3 = 0 at that point)
    # and clones the 0x2a8-byte object to bank B.
    check(word(0x4012c2ec) == 0xE3A03000, "DATA constructor r3=0", hex(word(0x4012c2ec)))
    check(word(0x4012c388) == 0xE5813148, "DATA constructor str +0x148", hex(word(0x4012c388)))
    check(word(0x4012c4fc) == 0x40B02164, "DATA clone dst table+0x10", hex(word(0x4012c4fc)))

    # ---- bounds / reachability census ------------------------------------
    blob = sl.read(0, sl.size)
    import struct

    def branch_targets_to(t):
        out = []
        for i in range(0, sl.size, 4):
            va = 0x40000000 + i
            w = struct.unpack_from("<I", blob, i)[0]
            try:
                if xhalf.branch_target(w, va) == t and ((w >> 25) & 7) == 5:
                    out.append((va, "blx" if ((w >> 28) & 0xF) == 0xF else ("bl" if (w >> 24) & 1 else "b")))
            except Exception:
                pass
        return out

    def word_refs(t):
        return [0x40000000 + i for i in range(0, sl.size - 3, 4)
                if struct.unpack_from("<I", blob, i)[0] == t]

    check(branch_targets_to(0x4049F0C8) == [], "NEG no branch to ViewCB", str(branch_targets_to(0x4049F0C8)))
    check(branch_targets_to(0x40193FF8) == [], "NEG no branch to raw handler", str(branch_targets_to(0x40193FF8)))
    check([x for x in branch_targets_to(0x4016F04C)] == [(0x40194EBC, "bl")],
          "EDGE sole caller of slot invoker", str(branch_targets_to(0x4016F04C)))
    check(len(word_refs(0x4049F0C8)) == 3, "REF ViewCB stored 3x", str([hex(x) for x in word_refs(0x4049F0C8)]))

    # the only BLX in the invoker is the +0x148/+0x14C-family dispatch at 0x4016F174
    blx = []
    for va in range(0x4016F04C, 0x4016F1AC, 4):
        ins = dec(va)
        if ins and ins.mnemonic == "blx":
            blx.append((va, ins.op_str))
    check(blx == [(0x4016F174, "r5")], "EDGE invoker blx", str(blx))

    # ViewCB has no direct caller (bounded: whole-image A32 BL/BLX(imm) census)
    check(branch_targets_to(0x4049F0C8) == [], "NEG ViewCB BL/BLX census")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
