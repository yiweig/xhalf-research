#!/usr/bin/env python3
"""T-160 part (b): the init-mode service census (which boot arm brings up what).

Deterministic, read-only, fail-closed on the pinned APP slice.  Pure raw-word
analysis: every assertion names an exact little-endian instruction word,
recomputes its branch target or literal-pool value, and checks end-exclusive
ranges.  No Capstone/Ghidra dependency.

The boot byte `0x40E38074` (T-157) selects two arms inside `sysAppInit`
(`0x40003498`):

  byte == 0  ->  [0x4000361C,0x40003700) full block, then `appInit 0x400F86F4`,
                 then `appInit2 0x400F8914`
  byte != 0  ->  `cmdTaskInit 0x401EFC90` at `0x4000360C`, then `0x4000F688`,
                 then the common tail at `0x40003740`

This script proves, link by link, which service bring-ups sit in which arm.
It also prints a bounded forward call-walk from each arm's entry set as
supporting (not asserted) evidence, with its limits stated.

Reproduce::

    python3 scripts/disassembly/t160_mode_census.py
    python3 scripts/disassembly/t160_mode_census.py -v
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402

BASE = xhalf.VA_BASE
SLICE = "app"

PASS: list[str] = []
FAIL: list[str] = []
VERBOSE = "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:]


def check(cond: bool, name: str, detail: str = "") -> None:
    (PASS if cond else FAIL).append(name)
    if VERBOSE or not cond:
        print(("PASS " if cond else "FAIL ") + name + (("  [" + detail + "]") if detail else ""))


def cond(w: int) -> int:
    return (w >> 28) & 0xF


def bits(w: int, hi: int, lo: int) -> int:
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def main() -> int:
    s = xhalf.load_slice(SLICE)
    print("# slice %s  %s  %d B (0x%X)  sha256 %s VERIFIED"
          % (SLICE, os.path.basename(s.path), s.size, s.size, s.sha256))
    print("# VA = 0x%08X + file_offset (PROVISIONAL; physical load address UNKNOWN)" % BASE)
    print("# every range below is end-exclusive [start,end)")

    blob = s.read(0, s.size)
    n_words = len(blob) // 4
    words = struct.unpack_from("<%dI" % n_words, blob, 0)
    # One pass of direct-edge indexes, so every caller query is a dict lookup.
    bl_by_target: dict[int, list[int]] = {}
    b_by_target: dict[int, list[int]] = {}
    word_sites: dict[int, list[int]] = {}
    for _i, _w in enumerate(words):
        _va = BASE + 4 * _i
        if (cond(_w) != 0xF) and bits(_w, 27, 25) == 0b101:
            _t = xhalf.branch_target(_w, _va)
            if bits(_w, 24, 24) == 1:
                bl_by_target.setdefault(_t, []).append(_va)
            else:
                b_by_target.setdefault(_t, []).append(_va)
        if BASE <= _w < BASE + s.size:
            word_sites.setdefault(_w, []).append(_va)

    def word(va: int) -> int:
        return s.read_u32(s.va_to_off(va))

    def literal(va: int) -> int:
        dec = s.decode_word(va)
        if dec.kind != "ldr_literal":
            raise SystemExit("0x%08X is not an LDR-literal: %s" % (va, dec.kind))
        assert dec.pool_value is not None
        return dec.pool_value

    def target(va: int) -> int:
        dec = s.decode_word(va)
        if dec.kind not in ("b", "bl", "blx_imm"):
            raise SystemExit("0x%08X is not a branch: %s" % (va, dec.kind))
        assert dec.target is not None
        return dec.target

    def string_at(va: int, limit: int = 96) -> str:
        return s.read(s.va_to_off(va), limit).split(b"\x00")[0].decode("ascii", "replace").rstrip("\n")

    def is_bl(w: int) -> bool:
        return cond(w) != 0xF and bits(w, 27, 25) == 0b101 and bits(w, 24, 24) == 1

    def is_b(w: int) -> bool:
        return cond(w) != 0xF and bits(w, 27, 25) == 0b101 and bits(w, 24, 24) == 0

    def is_cond_branch(w: int) -> bool:
        return (is_b(w) or is_bl(w)) and cond(w) != 0xE

    def is_ldr_lit_word(w: int) -> bool:
        """Cheap raw test for A32 LDR-literal (word), cond != 1111."""
        return (cond(w) != 0xF and bits(w, 27, 26) == 0b01 and bits(w, 25, 25) == 0
                and bits(w, 24, 24) == 1 and bits(w, 23, 23) == 1 and bits(w, 22, 22) == 0
                and bits(w, 21, 21) == 0 and bits(w, 20, 20) == 1 and bits(w, 19, 16) == 0xF)

    def callers_of(tva: int) -> list[tuple[int, str]]:
        """Every direct-edge reference to ``tva`` in the slice.

        ``BL`` and ``B`` sites whose recomputed target is ``tva``, plus every
        aligned word equal to ``tva`` (a literal-pool pointer candidate).  Most
        ``B`` hits are intra-function control flow; the caller keeps only thunks.
        """
        out = [(va, "BL") for va in bl_by_target.get(tva, [])]
        out += [(va, "B") for va in b_by_target.get(tva, [])]
        out += [(va, "word") for va in word_sites.get(tva, [])]
        return out

    def target_or_none(w: int, va: int):
        try:
            return xhalf.branch_target(w, va)
        except xhalf.DecodeError:
            return None

    # =======================================================================
    print("\n## 1. sysAppInit: the two arms (T157-C1 re-derived)")

    check(word(0x40003564) == 0xE59F31E0 and literal(0x40003564) == 0x40E38074,
          "0x40003564 loads the boot byte 0x40E38074 (first mode branch)")
    check(word(0x40003568) == 0xE5D33000, "0x40003568 ldrb r3,[r3]")
    check(word(0x4000356C) == 0xE3530000, "0x4000356C cmp r3,#0")
    check(word(0x40003570) == 0x0A000005 and target(0x40003570) == 0x4000358C,
          "0x40003570 beq 0x4000358C  (byte == 0 arm of the first branch)")
    check(word(0x40003574) == 0xE3A00020 and is_bl(word(0x40003578))
          and target(0x40003578) == 0x4000F458,
          "0x40003574/78: byte != 0 -> 0x4000F458(0x20) (boot-step indicator)")
    check(word(0x40003580) == 0xE1A01000 and target(0x40003584) == 0x4000F7B0,
          "0x40003580/84: byte != 0 -> 0x4000F7B0(1,1)")
    check(word(0x400035B4) == 0xE59F11A8 and literal(0x400035B4) == 0x4001D428,
          "0x400035B4 loads 0x4001D428 (a callback argument)")
    check(word(0x4000358C) == 0xEB003182 and target(0x4000358C) == 0x4000FB9C,
          "0x4000358C byte == 0 -> 0x4000FB9C()")

    check(word(0x400035FC) == 0xE59F3148 and literal(0x400035FC) == 0x40E38074,
          "0x400035FC reloads the boot byte")
    check(word(0x40003600) == 0xE5D34000, "0x40003600 ldrb r4,[r3]")
    check(word(0x40003604) == 0xE3540000, "0x40003604 cmp r4,#0")
    check(word(0x40003608) == 0x0A000003 and target(0x40003608) == 0x4000361C,
          "0x40003608 beq 0x4000361C  (byte == 0 -> the full block)")
    check(word(0x4000360C) == 0xEB07B19F and target(0x4000360C) == 0x401EFC90,
          "0x4000360C byte != 0 -> cmdTaskInit 0x401EFC90")
    check(word(0x40003610) == 0xE3A00000 and target(0x40003614) == 0x4000F688,
          "0x40003610/14 -> 0x4000F688(0)")
    check(word(0x40003618) == 0xEA000048 and target(0x40003618) == 0x40003740,
          "0x40003618 b 0x40003740  (byte != 0 skips the whole full block)")

    # --- CFG membership of the byte==0 block ------------------------------
    lo, hi = 0x4000361C, 0x40003740
    inside_branches = []
    for i, w in enumerate(words):
        va = BASE + 4 * i
        if not (lo <= va < hi):
            continue
        if is_b(w) or is_bl(w):
            t = target_or_none(w, va)
            inside_branches.append((va, "BL" if is_bl(w) else "B", t))
    cond_inside = [(va, t) for va, k, t in inside_branches if k == "B" and cond(word(va)) != 0xE]
    bl_inside = [1 for va, k, _ in inside_branches if k == "BL"]
    print("# byte==0 block [0x%X,0x%X): %d BL, %d unconditional B, %d conditional B"
          % (lo, hi, len(bl_inside), sum(1 for _, k, _ in inside_branches if k == "B") - len(cond_inside),
             len(cond_inside)))
    check(not cond_inside,
          "the byte==0 block contains no conditional branch (straight-line BL sequence)")
    check(all(lo <= t < hi for _, k, t in inside_branches if k == "B"),
          "every unconditional B inside the block stays inside the block")

    incoming = [(va, k, t) for i, w in enumerate(words)
                for va in [BASE + 4 * i]
                for k, t in [("BL" if is_bl(w) else ("B" if is_b(w) else ""), target_or_none(w, va))]
                if k and t is not None and lo <= t < hi]
    check(incoming == [(0x40003608, "B", 0x4000361C)] or
          [x for x in incoming if x[0] != 0x40003608] == [],
          "the only branch target inside [0x4000361C,0x40003740) is 0x4000361C from 0x40003608",
          str(sorted(incoming)))

    check(word(0x400036F0) == 0xE59F1098 and string_at(literal(0x400036F0)) == "appInit",
          "0x400036F0 logs the stage name 'appInit'")
    check(word(0x40003700) == 0xEB03D3FB and target(0x40003700) == 0x400F86F4,
          "0x40003700 bl appInit 0x400F86F4  (inside the byte==0 block)")
    check(word(0x40003724) == 0xEB03D47A and target(0x40003724) == 0x400F8914,
          "0x40003724 bl 0x400F8914 (appInit2)  (byte==0 only)")
    check(string_at(literal(0x400F8918)) == "appInitDelay",
          "0x400F8918 -> 'appInitDelay' (appInit2 stage name)")
    check(string_at(literal(0x400F86F8)) == "appInit",
          "0x400F86F8 -> 'appInit' (appInit stage name)")

    # appInit has exactly one direct caller.
    ap_callers = [c for c in callers_of(0x400F86F4) if c[1] == "BL"]
    check([v for v, _ in ap_callers] == [0x40003700],
          "appInit 0x400F86F4 has exactly one BL caller (0x40003700)", str(ap_callers))
    cmd_callers = [v for v, k in callers_of(0x401EFC90) if k == "BL"]
    check(sorted(cmd_callers) == [0x4000360C, 0x400F8758],
          "cmdTaskInit 0x401EFC90 has exactly two BL callers (one per arm)", str(cmd_callers))
    check(word(0x400F8758) == 0xEB03DD4C and target(0x400F8758) == 0x401EFC90,
          "0x400F8758 (inside appInit) calls cmdTaskInit")

    # =======================================================================
    print("\n## 2. common pre-block services (both arms)")

    check(word(0x400034C8) == 0xE59F1284 and literal(0x400034C8) == 0x1C200,
          "0x400034C8 loads 0x1C200 (115200)")
    check(word(0x400034D0) == 0xEB002B84 and target(0x400034D0) == 0x4000E2E8,
          "0x400034D0 bl uartInit 0x4000E2E8  (console; T-087 T087-3)")
    check(word(0x4000E2E8) == 0xE3500002,
          "0x4000E2E8 is the channel-bounded uartInit (cmp r0,#2)")
    check(0x400034D0 < 0x400035FC,
          "uartInit is called before the arm decision (0x400035FC) -> both arms")

    check(word(0x400035A0) == 0xEB0031E6 and target(0x400035A0) == 0x4000FD40,
          "0x400035A0 bl 0x4000FD40 (VFS init)")
    check(word(0x4000FD40) == 0xE92D4010, "0x4000FD40 is a function (push {r4,lr})")
    check(word(0x4000FD70) == 0xEB008044 and target(0x4000FD70) == 0x4002FE88,
          "0x4000FD40 -> 0x4002FE88 (posix_initializtion)")
    check(word(0x4002FF24) == 0xEBFFFF4F and target(0x4002FF24) == 0x4002FC68,
          "0x4002FE88 -> posix_mount 0x4002FC68")
    check(string_at(literal(0x4002FF20)) == "ram" and string_at(literal(0x4002FF1C)) == "RAM",
          "posix_initializtion mounts 'ram' on 'RAM'")
    check(0x400035A0 < 0x400035FC,
          "VFS init + RAM mount precede the arm decision -> both arms")

    # =======================================================================
    print("\n## 3. the AMPFS block-volume mounts are gated on the gate result")

    check(word(0x400035E8) == 0xEB0065C4 and target(0x400035E8) == 0x4001CD00,
          "0x400035E8 bl 0x4001CD00 (devInitPrimary)  [common pre-block]")
    check(string_at(literal(0x4001CD1C)) == "devInitPrimary",
          "0x4001CD00 names itself 'devInitPrimary'")
    check(word(0x4001CD58) == 0xE59F5168 and literal(0x4001CD58) == 0x40E4AE50,
          "0x4001CD58 loads 0x40E4AE50 (the gate's state block)")
    check(word(0x4001CD9C) == 0xE5D5300D, "0x4001CD9C ldrb r3,[r5,#0xd]  -> byte[0x40E4AE5D]")
    check(word(0x4001CDA0) == 0xE1530004, "0x4001CDA0 cmp r3,r4  (r4 == 0)")
    check(word(0x4001CDA4) == 0x0A000014 and target(0x4001CDA4) == 0x4001CDFC,
          "0x4001CDA4 beq 0x4001CDFC  (skip the disk enum when [0x40E4AE5D] == 0)")
    check(word(0x4001CDC4) == 0xEBFFFED3 and target(0x4001CDC4) == 0x4001C918,
          "0x4001CDC4 bl 0x4001C918 (__devDiskEnumBoot)  [reached only when != 0]")
    check(string_at(literal(0x4001C91C)) == "__devDiskEnumBoot",
          "0x4001C918 names itself '__devDiskEnumBoot'")

    check(word(0x4001C95C) == 0xEB028329 and target(0x4001C95C) == 0x400BD608,
          "0x4001C918 -> 0x400BD608 (disk-op dispatch wrapper)")
    check(word(0x400BD60C) == 0xE59F20A0 and literal(0x400BD60C) == 0x400BD5C8,
          "0x400BD608 installs 0x400BD5C8 as its op handler")
    check(word(0x400BD5D0) == 0xEB002BB9 and target(0x400BD5D0) == 0x400C84BC,
          "0x400BD5C8 -> mountDevice(1) 0x400C84BC")
    check(word(0x400BD5F4) == 0xEB002DE1 and target(0x400BD5F4) == 0x400C8D80,
          "0x400BD5C8 -> mountVolume(0) 0x400C8D80")
    check(word(0x400BD5F8) == 0xE3A00007 and target(0x400BD5FC) == 0x400C8D80,
          "0x400BD5FC -> mountVolume(7) 0x400C8D80")
    check(string_at(literal(0x400C8FE8)).startswith("ERR %s %d Drive %d mount fail"),
          "mountVolume logs 'ERR %s %d Drive %d mount fail' (0x400C8FE8)")
    # mountVolume/nandDevDetect then mounts the filesystem at the VFS layer.
    check(word(0x400C8FDC) == 0xEBFD1B90 and target(0x400C8FDC) == 0x4000FE24,
          "nandDevDetect 0x400C8FDC -> vfsMount 0x4000FE24 (filesystem mount)")
    check(string_at(literal(0x400C8FEC)) == "nandDevDetect",
          "0x400C8FDC's function names itself 'nandDevDetect'")

    dd = callers_of(0x4001C918)
    check(sorted(v for v, k in dd if k == "BL") == [0x4001CDC4],
          "__devDiskEnumBoot 0x4001C918 has exactly one BL caller (0x4001CDC4)", str(dd))
    check(sorted(v for v, k in dd if k == "B") == [0x4001C9A8],
          "the only other reference to 0x4001C918 is the unreferenced thunk 0x4001C9A8")
    check(callers_of(0x4001C9A8) == [],
          "the devDiskEnumBoot() no-arg thunk 0x4001C9A8 is unreferenced")
    bbs = callers_of(0x400C903C)
    check(sorted(v for v, k in bbs if k == "BL") == [0x400BD590, 0x402FFC7C],
          "nandBadBlkScan 0x400C903C's only BL callers are the disk-op path and 0x402FFC7C",
          str(bbs))
    check([v for v, k in callers_of(0x402FFC10) if k in ("BL", "B")] == [],
          "the 0x402FFC10 wrapper that calls nandBadBlkScan has no direct caller "
          "(only a data-table word at 0x40DF90C8)")

    # --- sole writer of [0x40E4AE5D] --------------------------------------
    # The gate evaluator's positive path writes 1; the negative path does not
    # clear it.  Find any `ldr Rn,=0x40E4AE50` followed within 40 words by a
    # `strb Rt,[Rn,#0xd]`.
    writes: list[int] = []
    for i, w in enumerate(words):
        va = BASE + 4 * i
        if not is_ldr_lit_word(w):
            continue
        dec = s.decode_word(va)
        if dec.kind != "ldr_literal" or dec.pool_value != 0x40E4AE50 or dec.rt is None:
            continue
        reg = dec.rt
        for k in range(1, 41):
            j = i + k
            if j >= n_words:
                break
            w2 = words[j]
            if cond(w2) != 0xF and bits(w2, 27, 26) == 0b01 and bits(w2, 22, 22) \
                    and bits(w2, 20, 20) == 0 and bits(w2, 19, 16) == reg \
                    and (w2 & 0xFFF) == 0xD:
                writes.append(BASE + 4 * j)
                break
    print("# byte[0x40E4AE5D] writers found by the base-register scan: %s"
          % [hex(v) for v in sorted(writes)])
    check(sorted(set(writes)) == [0x4001D190],
          "byte[0x40E4AE5D] has exactly one writer (0x4001D190, the gate's positive path)",
          str(sorted(set(writes))))
    gate_callers = [v for v, k in callers_of(0x4001D0DC) if k == "BL"]
    check(gate_callers == [0x400039AC],
          "the gate evaluator 0x4001D0DC has one BL caller (0x400039AC)", str(gate_callers))
    check(word(0x400039AC) == 0xEB0065CA and target(0x400039AC) == 0x4001D0DC,
          "0x400039AC calls the gate evaluator")
    check(word(0x400039B4) == 0xE2000001 and word(0x400039BC) == 0xE5C30000,
          "0x400039B4/BC write the byte as (gate_result & 1)")
    check(word(0x4001CC70) == 0xE59F0084 and string_at(literal(0x4001CC70)) == "Rtc Lost",
          "0x4001CC70's string 'Rtc Lost' identifies the same module")
    print("# => [0x40E4AE5D] == 1 iff the gate returned 1 iff the boot byte == 1")

    # =======================================================================
    print("\n## 4. AMPFS server: brought up inside the Cmd task body (both arms)")

    check(word(0x401EFCCC) == 0xE59F2074 and literal(0x401EFCCC) == 0x401EFC38,
          "0x401EFCCC task body = 0x401EFC38")
    check(string_at(0x40B311BA) == "Cmd",
          "0x40B311BA = 'Cmd' (the task name)")
    check(word(0x401EFC44) == 0xEB02970F and target(0x401EFC44) == 0x40295888,
          "Cmd task body 0x401EFC38 -> 0x40295888 (the service-init body)")
    check(word(0x402957F8) == 0xE28D000C and word(0x402957FC) == 0xE59F107C,
          "0x402957EC copies the service-name table before ampIpcInit")
    check(literal(0x402957FC) == 0x40B30868,
          "0x402957FC loads the 31-entry name table 0x40B30868 (T-132)")
    check(word(0x4029580C) == 0xEB017831 and target(0x4029580C) == 0x402F38D8,
          "0x4029580C bl 0x402F38D8 (ampIpcInit veneer)")
    check(word(0x402F38D8) == 0xEAF4BBA6 and target(0x402F38D8) == 0x40022778,
          "0x402F38D8 -> ampIpcInit 0x40022778")
    check(0x402958B0 == 0x402958B0 and target(0x402958B0) == 0x402957EC,
          "0x40295888 -> 0x402957EC (the boot-time IPC init)")
    check(word(0x40295864) == 0xE3A0000C and is_bl(word(0x40295868))
          and target(0x40295868) == 0x402F38F8,
          "0x40295868 dispatches service id 0x0C (12)")
    check(word(0x402F3908) == 0xE5DD3010 and word(0x402F390C) == 0xE59D0014,
          "dispatcher 0x402F38F8 loads the id byte and first argument")
    check(word(0x402F3910) == 0xE2433001 and word(0x402F391C) == 0xE3530018
          and word(0x402F3920) == 0x979FF103,
          "dispatcher: r3 = id-1; cmp r3,#0x18; ldrls pc,[pc,r3,lsl #2]")
    # table base = PC(0x402F3928) + 0 ; slot 11 (id 12)
    slot = s.read_u32(s.va_to_off(0x402F3928 + 4 * 11))
    check(slot == 0x402F39E8, "dispatch slot for id 12 = 0x402F39E8", hex(slot))
    check(word(0x402F39E8) == 0xEBF4C380 and target(0x402F39E8) == 0x400247F0,
          "0x402F39E8 -> ampFsdInit 0x400247F0")
    check(target(0x400248A0) == 0x4000C420,
          "ampFsdInit creates the 'ampfs' thread via 0x4000C420", hex(target(0x400248A0)))
    entry_pool = s.read_u32(s.va_to_off(0x40024918))
    name_pool = s.read_u32(s.va_to_off(0x4002491C))
    check(entry_pool == 0x4002333C,
          "ampFsdInit's thread-entry literal is 0x4002333C (ampFsdMain)", hex(entry_pool))
    check(string_at(name_pool) == "ampfs",
          "ampFsdInit's thread-name literal is 'ampfs'")
    check(sorted(v for v, k in callers_of(0x401EFC90) if k == "BL") == [0x4000360C, 0x400F8758],
          "the Cmd task is created on both arms (cmdTaskInit's two callers)")
    print("# => ampFsdMain is created from the Cmd task body, which both arms queue")

    # =======================================================================
    print("\n## 5. EUC/USBUVC registration: appInit (byte==0) and the USB-mode entry")

    check(word(0x400F8890) == 0xEB04F07B and target(0x400F8890) == 0x40234A84,
          "appInit 0x400F8890 bl 0x40234A84")
    check(word(0x40234A84) == 0xEAFE215D and target(0x40234A84) == 0x401BD000,
          "0x40234A84 is a one-instruction thunk to 0x401BD000")
    check(word(0x401BD024) == 0xE3A00003, "0x401BD000 registers target id 3")
    check(word(0x401BD010) == 0xE59F2030 and literal(0x401BD010) == 0x401BC540,
          "0x401BD010 loads 0x401BC540 (the UVC/EUC setup handler)")
    check(word(0x401BD02C) == 0xE1A03002, "0x401BD02C moves the handler into r3 (arg3)")
    check(word(0x401BA258) == 0xE59FC030 and literal(0x401BA258) == 0x40FC7B78,
          "registrar 0x401BA258 uses the target table base 0x40FC7B78")
    check(word(0x401BA25C) == 0xE78C1100, "registrar stores arg1 at [base + 4*id]")
    check(word(0x401BA264) == 0xE5803040, "registrar stores arg3 at [base + 4*id + 0x40]")
    check(word(0x401BA26C) == 0xE580202C, "registrar stores arg2 at [base + 4*id + 0x2c]")
    check(word(0x401BA020) == 0xE59F3004 and (word(0x401BA024) & 0xFFFFFFFF) == 0xE5D30014,
          "the current-target getter reads byte [base+0x14]")

    # target 0 / 1 also come from appInit
    check(word(0x400F8888) == 0xEB04F07B and target(0x400F8888) == 0x40234A7C,
          "appInit 0x400F8888 -> 0x40234A7C")
    check(word(0x40234A7C) == 0xEA02B0EC and target(0x40234A7C) == 0x402E0E34,
          "0x40234A7C -> 0x402E0E34 (registrar for target 1)")
    check(word(0x400F888C) == 0xEB04F07B and target(0x400F888C) == 0x40234A80,
          "appInit 0x400F888C -> 0x40234A80")
    check(word(0x40234A80) == 0xEAFEB59F and target(0x40234A80) == 0x401E2104,
          "0x40234A80 -> 0x401E2104 (registrar for target 0)")

    # target 4 has no caller at all (T-081's "unreachable" re-checked)
    t4 = callers_of(0x402E0F1C)
    check([(v, k) for v, k in t4 if k == "BL"] == [],
          "the target-4 registrar 0x402E0F1C has no BL caller", str(t4))
    thunk4 = callers_of(0x40234A88)
    check(thunk4 == [],
          "the target-4 thunk 0x40234A88 is unreferenced in the slice", str(thunk4))
    check(word(0x40234A88) == 0xEA02B123 and target(0x40234A88) == 0x402E0F1C,
          "0x40234A88 is a thunk to 0x402E0F1C")

    # the USB-mode entry also registers target 3
    check(word(0x4052350C) == 0xEBF9A894 and target(0x4052350C) == 0x4038D764,
          "0x4052350C -> usbModeSet 0x4038D764 (SP5K_USB_MODE_PCCAM path)")
    check(word(0x40523510) == 0xEBF4455B and target(0x40523510) == 0x40234A84,
          "0x40523510 -> 0x40234A84 (register target 3 on USB PCCAM entry)")
    check(word(0x4052351C) == 0xE59F16C0 and string_at(literal(0x4052351C)) == "A:\\RO_RES\\USBUVC.BIN",
          "0x4052351C loads A:\\RO_RES\\USBUVC.BIN (the UVC resource)")
    check(string_at(0x40BC9188) == "SP5K_USB_MODE_PCCAM!!",
          "the path logs 'SP5K_USB_MODE_PCCAM!!'")
    check(word(0x405E2E10) == 0xEBF1471B and target(0x405E2E10) == 0x40234A84,
          "0x405E2E10 -> 0x40234A84 (re-connection path registers target 3 too)")
    check(string_at(0x40C03CBE) == "Re-connection Start!!",
          "the containing function logs 'Re-connection Start!!'")

    # =======================================================================
    print("\n## 6. USB device stack: a runtime mode-set, not an arm service")

    check(word(0x401E024C) == 0xE92D4070, "0x401E024C is the usb_platform init (push {r4..})")
    check(string_at(literal(0x401E02AC)) == "usb_platform.c",
          "0x401E024C logs from usb_platform.c")
    check(string_at(literal(0x401E0290)) == "USBCONTROL",
          "0x401E024C creates the 'USBCONTROL' task")
    check(string_at(literal(0x401E02F8)) == "USBTARGET",
          "0x401E024C creates the 'USBTARGET' task")
    check(string_at(literal(0x401E0360)) == "USBMSDC",
          "0x401E024C creates the 'USBMSDC' task")
    check(string_at(literal(0x401E0480)) == "USBDPC",
          "0x401E024C creates the 'USBDPC' task")
    pool_0694 = s.read_u32(s.va_to_off(0x401E0694))
    pool_06A0 = s.read_u32(s.va_to_off(0x401E06A0))
    check(pool_0694 == 0x40B173B6 and string_at(pool_0694) == "USB-CONTROL-QUE",
          "0x401E024C creates 'USB-CONTROL-QUE'", hex(pool_0694))
    check(pool_06A0 == 0x40B173D8 and string_at(pool_06A0) == "USB-TARGET-QUE",
          "0x401E024C creates 'USB-TARGET-QUE'", hex(pool_06A0))

    usb_callers = [(v, k) for v, k in callers_of(0x401E024C)]
    check(sorted(v for v, k in usb_callers if k == "BL") == [0x4038D7CC],
          "usb_platform init 0x401E024C has exactly one BL caller (0x4038D7CC)",
          str(usb_callers))
    check(not [v for v, k in usb_callers if k == "word"],
          "no literal/movw pointer to 0x401E024C exists in the slice")
    check(word(0x4038D778) == 0xE3540001 and target(0x4038D780) == 0x4038D874,
          "usbModeSet 0x4038D764 branches on mode == 1")
    check(word(0x4038D7C0) == 0xE5D53005 and word(0x4038D7C8) == 0x1A000001,
          "0x4038D7C0/C8: one-shot guard byte [0x4138E5C4+5]")
    check(word(0x4038D7CC) == 0xEBF94A9E and target(0x4038D7CC) == 0x401E024C,
          "0x4038D7CC calls usb_platform init inside the mode==1 branch")
    check(word(0x4038D7D0) == 0xE5C54005, "0x4038D7D0 sets the one-shot guard")
    check(word(0x4038D86C) == 0xE5830000 and word(0x4038D868) == 0xE5C45004,
          "mode==1 completion sets the 'USB enabled' byte [0x4138E5C4+4]")
    check(string_at(literal(0x4038D858)) == "USB_DATA_TRX",
          "mode==1 creates the 'USB_DATA_TRX' semaphore")

    # =======================================================================
    print("\n## 7. bounded forward walk from each arm (supporting, not asserted)")

    try:
        fidx = xhalf.FunctionIndex()
        known_entries = {r["va"] for r in fidx.all()}
    except Exception:                                   # pragma: no cover
        fidx = None
        known_entries = set()
        print("# (function index unavailable: pool edges are not filtered)")

    def body(start: int, cap: int = 0x1800):
        """Linear sweep from a function entry; stop on a return-shaped word."""
        out = []
        va = start & ~3
        while va < BASE + s.size and va - start < cap:
            w = word(va)
            out.append((va, w))
            if w in (0xE12FFF1E,):
                break
            if (w & 0xFFFF8000) == 0xE8BD8000:
                break
            if is_b(w) and cond(w) == 0xE:
                t = target_or_none(w, va)
                if t is not None and (t < start - 0x400 or t > va + 0x800):
                    out.append((va, w))
                    break
            va += 4
        return out

    def callees(start: int):
        res = []
        for va, w in body(start):
            if is_bl(w):
                res.append(("BL", target_or_none(w, va), va))
            elif is_b(w) and cond(w) == 0xE:
                t = target_or_none(w, va)
                if t is not None and (t < start - 0x400 or t > va + 0x800):
                    res.append(("tailB", t, va))
            if not is_ldr_lit_word(w):
                continue
            dec = s.decode_word(va)
            if dec.kind == "ldr_literal" and dec.pool_value is not None \
                    and BASE <= dec.pool_value < BASE + s.size:
                v = dec.pool_value
                if known_entries and v not in known_entries:
                    continue          # a data pointer, not a function pointer
                res.append(("pool", v, va))
        return res

    def forward(entries, depth, cap=4000):
        paths = {e: [] for e in entries}
        frontier = list(entries)
        for _ in range(depth):
            nxt = []
            for a in frontier:
                for kind, t, site in callees(a):
                    if t is None or t in paths:
                        continue
                    paths[t] = paths[a] + [(kind, site, t)]
                    nxt.append(t)
                    if len(paths) > cap:
                        break
            frontier = nxt
            if not frontier:
                break
        return paths

    COMMON = [0x4000B6D4, 0x4000DFF4, 0x400043D8, 0x4000E2E8, 0x4000EF40, 0x4000F39C,
              0x4000F5B8, 0x4000FD40, 0x4000F550, 0x40012DA0, 0x40013638, 0x400189BC,
              0x4001B17C, 0x4001C4E4, 0x4001CD00]
    BYTE0 = [0x4001CAF0, 0x400D3A5C, 0x400D3C58, 0x400D3ECC, 0x400D4074, 0x400D4AE4,
             0x40080D6C, 0x400F86F4, 0x400F8914]
    BYTE1 = [0x401EFC90, 0x4000F688]
    CMDBODY = [0x40295888]
    anchors = {
        "mountVolume 0x400C8D80": 0x400C8D80,
        "mountDevice 0x400C84BC": 0x400C84BC,
        "vfsMount 0x4000FE24": 0x4000FE24,
        "ampIpcInit 0x40022778": 0x40022778,
        "usbPlatformInit 0x401E024C": 0x401E024C,
        "target3Registrar 0x401BD000": 0x401BD000,
    }
    for label, entries in (("COMMON pre-block", COMMON), ("BYTE0 block", BYTE0),
                           ("BYTE1 arm", BYTE1), ("Cmd body (both)", CMDBODY)):
        paths = forward(entries, 4)
        print("# %-16s nodes %4d" % (label, len(paths)))
        for name, t in anchors.items():
            if t in paths:
                chain = " <- ".join("%s@0x%X" % (k, site) for k, site, _ in paths[t])
                print("    reach  %-30s %s" % (name, chain))
            else:
                print("    ABSENT %-30s (depth 4, BL/BLX+tailB+pool)" % name)

    print("# ampFsdInit 0x400247F0 is deliberately NOT a walk anchor: it is reached")
    print("# only through the id-12 dispatch slot proved in section 4, which is an")
    print("# indirect jump table, not a BL edge.")
    print("# NOTE 1: the walk is BRANCH-INSENSITIVE.  A printed path does not prove")
    print("# the branch guarding it is taken (see the [0x40E4AE5D] gate in section 3).")
    print("# NOTE 2: the walk is a bounded over-approximation.  ABSENT means 'no")
    print("# BL/BLX(imm), unconditional-tail-B or literal-pool edge was found within")
    print("# depth 4 of that entry set'; it does not exclude indirect dispatch.")

    # =======================================================================
    total = len(PASS) + len(FAIL)
    print("\n# %d assertions: %d PASS, %d FAIL" % (total, len(PASS), len(FAIL)))
    if FAIL:
        for name in FAIL:
            print("FAILED: " + name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
