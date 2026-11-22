#!/usr/bin/env python3
"""T-163 part (ii)/(iii): who triggers the `clbt usb` path, and the
usbModeSet census behind it.

Read-only, deterministic, offline.  Verifies the 2.00 APP slice hash through
``xhalf.load_slice`` on every run; exit 2 on any artifact/hash failure, 1 on a
failed assertion.  All assertions are on little-endian raw words; no
disassembler is imported and none is required.

Chain established here
----------------------
UART console (uartInit installs getchar 0x4000E284)
  -> Cmd task body 0x401EFC38 runs the console loop 0x401EFB1C ("cmd>")
  -> line tokenizer 0x401EF388 -> executor 0x401EFA00
  -> fallback handler 0x40296A60 -> thread 0x402969FC
  -> 5K-mode parser 0x40295948 -> indirect call [0x412C702C]
  -> registered dispatcher 0x4067880C -> registry table 0x40E17AC4
  -> entry #124 "clbt" -> 0x40522BA8 -> argv[1]=="usb" -> 0x405234B8
  -> mode 1 (PCCAM) -> usbModeSet(1) at 0x40523698 when argv[3] != 0.

The dispatcher is installed by 0x4067D3D8 into BSS 0x412C702C from two
places, one of which is `devInitPrimary`'s byte==1 branch (0x4001CDC8).

Run:  python3 scripts/disassembly/t163_trigger_chain.py [-v]
"""

from __future__ import annotations

import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

VERBOSE = "-v" in sys.argv[1:]

USBMODESET = 0x4038D764
P_GETTER = 0x40056F1C
HANDLER = 0x40522BA8
HANDLER_END = 0x40523AF4
DISPATCHER = 0x4067880C
TABLE_BASE = 0x40E17AC4
GLOBAL = 0x412C702C
INSTALLER = 0x4067D3D8
CONSOLE_LOOP = 0x401EFB1C
CMD_TASK_BODY = 0x401EFC38
UART_GETCHAR = 0x4000E5C8
UART_PUTCHAR = 0x4000E240
CHAR_HOOKS = 0x40E4B3B4


class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[tuple[str, str]] = []

    def check(self, cond: bool, cid: str, text: str) -> bool:
        if cond:
            self.passed += 1
            print("PASS %-10s %s" % (cid, text))
        else:
            self.failed.append((cid, text))
            print("FAIL %-10s %s" % (cid, text))
        return cond


def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("t163_trigger_chain: %s" % exc, file=sys.stderr)
        return 2

    print("# slice %s  size=%d (0x%X)  sha256=%s VERIFIED"
          % (sl.name, sl.size, sl.size, sl.sha256))
    print("# VA = 0x%08X + file_offset (PROVISIONAL); ranges end-exclusive"
          % sl.va_base)

    blob = sl.read(0, sl.size)

    def word(va: int) -> int:
        return struct.unpack_from("<I", blob, va - sl.va_base)[0]

    def words_equal(value: int) -> list[int]:
        pat = struct.pack("<I", value)
        out: list[int] = []
        i = blob.find(pat)
        while i >= 0:
            if i % 4 == 0:
                out.append(sl.va_base + i)
            i = blob.find(pat, i + 1)
        return out

    def ldr_literal(va: int) -> tuple[int, int] | None:
        w = word(va)
        if (w >> 28) == 0xF:
            return None
        if ((w >> 26) & 0x3) != 0x1 or ((w >> 25) & 0x1):
            return None
        if not ((w >> 24) & 0x1) or ((w >> 22) & 0x1) or ((w >> 21) & 0x1):
            return None
        if not ((w >> 20) & 0x1) or ((w >> 16) & 0xF) != 0xF:
            return None
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 0x1 else -imm)
        return pool, word(pool)

    def branch_target(w: int, va: int) -> int | None:
        """A32 B / BL / BLX(immediate) target, explicit masks (not a copy of
        any task script; cross-checked against xhalf.branch_target below)."""
        cond = w >> 28
        if cond != 0xF and ((w >> 25) & 0x7) == 0x5:        # B / BL
            imm = (w & 0xFFFFFF) << 2
            if imm & 0x02000000:
                imm -= 0x04000000
            return (va + 8 + imm) & 0xFFFFFFFF
        if cond == 0xF and ((w >> 25) & 0x7) == 0x5:        # BLX immediate
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm & 0x02000000:
                imm -= 0x04000000
            return (va + 8 + imm) & 0xFFFFFFFF
        return None

    def br(va: int) -> int | None:
        w = word(va)
        t = branch_target(w, va)
        if t is not None:
            assert t == xhalf.branch_target(w, va), "branch decoder mismatch"
        return t

    def all_branch_sites(target: int) -> list[int]:
        hits: list[int] = []
        for off in range(0, sl.size - 4, 4):
            va = sl.va_base + off
            w = struct.unpack_from("<I", blob, off)[0]
            cond = w >> 28
            if cond != 0xF and ((w >> 25) & 0x7) == 0x5:
                if branch_target(w, va) == target:
                    hits.append(va)
            elif cond == 0xF and ((w >> 24) & 1) == 0b1:
                if branch_target(w, va) == target:
                    hits.append(va)
        return hits

    c = Checker()

    # -- D1: the registered dispatcher is installed into BSS ------------------
    c.check(ldr_literal(INSTALLER) == (0x4067D3E8, DISPATCHER)
            and ldr_literal(INSTALLER + 4) == (0x4067D3EC, GLOBAL)
            and word(INSTALLER + 8) == 0xE5832000
            and word(INSTALLER + 12) == 0xE12FFF1E,
            "T163-D1", "0x%08X: *(u32*)0x%08X = 0x%08X; bx lr"
            % (INSTALLER, GLOBAL, DISPATCHER))
    callers = all_branch_sites(INSTALLER)
    c.check(callers == [0x4001CDC8, 0x40158DB8], "T163-D2",
            "BL callers of the installer = %s" % ["0x%08X" % a for a in callers])
    c.check(br(0x4001CDC4) == 0x4001C918 and br(0x4001CDC8) == INSTALLER
            and word(0x4001CDA4) == 0x0A000014,
            "T163-D3", "installer call 0x4001CDC8 sits directly after "
            "__devDiskEnumBoot 0x4001C918 in devInitPrimary's byte==1 branch")
    c.check(br(0x400035E8) == 0x4001CD00, "T163-D4",
            "devInitPrimary is called from the common pre-block 0x400035E8")

    # -- D2: the global is read at exactly one code site ---------------------
    readers = words_equal(GLOBAL)
    c.check(readers == [0x402969F8, 0x4067D3EC], "T163-D5",
            "words equal to 0x%08X: %s (one pool slot, one in the installer)"
            % (GLOBAL, ["0x%08X" % a for a in readers]))
    c.check(ldr_literal(0x40296810) == (0x402969F8, GLOBAL)
            and word(0x40296814) == 0xE1A00006
            and word(0x40296818) == 0xE5933000
            and word(0x4029681C) == 0xE1A01004
            and word(0x40296820) == 0xE28D20B8
            and word(0x40296824) == 0xE12FFF33,
            "T163-D6", "0x40296810: blx *0x%08X(argc=r6, argv=r4, ctx=sp+0xb8)"
            % GLOBAL)

    # -- D3: the dispatcher's own reference census --------------------------
    drets = words_equal(DISPATCHER)
    c.check(drets == [0x4067D3E8], "T163-D7",
            "words equal to 0x%08X: %s (only the installer's pool)"
            % (DISPATCHER, ["0x%08X" % a for a in drets]))
    hrets = words_equal(HANDLER)
    c.check(hrets == [0x40E1809C], "T163-D8",
            "words equal to the clbt handler 0x%08X: %s (registry entry only)"
            % (HANDLER, ["0x%08X" % a for a in hrets]))

    # -- D4: console loop -> executor -> 5K parser --------------------------
    c.check(word(CONSOLE_LOOP) == 0xE92D4008 and br(0x401EFB20) == 0x401EF994
            and br(0x401EFB2C) == 0x401EFACC and br(0x401EFB40) == 0x401EFB20,
            "T163-D9", "0x%08X: read line (0x%08X) -> execute (0x%08X) -> loop"
            % (CONSOLE_LOOP, 0x401EF994, 0x401EFACC))
    c.check(ldr_literal(0x401EFAF0) == (0x401EFB18, 0x40296A60)
            and word(0x401EFAF4) == 0xE592C2AC
            and word(0x401EFB04) == 0x03A03000
            and br(0x401EFB08) == 0x401EFA00
            and word(0x401EFA68) == 0xE1A00008
            and word(0x401EFA6C) == 0xE1A01006
            and word(0x401EFA70) == 0xE12FFF37,
            "T163-D10", "0x401EFACC -> 0x401EFA00; unknown command falls back "
            "through r7 = 0x40296A60 when the enable flag "
            "[0x40FD1210+0x2ac] != 0")
    c.check(word(0x40296A00) == 0xE5906008 and word(0x40296A14) == 0xE8940003
            and br(0x40296A18) == 0x40295948,
            "T163-D11", "0x40296A60's worker 0x402969FC calls the 5K-mode "
            "parser 0x40295948(argc, argv)")
    c.check(word(CMD_TASK_BODY) == 0xE59F0020
            and br(CMD_TASK_BODY + 12) == 0x40295888
            and br(CMD_TASK_BODY + 0x1C) == 0x40001D9C
            and word(0x401EFC68) == 0x401EFB48
            and br(CMD_TASK_BODY + 0x20) == CONSOLE_LOOP,
            "T163-D12", "Cmd task body 0x%08X spawns 0x401EFB48 and runs the "
            "console loop 0x%08X" % (CMD_TASK_BODY, CONSOLE_LOOP))

    # -- D5: console characters come from the UART module -------------------
    c.check(ldr_literal(0x4002A654) == (0x4002A684, CHAR_HOOKS)
            and word(0x4002A668) == 0xE5933004 and word(0x4002A674) == 0xE12FFF33,
            "T163-D13", "0x4002A650 calls the getchar hook [0x%08X+4]"
            % CHAR_HOOKS)
    c.check(ldr_literal(0x4002A688) == (0x4002A694, CHAR_HOOKS)
            and word(0x4002A68C) == 0xE5830004,
            "T163-D14", "0x4002A688 installs a getchar hook at [0x%08X+4]"
            % CHAR_HOOKS)
    hook_callers = all_branch_sites(0x4002A688)
    c.check(hook_callers == [0x4000E42C], "T163-D15",
            "only BL caller of the getchar installer = 0x%08X (uartInit)"
            % 0x4000E42C)
    c.check(ldr_literal(0x4000E428) == (0x4000E458, UART_GETCHAR)
            and ldr_literal(0x4000E430) == (0x4000E45C, UART_PUTCHAR)
            and br(0x4000E42C) == 0x4002A688 and br(0x4000E434) == 0x4002A6D4,
            "T163-D16", "uartInit instalils getchar 0x%08X / putchar 0x%08X"
            % (UART_GETCHAR, UART_PUTCHAR))
    c.check(br(0x400034D0) == 0x4000E2E8, "T163-D17",
            "uartInit is called from the common pre-block 0x400034D0")

    # -- D6: usbModeSet census ---------------------------------------------
    sites = all_branch_sites(USBMODESET)
    c.check(len(sites) == 59, "T163-D18",
            "direct B/BL sites to usbModeSet 0x%08X: %d" % (USBMODESET, len(sites)))
    in_handler = [va for va in sites if HANDLER <= va < HANDLER_END]
    c.check(in_handler == [0x4052350C, 0x4052354C, 0x405235D0,
                           0x40523640, 0x40523698],
            "T163-D19", "usbModeSet sites inside the clbt handler: %s"
            % ["0x%08X" % a for a in in_handler])
    # Only the last one can receive a non-zero argument; the other four are
    # preceded by `mov r0,#0` a few words earlier (raw-word check).
    zero_precursors = [0x40523508, 0x40523548, 0x405235CC, 0x4052363C]
    c.check(all(word(va) == 0xE3A00000 for va in zero_precursors)
            and word(0x40523694) == 0xE1A00005,
            "T163-D20",
            "sites 0x4052350C/0x4052354C/0x405235D0/0x40523640 get r0=0; "
            "0x40523698 gets r0=(argv[3]!=0)")
    c.check(br(0x4038E308) == P_GETTER and word(0x4038E30C) == 0xE3500000
            and word(0x4038E310) == 0x1A000001
            and br(0x4038E314) == USBMODESET,
            "T163-D21",
            "the one P-gated usbModeSet site (0x4038E308) calls it only when "
            "P==0, i.e. it *disables* on unplug; r0 is the zero P result")

    c.check(word(0x402958F0) == 0xE3A00001 and br(0x402958F8) == 0x401EFC70
            and word(0x401EFC74) == 0xE58302AC
            and ldr_literal(0x401EFC70) == (0x401EFC7C, 0x40FD1210),
            "T163-D22", "the Cmd service init 0x40295888 sets the enable flag "
            "[0x40FD1210+0x2ac] = 1 (tail call 0x401EFC70)")

    if VERBOSE:
        print("\n# all usbModeSet sites:")
        for va in sites:
            print("  0x%08X" % va)

    print("\n%d PASS, %d FAIL" % (c.passed, len(c.failed)))
    if c.failed:
        for cid, text in c.failed:
            print("  FAIL %s %s" % (cid, text))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
