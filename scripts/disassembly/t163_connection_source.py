#!/usr/bin/env python3
"""T-163 part (i): provenance of the `connection` value in the USB log line.

Read-only, deterministic, offline.  Re-verifies the 2.00 APP slice hash through
``xhalf.load_slice`` on every run and fails closed (exit 2) on a hash/size
mismatch.  Every assertion is made on little-endian raw words read from the
hash-pinned slice; no disassembler is imported and no assertion depends on one.

Question
--------
``0x405234C0`` logs ``"Input: usb mode: %d, connection: %d"`` and the block
ends by calling ``usbModeSet`` at ``0x40523698``.  Where do those two ``%d``
arguments come from?

What this script proves
-----------------------
* the string is referenced at exactly two sites, both inside one function;
* that function is the ``clbt`` command handler registered in the debug-command
  table at ``0x40E18094`` (name "clbt", display "ClbtCommand");
* the two ``%d`` operands are ``[r5+8]`` and ``[r5+0xc]`` where ``r5`` is the
  handler's third argument (a context pointer);
* the context array is built by ``0x40295948`` as
  ``ctx[i] = strtol(argv[i])`` over the console command tokens, and is passed
  to the registered handler at ``0x40296810`` (``add r2,sp,#0xb8``);
* the help string for this subcommand is ``"clbt usb [USBMode] [EnConnect]"``,
  so the second value is the operator-supplied *EnConnect* token, i.e. argv[3];
* no access to the ``0x1000517A`` USB attach byte occurs anywhere in the
  handler ⇒ this site does **not** corroborate P a second time.

Run:  python3 scripts/disassembly/t163_connection_source.py [-v]
Exit: 0 all PASS, 1 any FAIL, 2 artifact/hash failure.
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

# Handler extent (end-exclusive), established below by its epilogue + pool.
HANDLER = 0x40522BA8
HANDLER_END = 0x40523AF4          # pool word 0x40BC8E86 begins here
USB_BLOCK = 0x405234B8
USB_BLOCK_END = 0x405236AC
POOL = 0x40523BDC

S_LOG = 0x40BC9163                # "Input: usb mode: %d, connection: %d"
S_PCCAM = 0x40BC9188              # "SP5K_USB_MODE_PCCAM!!"
S_HELP = 0x40BC7536               # "clbt usb [USBMode] [EnConnect]"
S_USB = 0x40BC915F                # "usb"
S_USBID = 0x40BC9145              # "usbid"
S_CLBT = 0x40CE569B               # "clbt"     (registry key)
S_CLBT_DISPLAY = 0x40CE56A0       # "ClbtCommand"
REG_CLBT = 0x40E18094             # 12-byte table entry {key, display, handler}
TABLE_BASE = 0x40E17AC4
LOGGER = 0x40004064               # variadic "printf"-style log wrapper
STRTOL = 0x4004B428               # strtol-like integer token parser
CTX_PROLOGUE = 0x40295948         # 5K-mode command parser, builds ctx array
CTX_CALL_SITE = 0x40296810        # indirect call into the registered handler
DISPATCHER = 0x4067880C           # registry walker (debug command dispatcher)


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
        print("t163_connection_source: %s" % exc, file=sys.stderr)
        return 2

    print("# slice %s  size=%d (0x%X)  sha256=%s VERIFIED"
          % (sl.name, sl.size, sl.size, sl.sha256))
    print("# VA = 0x%08X + file_offset (PROVISIONAL); ranges end-exclusive"
          % sl.va_base)

    def word(va: int) -> int:
        return sl.read_u32(va - sl.va_base)

    def cbytes(va: int) -> bytes | None:
        """Bytes up to the first NUL (which log strings precede with 0x0A)."""
        off = va - sl.va_base
        if off < 0 or off >= sl.size:
            return None
        blob = sl.read(off, min(256, sl.size - off))
        nul = blob.find(b"\0")
        if nul <= 0:
            return None
        return blob[:nul]

    def cstr(va: int) -> str | None:
        raw = cbytes(va)
        if raw is None:
            return None
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            return None

    def ldr_literal(va: int) -> tuple[int, int] | None:
        """(pool_va, pool_value) for an A32 LDR-literal word, else None."""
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

    c = Checker()

    # -- C1: the three strings ------------------------------------------------
    c.check(cstr(S_LOG) == "Input: usb mode: %d, connection: %d\n",
            "T163-C1a", "0x%08X = %r" % (S_LOG, cstr(S_LOG)))
    c.check(cstr(S_PCCAM) == "SP5K_USB_MODE_PCCAM!!\n",
            "T163-C1b", "0x%08X = %r" % (S_PCCAM, cstr(S_PCCAM)))
    c.check(cstr(S_HELP) == "clbt usb [USBMode] [EnConnect]\n",
            "T163-C1c", "0x%08X = %r" % (S_HELP, cstr(S_HELP)))
    c.check(cstr(S_USB) == "usb" and cstr(S_USBID) == "usbid",
            "T163-C1d", "subcommand tokens %r / %r"
            % (cstr(S_USB), cstr(S_USBID)))

    # -- C2: exactly two literal refs to the log string, same pool -----------
    refs = sorted(h["va"] for h in sl.literal_refs(S_LOG))
    c.check(refs == [0x405234C0, 0x4052369C],
            "T163-C2", "literal refs to 0x%08X = %s"
            % (S_LOG, ["0x%08X" % r for r in refs]))
    pools = sorted({h["pool_va"] for h in sl.literal_refs(S_LOG)})
    c.check(pools == [POOL], "T163-C2b",
            "both refs use the same pool slot 0x%08X" % POOL)

    # -- C3: the enclosing function is the "clbt" registry handler -----------
    c.check(word(REG_CLBT) == S_CLBT and word(REG_CLBT + 4) == S_CLBT_DISPLAY
            and word(REG_CLBT + 8) == HANDLER,
            "T163-C3", "registry 0x%08X = {key:%r, display:%r, handler:0x%08X}"
            % (REG_CLBT, cstr(word(REG_CLBT)), cstr(word(REG_CLBT + 4)),
               word(REG_CLBT + 8)))
    c.check((REG_CLBT - TABLE_BASE) % 12 == 0 and
            (REG_CLBT - TABLE_BASE) // 12 == 124,
            "T163-C3b", "clbt entry is index %d of the 12-byte table at 0x%08X"
            % ((REG_CLBT - TABLE_BASE) // 12, TABLE_BASE))

    # -- C4: handler extent ---------------------------------------------------
    c.check(word(HANDLER) == 0xE92D41F0, "T163-C4a",
            "0x%08X = 0x%08X push {r4,r5,r6,r7,r8,lr}" % (HANDLER, word(HANDLER)))
    c.check(word(HANDLER_END - 8) == 0xE28DD018
            and word(HANDLER_END - 4) == 0xE8BD81F0,
            "T163-C4b", "epilogue at 0x%08X: add sp,#0x18 / pop {r4,r5,r6,r7,r8,pc}"
            % (HANDLER_END - 8))
    c.check(word(HANDLER_END) == 0x40BC8E86, "T163-C4c",
            "0x%08X = 0x%08X (pool word; first literal after the function)"
            % (HANDLER_END, word(HANDLER_END)))

    # -- C5: the log call's operands -----------------------------------------
    w_b8, w_bc, w_c0 = word(USB_BLOCK), word(USB_BLOCK + 4), word(USB_BLOCK + 8)
    c.check(w_b8 == 0xE5951008, "T163-C5a",
            "0x%08X = 0x%08X  ldr r1,[r5,#8]" % (USB_BLOCK, w_b8))
    c.check(w_bc == 0xE595200C, "T163-C5b",
            "0x%08X = 0x%08X  ldr r2,[r5,#0xc]" % (USB_BLOCK + 4, w_bc))
    lit = ldr_literal(USB_BLOCK + 8)
    c.check(lit == (POOL, S_LOG) and word(USB_BLOCK + 12) == 0xEBEB82E6,
            "T163-C5c", "0x%08X loads %r from 0x%08X and calls the logger"
            % (USB_BLOCK + 8, cstr(S_LOG), POOL))
    c.check(xhalf.branch_target(word(USB_BLOCK + 12), USB_BLOCK + 12) == LOGGER,
            "T163-C5d", "log call target = 0x%08X" % LOGGER)

    # -- C6: the block is the "usb" subcommand of "clbt" ---------------------
    # argv[1] is compared with "usbid" then "usb"; fallthrough into USB_BLOCK.
    cmp_va = 0x405234A4
    c.check(word(0x40523478) == 0xE59F0758
            and ldr_literal(0x40523478) == (0x40523BD8, S_USB),
            "T163-C6a", "argv[1] is compared with 0x%08X %r before entry"
            % (S_USB, cstr(S_USB)))
    call = 0x405234B0
    c.check(word(0x405234B4) == 0x1AFFFFF6 and word(0x405234B8) == 0xE5951008,
            "T163-C6b", "bne at 0x%08X loops to the next subcommand; "
            "equal falls through into 0x%08X" % (0x405234B4, USB_BLOCK))

    # -- C7: mode switch table is indexed from [r5+8] ------------------------
    c.check(word(0x405234D4) == 0xE5953008 and word(0x405234D8) == 0xE2433001
            and word(0x405234DC) == 0xE3530005,
            "T163-C7a", "[r5+8] - 1 range-checked against 5 (modes 1..6)")
    w_ldrls = word(0x405234E0)
    c.check(w_ldrls == 0x979FF103, "T163-C7b",
            "0x%08X = 0x%08X  ldrls pc,[pc,r3,lsl#2]  (table base 0x%08X)"
            % (0x405234E0, w_ldrls, 0x405234E8))
    table = [word(0x405234E8 + 4 * i) for i in range(6)]
    c.check(table == [0x40523500, 0x40523540, 0x405235C4,
                      0x4052363C, 0x40523668, 0x40523668],
            "T163-C7c", "mode table = %s" % ["0x%08X" % t for t in table])
    c.check(ldr_literal(0x40523500) == (0x40523BE0, S_PCCAM)
            and word(0x40523504) == 0xEBEB82D6,
            "T163-C7d", "mode 1 block loads %r and calls the logger"
            % cstr(S_PCCAM))

    # -- C8: connection is normalised from [r5+0xc], then passed to usbModeSet
    c.check(word(0x40523674) == 0xE595500C, "T163-C8a",
            "0x40523674  ldr r5,[r5,#0xc]   ; the second %d")
    c.check(word(0x40523678) == 0xE2955000 and word(0x4052367C) == 0x13A05001,
            "T163-C8b", "r5 = (connection != 0) ? 1 : 0")
    c.check(word(0x40523694) == 0xE1A00005, "T163-C8c",
            "0x40523694  mov r0,r5   ; usbModeSet(connection?1:0)")
    tgt = xhalf.branch_target(word(0x40523698), 0x40523698)
    c.check(tgt == 0x4038D764, "T163-C8d",
            "0x40523698 bl 0x%08X (usbModeSet)" % tgt)

    # -- C9: r5 is the handler's third argument ------------------------------
    # 0x4067880C is the registry walker: it calls handler(argc, argv, ctx).
    c.check(word(0x4067883C) == 0xE59A1000 and word(0x40678870) == 0xE598300C
            and word(0x40678880) == 0xE12FFF33,
            "T163-C9a", "walker: strcmp(argv[0], table[i].key); "
                        "handler = [r8+0xc]; blx handler")
    c.check(word(0x40678874) == 0xE1A00006 and word(0x40678878) == 0xE1A01007
            and word(0x4067887C) == 0xE1A02004,
            "T163-C9b", "handler args: r0=argc, r1=argv, r2=ctx")
    c.check(ldr_literal(DISPATCHER + 0x1C) == (0x4067963C, TABLE_BASE)
            and word(0x40678888) == 0xE2888001 and word(0x4067888C) == 0xE3580088,
            "T163-C9c", "walker scans 0x88 (136) 12-byte entries from 0x%08X"
            % TABLE_BASE)

    # -- C10: ctx[i] = strtol(argv[i]) ---------------------------------------
    c.check(word(CTX_PROLOGUE) == 0xE92D45F0 and
            word(CTX_PROLOGUE + 0x20) == 0xE28D00B8 and
            word(CTX_PROLOGUE + 0x24) == 0xE3A01000 and
            word(CTX_PROLOGUE + 0x28) == 0xE3A02090,
            "T163-C10a", "0x%08X: memset(&sp[0xb8], 0, 0x90)" % (CTX_PROLOGUE + 0x20))
    c.check(word(CTX_PROLOGUE + 0x3C) == 0xE7940105 and
            word(CTX_PROLOGUE + 0x44) == 0xEBF6D6A5 and
            word(CTX_PROLOGUE + 0x48) == 0xE28D30B8 and
            word(CTX_PROLOGUE + 0x4C) == 0xE7830105,
            "T163-C10b",
            "loop: r0=argv[i]; bl 0x%08X; ctx[i]=r0 (ctx base sp+0xb8)" % STRTOL)
    c.check(xhalf.branch_target(word(CTX_PROLOGUE + 0x44), CTX_PROLOGUE + 0x44)
            == STRTOL, "T163-C10c", "token parser target = 0x%08X" % STRTOL)
    c.check(word(STRTOL + 0x78) == 0xE353002D, "T163-C10d",
            "0x%08X compares the first byte with '-' (sign handling)"
            % (STRTOL + 0x78))

    # -- C11: ctx is the same array passed to the registered handler ---------
    c.check(word(CTX_CALL_SITE) == 0xE59F31E0 and
            word(CTX_CALL_SITE + 8) == 0xE5933000 and
            word(CTX_CALL_SITE + 0x10) == 0xE28D20B8 and
            word(CTX_CALL_SITE + 0x14) == 0xE12FFF33,
            "T163-C11a",
            "0x%08X: r3=*0x412C702C; r2=sp+0xb8; blx r3(argc,argv,ctx)"
            % CTX_CALL_SITE)
    c.check(ldr_literal(CTX_CALL_SITE) == (0x402969F8, 0x412C702C),
            "T163-C11b", "the handler pointer is the global 0x412C702C")

    # -- C12: no access to the USB attach byte inside the handler -----------
    hit17a, hitabs = [], []
    for va in range(HANDLER, HANDLER_END, 4):
        w = word(va)
        # ldrb/strb Rt,[Rn,#0x17a] : 0xE5D?017A / 0xE5C?017A
        if (w & 0xFFF00FFF) in (0xE5D0017A, 0xE5C0017A):
            hit17a.append(va)
        if w == 0x1000517A:
            hitabs.append(va)
    c.check(not hit17a and not hitabs, "T163-C12",
            "no byte-0x17a access and no 0x1000517A literal in [0x%08X,0x%08X)"
            % (HANDLER, HANDLER_END))

    if VERBOSE:
        print("\n# usb sub-handler block [0x%08X,0x%08X)" % (USB_BLOCK, USB_BLOCK_END))
        for va in range(USB_BLOCK, USB_BLOCK_END, 4):
            print("  %08X  %08X" % (va, word(va)))

    print("\n%d PASS, %d FAIL" % (c.passed, len(c.failed)))
    if c.failed:
        for cid, text in c.failed:
            print("  FAIL %s %s" % (cid, text))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
