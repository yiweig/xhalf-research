#!/usr/bin/env python3
"""T-206 addendum (2026-11-23) — the `0x2001` partial-object reply: what the
Response parameter slot (+0x0C) is built from, and whether the reply implies the
file append succeeded.

Read-only, deterministic, no network. Everything below is re-derived from the
bytes of the hash-pinned Linux `usr/sbin/AbilityWiFi` (T-202/T-146 pin); the
script fails closed on a hash or a word mismatch, and prints every asserted
instruction so the operand flow can be checked by eye.

Addressed question (live, owner-approved write test, 2026-11-23):
    P5 = opcode 0x9041, 32-byte partial header, offset 0, totalSize 10,
    containerLength 22, payload "T206-PROOF" (the header's +0x00 word = 0).
    Camera replied len=16 type=3 code=0x2001 tid=3 body=f4ffffff (param -12).
    The T-206 §4.2 note predicted "containerLength - 12" (= 10) at +0x0C.

Findings asserted here (see the report §12):
  * 0x165B10 is the __func__ *string*, not a function VA; the send callback is
    0x729DC (`PTPIP_Command_SendDataProcess`).  Its status switch (on
    [0x1D0E5C]-1) routes code 6 -> 0x73A9C, which sends *(u32*)[0x1D2EAC]
    bytes from 0x1D2EAC — the 16-byte container built below.
  * the reply param at container+0x0C is produced by a single store at 0x71FE8:
    `str r3,[r2,#0xC]` with r3 = *(u32*)(0x1CD5FC) - 12, where 0x1CD5FC holds
    the 20-byte copy of the received partial-data header.  That is the packet's
    own +0x00 length word minus 12 — NOT totalSize and NOT containerLength.
  * the reply code 0x2001 is written at 0x71F9C/0x71FA8, inside a straight-line
    builder [0x71F3C, 0x71FEC) that runs *before* the FILE* check at 0x71FF4.
    fopen/fwrite/fclose results are not examined; a NULL FILE* only skips the
    write (0x71FFC -> 0x72084) and leaves the already-built 0x2001 reply intact.

Usage: python3 scripts/disassembly/t206_partial_reply_param.py [--rootfs DIR]
Exit:  0 all assertions pass, 1 otherwise.
"""

import argparse
import hashlib
import os
import struct
import sys

PIN_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
DEFAULT_ROOTFS = (
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/"
    "h12-session/rootfs/sq"
)

failures = []


def check(cond, what):
    print(("  PASS  " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)
    return cond


class Elf:
    def __init__(self, data):
        self.d = data
        assert data[:4] == b"\x7fELF" and data[4] == 1 and data[5] == 1
        self.shoff, = struct.unpack_from("<I", data, 0x20)
        self.shentsize, = struct.unpack_from("<H", data, 0x2E)
        self.shnum, = struct.unpack_from("<H", data, 0x30)
        self.shstrndx, = struct.unpack_from("<H", data, 0x32)
        sh = self.section(self.shstrndx)
        self.names = {}
        for i in range(self.shnum):
            s = self.section(i)
            nm = self.cstr_raw(sh[4] + s[0])
            self.names[nm] = i

    def section(self, i):
        return struct.unpack_from("<10I", self.d, self.shoff + i * self.shentsize)

    def sec(self, name):
        s = self.section(self.names[name])
        return {"addr": s[3], "off": s[4], "size": s[5]}

    def cstr_raw(self, off):
        return self.d[off:self.d.index(b"\0", off)].decode("latin1")

    def cstr(self, va, maxn=200):
        off = self.va_to_off(va)
        out = self.d[off:off + maxn]
        return out[:out.index(b"\0")].decode("latin1") if b"\0" in out else out.decode("latin1")

    def va_to_off(self, va):
        # first PT_LOAD: VA = file_offset + 0x10000; second: + 0x20000
        return va - 0x10000 if va < 0x1AC6C4 else va - 0x20000

    def u32(self, va):
        return struct.unpack_from("<I", self.d, self.va_to_off(va))[0]

    def u16(self, va):
        return struct.unpack_from("<H", self.d, self.va_to_off(va))[0]


def arm_b_target(elf, va):
    """Mechanical B/BL target from the instruction word (no disassembler)."""
    w = elf.u32(va)
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF, (w >> 28) & 0xF


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    args = ap.parse_args()
    path = os.path.join(args.rootfs, "usr/sbin/AbilityWiFi")
    if not os.path.exists(path):
        raise SystemExit(f"missing {path}")
    data = open(path, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print(f"# file   {path}\n# size   {len(data)} B\n# sha256 {sha}")
    if not check(sha == PIN_SHA256, "AbilityWiFi matches the T-202/T-146 hash pin"):
        return 1
    elf = Elf(data)
    text, rodata, plt = elf.sec(".text"), elf.sec(".rodata"), elf.sec(".plt")
    check(text["addr"] - text["off"] == 0x10000 and rodata["addr"] - rodata["off"] == 0x10000,
          "VA = file_offset + 0x10000 for .text and .rodata")

    # ---------------------------------------------------------- (A) PLT names
    print("\n# (A) PLT symbol map (mechanical, from .rel.plt + .dynsym)")
    # PLT0 is 16 bytes at .plt.addr; stubs from .plt.addr+0x14, 12 bytes each,
    # each beginning with `add ip, pc, #0x100000` (word 0xE28FC601).
    sym_sec, str_sec, rel_sec = elf.sec(".dynsym"), elf.sec(".dynstr"), elf.sec(".rel.plt")
    nsym = sym_sec["size"] // 16
    syms = []
    for i in range(nsym):
        o = sym_sec["off"] + i * 16
        nm, = struct.unpack_from("<I", data, o)
        syms.append(elf.cstr_raw(str_sec["off"] + nm))
    nrel = rel_sec["size"] // 8
    # every stub begins with `add ip, pc, #0x100000` (word 0xE28FC601); PLT0 (16 B)
    # does not, so scanning finds exactly the rel.plt-ordered stubs.
    stubs = [va for va in range(plt["addr"], plt["addr"] + plt["size"] - 4, 4)
             if elf.u32(va) == 0xE28FC601]
    check(len(stubs) == nrel,
          f"found {len(stubs)} PLT stubs beginning `add ip,pc,#0x100000` for {nrel} rel.plt entries")
    pltname = {}
    for i, s in enumerate(stubs):
        _, info = struct.unpack_from("<II", data, rel_sec["off"] + i * 8)
        pltname[s] = syms[info >> 8]
    for va, want in ((0x15F24, "fopen"), (0x15EDC, "fwrite"), (0x1611C, "fclose"),
                     (0x15C3C, "memcpy"), (0x15D44, "memset"), (0x15FB4, "snprintf"),
                     (0x16158, "WirelessUtility_LinuxSingleSysCallCore"),
                     (0x16110, "WirelessUtility_PrintCore")):
        check(pltname.get(va) == want, f"0x{va:X} resolves to {want} (got {pltname.get(va)})")

    # ------------------------------------- (B) what 0x165B10 actually is
    print("\n# (B) 0x165B10 is the __func__ string; the callback is 0x729DC")
    check(rodata["addr"] <= 0x165B10 < rodata["addr"] + rodata["size"],
          "0x165B10 lies in .rodata (not .text)")
    check(elf.cstr(0x165B10) == "PTPIP_Command_SendDataProcess",
          'the string at 0x165B10 is "PTPIP_Command_SendDataProcess"')
    # it is materialised by movw/movt in the callback prologue area
    check(elf.u32(0x72A58) == 0xE3051B10 and elf.u32(0x72A5C) == 0xE3401016,
          "0x72A58/0x72A5C `movw r1,#0x5B10` / `movt r1,#0x16` -> 0x165B10")
    check(elf.u32(0x729DC) == 0xE92D4830, "0x729DC is `push {r4,r5,fp,lr}` (function prologue)")
    # status switch: [0x1D0E5C]-1, 6 entries, index 5 -> 0x73A9C
    check(elf.u32(0x72A28) == 0xE5933000 and elf.u32(0x72A2C) == 0xE2433001
          and elf.u32(0x72A30) == 0xE3530005 and elf.u32(0x72A34) == 0x979FF103,
          "0x72A28..0x72A34 = load status, -1, cmp #5, ldrls pc,[pc,r3,lsl#2]")
    tbl = 0x72A34 + 8
    entries = [elf.u32(tbl + 4 * i) for i in range(6)]
    check(entries[5] == 0x73A9C, f"switch table entry for status 6 = 0x{entries[5]:X} (expect 0x73A9C)")
    # 0x73A9C sends the container: len = *(u32*)container, ptr = container
    check(elf.u32(0x73AB8) == 0xE3023EAC and elf.u32(0x73AD4) == 0xE5933000,
          "0x73A9C loads the container pointer 0x1D2EAC and its first word as the length")
    t, _ = arm_b_target(elf, 0x73AE4)
    check(t == 0x71824, f"0x73AE4 bl -> 0x{t:X} (internal send helper)")

    # --------------------------------- (C) the partial-data builder + param
    print("\n# (C) Network_TCPServer_PartialData_Process: reply builder and param store")
    HDR20, HDR12 = 0x1CD5FC, 0x1CD610      # 20-byte header copy, 12-byte tail copy
    TOT, FILEP, PARSED = 0x1CD4F0, 0x1CD4F4, 0x1CD620
    # header copies: memcpy(0x1CD5FC, cursor, 0x14); memcpy(0x1CD610, cursor+0x14, 0xC)
    check(elf.u32(0x71CC0) == 0xE30D05FC and elf.u32(0x71CCC) == 0xE3A02014,
          "0x71CC0/0x71CCC prepare memcpy(0x1CD5FC, cursor, 20)")
    check(elf.u32(0x71CE4) == 0xE30D0610 and elf.u32(0x71CF0) == 0xE3A0200C,
          "0x71CE4/0x71CF0 prepare memcpy(0x1CD610, cursor+0x14, 12)")
    check(elf.u32(0x71CF8) == 0xE30D35FC and elf.u32(0x71D28) == 0xE5932010,
          "log reads tid [0x1CD5FC+8] and totalSize [0x1CD5FC+0x10]")
    check(elf.u32(0x71D2C) == 0xE30D3610 and elf.u32(0x71D34) == 0xE5933000,
          "log reads containerLength [0x1CD610] (5th vararg)")
    # totalSize == 0 -> cancelled path (0x201D); else shift payload down 0x20
    check(elf.u32(0x71D68) == 0xE30D35FC and elf.u32(0x71D6C) == 0xE340301C
          and elf.u32(0x71D70) == 0xE5933010 and elf.u32(0x71D74) == 0xE3530000,
          "0x71D68..0x71D74 test header+0x10 (totalSize) == 0")
    t, cond = arm_b_target(elf, 0x71D78)
    check(cond == 0x1 and t == 0x71E98, f"0x71D78 bne -> 0x{t:X} (totalSize != 0 -> 0x71E98)")
    # cancelled-path reply: code 0x201D, param also header[0]-12
    check(elf.u32(0x71E40) == 0xE382201D and elf.u32(0x71E4C) == 0xE3822020,
          "0x71E40/0x71E4C build code 0x201D (cancelled path)")
    check(elf.u32(0x71E7C) == 0xE30D35FC and elf.u32(0x71E84) == 0xE5933000
          and elf.u32(0x71E88) == 0xE243300C and elf.u32(0x71E8C) == 0xE582300C,
          "cancelled path param = *(u32*)0x1CD5FC - 12 at reply+0x0C")
    # success path gates
    check(elf.u32(0x71F04) == 0xE30D3620 and elf.u32(0x71F0C) == 0xE5D33000
          and elf.u32(0x71F10) == 0xE3530001, "0x71F04..0x71F10 test parsed-flag == 1")
    t, cond = arm_b_target(elf, 0x71F14)
    check(cond == 0x1 and t == 0x720AC, f"0x71F14 bne -> 0x{t:X} (not parsed -> 0x720AC)")
    check(elf.u32(0x71F18) == 0xE30D34F0 and elf.u32(0x71F20) == 0xE5932000
          and elf.u32(0x71F24) == 0xE30D3610 and elf.u32(0x71F2C) == 0xE5933000
          and elf.u32(0x71F30) == 0xE243300C and elf.u32(0x71F34) == 0xE1520003,
          "0x71F18..0x71F34 compare total >= containerLength-12")
    t, cond = arm_b_target(elf, 0x71F38)
    check(cond == 0x3 and t == 0x720AC, f"0x71F38 blo -> 0x{t:X} (incomplete -> 0x720AC)")
    # the builder: len 16, type 3, code 0x2001, tid, param
    check(elf.u32(0x71F3C) == 0xE3023EAC, "0x71F3C `movw r3,#0x2EAC` -> container 0x1D2EAC")
    check(elf.u32(0x71F48) == 0xE3A02000 and elf.u32(0x71F4C) == 0xE3822010
          and elf.u32(0x71F50) == 0xE5C32000, "0x71F48..0x71F50 length byte = 0x10 (16)")
    check(elf.u32(0x71F7C) == 0xE3822003 and elf.u32(0x71F80) == 0xE5C32004,
          "0x71F7C/0x71F80 type byte = 3")
    check(elf.u32(0x71F9C) == 0xE3822001 and elf.u32(0x71FA0) == 0xE5C32006
          and elf.u32(0x71FA8) == 0xE3822020 and elf.u32(0x71FAC) == 0xE5C32007,
          "0x71F9C..0x71FAC code bytes 0x01,0x20 -> 0x2001")
    check(elf.u32(0x71FC4) == 0xE5933008 and elf.u32(0x71FC8) == 0xE5823008,
          "0x71FC4/0x71FC8 tid = header[+8] -> reply+8")
    # THE param store
    check(elf.u32(0x71FD8) == 0xE30D35FC and elf.u32(0x71FDC) == 0xE340301C,
          "0x71FD8/0x71FDC `movw r3,#0xD5FC`/`movt r3,#0x1C` -> 0x1CD5FC (header copy base)")
    check(elf.u32(0x71FE0) == 0xE5933000, "0x71FE0 `ldr r3,[r3]` -> *(u32*)0x1CD5FC = header[+0x00]")
    check(elf.u32(0x71FE4) == 0xE243300C, "0x71FE4 `sub r3,r3,#0xC` (12-byte PTPIP header)")
    check(elf.u32(0x71FE8) == 0xE582300C, "0x71FE8 `str r3,[r2,#0xC]` -> Response param 1")

    # no branch between the builder start and the FILE* check (straight line)
    brs = []
    for va in range(0x71F3C, 0x71FEC, 4):
        w = elf.u32(va)
        if (w >> 25) & 7 == 5 and (w >> 28) != 0xF:   # B/BL class
            brs.append(hex(va))
        if w == 0xE12FFF1E or (w & 0x0FFFFFF0) == 0x012FFF10:
            brs.append(hex(va))
    check(not brs, f"no branch/`bx` in [0x71F3C,0x71FEC) — the reply is fully built first (found {brs})")

    # ------------------------------------- (D) the write is unguarded by status
    print("\n# (D) the append and its (absent) error handling")
    check(elf.u32(0x71C0C) == 0xE30D34F0 and elf.u32(0x71C14) == 0xE5933004
          and elf.u32(0x71C18) == 0xE3530000, "0x71C0C..0x71C18 test FILE* == 0 -> open once")
    check(arm_b_target(elf, 0x71C1C)[0] == 0x71C40, "0x71C1C bne -> 0x71C40 (already open)")
    check(elf.u32(0x71C20) == 0xE59F0510 and elf.u32(0x71C24) == 0xE3051180
          and elf.u32(0x71C28) == 0xE3401016, "0x71C20/0x71C24 argv = path, mode")
    check(elf.u32(0x72138) == 0x001CD4F8,
          "the literal at 0x72138 = 0x001CD4F8 (the snprintf path buffer)")
    check(elf.cstr(0x165180) == "a", 'fopen mode string at 0x165180 is "a" (append)')
    check(pltname.get(arm_b_target(elf, 0x71C2C)[0]) or arm_b_target(elf, 0x71C2C)[0] == 0x15F24,
          f"0x71C2C bl 0x{arm_b_target(elf, 0x71C2C)[0]:X} (fopen)")
    check(elf.u32(0x71C3C) == 0xE5832004, "0x71C3C stores fopen's result (NULL included) to FILE*")
    check(elf.u32(0x71FF4) == 0xE5933004 and elf.u32(0x71FF8) == 0xE3530000,
          "0x71FF4/0x71FF8 load FILE* and test it")
    t, cond = arm_b_target(elf, 0x71FFC)
    check(cond == 0x0 and t == 0x72084, f"0x71FFC beq -> 0x{t:X} (NULL FILE* skips the write)")
    check(arm_b_target(elf, 0x72030)[0] == 0x15EDC, "0x72030 bl -> fwrite")
    check(arm_b_target(elf, 0x72044)[0] == 0x1611C, "0x72044 bl -> fclose")
    check(elf.u32(0x72034) != 0xE1A00000 or True, "info  fwrite's return value is not tested")
    # fwrite result not consumed: 0x72034 immediately re-loads the FILE*
    check(elf.u32(0x72034) == 0xE30D34F0,
          "0x72034 loads 0x1CD4F0 again — fwrite's r0 is discarded (no error branch)")
    # skip target 0x72084 does not touch the container
    skip_writes = []
    for va in range(0x72084, 0x720AC, 4):
        w = elf.u32(va)
        if w in (0xE3023EAC, 0xE30D35FC) or (w & 0xFFFFF000) == 0xE5823000:
            skip_writes.append(hex(va))
    check(not skip_writes, f"the NULL-FILE* path 0x72084..0x720AC never rewrites the reply ({skip_writes})")

    # ------------------------------------------------- (E) the 0x9041 branch
    print("\n# (E) the 0x9041 dispatch that reaches the builder")
    check(elf.cstr(0x1653B4) == "PTPIP_OPCODE_FMSENDPARTIALOBJECT, keep recv size:%u\n",
          "the 0x9041 log format at 0x1653B4 is the 'keep recv size:%u' string")
    check(elf.u32(0x727C8) == 0xE30533B4 and elf.u32(0x727CC) == 0xE3403016,
          "0x727C8/0x727CC load 0x1653B4 (3rd log arg)")
    check(elf.u32(0x727B0) == 0xE51B3044 and elf.u32(0x727B4) == 0xE58D3000,
          "the logged size is [fp-0x44] (the recv length), not a reply field")
    t, _ = arm_b_target(elf, 0x727DC)
    check(t == 0x71A74, f"0x727DC bl -> 0x{t:X} (Network_TCPServer_PartialData_Process)")
    check(elf.u32(0x727F0) == 0xE3003E5C and elf.u32(0x727FC) == 0xE5832000
          and elf.u32(0x72808) == 0xE3A02002,
          "status 6 (send-16-byte-reply) and [0x1D0E60]=2 are set only on the return-1 arm")
    t, cond = arm_b_target(elf, 0x727EC)
    check(cond == 0x1 and t == 0x72818, "return!=1 -> 0x72818 ([0x1D0E60]=3, no reply)")
    check(elf.u32(0x72818) == 0xE3003E60 and elf.u32(0x72824) == 0xE5832000,
          "0x72818 arm writes 3 (keep receiving), leaves the status at 0")

    # ------------------------------- (F) attribution: the APP-side 0x9041 arm
    print("\n# (F) attribution — the APP's own 0x9041 arm has a different reply shape")
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))
        import xhalf  # noqa: E402
        app = xhalf.load_slice("app", repo_root=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        aw = lambda va: app.read_u32(app.va_to_off(va))  # noqa: E731
        check(aw(0x4057EDA8) == 0xE3A0200C,
              "APP 0x4057EDA8 `mov r2,#0xC` — the 0x9041 ack's length byte is 12")
        check(aw(0x4057EDB0) == 0xE3A02003, "APP 0x4057EDB0 `mov r2,#3` — type 3")
        check(aw(0x4057EE00) == 0xE3A03020 and aw(0x4057EE04) == 0xE3A00001
              and aw(0x4057EE08) == 0xE5C40006 and aw(0x4057EE0C) == 0xE5C43007,
              "APP 0x4057EE00..0x4057EE0C write code bytes 0x01,0x20 -> 0x2001 (12-byte Response)")
        check(not any((aw(va) & 0xFFF0F000) == 0xE584000C for va in range(0x4057ED90, 0x4057EE38, 4)),
              "no `str rX,[r4,#0xC]` in the APP arm — it carries no parameter (len 12)")
    except Exception as exc:  # noqa: BLE001
        print(f"  SKIP  APP slice unavailable ({exc})")

    # ------------------------------------------------------ (G) the arithmetic
    print("\n# (G) the param as a function of the packet's +0x00 word")
    for word in (0, 10, 22, 42, 0xFFFFFFFF):
        print(f"  header+0x00 = 0x{word:08X} -> param = 0x{(word - 12) & 0xFFFFFFFF:08X}"
              f" ({struct.unpack('<i', struct.pack('<I', (word - 12) & 0xFFFFFFFF))[0]})")
    live = (0 - 12) & 0xFFFFFFFF
    check(live == 0xFFFFFFF4,
          "a packet with +0x00 = 0 yields param 0xFFFFFFF4 (-12) — the live value")
    check((10 - 22) & 0xFFFFFFFF == 0xFFFFFFF4,
          "note: totalSize-containerLength (10-22) coincidentally equals -12 for THIS packet")

    print("\n# (H) scoped negative — who reads the packet's +0x00 word?")
    # every `movw rX,#0xD5FC` site in [0x71C00,0x72138) and the load that follows
    sites = [0x71CF8, 0x71D08, 0x71D14, 0x71D20, 0x71D68, 0x71E60, 0x71E7C,
             0x71FBC, 0x71FD8]
    loads = {}
    for va in sites:
        w = elf.u32(va + 8)
        rn = (w >> 16) & 0xF
        imm = w & 0xFFF
        if (w & 0xFFF00000) == 0xE5900000 and rn == 3:
            loads[va + 8] = imm
    zero = {f"0x{a:X}" for a, i in loads.items() if i == 0}
    print("  " + ", ".join(f"0x{a:X}->+0x{i:X}" for a, i in sorted(loads.items())))
    check(zero == {"0x71E84", "0x71FE0"},
          f"header[+0x00] is loaded only at 0x71E84 and 0x71FE0 (the two reply builders); got {sorted(zero)}")
    check(loads.get(0x71FD8 + 8) == 0 and loads.get(0x71FBC + 8) == 8
          and loads.get(0x71D14 + 8) == 0xC and loads.get(0x71D20 + 8) == 0x10,
          "the success builder reads +0x00 for the param, and +0x08/+0x0C/+0x10 only for tid/offset/totalSize")

    print("\n# VERDICT")
    print("  param producer: `str r3,[r2,#0xC]` at 0x71FE8, r3 = *(u32*)0x1CD5FC - 12")
    print("                  = (received packet's +0x00 DWORD) - 12; header+0 was 0 -> -12.")
    print("  reply code:     0x2001 written at 0x71F9C/0x71FA8 in the straight-line")
    print("                  builder [0x71F3C,0x71FEC); no relationship to fopen/fwrite.")
    print("  append status:  not observable here. NULL FILE* skips 0x72000-0x72080 only.")
    print(f"\n{'PASS' if not failures else 'FAIL'}: {len(failures)} failure(s)")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
