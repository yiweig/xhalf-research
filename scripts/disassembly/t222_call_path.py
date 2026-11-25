#!/usr/bin/env python3
"""T-222 -- is the F79 window's function-pointer exposure reachable-and-armed?

Vulnerability triage, static and read-only.  F79 (T-214/T-216): with a
non-empty D:\\EnablePTPAP.txt at USB attach, USB-SIDC op 0x1027 (P1 hi16 = 1)
writes 16 host bytes to 0x40E4DF02 + uxth(P1).  That window holds two
function-pointer slots that indirect branches consume (T-216, T-221):

  SD   0x40E4E3F4  (desc 0x40E4E3E0 + 0x14)  consumers C1 0x4004EFC0, C2 0x4004F948,
                                             C3 0x4004FE54, all inside 0x4004E9DC
  VFS  0x40E4F12C + 0x20*k (rec + 0x88C)     consumer  C4 0x4005C6EC in AllocNode 0x4005C5F4

Question: in the USB-PTP personality with an SD card mounted, is each slot
(a) armed, (b) consumed by a path the post-attach runtime reaches, and
(c) re-installed between a host write and the consumer?  (d) = same for VFS.

This script derives the answer from raw words only: it pins every instruction
it relies on, builds a whole-slice direct BL/BLX(imm)/B census with its own
decoder, resolves argument registers by a short backward scan, and reports
the call graph with link grades (DIRECT / DATA FLOW / INDIRECT TARGET
RESOLVED / UNKNOWN).  It constructs no payload, emits nothing for deployment
and contacts no device.

Usage::

    python3 -I scripts/disassembly/t222_call_path.py          # report
    python3 -I scripts/disassembly/t222_call_path.py --check  # checks only

Exit 0 = all checks pass.  Exit 1 = a self-check failed.  Exit 2 = slice
hash/size mismatch or missing dependency (fail closed).

Scope: A32 only; direct edges are complete for B/BL/BLX(imm) over every
aligned word of the slice (data words that happen to decode as BL are not
filtered, so a census can over-count, never under-count).  Blind spots:
indirect calls (blx/bx/ldr pc) except where the target table is resolved
below, runtime-built pointers, Thumb code, computed addresses.
Address model: VA = 0x40000000 + file offset (PROVISIONAL).
"""

from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(HERE, "..", "analysis"))
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
except Exception:  # pragma: no cover
    print("MISSING DEPENDENCY: capstone (fail closed)", file=sys.stderr)
    sys.exit(2)

BASE = 0x40000000
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464

SD_DESC, SD_SLOT = 0x40E4E3E0, 0x40E4E3F4
VFS_OBJ, VFS_SLOT0 = 0x40E4E8A0, 0x40E4F12C
WIN_LO, WIN_HI = 0x40E4DF02, 0x40E5DF11   # T-221 corrected exclusive end

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


try:
    SL = xhalf.load_slice("app")  # raises ArtifactError on any hash/size mismatch
    SL.verify()
except xhalf.ArtifactError as _exc:
    print("SLICE ERROR: %s" % _exc, file=sys.stderr)
    sys.exit(2)
if SL.size != SLICE_SIZE or SL.sha256 != SLICE_SHA:
    print("SLICE ERROR: pinned size/hash mismatch", file=sys.stderr)
    sys.exit(2)

BLOB = SL._blob()
NW = len(BLOB) // 4
WORDS = struct.unpack_from("<%dI" % NW, BLOB, 0)
END = BASE + 4 * NW
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
IDX = xhalf.FunctionIndex()


def W(va: int) -> int:
    return WORDS[(va - BASE) >> 2]


def text(va: int) -> str:
    ins = list(MD.disasm(struct.pack("<I", W(va)), va))
    return ("%s %s" % (ins[0].mnemonic, ins[0].op_str)).strip() if ins else ".word"


def cstr(va: int) -> str:
    raw = SL.read(va - BASE, 96).split(b"\0")[0]
    return raw.decode("latin-1")


def pin(label: str, words: dict[int, int]) -> None:
    bad = ["%08X=%08X(want %08X)" % (a, W(a), w) for a, w in words.items() if W(a) != w]
    check("words " + label, not bad, ", ".join(bad))


def words_line(va: int, n: int = 1) -> str:
    return " · ".join("%08X %08X %s" % (a, W(a), text(a)) for a in range(va, va + 4 * n, 4))


# ---------------------------------------------------------------- census
BL: dict[int, list[int]] = {}    # target -> BL/BLX(imm) sites (any condition)
BR: dict[int, list[int]] = {}    # target -> plain B sites
for _i, _w in enumerate(WORDS):
    _va = BASE + 4 * _i
    if (_w >> 25) == 0x7D:                       # BLX(imm)
        BL.setdefault(xhalf.branch_target(_w, _va) & ~1, []).append(_va)
    elif (_w >> 28) != 0xF and ((_w >> 25) & 7) == 5:
        _t = xhalf.branch_target(_w, _va)
        (BL if (_w >> 24) & 1 else BR).setdefault(_t, []).append(_va)


def callers(t: int) -> list[int]:
    return sorted(BL.get(t, []))


def raw_refs(v: int) -> list[int]:
    return [BASE + 4 * i for i, w in enumerate(WORDS) if w == v or w == (v | 1)]


def is_flow_break(w: int) -> bool:
    """B/BL/BX/BLX/pop-pc/ldr-pc: stop a backward register scan."""
    if (w >> 28) == 0xF:
        return (w >> 25) == 0x7D
    if ((w >> 25) & 7) == 5:
        return True
    if (w & 0x0FFFFFD0) == 0x012FFF10:           # bx / blx reg
        return True
    if (w & 0x0E108000) == 0x08108000:           # ldm with pc
        return True
    if (w & 0x0C10F000) == 0x0410F000:           # ldr pc,...
        return True
    return False


def resolve(site: int, reg: int, back: int = 12, _depth: int = 0):
    """Last write to `reg` before `site` within the straight-line run.

    Returns (value or None, how).  `how` is 'imm', 'lit', 'cond', 'other',
    'none'.  Conditional writes are reported, not trusted.
    """
    va = site - 4
    for _ in range(back):
        w = W(va)
        if is_flow_break(w):
            return None, "none"
        cond = w >> 28
        rd = (w >> 12) & 0xF
        # mov rd,#imm (A1)
        if (w & 0x0FEF0000) == 0x03A00000 and rd == reg:
            imm = w & 0xFF
            rot = ((w >> 8) & 0xF) * 2
            val = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            return val, "imm" if cond == 0xE else "cond"
        # movw rd,#imm16
        if (w & 0x0FF00000) == 0x03000000 and rd == reg:
            return ((w >> 4) & 0xF000) | (w & 0xFFF), "imm" if cond == 0xE else "cond"
        # ldr rd,[pc,#imm]
        if (w & 0x0F7F0000) == 0x051F0000 and rd == reg:
            off = w & 0xFFF
            lit = va + 8 + (off if w & 0x00800000 else -off)
            return W(lit), "lit" if cond == 0xE else "cond"
        # mov rd, rm
        if (w & 0x0FEF0FF0) == 0x01A00000 and rd == reg and cond == 0xE and _depth < 3:
            return resolve(va, w & 0xF, back, _depth + 1)
        # any other data-processing / load writing rd
        ins = list(MD.disasm(struct.pack("<I", w), va))
        if ins:
            try:
                _, wr = ins[0].regs_access()
                names = {ins[0].reg_name(r) for r in wr}
            except Exception:
                names = set()
            if ("r%d" % reg) in names:
                return None, "other"
        va -= 4
    return None, "none"


def fname(va: int) -> str:
    rec = IDX.by_addr(va)
    return rec["name"] if rec and rec.get("name") else "-"


OUT: list[str] = []


def emit(s: str = "") -> None:
    OUT.append(s)


# ======================================================== (a) arming
def sec_a() -> None:
    emit("Link chain for writes to SD slot 0x40E4E3F4 (desc 0x40E4E3E0 + 0x14):")
    # A1 installer
    pin("installer 0x4004B8E0", {0x4004B8E0: 0xE59F3004, 0x4004B8E4: 0xE5830014,
                                  0x4004B8E8: 0xE12FFF1E, 0x4004B8EC: SD_DESC})
    emit("  L1 DIRECT  installer: " + words_line(0x4004B8E0, 3) + "  (pool 0x4004B8EC = 0x%08X)" % W(0x4004B8EC))
    c = callers(0x4004B8E0)
    check("installer 0x4004B8E0 has exactly one direct caller 0x400BC518", c == [0x400BC518], str([hex(x) for x in c]))
    check("installer address is not stored as data anywhere", raw_refs(0x4004B8E0) == [])
    emit("  L2 DIRECT  sole direct caller (whole-slice BL/BLX scan, 0 data refs): 0x400BC518  " + words_line(0x400BC510, 3))
    # A2 pdiskMisc 0x400BC4A4: code-8 switch, idx3 -> installer
    pin("pdiskMisc 0x400BC4A4 switch", {0x400BC4A4: 0xE92D000F, 0x400BC4B4: 0xE59D3010, 0x400BC4B8: 0xE2433008,
                                         0x400BC4BC: 0xE353000D, 0x400BC4C0: 0x979FF103,
                                         0x400BC4D4: 0x400BC510, 0x400BC4C8: 0x400BC500, 0x400BC500: 0xE59D3004,
                                         0x400BC508: 0xEBFE4933})
    emit("  L3 DIRECT  0x400BC518 is case (code-8)=3 of the SD driver misc op 0x400BC4A4: "
         "code = [sp+0x10]-8 (E2433008), cmp #0xd (E353000D), ldrls pc,[pc,r3,lsl#2] (979FF103), "
         "table[3] @0x400BC4D4 = 0x%08X; arg = first vararg ([sp+4]->[r3]).  => misc(0xB, fn) installs fn."
         % W(0x400BC4D4))
    emit("             (same switch: table[0] @0x400BC4C8 = 0x400BC500 -> bl 0x4004E9DC = misc(8,x) re-inits the card)")
    # A3 registration of the SD driver struct
    pin("SD driver registration 0x400BC5D8", {
        0x400BC5EC: 0xE3A03002, 0x400BC5F8: 0xE58D3004,       # drvId = 2 at struct+0
        0x400BC5F4: 0xE59F2084, 0x400BC5FC: 0xE58D203C,       # +0x38 pdiskIns
        0x400BC600: 0xE59F207C, 0x400BC608: 0xE58D2040,       # +0x3C pdiskAfIns
        0x400BC618: 0xE59F206C, 0x400BC634: 0xE58D2064,       # +0x60 pdiskMisc
        0x400BC610: 0xE28D0004, 0x400BC66C: 0xEBFE3A25,       # r0 = struct ; bl register
        0x400BC680: 0x400BC48C, 0x400BC684: 0x4004B9DC, 0x400BC68C: 0x400BC4A4})
    check("0x400BC4A4 stored as data only at 0x400BC68C (registrar pool)", raw_refs(0x400BC4A4) == [0x400BC68C])
    check("0x400BC48C stored as data only at 0x400BC680 (registrar pool)", raw_refs(0x400BC48C) == [0x400BC680])
    # field names from the dump routine 0x4004B148
    names = {0x34: (0x4004B298, 0x4004B2A0), 0x38: (0x4004B2AC, 0x4004B2B4), 0x40: (0x4004B2D4, 0x4004B2DC),
             0x60: (0x4004B374, 0x4004B37C)}
    want = {0x34: "pdiskBeIns", 0x38: "pdiskIns", 0x40: "pdiskAfIns", 0x60: "pdiskMisc"}
    for off, (lit_site, ld_site) in names.items():
        _, how = resolve(lit_site + 4, 0)
        lit = resolve(lit_site + 4, 0)[0]
        s = cstr(lit) if lit else ""
        ldw = W(ld_site)
        ok = s.startswith(want[off]) and (ldw & 0xFFF) == off and (ldw & 0x0FF00000) == 0x05900000
        check("driver field +0x%X named %s by dump 0x4004B148" % (off, want[off]), ok, "%r %08X" % (s, ldw))
    check("dump string diskDrvId at field +0", cstr(0x40AE45B6).startswith("diskDrvId"))
    check("dump prints 'pdiskIns' twice, both from +0x38 (+0x3C has no name)",
          resolve(0x4004B2C4, 0)[0] == 0x40AE46C0 and W(0x4004B2C8) == 0xE5931038)
    emit("  L4 DIRECT  0x400BC5D8 builds the SD driver struct on the stack (base sp+4) and registers it (bl 0x4004AF08):")
    emit("             +0x00 diskDrvId = 2 (E3A03002/E58D3004); +0x38 pdiskIns = 0x400BC48C (E58D203C);")
    emit("             +0x3C = 0x4004B9DC (E58D2040, FS-mount op, called by 0x400C671C); +0x60 pdiskMisc = 0x400BC4A4 (E58D2064).")
    emit("             Field names: the struct-dump routine 0x4004B148 prints [e+0x34] 'pdiskBeIns', [e+0x38] 'pdiskIns',")
    emit("             [e+0x40] 'pdiskAfIns', [e+0x60] 'pdiskMisc'; it prints 'pdiskIns' a second time from +0x38, so")
    emit("             +0x3C is unnamed.  0x40021CA4 calls +0x34, +0x38, +0x40 in that order (BeIns/Ins/AfIns).")
    emit("             The registrar copies the 0x64-byte struct into the device table [0x40D64D84] (memcpy 0x4004AF40).")
    # A4 outer dispatcher 0x400BC690 case 3 -> misc(0xB, arg2)
    pin("storage dispatcher 0x400BC690 case 3", {
        0x400BC6B0: 0xE353002D, 0x400BC6B4: 0x979FF103, 0x400BC6C8: 0x400BC774,
        0x400BC774: 0xE1A00004, 0x400BC778: 0xEBFD953F, 0x400BC784: 0xE5903060,
        0x400BC788: 0xE3530000, 0x400BC78C: 0x13A0000B, 0x400BC790: 0x1A000127,
        0x400BCC34: 0xE1A01005, 0x400BCC38: 0xE12FFF33})
    check("0x400BC790 bne lands on 0x400BCC34", xhalf.branch_target(W(0x400BC790), 0x400BC790) == 0x400BCC34)
    emit("  L5 INDIRECT TARGET RESOLVED  dispatcher 0x400BC690(code, drive, arg): code<=0x2D jump table @0x400BC6BC;")
    emit("             table[3] = 0x400BC774: e = devEntry(drive) (bl 0x40021C7C); ldr r3,[e,#0x60] (E5903060);")
    emit("             movne r0,#0xB (13A0000B); bne 0x400BCC34: mov r1,r5 (=arg) ; blx r3 (E12FFF33).")
    emit("             The blx target is the registered pdiskMisc of the device mapped to `drive`; for the SD")
    emit("             driver that is 0x400BC4A4 (L4).  drive->device map [0x40E4AF18] is runtime BSS (UNKNOWN);")
    emit("             'drive 2 = SD' is DATA FLOW (MountMedia special-cases r4==2 with SD-size/type checks).")
    # A5 census of dispatcher calls
    sites = callers(0x400BC690)
    rows = []
    unresolved = 0
    for s in sites:
        r0 = resolve(s, 0)
        r1 = resolve(s, 1)
        r2 = resolve(s, 2)
        if r0[1] not in ("imm", "lit"):
            unresolved += 1
        rows.append((s, r0, r1, r2))
    code3 = [(s, r1, r2) for s, r0, r1, r2 in rows if r0 == (3, "imm")]
    check("dispatcher 0x400BC690 has 48 direct BL sites", len(sites) == 48, str(len(sites)))
    check("exactly two code-3 (install) calls, both drive 2 with code addresses",
          [(s, r1[0], r2[0]) for s, r1, r2 in code3] == [(0x4001C814, 2, 0x4001C5A4), (0x40536040, 2, 0x40535C4C)],
          str([(hex(s), r1, r2) for s, r1, r2 in code3]))
    emit("  L6 DIRECT  census of all %d BL sites of 0x400BC690 (r0/r1/r2 by backward scan, %d with r0 not a constant):"
         % (len(sites), unresolved))
    for s, r1, r2 in code3:
        emit("             0x%08X  code=3 drive=%d arg=0x%08X  in %s" % (s, r1[0], r2[0], {
            0x4001C814: "devDiskEnumMedia 0x4001C7B8 (boot; registers the SD driver at 0x4001C804 first)",
            0x40536040: "MountMedia 0x40535FBC"}[s]))
    for s, r0, r1, r2 in rows:
        if r0[1] not in ("imm", "lit"):
            emit("             0x%08X  code UNRESOLVED (%s) -- blind spot%s" % (s, r0[1], {
                0x4001C868: ": r0 = [buf+i+4] from a 5-entry config table read by 0x400430E0(2,buf,5) inside"
                            " devDiskEnumMedia (boot, before any USB attach)"}.get(s, "")))
    # straight-line proofs
    for lo, hi, lab in ((0x40535FBC, 0x40536040, "MountMedia entry -> install"),
                        (0x4001C7B8, 0x4001C814, "devDiskEnumMedia entry -> install")):
        brk = [a for a in range(lo, hi, 4) if is_flow_break(W(a)) and not ((W(a) >> 24) & 0xF == 0xB and W(a) >> 28 == 0xE)]
        check("straight-line (only unconditional BLs) " + lab, brk == [], str([hex(a) for a in brk]))
    pin("MountMedia install args", {0x40536034: 0xE3A01002, 0x40536038: 0xE59F21B8, 0x4053603C: 0xE3A00003,
                                    0x40536040: 0xEBEE1992, 0x405361F8: 0x40535C4C,
                                    0x40536054: 0xE1A00004, 0x40536058: 0xEBEE1C66})
    pin("devDiskEnumMedia install args", {0x4001C804: 0xEB027F73, 0x4001C808: 0xE3A01002, 0x4001C80C: 0xE59F20F4,
                                          0x4001C810: 0xE3A00003, 0x4001C814: 0xEB027F9D, 0x4001C908: 0x4001C5A4})
    check("MountMedia string 'MountMedia' (0x40BCDCA2)", cstr(0x40BCDCA2) == "MountMedia")
    check("devDiskEnumMedia string (0x40ADD5F3)", cstr(0x40ADD5F3) == "devDiskEnumMedia")
    emit("  L7 DIRECT  both install sites are reached straight-line from their function entry (no branch other")
    emit("             than unconditional BL between entry and the install BL): every call of MountMedia")
    emit("             0x40535FBC re-arms the slot with 0x40535C4C; devDiskEnumMedia arms it with 0x4001C5A4.")
    # direct misc(0xB) elsewhere
    movb = [BASE + 4 * i for i, w in enumerate(WORDS) if (w & 0x0FFFFFFF) == 0x03A0000B and (w >> 28) != 0xF]
    direct_b = []
    for a in movb:
        for j in range(1, 9):
            w = W(a + 4 * j)
            if (w & 0x0FFFFFF0) == 0x012FFF30:
                # was the blx target loaded from [Rn,#0x60] in the window?
                rm = w & 0xF
                for k in range(-8, j):
                    x = W(a + 4 * k)
                    if (x & 0x0FF00FFF) == 0x05900060 and ((x >> 12) & 0xF) == rm:
                        direct_b.append(a)
                        break
                break
            if is_flow_break(w):
                if (w >> 28) != 0xF and ((w >> 25) & 7) == 5 and not (w >> 24) & 1 and \
                        xhalf.branch_target(w, a + 4 * j) == 0x400BCC34:
                    direct_b.append(a)
                break
    check("only one 'mov r0,#0xB' feeds a [e+0x60] call: 0x400BC78C", direct_b == [0x400BC78C],
          str([hex(x) for x in direct_b]))
    emit("  L8 DIRECT  whole-slice: of %d 'mov{cc} r0,#0xB' words, only 0x400BC78C reaches a blx through [e+0x60]"
         % len(movb))
    emit("             within 8 words (heuristic window; a code value built otherwise is a blind spot).")
    emit("  Census of writes by constant address (T-216, 1,458 tuples): the only store to 0x40E4E3F4 is 0x4004B8E4.")
    emit("  => (a) ARMED.  Grade PASS (DIRECT except L5 = INDIRECT TARGET RESOLVED).  The slot is non-null from boot")
    emit("     (devDiskEnumMedia) and is re-written with the firmware callback 0x40535C4C on every MountMedia.")
    emit("     USB attach into the PTP group re-mounts the card: EnterUIDpsGroup 0x405C8F64 -> bl 0x404E8A6C (0x405C9010)")
    emit("     -> bl MountStoreMemory (0x404E8AA4) -> MountMedia, so the slot holds 0x40535C4C when the F79 ops")
    emit("     become live (T-214 s4 step 2).  No install of 0 was found (scoped to L6/L8).")
    mss = callers(0x405365FC)
    check("attach 0x405C8F64 -> 0x404E8A6C (0x405C9010) -> MountStoreMemory (0x404E8AA4)",
          0x405C9010 in callers(0x404E8A6C) and 0x404E8AA4 in mss and IDX.by_addr(0x404E8AA4)["va"] == 0x404E8A6C
          and len(mss) == 26, str(len(mss)))
    check("MountStoreMemory calls MountMedia at 0x40536684/0x40536698",
          {0x40536684, 0x40536698} <= set(callers(0x40535FBC)))


# ======================================================== (b)+(c) consumers
def sec_bc() -> None:
    emit("Where C1-C3 live and who reaches them:")
    pin("consumers C1-C3", {0x4004EFC0: 0xE12FFF33, 0x4004F948: 0xE12FFF3C, 0x4004FE54: 0xE12FFF33,
                            0x4004EF8C: 0xE59F7A5C, 0x4004EF90: 0xE5973014, 0x4004F918: 0xE59AC014,
                            0x4004FE38: 0xE5973014})
    rec = IDX.by_addr(0x4004E9DC)
    check("0x4004E9DC is an indexed function start", bool(rec) and rec["va"] == 0x4004E9DC)
    check("0x4004FC2C has no B/BL callers except local 0x4004FC20 (block, not a function)",
          callers(0x4004FC2C) == [] and xhalf.branch_target(W(0x4004FC20), 0x4004FC20) == 0x4004FC2C)
    # all three sites are below the T-221 function end 0x400502B0, and no 'push {..lr}' prologue in between
    pro = [a for a in range(0x4004E9E0, 0x4004FE58, 4) if (W(a) & 0xFFFF4000) == 0xE92D4000]
    check("no push{..,lr} prologue between 0x4004E9DC and C3 (one function)", pro == [], str([hex(a) for a in pro]))
    emit("  B1 DIRECT  C1 0x4004EFC0, C2 0x4004F948, C3 0x4004FE54 all lie in 0x4004E9DC (no prologue between entry")
    emit("             and C3; 0x4004FC2C is a local block entered from 0x4004FC20, it has no callers).  Strings:")
    emit("             'CMD20 support', 'CMD23 support', 'DSR supported' -> 0x4004E9DC is SD card *initialization*.")
    emit("             The callback gets (code, r4+0x4C, 16): the 16-byte card register block; the installed")
    emit("             MountMedia callback 0x40535C4C copies it to 0x40F129A0+0x18 and compares bytes 3..6 (card id).")
    pin("0x40535C4C callback head", {0x40535C4C: 0xE3510000, 0x40535C50: 0x1352000F, 0x40535C88: 0xE3A02010,
                                     0x40535C90: 0xEBEB4BBD})
    cs = callers(0x4004E9DC)
    want = [0x400221E4, 0x4008B40C, 0x4008B8B0, 0x400BC494, 0x400BC508, 0x40301160, 0x40305144, 0x4030561C, 0x403076F0]
    check("0x4004E9DC has exactly 9 direct BL sites", cs == want, str([hex(x) for x in cs]))
    ctx = {
        0x400221E4: ("FW upgrade from SD ('Prepare upgrade...', 'Get Upgrade Image from SD card')", 0x40ADDFEC, "\nGet Upgrade"),
        0x4008B40C: ("mode 1 (r4 = 0x40E4E4A0, internal eSD); fn 0x4008B3EC: 0 direct callers, 0 data refs", None, None),
        0x4008B8B0: ("eSD reserve-area format (libsd/sd_rsv.c, 'eSD Format again...')", 0x40AEB762, "eSD Format"),
        0x400BC494: ("SD driver pdiskIns 0x400BC48C (indirect via struct +0x38)", None, None),
        0x400BC508: ("SD driver pdiskMisc code 8 (indirect via struct +0x60)", None, None),
        0x40301160: ("debug console ('Detect SD error')", 0x40B4F92D, "Detect SD error"),
        0x40305144: ("debug console 'sdClkSet [Option]'", 0x40B514D4, "sdClkSet"),
        0x4030561C: ("debug console SD loader ('Sunplus sd loader II'), mode 1", 0x40B51627, "Sunplus sd loader"),
        0x403076F0: ("debug console 'Run SD Test'", 0x40B51D33, "Run SD Test"),
    }
    emit("  B2 DIRECT  the 9 direct callers of 0x4004E9DC (whole-slice BL scan):")
    for s in cs:
        d, sva, spfx = ctx[s]
        if sva:
            check("context string for 0x%08X" % s, cstr(sva).startswith(spfx), repr(cstr(sva)))
        r0 = resolve(s, 0)
        emit("             0x%08X r0=%-6s %s" % (s, ("%d" % r0[0]) if r0[0] is not None else "var", d))
    check("0x4008B3EC/0x4008B604 have no direct callers and no data refs",
          callers(0x4008B3EC) == [] and raw_refs(0x4008B3EC) == [] and callers(0x4008B604) == [] and raw_refs(0x4008B604) == [])
    # pdiskIns path
    pin("disk activate 0x40021CA4", {0x40021CA8: 0xE59F5108, 0x40021CB0: 0xE0856100, 0x40021CB4: 0xE5963020,
                                      0x40021CB8: 0xE3530001, 0x40021CBC: 0x0A000005, 0x40021CC0: 0xEB00A51A,
                                      0x40021D68: 0xE5945038, 0x40021D6C: 0xE3550000, 0x40021D74: 0xE12FFF35})
    check("0x40021CA4 callers = {0x400C6424, 0x400C67B0}", callers(0x40021CA4) == [0x400C6424, 0x400C67B0])
    emit("  B3 INDIRECT TARGET RESOLVED  disk-activate 0x40021CA4(dev): if state[0x40E4AF18+4*dev+0x20]==1 return")
    emit("             (E5963020/E3530001/0A000005); else ... ldr r5,[e,#0x38] ; blx r5 (E5945038/E12FFF35) = pdiskIns.")
    emit("             For the SD device e+0x38 = 0x400BC48C -> bl 0x4004E9DC(2).  Card init therefore runs only when")
    emit("             the disk is NOT already active.  Direct callers: 0x400C67B0 (sp5kDiskMountDirect 0x400C671C, after")
    emit("             0x40021DBC(dev)==0) and 0x400C6424 (diskMountTask 0x400C63BC, message cmd 1).")
    pin("mount-direct gate", {0x400C67A0: 0xEBFD6D85, 0x400C67A4: 0xE3500000, 0x400C67A8: 0x1A000007,
                              0x400C67B0: 0xEBFD6D3B, 0x400BD1F8: 0xEA002547})
    check("0x400BD1F8 is 'b 0x400C671C'", xhalf.branch_target(W(0x400BD1F8), 0x400BD1F8) == 0x400C671C)
    # mount direct callers
    md_sites = callers(0x400BD1F8)
    md_want = [0x40303C58, 0x40306B6C, 0x4033B790, 0x40472204, 0x40485DFC, 0x40536058, 0x405AEDE4]
    check("sp5kDiskMountDirect 0x400BD1F8 has 7 direct BL sites", md_sites == md_want, str([hex(x) for x in md_sites]))
    md_ctx = {0x40303C58: "debug console (/hda5, 'force print SDIO error')",
              0x40306B6C: "debug console (/hda3, sdr12..ddr50)",
              0x4033B790: "device enumeration ('Total device number')",
              0x40472204: "View_RamDiskCreate (RAM disk, partition 7 -- not the SD device)",
              0x40485DFC: "Setup_FwUpgradeProcess",
              0x40536058: "MountMedia 0x40535FBC -- AFTER the re-arm at 0x40536040",
              0x405AEDE4: "0x405AEDAC: mount(6) -- drive 6, not drive 2"}
    emit("  B4 DIRECT  callers of sp5kDiskMountDirect (0x400BD1F8 -> 0x400C671C -> 0x40021CA4):")
    for s in md_sites:
        r0 = resolve(s, 0)
        emit("             0x%08X r0=%-6s %s" % (s, ("%d" % r0[0]) if r0[0] is not None else "var", md_ctx[s]))
    for s, sva, spfx in ((0x40472204, 0x40BA4DD3, "View_RamDiskCreate"), (0x40485DFC, 0x40BA880B, "Setup_FwUpgrade"),
                         (0x4033B790, 0x40B5A7E6, "Total device number")):
        check("context string near 0x%08X" % s, cstr(sva).startswith(spfx), repr(cstr(sva)))
    check("0x405AEDE4 mounts drive 6", W(0x405AEDE0) == 0xE3A00006)
    # diskMountTask producers
    pin("diskMountTask / async mount", {0x400C63D0: 0xE3A0000E, 0x400C63F0: 0xE3510001, 0x400C6424: 0xEBFD6E1E,
                                        0x400C65D8: 0x400C63BC, 0x400C6688: 0xEBFD6DCB, 0x400C6690: 0x03A03001,
                                        0x400C66F8: 0xE3A0000E, 0x400C6704: 0xEBFE8C8C, 0x400BD1E8: 0xEB0024FE})
    check("diskMountTask entry stored only in its creator's pool", raw_refs(0x400C63BC) == [0x400C65D8])
    sends = callers(0x4006993C)
    q14 = [s for s in sends if resolve(s, 0) == (0xE, "imm")]
    check("constant-queue-0xE senders = {0x400BD394 (cmd 4), 0x400C6704 (cmd 1/2)}", q14 == [0x400BD394, 0x400C6704],
          str([hex(x) for x in q14]))
    check("0x400C65E8 (async mount) sole caller is 0x400BD1E8", callers(0x400C65E8) == [0x400BD1E8])
    am = callers(0x400BD1C8)
    check("async mount wrapper 0x400BD1C8 callers", am == [0x4001C8E4, 0x405F59EC, 0x405F5C04, 0x405F5E60,
                                                          0x405F5FD4, 0x405F6004], str([hex(x) for x in am]))
    check("0x4001C8E4 passes 0xFFFF (scan, not mount)", W(0x4001C8E0) == 0xE30F0FFF)
    check("ui_ClbtHceLib.c owns 0x405F5994/0x405F5DD8 callers chain",
          callers(0x405F5994) == [0x405F6EA0] and callers(0x405F5DD8) == [0x405F6F24]
          and callers(0x405F6D4C) == [0x405E42F8, 0x405F6FF4] and callers(0x405F6FDC) == [0x405DB9CC]
          and cstr(0x40C0824E) == "Ui/Clbt/ui_ClbtHceLib.c")
    pin("HCE router arm -> self-test", {0x405E2AF4: W(0x405E2AF4), 0x405E41A8: 0xE3530006,
                                         0x405E41AC: 0x979FF103, 0x405E41CC: 0x405E42F8, 0x405E42F8: 0xEB004A93})
    check("router 0x405E2A44 branches (0x405E2AF4) to table dispatch 0x405E419C; table[6] = 0x405E42F8",
          ((W(0x405E2AF4) >> 25) & 7) == 5 and xhalf.branch_target(W(0x405E2AF4), 0x405E2AF4) == 0x405E419C
          and raw_refs(0x405E42F8) == [0x405E41CC] and 0x405E41CC == 0x405E41AC + 8 + 4 * 6)
    emit("  B5 DIRECT  diskMountTask 0x400C63BC (queue 0xE; entry stored only at 0x400C65D8 by its creator) runs")
    emit("             0x40021CA4 on cmd 1 WITHOUT any re-arm.  Constant-queue-0xE senders: 0x400BD394 (diskScan, cmd 4 =")
    emit("             wake-up, ignored by the task) and 0x400C6704 (async mount 0x400C65E8: cmd 1 iff 0x40021DBC(dev)==0).")
    emit("             0x400C65E8 <- 0x400BD1C8 <- {0x4001C8E4 (boot, 0xFFFF = scan), 5 sites in Ui/Clbt/ui_ClbtHceLib.c}.")
    emit("             The ClbtHce sites belong to the factory self-test 0x405F6D4C ('FINISH'), reached from the HCE")
    emit("             router jump table (0x405E42F8; router 0x405E2A44 is SHELL-ONLY: message 0xF100000F, producer")
    emit("             the console 'dm' command -- T-213 s.H9/H10, T-166 N1) and from the Clbt test executor 0x405DB9CC.")
    # MountMedia callers
    mm = callers(0x40535FBC)
    mm_want = [0x40523580, 0x405235A0, 0x40536684, 0x40536698, 0x405CABBC, 0x405CABE4, 0x405E2D54, 0x405E2D74]
    check("MountMedia 0x40535FBC has 8 direct BL sites", mm == mm_want, str([hex(x) for x in mm]))
    check("MSDC personality strings at 0x40523540", cstr(0x40BC919F).startswith("SP5K_USB_MODE_MSDC"))
    emit("  B6 DIRECT  MountMedia callers (each re-arms first, L7): 0x40523580/0x405235A0 (USB MSDC personality),")
    emit("             0x40536684/0x40536698 (MountStoreMemory 0x405365FC; 26 BL sites incl. the USB-mode Card-IN arm),")
    emit("             0x405CABBC/0x405CABE4 (F79 handler, op 0x1025 P1=1), 0x405E2D54/0x405E2D74 (HCE router).")
    pin("USB-mode Card-IN arm", {0x404D6A68: 0xEB017EE3, 0x404D6ACC: 0xEB017ECA, 0x404D6A9C: 0xEB03CE61})
    check("Card-IN arm calls MountStoreMemory", xhalf.branch_target(W(0x404D6A68), 0x404D6A68) == 0x405365FC
          and xhalf.branch_target(W(0x404D6ACC), 0x404D6ACC) == 0x405365FC)
    emit("  B7 DIRECT  USB personality card re-insert: Card-IN arm (gsUI.uwMode 0x8000, T-214 s4.5) 0x404D6A68 and")
    emit("             0x404D6ACC bl MountStoreMemory -> MountMedia: re-arm (0x40536040) precedes mount (0x40536058)")
    emit("             -> 0x400C671C -> 0x40021CA4 (disk inactive after card-out) -> pdiskIns -> 0x4004E9DC -> C1..C3.")
    # 0x1025 path
    pin("op 0x1025 P1=1 arm", {0x405CAB48: 0xEBED6CBF, 0x405CAB94: 0xE59F32BC, 0x405CAB98: 0xE5D3204C,
                               0x405CAB9C: 0xE2022020, 0x405CABAC: 0x1A000003, 0x405CABB0: 0xE1A00004,
                               0x405CABB4: 0xEBFDAC8A, 0x405CABBC: 0xEBFDACFE, 0x405CABE0: 0xE3A00002,
                               0x405CABE4: 0xEBFDACF4, 0x405CAE58: 0x10009000})
    pin("DisMount card-present arm", {0x40535E54: 0xE5D6304C, 0x40535E74: 0xE2033020, 0x40535E80: 0x1A000006,
                                      0x40535E98: 0xE3A00002, 0x40535EA0: 0xE59F006C, 0x40535F14: 0x00010002,
                                      0x40535EA4: 0xEBEE1CD4, 0x400BD210: 0xE3150801, 0x400BD21C: 0xEB00005F})
    check("0x400BD3A0 (disk remove) resets state via 0x40021DDC", W(0x400BD418) == 0xEBFD926F
          and xhalf.branch_target(W(0x400BD418), 0x400BD418) == 0x40021DDC)
    check("CORRECTION: 0x40535E80 bne (bit5 set = no card) -> 0x40535EA0, the 0x10002 (remove) literal",
          xhalf.branch_target(W(0x40535E80), 0x40535E80) == 0x40535EA0 and resolve(0x40535EA4, 0) == (0x00010002, "lit"))
    pin("DisMount card-present selector", {0x40535E84: 0xE3550000, 0x40535E88: 0x1A000002, 0x40535E8C: 0xE5D43002,
                                           0x40535E90: 0xE3530000, 0x40535E94: 0x0A000001})
    emit("  B8 DIRECT (corrected 2026-11-25, see T-223)  op 0x1025 P1=1 (after the COLDDATA save 0x405CAB48), when")
    emit("             [0x1000904C] bit5 == 0 (card present, 'IS_SD_CARD_EXIST' = !bit5 in DisMount's log): DisMount(1)")
    emit("             0x405CABB4, MountMedia(1) 0x405CABBC, MountMedia(2) 0x405CABE4.  0x40535E80 bne goes to 0x40535EA0")
    emit("             (0x10002 = remove) when bit5 is SET (no card).  With the card present, DisMount is flagless")
    emit("             (0x400BD1FC(2), disk stays active) only if r5 = 0x405E915C(2,0xA,..) != 0 or [0x40F129A2] != 0")
    emit("             (0x40535E84..0x40535E94); otherwise it takes the 0x10002 remove path and the next mount")
    emit("             re-initialises the card.  So whether card init runs on this path is UNKNOWN (runtime), not")
    emit("             DIRECT.  Either way MountMedia's re-arm (0x40536040) precedes any init, so (c) is unchanged.")
    emit("  B9 Normal PTP object I/O (GetObject/GetPartialObject/SendObject, DCF): no direct edge into 0x4004E9DC")
    emit("             exists other than B2; the indirect entries are pdiskIns (+0x38, reached only via 0x40021CA4) and")
    emit("             pdiskMisc code 8 (no issuer found: dispatcher cases resolve to misc codes 0xB/0x11/0x13/0x15/0xE/0xC,")
    emit("             and the two other 'mov r0,#8 ; blx [x+0x60]' sites 0x401E9830/0x405EEEB4 load x from 0x40FD0FBC /")
    emit("             0x413E4684, not the device table).  Block read/write go through other driver fields (not traced).")
    pin("other misc-8 sites", {0x401E9808: 0xE59F4074, 0x401E982C: 0xE3A00008, 0x401E9830: 0xE12FFF33,
                               0x405EEEA0: 0xE59F4020, 0x405EEEAC: 0xE3A00008, 0x405EEEB4: 0xE12FFF33})
    check("misc-8 site bases are not the device table",
          resolve(0x401E980C, 4)[0] == 0x40FD0FBC and resolve(0x405EEEA4, 4)[0] == 0x413E4684)
    emit("")
    emit("  => (b) REACHED only by SD card (re)initialization.  In the USB-PTP personality after attach the found")
    emit("     triggers are: physical card-out -> card-in (B7) and op 0x1025 P1=1 (B8; card re-init conditional,")
    emit("     UNKNOWN).  Not by ordinary PTP object reads/writes (scoped, B9).  Grade: PASS for 'a trigger")
    emit("     exists' (DIRECT + INDIRECT TARGET RESOLVED), runtime gates at C1 ([r4+0x84]<0), C2 ([desc+0x18] low byte / bit 0x2000)")
    emit("     and C3 (r8 > 0x31 path) are card-dependent (UNKNOWN).")
    emit("  => (c) YES, re-installed: every consumer-reaching path found in the USB-PTP personality enters through")
    emit("     MountMedia, which writes 0x40535C4C into the slot straight-line before it mounts (L7, B6-B8).  The")
    emit("     paths that reach C1..C3 without a re-arm are B2's direct callers (FW upgrade, eSD reserve/format,")
    emit("     debug console), B4's debug/ramdisk/upgrade/drive-6 mounts, and B5's async remount, owned by the")
    emit("     shell-only HCE router and the Clbt test executor -- none is a USB-PTP-attached trigger (scoped).")


# ======================================================== (d) VFS
def sec_d() -> None:
    emit("VFS per-record hook [0x40E4E8A0 + 0x20*k + 0x88C] (k=0 -> 0x40E4F12C, inside the window):")
    pin("VFS installer", {0x4005BE34: 0xE59F3080, 0x4005BE3C: 0xE584388C, 0x4005BEBC: 0x4005B8E4})
    check("VFS init 0x4005BC7C sole direct caller 0x4002FEE4, no data refs",
          callers(0x4005BC7C) == [0x4002FEE4] and raw_refs(0x4005BC7C) == [])
    pin("posix_initialization once-guard", {0x4002FE8C: 0xE59F50E4, 0x4002FE90: 0xE59530A4, 0x4002FE94: 0xE3530001,
                                            0x4002FE98: 0x0A000034, 0x4002FEA0: 0xE3A03001, 0x4002FEA8: 0xE58530A4,
                                            0x4002FEE4: 0xEB00AF64, 0x4002FF78: 0x40E4CB38})
    check("posix_initialization string", cstr(0x40ADFDBB) == "posix_initializtion")
    # stores to [0x40E4CB38 + 0xA4] within 32 words after any literal load of 0x40E4CB38
    stores = []
    for r in SL.literal_refs(0x40E4CB38):
        rt = (W(r["va"]) >> 12) & 0xF
        for a in range(r["va"] + 4, r["va"] + 4 * 32, 4):
            w = W(a)
            if (w & 0x0FF00FFF) == 0x058000A4 and ((w >> 16) & 0xF) == rt:
                stores.append((a, resolve(a, (w >> 12) & 0xF)[0]))
    check("only store to the once-flag sets 1 (0x4002FEA8)", stores == [(0x4002FEA8, 1)], str(stores))
    emit("  V1 DIRECT  installer 0x4005BE34 ldr r3,=0x4005B8E4 ; 0x4005BE3C str r3,[r4,#0x88C] in FUN_4005BC7C,")
    emit("             whose only caller is posix_initialization 0x4002FE88 (0x4002FEE4).  posix_initialization is")
    emit("             once-guarded: ldr [0x40E4CB38+0xA4] ; cmp #1 ; beq out ; then str #1 (0x4002FEA8).  The only")
    emit("             store to that flag found (literal-load + 32 words, whole slice) writes 1.  => armed once per")
    emit("             boot with 0x4005B8E4 (node memset + [node+0x70]=1); NOT re-installed later (scoped).")
    pin("AllocNode consumer", {0x4005C6A8: 0xE59F20DC, 0x4005C6AC: 0xE0822286, 0x4005C6B8: 0xE5934004,
                               0x4005C6BC: 0xE3540000, 0x4005C6D8: 0xE592388C, 0x4005C6DC: 0xE3530000,
                               0x4005C6EC: 0xE12FFF33, 0x4005C5F8: 0xE2505000, 0x4005C5FC: 0xE1A06001})
    an = callers(0x4005C5F4)
    want = {0x40031DB4: (0, "CreateNodeIntoTree", 0x40AE02C1), 0x40031F44: (0, "GetOrAddDentry", 0x40AE02D4),
            0x40032C10: (0, "FsMountFileSystem_S", 0x40AE0300), 0x4005C908: (1, "FileDentry2FileID", 0x40AE67BA),
            0x40064AB4: (0, "FindChildInDentryDir", 0x40AE6E1B), 0x4007C9E4: (0, "ExFAT_MountFileSystem_S", 0x40AE95D9)}
    check("AllocNode 0x4005C5F4 has exactly 6 direct BL sites", an == sorted(want), str([hex(x) for x in an]))
    ks = {s: resolve(s, 1) for s in an}
    check("AllocNode record index k is a constant in {0,1} at every site",
          all(ks[s] == (want[s][0], "imm") for s in an), str({hex(s): v for s, v in ks.items()}))
    for s in an:
        check("AllocNode caller context %s" % want[s][1], cstr(want[s][2]) == want[s][1], repr(cstr(want[s][2])))
    emit("  V2 DIRECT  consumer C4 0x4005C6EC: blx [rec_k+0x88C] after popping a node from rec_k's free list")
    emit("             (null slot or empty list skips it).  6 direct callers, k constant:")
    for s in an:
        emit("             0x%08X k=%d  %s" % (s, want[s][0], want[s][1]))
    # FS op tables
    fat = {0x40D64F9C + o: v for o, v in ((0x14, 0x4005ACB8), (0x38, 0x4005A428), (0x3C, 0x40059D34), (0x80, 0x400599AC))}
    pin("FAT/exFAT op tables", {**fat, 0x40D64F9C: 0x00544146, 0x40D65040: 0x41467865,
                                0x40D65054: 0x4005F50C, 0x40D65078: 0x4005ECD0})
    check("FAT/exFAT descriptors registered at posix init (0x4005B60C, 0x4005FD1C -> 0x4002CF74)",
          [r["va"] for r in SL.literal_refs(0x40D64F9C)] == [0x4005B60C] and
          [r["va"] for r in SL.literal_refs(0x40D65040)] == [0x4005FD1C] and
          0x4005B610 in callers(0x4002CF74) and 0x4005FD20 in callers(0x4002CF74))
    emit("  V3 INDIRECT TARGET RESOLVED  the AllocNode ancestors at reverse depth 4 (19 functions) are entries of")
    emit("             the 'FAT' (0x40D64F9C) and 'exFAT' (0x40D65040) file-system op descriptors (e.g. +0x38 =")
    emit("             0x4005A428 / 0x4005ECD0), registered into the FS list [0x40E4B3C4+0x5C8] by 0x4002CF74 during")
    emit("             posix_initialization.  So every FS lookup/create/mount op allocates nodes -> C4.")
    # forward BFS from the 0x1025 file roots, direct edges only
    roots = [0x40125E4C, 0x40125D94, 0x4015B928, 0x4015C52C]
    anc = {0x4005C5F4, 0x40031D78, 0x40031EA8, 0x40032B34, 0x4005C8EC, 0x40064804, 0x4007C908}
    seen = set(roots)
    frontier = list(roots)
    for _ in range(10):
        nxt = []
        for f in frontier:
            rec = IDX.by_addr(f)
            lo, hi = (rec["va"], rec["end_va"]) if rec and rec["va"] == f else (f, f + 0x800)
            for a in range(lo, min(hi, END), 4):
                w = W(a)
                if (w >> 28) != 0xF and ((w >> 24) & 0xF) == 0xB:
                    t = xhalf.branch_target(w, a)
                    if BASE <= t < END and t not in seen:
                        seen.add(t)
                        nxt.append(t)
        frontier = nxt
    hit = seen & anc
    check("no direct-BL path (depth 10) from the 0x1025 file save/load roots to AllocNode", not hit,
          str([hex(x) for x in hit]))
    emit("  V4 UNKNOWN  edge from a USB-PTP file operation to the FS op table: a forward direct-BL closure (depth 10,")
    emit("             %d functions) from the op-0x1025 file roots 0x40125E4C/0x40125D94/0x4015B928/0x4015C52C does not"
         % len(seen))
    emit("             reach AllocNode; it stops at the vfs -> FS-descriptor dispatch (blx through the mounted FS's op")
    emit("             vector), which was not pinned.  Expected but unproven: open/lookup -> [fs+0x38]/[fs+0x3C].")
    emit("")
    emit("  => (d) ARMED: PASS (DIRECT).  RE-INSTALLED between write and use: NO (scoped, V1) -- unlike the SD slot.")
    emit("     CONSUMER REACHED from a USB-PTP trigger: INCONCLUSIVE here; SUPERSEDED by T-223 (PASS, static, scoped):")
    emit("     op 0x1025 -> MountMedia -> 0x4004B9DC unmount+mount -> [desc+0x68]/[desc+0x5C] -> AllocNode -> C4.")
    emit("     Original T-222 text: missing edge = the vfs dispatch site into the")
    emit("     FAT/exFAT op vector (V4); also runtime: free-list occupancy and dentry-cache hits decide whether a given")
    emit("     PTP op allocates a node.  This slot is the open item of the finding.")


def summary() -> list[str]:
    return [
        "SD slot 0x40E4E3F4   (a) armed PASS  (b) reached only by card (re)init  (c) re-installed by MountMedia",
        "                     before every USB-PTP-reachable init  => NOT EXPOSED in USB-PTP: FAIL (scoped);",
        "                     residual RUNTIME race: a write landing after 0x40536040 and before the C1..C3 load in",
        "                     the same card init is not excluded statically.",
        "VFS slot 0x40E4F12C  (d) armed once at boot PASS, never re-installed (scoped), consumer = node allocation",
        "                     in FAT/exFAT ops; USB-PTP -> FS-op dispatch edge UNKNOWN => INCONCLUSIVE.",
        "OVERALL: INCONCLUSIVE (SD lane closed as not-exposed; VFS lane open on one named edge).",
        "SUPERSEDED (2026-11-25): T-223 closes the VFS edge -> VFS lane PASS (static, scoped); B8 corrected.",
    ]


def main() -> int:
    only_check = "--check" in sys.argv[1:]
    sections = []
    for title, fn in (("(a) is the SD slot armed in USB-PTP", sec_a),
                      ("(b)+(c) SD consumers: reachability and re-install", sec_bc),
                      ("(d) VFS +0x88C slot", sec_d)):
        OUT.clear()
        fn()
        sections.append((title, list(OUT)))
    check("slice size/hash pinned", SL.size == SLICE_SIZE and SL.sha256 == SLICE_SHA)
    check("SD slot inside F79 window", WIN_LO <= SD_SLOT < WIN_HI and SD_SLOT == SD_DESC + 0x14)
    check("VFS k=0 slot inside F79 window", WIN_LO <= VFS_SLOT0 < WIN_HI and VFS_SLOT0 == VFS_OBJ + 0x88C)
    for va in (0x4004EFC0, 0x4004F948, 0x4004FE54, 0x4005C6EC, 0x40021D74, 0x400BCC38):
        check("capstone blx @0x%08X" % va, text(va).startswith("blx "), text(va))
    for va in (0x40536040, 0x4001C814, 0x40536058, 0x400BC518):
        check("capstone bl @0x%08X" % va, text(va).startswith("bl "), text(va))

    if not only_check:
        print("T-222 F79 window pointer slots: armed / reached / re-installed -- %s" % SL.path)
        print("slice SHA-256 %s, size %d" % (SL.sha256, SL.size))
        for title, lines in sections:
            print("\n== %s " % title + "=" * max(0, 70 - len(title)))
            print("\n".join(lines))
        print("\n== summary " + "=" * 62)
        print("\n".join(summary()))
        print("\n== self-checks " + "=" * 58)
    npass = sum(1 for _, ok, _ in CHECKS if ok)
    for name, ok, detail in CHECKS:
        if only_check or not ok:
            print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if (detail and not ok) else ""))
    print("%d PASS, %d FAIL" % (npass, len(CHECKS) - npass))
    return 0 if npass == len(CHECKS) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print("SLICE ERROR: %s" % exc, file=sys.stderr)
        sys.exit(2)
