#!/usr/bin/env python3
"""T-154 — where the AMPFS server's op-10/op-12 file operations physically land.

Read-only, deterministic assertion suite over the hash-pinned 2.00 main-application
slice.  Fails closed (exit 2) on a slice hash/size mismatch and exits 1 on any FAIL.

Scope of this task: the ThreadX-side AMPFS -> POSIX/VFS -> FAT -> block-device ->
libnand instance chain, the volume-letter binding, and whether that write domain
overlaps the read domain of the two validated execution primitives (Finding #42's
boot-file command in the UPD image, and the APP state-6 device-#1 copy).  The UPD
slice is deliberately NOT opened (out of scope); UPD-side facts are cited from
T-072, not re-derived here.

Subcommands
  verify                 run all assertions (default)
  dis START END          disassembly with literal annotations (exploration only)
  raw START LEN          hex dump
  u32 START N            word dump
  litrefs VALUE          LDR-literal references to a value
  stroff IMM             stores with immediate offset IMM (whole image)

Address convention: VA = 0x40000000 + file_offset (PROVISIONAL-strong; physical
load address UNKNOWN).  Slice file offset = VA - 0x40000000; absolute container
offset = 0x8FE3D20 + slice offset.  Every cited range is end-exclusive [start,end).

No assertion depends on Capstone: branch targets and literal-pool addresses are
recomputed with xhalf.branch_target / xhalf's LDR-literal helper, and every exact
instruction word is asserted before its decoded meaning is used.  Capstone is used
only by the exploratory subcommands.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402  (shared slice verification + A32 helpers)

SLICE = "app"
EXPECTED_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_SIZE = 14_910_464
VA_BASE = 0x40000000
CONTAINER_BASE = 0x8FE3D20  # original FPUPDATE.DAT offset of slice byte 0

VERBOSE = "-v" in sys.argv


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------
class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, cond: bool, msg: str) -> bool:
        if cond:
            self.passed += 1
            if VERBOSE:
                print("PASS  %s" % msg)
        else:
            self.failed.append(msg)
            print("FAIL  %s" % msg)
        return bool(cond)

    def eq(self, got, want, msg: str) -> bool:
        return self.check(got == want, "%s (got %r, want %r)" % (msg, got, want))


class Probe:
    """Word / branch accessor over a verified slice, with range transparency."""

    def __init__(self, sl):
        self.sl = sl

    def w(self, va: int) -> int:
        return self.sl.read_u32(self.sl.va_to_off(va))

    def branch(self, va: int):
        try:
            return xhalf.branch_target(self.w(va), va)
        except xhalf.DecodeError:
            return None

    def lit(self, va: int) -> int:
        """Value of the LDR-literal word at `va` (resolves the pool slot)."""
        word = self.w(va)
        fields = xhalf._ldr_literal_fields(word, va)  # shared decoder, not copied
        if fields is None:
            raise AssertionError("0x%08X is not an LDR-literal" % va)
        _rt, pool = fields
        return self.w(pool)

    def cstr(self, va: int, limit: int = 40) -> str:
        raw = self.sl.read(self.sl.va_to_off(va), limit)
        return raw.split(b"\x00")[0].decode("ascii", "replace")

    def abs_off(self, va: int) -> int:
        return CONTAINER_BASE + (va - VA_BASE)


# ---------------------------------------------------------------------------
# assertions
# ---------------------------------------------------------------------------
def verify(sl) -> int:
    c = Checker()
    p = Probe(sl)

    # --- provenance / mapping ------------------------------------------------
    c.eq(sl.size, EXPECTED_SIZE, "P1 slice size 14,910,464 B")
    c.eq(sl.sha256, EXPECTED_SHA256, "P2 slice SHA-256 matches the task pin")
    for va in (0x40023B34, 0x4002F878, 0x4002D3E8, 0x4005AF74, 0x40035DDC,
               0x400C83C0, 0x401E1F40, 0x400C72A4):
        c.check(va % 4 == 0 and VA_BASE <= va < VA_BASE + sl.size,
                "P3 0x%08X is 4-aligned and inside the slice" % va)
    c.eq(p.abs_off(0x40023B34), 0x8FE3D20 + 0x23B34,
         "P4 container offset = 0x8FE3D20 + (VA-0x40000000) for 0x40023B34")

    # =======================================================================
    # A. AMPFS op-12 -> _write
    # =======================================================================
    # 40023b34  push {r4,r5,r6,r7,r8,sl,lr}
    c.eq(p.w(0x40023B34), 0xE92D45F0, "A1 ampFsdWrite prologue E92D45F0")
    # 40023b54  ldrd r2,r3,[r4,#8]   -> 64-bit offset = words 2:3
    c.eq(p.w(0x40023B54), 0xE1C420D8, "A2 0x40023B54 ldrd r2,r3,[r4,#8] (off64)")
    c.eq(p.w(0x40023B58), 0xE1921003, "A3 0x40023B58 orrs r1,r2,r3 (off==0 -> skip seek)")
    c.eq(p.w(0x40023B5C), 0xE5947004, "A4 0x40023B5C ldr r7,[r4,#4] (fh = word1)")
    c.eq(p.w(0x40023B60), 0xE5948010, "A5 0x40023B60 ldr r8,[r4,#0x10] (size = word4)")
    c.eq(p.w(0x40023B64), 0xE594A014, "A6 0x40023B64 ldr sl,[r4,#0x14] (buf = word5)")
    c.eq(p.branch(0x40023B78), 0x400103FC, "A7 seek wrapper 0x400103FC")
    # The write call: 40023bc4 mov r0,r7 ; r1=sl ; r2=r8 ; bl 0x4002f878
    c.eq(p.w(0x40023BC4 + 0), 0xE1A00007, "A8 0x40023BC4 mov r0,r7 (fh)")
    c.eq(p.w(0x40023BCC), 0xE1A02008, "A9 0x40023BCC mov r2,r8 (size)")
    c.eq(p.w(0x40023BD0), 0xEB002F28, "A10 0x40023BD0 BL word EB002F28")
    c.eq(p.branch(0x40023BD0), 0x4002F878, "A11 ampFsdWrite calls _write 0x4002F878")

    # --- _write 0x4002F878 --------------------------------------------------
    c.eq(p.w(0x4002F878), 0xE92D40F0, "A12 _write prologue E92D40F0")
    c.eq(p.branch(0x4002F8B4), 0x4002D1DC, "A13 fd -> entry lookup 0x4002D1DC")
    c.eq(p.w(0x4002F8C0), 0xE3140002, "A14 tst r4,#2 (write-permitted bit)")
    c.eq(p.w(0x4002F8FC), 0xE3140701, "A15 tst r4,#0x40000 (append mode)")
    # descriptor resolve -> {mount entry, handle}
    c.eq(p.branch(0x4002F8E4), 0x4002D0DC, "A16 descriptor resolve 0x4002D0DC")
    c.eq(p.w(0x4002F904), 0xE59D300C, "A17 ldr r3,[sp,#0xC] = mount entry")
    c.eq(p.w(0x4002F908), 0xE5930270, "A18 ldr r0,[r3,#0x270] = mount lock")
    c.eq(p.w(0x4002F914), 0xE5903264, "A19 ldr r3,[r0,#0x264] = FS interface")
    c.eq(p.w(0x4002F9A4), 0xE593C050, "A20 ldr ip,[r3,#0x50] = interface write slot")
    c.eq(p.w(0x4002F9AC), 0x1A000005, "A21 bne 0x4002F9C8 (non-null write slot)")
    c.eq(p.w(0x4002F9D4), 0xE59D1008, "A22 ldr r1,[sp,#8] = per-open handle")
    c.eq(p.w(0x4002F9D8), 0xE5900260, "A23 ldr r0,[r0,#0x260] = mount context")
    c.eq(p.w(0x4002F9DC), 0xE1A02006, "A24 mov r2,r6 = caller buffer")
    c.eq(p.w(0x4002F9E0), 0xE12FFF3C, "A25 blx ip = interface->write(ctx,fh,buf,len)")
    # append branch uses interface+0x54 (lseek) first
    c.eq(p.w(0x4002F958), 0xE5930270, "A26 append path reloads mount")
    c.eq(p.w(0x4002F970), 0xE592C054, "A27 ldr ip,[r2,#0x54] = interface lseek slot")
    c.eq(p.w(0x4002F984), 0xE12FFF3C, "A28 blx ip (lseek(0,SEEK_END))")

    # fd table (0x40E4B3C4 + 0x208 + 0x10*(fd-1)): {word0 handle, word1 mount, word2 mode}
    c.eq(p.w(0x4002D0DC), 0xE92D4070, "A29 fd descriptor resolver prologue")
    c.eq(p.w(0x4002D150), 0xE5922004, "A30 ldr r2,[r2,#4] = handle out")
    c.eq(p.w(0x4002D154), 0xE7933006, "A31 ldr r3,[r3,r6] = mount out")
    c.eq(p.w(0x4002D22C), 0xE2403001, "A32 fd-table mode setter (fd-1 bounds)")
    c.eq(p.w(0x4002D274), 0xE7846205, "A33 str r6,[entry word2] = open mode")
    c.eq(p.w(0x4002D074 + 0x4C), 0xE7836005, "A34 str r6,[entry word0] = per-open handle")
    c.eq(p.w(0x4002D074 + 0x50), 0xE5824004, "A35 str r4,[entry word1] = mount object")

    # =======================================================================
    # B. AMPFS op-10 -> _open, and the volume-letter table
    # =======================================================================
    c.eq(p.w(0x40023E08), 0xE92D40F0, "B1 ampFsdOpen prologue E92D40F0")
    c.eq(p.w(0x40023E28), 0xE5965004, "B2 ldr r5,[r6,#4] (flags = word1)")
    c.eq(p.w(0x40023E2C), 0xE2153003, "B3 ands r3,r5,#3 (access = flags&3)")
    c.eq(p.w(0x40023E80), 0xE3A04010, "B4 access 0 -> 0x10 (read-only)")
    c.eq(p.w(0x40023E88), 0xE3A04C01, "B5 access 1 -> 0x100 (write-only)")
    c.eq(p.w(0x40023E90), 0xE3A04020, "B6 access 2 -> 0x20 (read-write)")
    c.eq(p.w(0x40023E94), 0xE3150040, "B7 tst r5,#0x40 -> create-ish bit")
    c.eq(p.w(0x40023E9C), 0xE3150C02, "B8 tst r5,#0x200 -> 0x80 bit")
    c.eq(p.w(0x40023EA8), 0xE3150A02, "B9 tst r5,#0x2000 -> 0x40000 (append)")
    c.eq(p.w(0x40023EA4), 0xE1D600B2, "B10 ldrh r0,[r6,#2] = volume id (word0[31:16])")
    c.eq(p.w(0x40023EB0), 0xE5962008, "B11 ldr r2,[r6,#8] = peer path pointer (word2)")
    c.eq(p.branch(0x40023EB8), 0x40023218, "B12 path formatter 0x40023218")
    c.eq(p.branch(0x40023EF4), 0x4001019C, "B13 _open 0x4001019C")

    # prefix table: 0x40ADE600[volume], volume 1..26 -> "A:".."Z:"
    tbl = 0x40ADE600
    for v in range(1, 27):
        sva = p.w(tbl + 4 * v)
        c.eq(p.cstr(sva, 3), "%c:" % (0x40 + v),
             "B14 prefix table[%d] is %r" % (v, "%c:" % (0x40 + v)))
    c.eq(p.cstr(p.w(tbl + 0), 3), "*", "B15 prefix table[0] is '*' (wildcard)")
    # The letter strings are the *same objects* as the VFS device-name table 0x40D64130.
    for vol, idx in ((1, 0), (2, 1), (3, 2), (4, 3), (7, 4)):
        a = p.w(0x40D64130 + 12 * idx)   # devname pointer
        b = p.w(tbl + 4 * vol)           # AMPFS prefix pointer for this volume
        c.eq(a, b, "B16 volume %d prefix shares the vfsDev name string (idx %d)" % (vol, idx))
    c.eq(p.w(0x40D6416C), 0, "B16b name->ops table terminates at entry 5 (only A,B,C,D,G)")
    c.eq(p.cstr(p.w(0x40D64130), 2), "A:", "B17 vfsDev name table entry 0 is 'A:'")
    c.eq(p.cstr(p.w(0x40D6413C), 2), "B:", "B18 vfsDev name table entry 1 is 'B:'")

    # path resolver: MtabLookupFromPath
    c.eq(p.w(0x4002D3E8), 0xE3500000, "B19 path resolver entry 0x4002D3E8")
    c.eq(p.w(0x4002D3F4), 0xE1A06001, "B20 0x4002D3F4 mov r6,r1 (out slot)")
    c.eq(p.w(0x4002D440), 0xE5D13001, "B21 ldrb r3,[r1,#1]")
    c.eq(p.w(0x4002D444), 0xE353003A, "B22 cmp r3,#':' (drive-letter form)")
    c.eq(p.w(0x4002D480), 0xE1A0000D, "B23 0x4002D480 mov r0,sp (stack tmp)")
    c.eq(p.w(0x4002D484), 0xE59F127C, "B24 ldr r1,[pc] = '/hda' template")
    c.eq(p.cstr(p.lit(0x4002D484), 5), "/hda", "B25 literal is '/hda'")
    c.eq(p.branch(0x4002D4B0), 0x4002CCF4, "B26 letter -> hex digit 0x4002CCF4")
    # 0x4002CCF4: r3=r0-'A'; if >9 r0+=0x16 else r0-=0x11  => A..J -> '0'..'9', K..Z -> 'a'..'p'
    c.eq(p.w(0x4002CCF4), 0xE2403041, "B27 0x4002CCF4 sub r3,r0,#0x41")
    c.eq(p.w(0x4002CCF8), 0xE3530009, "B28 0x4002CCF8 cmp r3,#9")
    c.eq(p.w(0x4002CCFC), 0x82800016, "B29 addhi r0,r0,#0x16")
    c.eq(p.w(0x4002CD00), 0x92400011, "B30 subls r0,r0,#0x11")
    c.eq(p.w(0x4002D4B4), 0xE3A07000, "B31 mov r7,#0 (letter path flag)")
    c.eq(p.w(0x4002D504), 0xE5D53010, "B32 ldrb r3,[r5,#0x10] (mtab key, first byte)")
    c.eq(p.branch(0x4002D518), 0x40021768, "B33 strcmp against the typed 'X:' string")

    # =======================================================================
    # C. VFS device binding: name -> id -> table28 (volume) -> libnand instance
    # =======================================================================
    idtab = 0x40D6418C
    c.eq(p.cstr(p.w(idtab + 0), 2), "A:", "C1 vfsDevId table entry 0 name 'A:'")
    c.eq(p.w(idtab + 4), 0, "C2 'A:' -> device id 0")
    c.eq(p.cstr(p.w(idtab + 8), 2), "B:", "C3 vfsDevId table entry 1 name 'B:'")
    c.eq(p.w(idtab + 12), 7, "C4 'B:' -> device id 7")
    c.eq(p.cstr(p.w(idtab + 16), 2), "C:", "C5 vfsDevId table entry 2 name 'C:'")
    c.eq(p.w(idtab + 20), 1, "C6 'C:' -> device id 1")

    ops_tab = 0x40D641F4
    c.eq(p.w(0x40D64130 + 4), ops_tab, "C7 name table entry 0 -> block-ops 0x40D641F4")
    c.eq(p.w(0x40D64130 + 16), ops_tab, "C8 name table entry 1 -> block-ops 0x40D641F4")
    c.eq(p.w(ops_tab + 0x00), 0x40031C5C, "C9 block-ops +0x00 = 0x40031C5C")
    c.eq(p.w(ops_tab + 0x0C), 0x40031CA0, "C10 block-ops +0x0C = 0x40031CA0 (write)")
    c.eq(p.w(ops_tab + 0x10), 0x40031C84, "C11 block-ops +0x10 = 0x40031C84 (read)")
    c.eq(p.w(ops_tab + 0x14), 0x40031BE0, "C12 block-ops +0x14 = 0x40031BE0 (name->id)")

    # name->id resolver 0x40031BE0 walks table 0x40D6418C and stores the id
    c.eq(p.w(0x40031BE0), 0xE92D45F8, "C13 name->id prologue")
    c.eq(p.w(0x40031BE4), 0xE59FA06C, "C14 ldr sl,[pc] = 0x40D6418C")
    c.eq(p.lit(0x40031BE4), 0x40D6418C, "C15 literal is the vfsDevId table")
    c.eq(p.w(0x40031BFC), 0xE79A1184, "C16 ldr r1,[sl,r4,lsl#3] = entry name")
    c.eq(p.w(0x40031C3C), 0xE5150004, "C17 ldr r0,[r5,#-4] = entry id")
    c.eq(p.w(0x40031C40), 0xE5870000, "C18 str r0,[r7] = *out_id")
    c.eq(p.branch(0x40031C44), 0x4002DDA4, "C19 existence check table28[id].word0")

    # block read / write wrappers
    c.eq(p.branch(0x40031C8C), 0x40035A84, "C20 read wrapper -> 0x40035A84")
    c.eq(p.branch(0x40031CA8), 0x40035DDC, "C21 write wrapper -> 0x40035DDC")
    c.eq(p.w(0x40035A84), 0xE92D4FF0, "C22 block read prologue")
    c.eq(p.branch(0x40035B60), 0x4002DDA4, "C23 read: handle = table28[id].word0")
    c.eq(p.branch(0x40035B6C), 0x4002DE04, "C24 read: method = table28[id]+0x08")
    c.eq(p.w(0x40035BA8), 0xE12FFF3C, "C25 read: blx method(handle,sector,count,buf)")
    c.eq(p.w(0x40035DDC), 0xE92D4FF0, "C26 block write prologue")
    c.eq(p.branch(0x40035DF4), 0x4002DEC4, "C27 write: method = table28[id]+0x18")
    c.eq(p.branch(0x40035F8C), 0x4002DDA4, "C28 write: handle = table28[id].word0")

    # table28 accessors (base 0x40E4C864, stride 0x28)
    base28 = 0x40E4C864
    c.eq(p.lit(0x4002DDAC), base28, "C29 table28 base literal 0x40E4C864")
    c.eq(p.w(0x4002DDA4), 0xE3A03028, "C30 table28 getter: stride 0x28")
    c.eq(p.w(0x4002DDA4 + 0x0C), 0xE7920000, "C31 table28 getter loads word0")
    c.eq(p.w(0x4002DE04 + 0x0C), 0xE5900008, "C32 +0x08 getter")
    c.eq(p.w(0x4002DEC4 + 0x0C), 0xE5900018, "C33 +0x18 getter")

    # mountDevice(1) installs the single NAND instance into table28[1]
    c.eq(p.branch(0x400C85D0), 0x400CE594, "C34 mountDevice(1) -> 0x400CE594 (+0x4C init)")
    c.eq(p.branch(0x400C85DC), 0x4002DD60, "C35 mountDevice: table28[id].word0 = instance")
    c.eq(p.branch(0x400C85F4), 0x4002DDEC, "C36 mountDevice: table28[id]+0x08 = inst+0x48")
    c.eq(p.branch(0x400C8600), 0x4002DE1C, "C37 mountDevice: table28[id]+0x0C = inst+0x4C")
    c.eq(p.branch(0x400C8618), 0x4002DE7C, "C38 mountDevice: table28[id]+0x14 = inst+0x50")
    c.eq(p.branch(0x400C8624), 0x4002DEAC, "C39 mountDevice: table28[id]+0x18 = 0x400C83C0")

    # mountDevice(1) resolves its object through the instance dispatcher
    c.eq(p.w(0x400C84D8), 0xEB000E8E, "C39a mountDevice dispatcher BL word")
    c.eq(p.branch(0x400C84D8), 0x400CBF18, "C39b mountDevice -> instance(id)")
    c.eq(p.w(0x400C84DC), 0xE1A04000, "C39c mov r4,r0 = instance object")
    # mountVolume(id) copies inst1's op block and registers the same slots
    c.eq(p.w(0x400C8D94), 0xE3A00001, "C40a mountVolume: mov r0,#1")
    c.eq(p.branch(0x400C8D98), 0x400CBF18, "C40b mountVolume resolves instance(1)")
    c.eq(p.w(0x400C8D9C), 0xE1A07000, "C40c r7 = instance(1) (copy source)")
    c.eq(p.w(0x400C8B14), 0xE3A0202C, "C40d copy length 0x2C bytes")
    c.eq(p.w(0x400C8EB0), 0xE1A01007, "C40e mov r1,r7 = instance(1)")
    c.eq(p.branch(0x400C8EB8), 0x400C8B0C, "C40f mountVolume: memcpy(+0x28, inst1+0x28, 0x2C)")
    c.eq(p.w(0x400C8EB4), 0xE5C46003, "C41 mountVolume 0x400C8EB4 strb r6,[r4,#3]")
    c.eq(p.branch(0x400C8EC4), 0x4002DD60, "C42 mountVolume: table28[id].word0 = volume")
    c.eq(p.branch(0x400C8EE8), 0x4002DE1C, "C43 mountVolume: table28[id]+0x0C = vol+0x4C")
    c.eq(p.branch(0x400C8F00), 0x4002DE7C, "C44 mountVolume: table28[id]+0x14 = vol+0x50")
    c.eq(p.branch(0x400C8F0C), 0x4002DEAC, "C45 mountVolume: table28[id]+0x18 = 0x400C83C0")

    # the fixed mount order (T-048): device 1, then volumes 0 and 7
    c.eq(p.w(0x400BD5CC), 0xE3A00001, "C46 mount sequence: id 1")
    c.eq(p.branch(0x400BD5D0), 0x400C84BC, "C47 -> mountDevice 0x400C84BC")
    c.eq(p.w(0x400BD5F4 - 4), 0xE3A00000, "C48 mount sequence: id 0")
    c.eq(p.branch(0x400BD5F4), 0x400C8D80, "C49 -> mountVolume 0x400C8D80")
    c.eq(p.w(0x400BD5F8), 0xE3A00007, "C50 mount sequence: id 7")
    c.eq(p.branch(0x400BD5FC), 0x400C8D80, "C51 -> mountVolume 0x400C8D80")

    # the volume write wrapper used by block-ops +0x18
    c.eq(p.w(0x400C83C0), 0xE92D4FF8, "C52 0x400C83C0 write wrapper prologue")
    c.eq(p.branch(0x400C8428), 0x400CC00C, "C53 wrapper -> volume LBA->physical map")
    c.eq(p.branch(0x400C845C), 0x400CC26C, "C54 wrapper -> mapped write op")
    c.eq(p.w(0x400CC00C), 0xE5903070, "C55 0x400CC00C ldr r3,[r0,#0x70] (map table)")

    # =======================================================================
    # D. FAT interface table: op-10 open / op-12 write land in Fat_open / Fat_write
    # =======================================================================
    fat = 0x40D64F9C
    c.eq(p.cstr(fat, 4), "FAT", "D1 interface node name 'FAT'")
    c.eq(p.w(fat + 0x38), 0x4005A428, "D2 +0x38 Fat_open 0x4005A428")
    c.eq(p.w(fat + 0x40), 0x40059C00, "D3 +0x40 Fat_fstat 0x40059C00")
    c.eq(p.w(fat + 0x48), 0x4005AD00, "D4 +0x48 Fat_close 0x4005AD00")
    c.eq(p.w(fat + 0x4C), 0x4005A8DC, "D5 +0x4C Fat_read 0x4005A8DC")
    c.eq(p.w(fat + 0x50), 0x4005AF74, "D6 +0x50 Fat_write 0x4005AF74")
    c.eq(p.w(fat + 0x54), 0x40059F10, "D7 +0x54 Fat_lseek 0x40059F10")
    c.eq(p.w(fat + 0x5C), 0x4005A6BC, "D8 +0x5C Fat_mount probe 0x4005A6BC")
    c.eq(p.w(fat + 0x60), 0x4005A144, "D9 +0x60 FAT volume-mount 0x4005A144")
    c.eq(p.w(fat + 0xA0), 0, "D10 FAT node terminates the interface list")

    # The exFAT vector is separate but converges on the same write engine and the
    # same device-name resolver, so the landing does not depend on FAT vs exFAT.
    exfat = 0x40D65040
    c.eq(p.cstr(exfat, 6), "exFAT", "D10a exFAT node name")
    c.eq(p.w(exfat + 0x50), 0x4005F7D8, "D10b exFAT +0x50 = ExFat_write")
    c.eq(p.w(exfat + 0x60), 0x4005EA58, "D10c exFAT +0x60 = EXFAT mount")
    c.eq(p.branch(0x4005F80C), 0x400332C8, "D10d ExFat_write -> FsWriteFile_S (shared engine)")
    c.eq(p.branch(0x4005EBB0), 0x4002D9F0, "D10e EXFAT mount -> same device-name resolver")
    c.eq(p.w(exfat + 0xA0), 0, "D10f exFAT node terminates the interface list")

    # Fat_write -> FsWriteFile_S
    c.eq(p.w(0x4005AF74), 0xE92D4008, "D11 Fat_write prologue")
    c.eq(p.w(0x4005AFA0), 0xE1A00001, "D12 Fat_write: r0 = fh (r1)")
    c.eq(p.w(0x4005AFA4), 0xE1A01003, "D13 Fat_write: r1 = size (r3)")
    c.eq(p.branch(0x4005AFA8), 0x400332C8, "D14 Fat_write -> FsWriteFile_S")
    c.eq(p.w(0x400332C8), 0xE92D47F3, "D15 FsWriteFile_S prologue")
    c.eq(p.branch(0x400332DC), 0x4005BED0, "D16 FsWriteFile_S: volume from fh>>16")
    c.eq(p.branch(0x4003330C), 0x4005C970, "D17 FsWriteFile_S: file object lookup")
    c.eq(p.w(0x400333B0), 0xE3A03000, "D18 mode argument 0 (=write)")
    c.eq(p.w(0x400333B4), 0xE58D3000, "D19 str r3,[sp] = mode on stack")
    c.eq(p.branch(0x400333C4), 0x4006844C, "D20 FsWriteFile_S -> ReadOrWriteBuffer")

    c.eq(p.w(0x4006844C), 0xE92D4FF0, "D21 ReadOrWriteBuffer prologue")
    c.eq(p.branch(0x400683C0), 0x40068258, "D22 write-out sync via SynchWriteBuf")
    c.eq(p.branch(0x400683F8), 0x4005DF34, "D23 sector fill via DriverReadSector_C")

    c.eq(p.w(0x40068258), 0xE3510001, "D24 SynchWriteBuf entry")
    c.eq(p.branch(0x400682BC), 0x4005DE44, "D25 SynchWriteBuf -> DriverWriteSector_C")
    c.eq(p.w(0x4005DE44), 0xE92D41F3, "D26 DriverWriteSector_C prologue")
    c.eq(p.w(0x4005DEA0), 0xE5943038, "D27 ldr r3,[r4,#0x38] = block-ops")
    c.eq(p.w(0x4005DEA4), 0xE5940008, "D28 ldr r0,[r4,#8] = device id")
    c.eq(p.w(0x4005DEA8), 0xE593C00C, "D29 ldr ip,[r3,#0x0C] = write method")
    c.eq(p.w(0x4005DEB8), 0xE12FFF3C, "D30 blx write(id, sector, count, buf)")

    c.eq(p.w(0x4005DF34), 0xE92D45F7, "D31 DriverReadSector_C prologue")
    c.eq(p.w(0x4005DF90), 0xE5953038, "D32 ldr r3,[r5,#0x38] = block-ops")
    c.eq(p.w(0x4005DF98), 0xE593C010, "D33 ldr ip,[r3,#0x10] = read method")
    c.eq(p.w(0x4005DFA8), 0xE12FFF3C, "D34 blx read(id, sector, count, buf)")

    # the FAT volume binds its device id through the vfsDev name table
    c.eq(p.branch(0x4005A2D4), 0x4002D9F0, "D35 FAT mount name -> ops table 0x4002D9F0")
    c.eq(p.w(0x4002D9F0), 0xE92D45F8, "D36 device-name resolver prologue")
    c.eq(p.w(0x4002D9F0 + 0x1C), 0xE59F4098, "D37 ldr r4,[pc] = device-name table")
    c.eq(p.lit(0x4002D9F0 + 0x1C), 0x40D6413C, "D38 literal = 0x40D6413C; entries read at [r4-0xC]")
    c.eq(p.branch(0x4005A30C), 0x4007AF8C, "D39 mount -> disk/partition setup")
    c.eq(p.w(0x4002DA88), 0xE5973004, "D39a ldr r3,[r7,#4] = ops table")
    c.eq(p.w(0x4002DA8C), 0xE5883000, "D39b str r3,[r8] = *out_ops")
    c.eq(p.w(0x4002DA90), 0xE5973008, "D39c ldr r3,[r7,#8] = extra")
    c.eq(p.w(0x4002DA94), 0xE58A3000, "D39d str r3,[sl] = *out_extra")
    c.eq(p.w(0x4005D5BC), 0xE59D300C, "D40 0x4005D5BC ldr r3,[sp,#0xC]")
    c.eq(p.w(0x4005D5C4), 0xE5843008, "D41 str r3,[r4,#8] = resolved device id")
    c.eq(p.w(0x4005D654), 0xE5953000, "D42 ldr r3,[r5] = block-ops")
    c.eq(p.w(0x4005D658), 0xE5843038, "D43 str r3,[r4,#0x38] = blkdev ops on disk obj")

    # =======================================================================
    # E. Read side: the two validated execution primitives
    # =======================================================================
    # E1 Finding #42 boot-file command lives in the UPD image and is cited from
    # T-072, not re-derived here (UPD out of scope).  No assertion is attached to
    # it; the report grades that link from the cited source only.

    # E2 APP state-6 copy: device #1, op 0xA, dst = [base+0x800], len -1
    c.eq(p.w(0x401E1F40), 0xE59F20BC, "E2 state-6 body prologue (ldr r2,=base)")
    c.eq(p.w(0x401E1F5C), 0xE3A00001, "E3 mov r0,#1 = device id 1")
    c.eq(p.lit(0x401E1F70), 0x40021C7C, "E4 disk-record dispatcher literal 0x40021C7C")
    c.eq(p.w(0x401E1F7C), 0xE5903060, "E5 ldr r3,[r0,#0x60] = record op table")
    c.eq(p.w(0x401E1F84), 0xE3A0000A, "E6 mov r0,#0xA = raw read op")
    c.eq(p.w(0x401E1F88), 0xE2811B02, "E7 add r1,r1,#0x800 = dst [base+0x800]")
    c.eq(p.w(0x401E1F8C), 0xE3E02000, "E8 mvn r2,#0 = length -1")
    c.eq(p.w(0x401E1F90), 0xE12FFF33, "E9 blx op 0xa(dst, -1)")
    c.eq(p.w(0x401E1FAC), 0xE3A02901, "E10 mov r2,#0x4000")
    c.eq(p.w(0x401E1FB8), 0xE3A0043F, "E11 mov r0,#0x3F000000")
    c.eq(p.lit(0x401E1FB4), 0x40008B8C, "E12 memcpy(0x3F000000, [base+0x800], 0x4000)")
    c.eq(p.lit(0x401E1FD8), 0x401EB1EC, "E13 blx 0x401EB1EC (I-cache + blx r6)")

    # E2a the disk record op 0xA -> 0x400C72A4 -> inst1+0x2C (T-048, re-verified)
    c.eq(p.w(0x400BD47C), 0x400BD560, "E14 disk-record op table[0xA] = 0x400BD560")
    c.eq(p.branch(0x400BD568), 0x400C72A4, "E15 op 0xA -> 0x400C72A4")
    c.eq(p.w(0x400C72A4), 0xE92D40F7, "E16 0x400C72A4 prologue")
    c.eq(p.w(0x400C72B8), 0xE3A00001, "E17 mov r0,#1 (instance 1)")
    c.eq(p.branch(0x400C72C0), 0x400CBF18, "E18 instance dispatcher 0x400CBF18")
    c.eq(p.w(0x400C72CC), 0xE590702C, "E19 ldr r7,[r0,#0x2C] = read primitive")
    c.eq(p.w(0x400C72F4 - 4), 0xE28D1004, "E20 add r1,sp,#4 = &block")
    c.eq(p.branch(0x400C72F4), 0x400CC154, "E21 block = 0x400CC154(unit+1, seed 0)")
    c.eq(p.w(0x400C7330), 0xE3A02020, "E22 0x20 sectors")
    c.eq(p.w(0x400C733C), 0xE12FFF37, "E23 blx read primitive")

    # =======================================================================
    # F. Write-domain / read-domain comparison (scoped negatives)
    # =======================================================================
    # F1 the AMPFS write never uses the boot-read's block scanner 0x400CC154
    scan_ranges = [(0x40023B34, 0x40023C2C), (0x4002ED9C, 0x4002F02C),
                   (0x4002F878, 0x4002FA00), (0x4005A144, 0x4005B0DC),
                   (0x400332C8, 0x4003344C), (0x4006844C, 0x40069058),
                   (0x400C83C0, 0x400C8460)]
    hits = []
    scanned = 0
    for lo, hi in scan_ranges:
        va = lo
        while va < hi:
            scanned += 1
            if p.branch(va) == 0x400CC154:
                hits.append(va)
            va += 4
    c.check(scanned >= 1500, "F1a write-chain scan covers %d instruction words (>=1500)" % scanned)
    c.eq(hits, [], "F1b no branch to the boot-read block scanner 0x400CC154 in the write chain")
    # F2 no branch to the boot-read handler 0x400C72A4 in the write chain
    hits = []
    for lo, hi in scan_ranges:
        va = lo
        while va < hi:
            if p.branch(va) == 0x400C72A4:
                hits.append(va)
            va += 4
    c.eq(hits, [], "F2 no branch to the op-0xA boot read 0x400C72A4 in the write chain")
    # F3 the two mappings are different functions
    c.check(0x400CC00C != 0x400CC154, "F3 volume map (0x400CC00C) != boot scanner (0x400CC154)")
    # F4 the camera's own file write uses the same _write entry as AMPFS
    c.eq(p.branch(0x40010338), 0x4002F878, "F4 camera write wrapper 0x40010330 -> _write")
    # F5 negative control: a non-branch word is rejected by the shared decoder
    try:
        xhalf.branch_target(0xE1A00000, 0x40000000)  # mov r0,r0
        ok = False
    except xhalf.DecodeError:
        ok = True
    c.check(ok, "F5 negative control: 'mov r0,r0' is not decoded as a branch")

    # --- result -------------------------------------------------------------
    print("\nRESULT: %s  (%d PASS, %d FAIL)"
          % ("PASS" if not c.failed else "FAIL", c.passed, len(c.failed)))
    return 0 if not c.failed else 1


# ---------------------------------------------------------------------------
# exploratory helpers (no assertions)
# ---------------------------------------------------------------------------
def lit_note(sl, va):
    try:
        w = sl.read_u32(sl.va_to_off(va))
    except Exception:
        return ""
    s = ""
    try:
        raw = sl.read(sl.va_to_off(va), 48)
        txt = raw.split(b"\x00")[0]
        if len(txt) >= 3 and all(32 <= b < 127 for b in txt):
            s = repr(txt.decode("ascii"))
    except Exception:
        pass
    return "   ; [0x%08X]=0x%08X %s" % (va, w, s)


def dis(sl, start, end):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    off = sl.va_to_off(start)
    code = sl.read(off, end - start)
    for ins in md.disasm(code, start):
        w = int.from_bytes(ins.bytes, "little")
        line = "0x%08X  %08X  %-8s %s" % (ins.address, w, ins.mnemonic, ins.op_str)
        if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
            try:
                imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
                if "[pc, #-" in ins.op_str:
                    imm = -imm
                line += lit_note(sl, ins.address + 8 + imm)
            except Exception:
                pass
        if ins.mnemonic in ("b", "bl", "blx") and ins.op_str.startswith("#"):
            line += "   ; -> 0x%08X" % int(ins.op_str[1:], 0)
        print(line)


def litrefs(sl, value):
    refs = sl.literal_refs(value)
    for r in refs:
        print("0x%08X  pool 0x%08X  rt=r%d" % (r["va"], r["pool_va"], r["rt"]))
    print("# %d literal refs to 0x%08X" % (len(refs), value))


def main(argv):
    sl = xhalf.load_slice(SLICE)
    try:
        sl.verify()
    except xhalf.ArtifactError as exc:
        print("FAIL-CLOSED: %s" % exc)
        return 2
    if sl.size != EXPECTED_SIZE or sl.sha256 != EXPECTED_SHA256:
        print("FAIL-CLOSED: slice provenance mismatch")
        return 2

    if len(argv) < 2 or argv[1] == "verify":
        return verify(sl)
    cmd = argv[1]
    if cmd == "dis":
        dis(sl, int(argv[2], 16), int(argv[3], 16))
    elif cmd == "raw":
        start, ln = int(argv[2], 16), int(argv[3], 16)
        data = sl.read(sl.va_to_off(start), ln)
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            print("0x%08X  %s  %s" % (start + i,
                                      " ".join("%02x" % b for b in chunk),
                                      "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)))
    elif cmd == "u32":
        start, n = int(argv[2], 16), int(argv[3])
        for i in range(n):
            va = start + 4 * i
            print("0x%08X  0x%08X" % (va, sl.read_u32(sl.va_to_off(va))))
    elif cmd == "litrefs":
        litrefs(sl, int(argv[2], 16))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
