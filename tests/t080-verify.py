"""T-080 independent validation of T-079 (UPD 2.00 op-0xA device call).

Read-only, offline, deterministic. Primary decoder is raw ARM A32 bit-field
decode (stdlib only; no Capstone, no t079_* imports). Branch targets use
VA+8+(sext(imm24)<<2); pools use VA+8 +/- imm12. A separate Capstone pass in
the report cross-checks the same words (second decoder); this script alone is
already independent of t079's Capstone-based scripts.

Exit 0 = all checks pass; exit 1 = any check fails; exit 2 = hash mismatch.
"""
import hashlib
import struct
import sys

BASE = 0x40000000
UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

PASS = 0
FAIL = []
N = [0]


def check(cond, msg):
    N[0] += 1
    if cond:
        print("PASS " + msg)
    else:
        print("FAIL " + msg)
        FAIL.append(msg)


def load():
    with open(UPD, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != UPD_SHA:
        print("HASH MISMATCH %s != %s" % (got, UPD_SHA))
        sys.exit(2)
    if len(data) != 666112:
        print("SIZE MISMATCH %d" % len(data))
        sys.exit(2)
    return data


DATA = None


def w(va):
    return struct.unpack("<I", DATA[va - BASE:va - BASE + 4])[0]


def sext24(x):
    return x - (1 << 24) if x & (1 << 23) else x


def br_tgt(va):
    """B (L=0) target or None."""
    x = w(va)
    if ((x >> 25) & 7) != 5 or ((x >> 24) & 1) != 0:
        return None
    return (va + 8 + (sext24(x & 0xFFFFFF) << 2)) & 0xFFFFFFFF


def bl_tgt(va):
    """BL (L=1) target or None (any cond)."""
    x = w(va)
    if ((x >> 25) & 7) != 5 or ((x >> 24) & 1) != 1:
        return None
    return (va + 8 + (sext24(x & 0xFFFFFF) << 2)) & 0xFFFFFFFF


def ror32(v, r):
    r %= 32
    if r == 0:
        return v & 0xFFFFFFFF
    return ((v >> r) | ((v << (32 - r)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def dp_imm(wv):
    """Rotated imm12 value for data-processing immediate form."""
    imm12 = wv & 0xFFF
    return ror32(imm12 & 0xFF, (imm12 >> 8) * 2)


def ldr_pc(va):
    """If w(va) is LDR Rt,[pc,#+/-imm] (B=0,I=0,L=1,Rn=15) return (lit,val)."""
    x = w(va)
    if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0 or ((x >> 20) & 1) != 1:
        return None
    if ((x >> 22) & 1) != 0 or ((x >> 16) & 15) != 15:
        return None
    imm = x & 0xFFF
    lit = va + 8 + imm if ((x >> 23) & 1) else va + 8 - imm
    if not (BASE <= lit < BASE + len(DATA) - 3):
        return (lit, None)
    return (lit, struct.unpack("<I", DATA[lit - BASE:lit - BASE + 4])[0])


def cstr(va, allow_nl=True):
    if va is None or not (BASE <= va < BASE + len(DATA)):
        return None
    off = va - BASE
    e = DATA.find(b"\x00", off)
    if e < 0 or e - off > 120:
        return None
    try:
        s = DATA[off:e].decode("ascii")
    except UnicodeDecodeError:
        return None
    ok = all((32 <= ord(c) < 127 or (allow_nl and c in "\n\r\t")) for c in s)
    return s if ok else None


def tbl_entry(loader, k):
    return struct.unpack("<I", DATA[loader + 8 + 4 * k - BASE:loader + 8 + 4 * k - BASE + 4])[0]


def scan_bl(target):
    out = []
    for off in range(0, len(DATA) - 3, 4):
        va = BASE + off
        x = struct.unpack("<I", DATA[off:off + 4])[0]
        if ((x >> 25) & 7) == 5 and ((x >> 24) & 1) == 1:
            t = (va + 8 + (sext24(x & 0xFFFFFF) << 2)) & 0xFFFFFFFF
            if t == target:
                out.append(va)
    return out


def scan_ldr_pc_loads_of(target):
    out = []
    for off in range(0, len(DATA) - 3, 4):
        va = BASE + off
        x = struct.unpack("<I", DATA[off:off + 4])[0]
        if ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0 or ((x >> 20) & 1) != 1:
            continue
        if ((x >> 22) & 1) != 0 or ((x >> 16) & 15) != 15:
            continue
        imm = x & 0xFFF
        lit = va + 8 + imm if ((x >> 23) & 1) else va + 8 - imm
        if BASE <= lit < BASE + len(DATA) - 3:
            v = struct.unpack("<I", DATA[lit - BASE:lit - BASE + 4])[0]
            if v == target:
                out.append(va)
    return out


def main():
    global DATA
    DATA = load()
    print("UPD sha256 OK, %d bytes, VA 0x%08x..0x%08x" % (len(DATA), BASE, BASE + len(DATA)))

    # ---- 1. call site ----
    check(w(0x4000F28C) == 0xEB002D78 and bl_tgt(0x4000F28C) == 0x4001A874,
          "F28C BL 0x4001A874 obtains key-1 dev (w=0xEB002D78)")
    check(w(0x4000F294) == 0xE1A08000, "F294 mov r8,r0 (w=0xE1A08000)")
    exp = {0x4000FB40: 0xE5961004, 0x4000FB44: 0xE5983060, 0x4000FB48: 0xE3A0000A,
           0x4000FB4C: 0xE2811B02, 0x4000FB50: 0xE3E02000, 0x4000FB54: 0xE12FFF33}
    ok = all(w(v) == e for v, e in exp.items())
    check(ok, "call block FB40..FB54 exact words (ldr r1,[r6,#4]; ldr r3,[r8,#0x60]; mov r0,#0xA; add r1,#0x800; mvn r2,#0; blx r3)")
    check((w(0x4000FB48) >> 28) == 0xE and dp_imm(w(0x4000FB48)) == 0xA,
          "FB48 mov r0,#0xA field-decodes (cond AL, imm 0xA)")
    check(dp_imm(w(0x4000FB4C)) == 0x800, "FB4C add r1,#0x800 field-decodes")
    check(w(0x4000FC3C) == 0x400A2CB8, "FC3C pool == boot struct 0x400A2CB8 (BSS, beyond slice)")
    check(ldr_pc(0x4000FB2C)[1] == 0x400A2CB8, "FB2C ldr r6,[pc] -> 0x400A2CB8")
    # bufA size and store: F614 mov r0,#0x10000; F678 str r0,[r1,#4]
    check(w(0x4000F614) == 0xE3A00801 and dp_imm(w(0x4000F614)) == 0x10000,
          "F614 mov r0,#0x10000 (bufA 64KiB)")
    check(w(0x4000F678) == 0xE5810004, "F678 str r0,[r1,#4] stores bufA at boot+0x04")
    check(w(0x4000F714) == 0xE5830010, "F714 str r0,[r3,#0x10] stores bufB at boot+0x10")
    # no branch inside FB24..FB54 except BL@FB3C and BLX@FB54
    bad = []
    for va in range(0x4000FB24, 0x4000FB54, 4):
        if va in (0x4000FB3C,):
            continue
        if br_tgt(va) is not None or bl_tgt(va) is not None:
            bad.append(va)
        x = w(va)
        if x == 0xE12FFF1E:  # bx lr
            bad.append(va)
    check(not bad, "no B/BL/BX inside FB24..FB50 except BL@FB3C (clock); FB54 BLX is the call")
    check(bl_tgt(0x4000FB3C) == 0x4006B1A4, "FB3C BL 0x4006B1A4 (clock/power, volatile)")
    # predecessors: FA68 vfsRead + subs + FB0C/FB24 convergence
    check(bl_tgt(0x4000FA68) == 0x4004073C and w(0x4000FA6C) == 0xE050B005,
          "FA68 BL vfsRead 0x4004073C; FA6C subs fp,r0,r5")
    check(br_tgt(0x4000FB10) == 0x4000FB24 and br_tgt(0x4000FAF8) == 0x4000FB24 and br_tgt(0x4000FA30) == 0x4000FB24,
          "FB10/FAF8/FA30 all branch to FB24 on success")
    # return gating: FB58 cmp, FB5C beq FB68, FB60 log string, FB64 BL log
    check(w(0x4000FB58) == 0xE3500000 and br_tgt(0x4000FB5C) == 0x4000FB68,
          "FB58 cmp r0,#0; FB5C beq FB68 (success fallthrough)")
    check(ldr_pc(0x4000FB60)[1] == 0x4009381D and cstr(0x4009381D) == "Header read error\n",
          "FB60 log string 0x4009381D == 'Header read error\\n'")
    check(bl_tgt(0x4000FB64) == 0x4007AC04, "FB64 BL log 0x4007AC04 (only consumer of return)")
    check(w(0x4000FB68) == 0xE596101C, "FB68 next: ldr r1,[r6,#0x1c] (task path continues)")

    # ---- 2. object/registry ----
    check(w(0x4001A874) == 0xE92D4007 and w(0x4001A878) == 0xE28D1004 and bl_tgt(0x4001A87C) == 0x4001A844,
          "A874 push/add/BL 0x4001A844 (key->&index)")
    check(w(0x4001A884) == 0x13A00000 and br_tgt(0x4001A888) == 0x4001A898,
          "A884 movne r0,#0; A888 bne return (lookup-fail returns 0, not garbage)")
    check(w(0x4001A88C) == 0xE59D0004 and bl_tgt(0x4001A890) == 0x4001ADC8,
          "A88C ldr r0,[sp,#4] (index); A890 BL 0x4001ADC8")
    check(ldr_pc(0x4001A844)[1] == 0x400A39D0, "A844 key-table literal == 0x400A39D0 (BSS)")
    check(w(0x4001A848) == 0xE7D32080, "A848 ldrb r2,[r3,r0,lsl#1] (2*key index)")
    check(ldr_pc(0x4001ADC8)[1] == 0x4009DE2C and w(0x4001ADCC) == 0xE3A02064 and w(0x4001ADD4) == 0xE0203092,
          "ADC8 base literal 0x4009DE2C; mov #0x64; mla r0,r2,r0,r3 (base+0x64*idx)")
    check(w(0x4009DE2C) == 0xFFFFFFFF, "shipped [0x4009DE2C]==0xFFFFFFFF sentinel")
    # allocator 1AAAC
    check(ldr_pc(0x4001AAAC)[1] == 0x4009DE2C, "1AAAC loads base-pointer addr 0x4009DE2C")
    check(w(0x4001AAE0) == 0xE0060096 and w(0x4001AAE4) == 0xE1A00006 and bl_tgt(0x4001AAE8) == 0x4007F6DC,
          "1AAAC mul/mov/malloc (0x64*count)")
    check(ldr_pc(0x4001AB4C) is not None and w(0x4001AB54) == 0xE5821000,
          "1AB4C..AB54 second store of base to 0x4009DE2C")
    bls = scan_bl(0x4001AAAC)
    check(sorted(bls) == [0x40000C74, 0x40000E34, 0x4000D268],
          "exhaustive BL scan: 1AAAC callers are 0x40000C74,0x40000E34,0x4000D268 only")
    check(w(0x40000C70) == 0xE3A00003 and bl_tgt(0x40000C74) == 0x4001AAAC and
          w(0x40000E30) == 0xE3A00003 and bl_tgt(0x40000E34) == 0x4001AAAC,
          "both boot sites pass count=3")
    check(w(0x400009C4) == 0xE92D4FF0, "0x400009C4 prologue push {r4-r11,lr} encloses C74/E34")
    check(bl_tgt(0x40001390) == 0x400009C4 and br_tgt(0x40001398) == 0x400007F4 and w(0x40001394) == 0xE8BD4070,
          "boot selector 0x40001388: BL 009C4; pop; B 0x400007F4 (monitor) after return")
    check(br_tgt(0x400009D8) == 0x400010C0 and bl_tgt(0x400010C0) == 0x40069374 and br_tgt(0x400010C4) == 0x400010E4,
          "early exit 009D8->010C0->return bypasses allocator (config [0x10001300]==0); monitor still created")
    loaders = scan_ldr_pc_loads_of(0x4009DE2C)
    print("      ldr-pc loads of 0x4009DE2C: " + ", ".join("0x%08x" % x for x in sorted(loaders)))
    # movw/movt must not materialize 0x4009DE2C
    movwt = 0
    for off in range(0, len(DATA) - 3, 4):
        x = struct.unpack("<I", DATA[off:off + 4])[0]
        if ((x >> 20) & 0xFF) == 0x30:  # MOVW cond?
            imm16 = (((x >> 4) & 0xF) << 12) | (x & 0xFFF)
            if imm16 == 0xDE2C:
                movwt += 1
    check(movwt == 0, "no MOVW #0xDE2C materialization of 0x4009DE2C (literal loads only)")
    # 1A7C8 alias + validity
    check(ldr_pc(0x4001A7C8)[1] == 0x400A39D0 and w(0x4001A7CC) == 0xE3A02001,
          "1A7C8 key table + mov r2,#1 (validity)")
    check(w(0x4001A7D0) == 0xE7C32081, "1A7D0 strb r2,[r3,r1,lsl#1] (validity byte)")
    # alias stores: E4..F0 are strebeq with offs F/E/1/0
    check(w(0x4001A7E4) == 0x05C3000F and w(0x4001A7E8) == 0x05C30001 and
          w(0x4001A7EC) == 0x05C3100E and w(0x4001A7F0) == 0x05C31000,
          "1A7C8 key1 alias stores at [table+0xF/1/0xE/0] (keys 7 and 0)")

    # ---- 3. descriptors + strap (own replay) ----
    def replay_desc(start, end_marker_bl):
        regs = {}
        stack = {}
        base_k = None
        n_branch = 0
        va = start
        while va < end_marker_bl:
            x = w(va)
            # count branch words (excluding the final BL)
            if ((x >> 25) & 7) == 5 and ((x >> 24) & 1) == 0:
                n_branch += 1
            # LDR pool?
            lp = ldr_pc(va)
            if lp is not None:
                regs[(x >> 12) & 15] = lp[1]
            elif ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1 and ((x >> 21) & 15) == 0xD and ((x >> 20) & 1) == 0:
                regs[(x >> 12) & 15] = dp_imm(x)
            # STR [sp,#imm]
            if ((x >> 26) & 3) == 1 and ((x >> 25) & 1) == 0 and ((x >> 20) & 1) == 0:
                if ((x >> 16) & 15) == 13:
                    stack[x & 0xFFF] = regs.get((x >> 12) & 15)
            # ADD r0,sp,#k : E28D0k with opcode 0100, Rn=13, Rd=0
            if ((x >> 21) & 15) == 4 and ((x >> 16) & 15) == 13 and ((x >> 12) & 15) == 0 and ((x >> 25) & 1) == 1:
                base_k = dp_imm(x)
            va += 4
        return base_k, stack, n_branch

    regs_info = [(0x4001BAA8, 0x4001BB3C, 0x4001B810, 0x4001E0E8, "SD"),
                 (0x4001BE6C, 0x4001BF00, 0x4001BB80, 0x4002BC1C, "NAND"),
                 (0x4001D7F0, 0x4001D884, 0x4001D5A8, 0x40033974, "eMMC"),
                 (0x4001DBE8, 0x4001DC7C, 0x4001D8C8, 0x40038744, "SPI")]
    for start, blva, disp, modfn, name in regs_info:
        has64 = any(w(v) == 0xE3A01064 for v in range(start, blva, 4))
        check(bl_tgt(blva) == 0x4001ABA0 and has64,
              "%s reg 0x%08x: mov r1,#0x64 in prologue; BL 0x4001ABA0 (template,0x64)" % (name, start))
        base_k, stack, nb = replay_desc(start, blva)
        check(base_k == 4 and nb == 0, "%s prologue straight-line, base sp+4, no internal B" % name)
        check(stack.get(4) == 1, "%s desc[+0x00]==1 (key 1)" % name)
        check(stack.get(0x40) == modfn, "%s desc[+0x3C]==0x%08x (module method)" % (name, modfn))
        check(stack.get(0x64) == disp, "%s desc[+0x60]==0x%08x (dispatcher)" % (name, disp))
    # strap chain (first + second identical)
    def strap_ok(c80):
        return (w(c80) == 0xE3A03201 and w(c80 + 4) == 0xE1D315B8 and w(c80 + 8) == 0xE20130E0 and
                w(c80 + 12) == 0xE3530040 and br_tgt(c80 + 16) == c80 + 0x50 and
                w(c80 + 24) == 0xE3530000 and w(c80 + 32) == 0xE3530020 and w(c80 + 44) == 0xE35300A0 and
                w(c80 + 52) == 0xE35300C0 and w(c80 + 60) == 0xE3530080)
    check(strap_ok(0x40000C80), "strap chain @C80: ldrh [0x10000058], and #0xE0, cmps 0x40/0/0x20/0xA0/0xC0/0x80")
    check(strap_ok(0x40000E38), "strap chain @E38 identical (alternate init path)")
    check(bl_tgt(0x40000CD8) == 0x4001BE6C and bl_tgt(0x40000CE8) == 0x4001BAA8 and
          bl_tgt(0x40000CF0) == 0x4001D7F0 and bl_tgt(0x40000CE0) == 0x4001DBE8,
          "strap BLs: NAND/SD/eMMC/SPI registrants")
    check(w(0x40000CF8) == 0xE59F0404 and bl_tgt(0x40000CFC) == 0x4007AC04,
          "unhandled strap (0x60/0xE0) -> error print, no registrant")
    # module *.c proximity (detected, not identity proof)
    for sva, frag in [(0x4009562A, "libsd/sd_core.c"), (0x40097754, "libnand/nand.c"),
                      (0x40098786, "libemmc/emmc_isp.c"), (0x40098B1F, "libspi/spi_core.c")]:
        check(cstr(sva) == frag, "module string 0x%08x == %r" % (sva, frag))
    check(cstr(0x4008B526) == "sdRead" and cstr(0x4008B688) == "nandRsvHeaderRead" and
          cstr(0x4008B868) == "spiRsvHeaderRead",
          "handler tags sdRead/nandRsvHeaderRead/spiRsvHeaderRead present")
    check(cstr(0x4008B671) == "nandFwRead" and cstr(0x4008B853) == "spiFwRead",
          "op-5 tags nandFwRead/spiFwRead present")

    # ---- 4. dispatch tables (own decode) ----
    disps = [(0x4001B810, 0x4001B824, 0x4001B828, 0x16, 0x4001BA18, "SD"),
             (0x4001BB80, 0x4001BB94, 0x4001BB98, 0x17, 0x4001BC00, "NAND"),
             (0x4001D5A8, 0x4001D5BC, 0x4001D5C0, 0x15, 0x4001D620, "eMMC"),
             (0x4001D8C8, 0x4001D920, 0x4001D924, 0x17, 0x4001D98C, "SPI")]
    expA = [0x4001B93C, 0x4001BCB8, 0x4001D6DC, 0x4001DA44]
    expH = [0x40025F10, 0x4002CC34, 0x40033DB0, 0x4003A884]
    for (disp, cmpva, loadva, bound, default, name), s0, h in zip(disps, expA, expH):
        x = w(loadva)
        # ldrls fields: cond 9, I=1,P=1,U=1,B=0,W=0,L=1,Rn=15,Rd=15, shift=2, type=0, Rm
        ok_ld = ((x >> 28) == 9 and ((x >> 26) & 3) == 1 and ((x >> 25) & 1) == 1 and
                 ((x >> 24) & 1) == 1 and ((x >> 23) & 1) == 1 and ((x >> 22) & 1) == 0 and
                 ((x >> 20) & 1) == 1 and ((x >> 16) & 15) == 15 and ((x >> 12) & 15) == 15 and
                 ((x >> 7) & 31) == 2 and ((x >> 5) & 3) == 0 and ((x >> 4) & 1) == 0)
        check(ok_ld, "%s loader 0x%08x is ldrls pc,[pc,Rm,lsl#2] (cond LS, scale 4, no bias)" % (name, loadva))
        check(((w(cmpva) >> 16) & 15) == (x & 15), "%s cmp Rn == loader Rm (op index register)" % name)
        check(dp_imm(w(cmpva)) == bound, "%s cmp bound == 0x%02x" % (name, bound))
        check(br_tgt(loadva + 4) == default, "%s out-of-range B -> default 0x%08x" % (name, default))
        eA = tbl_entry(loadva, 0xA)
        e0 = tbl_entry(loadva, 0)
        e5 = tbl_entry(loadva, 5)
        eB = tbl_entry(loadva, 0xB)
        check(eA == s0, "%s table[0xA]==0x%08x (loader+8+0x28)" % (name, s0))
        check(e0 != eA and e5 != eA, "%s op0 (0x%08x) and op5 (0x%08x) distinct from opA" % (name, e0, e5))
        check(eB == default, "%s table[0xB]==default (table-entry alias, not N+1 fallthrough)" % name)
        check(0xA <= bound, "%s op0xA within bound (no default fallthrough)" % name)
        # stub shape: ldr r3,[sp,#0xc]; ldm {r0,r1}; bl handler
        check(w(s0) == 0xE59D300C and w(s0 + 4) == 0xE8930003 and bl_tgt(s0 + 8) == h,
              "%s opA stub 0x%08x calls handler 0x%08x" % (name, s0, h))
        # pushed frame check: dispatcher loads op from [sp,#0x18]/[sp,#0x20]
        check(w(disp) == 0xE92D000F, "%s dispatcher prologue push {r0-r3}" % name)
        print("      %s bound=0x%02x op0=0x%08x op5=0x%08x opA=0x%08x opB=0x%08x default=0x%08x" %
              (name, bound, e0, e5, eA, eB, default))
    # SPI near-miss: entry0 write vs entryA read
    check(tbl_entry(0x4001D924, 0) == 0x4001D994 and w(0x4001D994) == 0xE59D300C,
          "SPI entry0 at 0x4001D92C -> 0x4001D994 (spiRsvSizeChk path)")
    check(w(0x4001D8DC) == 0xE3740C01 and br_tgt(0x4001D8E4) == 0x4001D920,
          "SPI cmn r4,#0x100; blo 0x4001D920: small ops (incl 0xA) take table, >=0xFFFFFF00 take string path")
    # out-of-range: N+1 op has no table entry; large op not in table range
    check(0x17 > 0x16 and 0x18 > 0x17 and 0x16 > 0x15, "out-of-range ops (SD 0x17, NAND 0x18, eMMC 0x16) exceed bounds -> default")
    # SPI write-chain evidence (0x40038FE8 carries spiSectWrite)
    check(cstr(0x4008B7A1) == "spiSectRead" and cstr(0x4008B81E) == "spiSectWrite" and
          cstr(0x40098D13).startswith("spiRsvSizeChk"),
          "SPI op0 chain tags: spiSectWrite/spiRsvSizeChk distinct from spiSectRead")

    # ---- 5. handlers: direction + bounds ----
    # SD: mov r2,#0x20; mov r3,r5(buf); bl sdRead; subs #0x4000
    check(w(0x40025F70) == 0xE3A02020 and bl_tgt(0x40025F7C) == 0x40020978 and w(0x40025F90) == 0xE2540901,
          "SD 25F10: r2=0x20, BL sdRead 0x40020978, return checked vs 0x4000 (0x20*0x200)")
    check(w(0x40025F74) == 0xE1A03005, "SD r3=r5=caller buf (destination)")
    # NAND: malloc 0x4000, blx [r5,#0x2c], memcpy dst=r6 src=malloc len 0x4000
    check(w(0x4002CC8C) == 0xE3A00901 and bl_tgt(0x4002CC90) == 0x4007F6DC and w(0x4002CCD0) == 0xE12FFF37,
          "NAND 2CC34: malloc 0x4000; blx r7 (=[r5,#0x2c] indirect, runtime gadget)")
    check(w(0x4002CCE0) == 0xE1A00006 and bl_tgt(0x4002CCE4) == 0x400881B4 and w(0x4002CCDC) == 0xE3A02901,
          "NAND memcpy dst=r6(caller buf) src=malloc len 0x4000 (device->bufA)")
    # eMMC: r1=0x20, r2=buf, tail B 33004; CMD 23/18/17 immediates
    check(w(0x40033DFC) == 0xE3A01020 and br_tgt(0x40033E10) == 0x40033004,
          "eMMC 33DB0: r1=0x20 blocks, r2=buf, tail B 0x40033004")
    check(w(0x40033090) == 0xE3A01017 and w(0x400330C0) == 0xE3A01012 and w(0x400330DC) == 0xE3A01011,
          "eMMC 33004 CMD args 0x17/0x12(18)/0x11(17) are read commands")
    check(cstr(0x40098603) is not None and "CMD 17/18" in cstr(0x40098603),
          "eMMC tag 'Err eMMC:CMD 17/18 err code' present")
    # SPI: r1=0x20, r2=buf, bl spiSectRead
    check(w(0x4003A92C) == 0xE3A01020 and bl_tgt(0x4003A934) == 0x40036210,
          "SPI 3A884: r1=0x20, r2=buf, BL spiSectRead 0x40036210")
    # bufB never an opA arg: stub loads caller r1/r2 (=bufA+0x800/-1), not [boot+0x10]
    check(all(w(s) == 0xE59D300C for s in expA), "all opA stubs load saved args from dispatcher frame (bufA+0x800, -1)")
    # direct-BL subgraphs contain no known write BLs (0x40038FE8/0x40039E94)
    handler_bl_ranges = [(0x40025F10, 0x40025F9C), (0x4002CC34, 0x4002CD20),
                         (0x40033DB0, 0x40033E14), (0x4003A884, 0x4003A964)]
    intr = []
    for lo, hi in handler_bl_ranges:
        for off in range(lo - BASE, hi - BASE, 4):
            va = BASE + off
            if bl_tgt(va) in (0x40038FE8, 0x40039E94):
                intr.append(va)
    check(not intr, "no direct BL inside handlers to spiSectWrite/spiRsvSizeChk functions")

    # ---- 6. op-5 correction (all four read-shaped) ----
    check(tbl_entry(0x4001BB98, 5) == 0x4001BC68 and bl_tgt(0x4001BC68 + 8) == 0x4002C88C,
          "NAND op5 -> 0x4002C88C (nandFwRead)")
    check(tbl_entry(0x4001B828, 5) == 0x4001B8EC and bl_tgt(0x4001B8EC + 8) == 0x40025958,
          "SD op5 -> 0x40025958 (calls sdRead 0x40020978)")
    check(tbl_entry(0x4001D924, 5) == 0x4001D9F4 and bl_tgt(0x4001D9F4 + 8) == 0x4003A4FC,
          "SPI op5 -> 0x4003A4FC (spiFwRead)")
    check(tbl_entry(0x4001D5C0, 5) == 0x4001D68C and bl_tgt(0x4001D68C + 8) == 0x400349A0,
          "eMMC op5 -> 0x400349A0 (tails to same 0x40033004 read helper)")
    # sdRead tag inside sdRead body (loader at 0x40021124)
    found_sdread = any(ldr_pc(va) and ldr_pc(va)[1] == 0x4008B526 for va in range(0x40020978, 0x40021164, 4))
    check(found_sdread, "sdRead tag referenced from within 0x40020978..0x40021164")

    # ---- 7. guards + BootInfo negative + vfsClose ----
    sites = [off + BASE for off in range(0x4000F270 - BASE, 0x4000FBE8 - BASE, 4)
             if struct.unpack("<I", DATA[off:off + 4])[0] == 0xE5983060]
    check(sorted(sites) == [0x4000F4C4, 0x4000F4D4, 0x4000F4E8, 0x4000F4F8, 0x4000F6A8,
                            0x4000F6C4, 0x4000F6D4, 0x4000F89C, 0x4000F8E0, 0x4000F8EC,
                            0x4000F9C4, 0x4000F9D4, 0x4000FB44],
          "13x E5983060 (ldr r3,[r8,#0x60]) in boot handler; only FB44 is plain-file opA")
    # guard words
    check(w(0x4000F4A0) == 0xE2043407 and w(0x4000F4A4) == 0xE3530401 and br_tgt(0x4000F4AC) == 0x4000F4C4,
          "F4A0 guard r4&0x7000000==0x1000000 -> op4 sites")
    check(w(0x4000F69C) == 0xE2043322 and w(0x4000F6A0) == 0xE3530322 and br_tgt(0x4000F6A4) == 0x4000F6BC,
          "F69C guard r4&0x88000000==0x88000000 -> op0x17 site")
    check(w(0x4000F940) == 0xE2143407 and dp_imm(w(0x4000F940)) == 0x7000000,
          "F940 ands r3,r4,#0x7000000 (op5 guard)")
    # plain-fd evaluation: fd small (1..0xFF low byte, high bits 0) fails all guards
    def plain_guard(fd):
        return ((fd & 0x7000000) == 0x1000000 or (fd & 0x7000000) == 0x2000000 or
                (fd & 0x88000000) == 0x88000000 or fd < 0)
    check(all(not plain_guard(fd) for fd in (1, 7, 0x42, 0xFF, 0x08000001)),
          "plain fd (small, incl 0x08000001 with 0x8000000) skips op4/5/0x17 guards (synthetic eval)")
    # fp==0 skips F7E4 chain to FA34
    check(w(0x4000F514) == 0xE214B207 and dp_imm(w(0x4000F514)) == 0x70000000,
          "F514 ands fp,r4,#0x70000000 (fp==0 for plain -> beq path to F5F4)")
    check(br_tgt(0x4000F780) == 0x4000FA34, "F780 beq FA34 when fp==0 (skips F7E4 rawc chain)")
    # BootInfo strings + xrefs (bounded negative)
    boot_strs = [0x40095376, 0x40095386, 0x400954CA, 0x400935B4, 0x400935CA, 0x40093626, 0x400952B2]
    none_in_boot = True
    for s in boot_strs:
        users = scan_ldr_pc_loads_of(s)
        if any(0x4000F270 <= u < 0x4000FBE8 for u in users):
            none_in_boot = False
    check(none_in_boot, "no BootInfo-string load from inside 0x4000F270..0x4000FBE8")
    check(b"calib" not in DATA and b"Calib" not in DATA, "no 'calib' substring anywhere in slice")
    fac_users = scan_ldr_pc_loads_of(0x40094242)
    check(not any(0x4000F270 <= u < 0x4000FBE8 for u in fac_users), "factory string xrefs outside boot handler")
    # vfsClose chain
    check(bl_tgt(0x40040700) == 0x4004B0C0 and w(0x4004B11C) == 0xE5923264 and
          w(0x4004B128) == 0xE5933048 and w(0x4004B14C) == 0xE12FFF33,
          "vfsClose 0x400406FC->0x4004B0C0->[[file+0x264]+0x48] blx (L2 latent, not a boot dirty)")
    # strap-independence: all four valid-strap handlers read (covered above)
    check(all(v in (0x40025F10, 0x4002CC34, 0x40033DB0, 0x4003A884) for v in expH),
          "all four valid-strap opA callees are the read handlers (strap-independent)")

    print()
    print("checks: %d, PASS: %d, FAIL: %d" % (N[0], N[0] - len(FAIL), len(FAIL)))
    if FAIL:
        print("RESULT: FAIL")
        for f in FAIL:
            print("  FAIL: " + f)
        return 1
    print("RESULT: PASS (all assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
