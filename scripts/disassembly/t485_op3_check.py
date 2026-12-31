#!/usr/bin/env python3
"""T-485 (XHF-737) -- decode the FW1 updater op-3 ``[obj+0x60]`` handler.

Question: the APP FW1 updater at 0x405EF200..0x405EF5A8 computes checksum1 in
``sl`` and checksum2 at ``[sp,#0x14]``, then calls ``ip = [*(0x413E4684)+0x60]``
with ``r0=3`` (T-483, research/validation/T-483.md @ e2dae30).  Which function
is that, and does it write checksum1/checksum2 to NAND reserved-header fields
``+0x42``/``+0x44``?

Finding (this script pins every link from raw bytes): the handler is inside
the APP slice itself -- NAND op dispatcher 0x400BD434 (registered at
descriptor+0x60 by registrar 0x400BD608), op-3 stub 0x400BD4F0, handler
0x400C808C.  The slot *(0x413E4684) is written by setter 0x405EF86C with
device-getter(1) (0x40021C7C).  A bounded negative census over the Linux
rootfs ELF files (all 11 .ko included) finds no competing handler and no
0x413E4684 literal.

Read-only, deterministic.  Pins the APP and UPD slice SHA-256 values; exits 2
on pin mismatch, 1 if any check FAILs, 0 when all pass.
"""
import sys

sys.dont_write_bytecode = True

import hashlib
import os
import struct

BASE = 0x40000000
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ROOTFS = "firmware/extracted/2.00/linux-rootfs.unpacked"

npas = 0
nfail = 0


def chk(name, ok, detail=""):
    global npas, nfail
    if ok:
        npas += 1
        print(f"PASS {name} {detail}")
    else:
        nfail += 1
        print(f"FAIL {name} {detail}")


def load(path, sha, size):
    d = open(path, "rb").read()
    h = hashlib.sha256(d).hexdigest()
    if h != sha or len(d) != size:
        print(f"PIN MISMATCH {path}: size {len(d)} sha {h}")
        sys.exit(2)
    print(f"PIN OK {path} size={len(d)} sha256={h}")
    return d


def W(data, va):
    return struct.unpack_from("<I", data, va - BASE)[0]


def words(data, va, n):
    return [W(data, va + 4 * i) for i in range(n)]


def bl_target(w, va):
    if (w >> 28) == 0xE and ((w >> 25) & 7) == 5:
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return va + 8 + (imm << 2)
    return None


def pin(data, va, expected, name):
    got = words(data, va, len(expected))
    chk(name, got == list(expected),
        f"@[{va:#x},{va + 4 * len(expected):#x}) got={[hex(x) for x in got]}")


def is_strh_imm(w, imm):
    return (((w >> 25) & 7) == 0 and ((w >> 22) & 1) == 1
            and ((w >> 20) & 1) == 0 and ((w >> 4) & 0xF) == 0xB
            and ((((w >> 8) & 0xF) << 4) | (w & 0xF)) == imm)


def main():
    app = load(APP_PATH, APP_SHA, APP_SIZE)
    upd = load(UPD_PATH, UPD_SHA, 666112)

    # ---- 1. APP FW1 updater op-3 call site (0x405EF584..0x405EF5A8) --------
    # r4 = &slot (pool 0x405EF610 = 0x413E4684); r2=cksum2 stacked to [sp] for
    # the 5th AAPCS argument, then r2 OVERWRITTEN at 0x598 with [sp,#0x18]
    # (the image index). r3 = sl = checksum1. This corrects the prompt's
    # guess that r2 stays checksum2.
    pin(app, 0x405EF584,
        [0xE59F4084, 0xE59D2014, 0xE5943000, 0xE58D2000, 0xE593C060,
         0xE59D2018, 0xE1A0300A, 0xE3A00003, 0xE59D1020, 0xE12FFF3C],
        "1.updater_op3_callsite_words")
    chk("1.updater_op3_pool",
        W(app, 0x405EF610) == 0x413E4684 and W(app, 0x405EF61C) == 0x40057D40,
        "pool[0x405EF610]=0x413E4684 (slot addr), [0x405EF61C]=0x40057D40 (byte-sum helper)")
    # slot-address arithmetic: ldr r4,[pc,#0x84] @0x405EF584 -> 0x584+8+0x84=0x610
    chk("1.updater_r4_slotaddr", 0x405EF584 + 8 + 0x84 == 0x405EF610,
        "ldr r4,[pc,#0x84] loads address of slot, ldr r3,[r4] dereferences it")

    # ---- 2. Updater entry: [sp+0x18]=index (r0), [sp+0x20]=FW length ------
    pin(app, 0x405EF18C,
        [0xE92D4FF0, 0xE3500000, 0xE24DD03C, 0xE58D1034, 0xE1A05002,
         0xE58D3030, 0xE58D0018],
        "2.updater_entry_prologue_index_store")
    pin(app, 0x405EF1AC, [0xE1A00002, 0xE592401C, 0xE5927244],
        "2.updater_fw1_handle_fields")
    chk("2.updater_len_store", W(app, 0x405EF1BC) == 0xE58D0020,
        "str r0,[sp,#0x20] after bl 0x405EF0D8 (length helper)")
    chk("2.length_helper_words", W(app, 0x405EF0D8) == 0xE590301C
        and W(app, 0x405EF0E4) == 0xE5902024 and W(app, 0x405EF108) == 0xE0633002,
        "ldr r3,[r0,#0x1c] @0x405EF0D8; ldr r2,[r0,#0x24] @0x405EF0E4; "
        "rsb r3,r3,r2 @0x405EF108 ([0x24]-[0x1c] = FW1 size)")
    # FW1 caller passes r0=0 (index 0); exactly two direct BL callers exist.
    pin(app, 0x405F03D4, [0xE3A00000, 0xE59D1048, 0xE1A02004, 0xE59D303C],
        "2.fw1_caller_args_mov_r0_0")
    chk("2.fw1_caller_bl", bl_target(W(app, 0x405F03E4), 0x405F03E4) == 0x405EF18C,
        "bl 0x405F03E4 -> updater 0x405EF18C with r0=0 (FW1)")
    callers = [BASE + i for i in range(0, len(app) - 3, 4)
               if bl_target(struct.unpack_from("<I", app, i)[0], BASE + i) == 0x405EF18C]
    chk("2.updater_bl_callers", callers == [0x405F03E4, 0x405F0434],
        f"direct BL callers of updater = {[hex(c) for c in callers]}")

    # ---- 3. Checksum accumulation (sl = cksum1, [sp+0x14] = cksum2) -------
    pin(app, 0x405EF360, [0xE59F32B4], "3.cksum1_helper_load")
    chk("3.cksum1_helper_pool", 0x405EF360 + 8 + 0x2B4 == 0x405EF61C
        and W(app, 0x405EF61C) == 0x40057D40, "helper ptr 0x40057D40")
    pin(app, 0x405EF368, [0xE08AA000], "3.cksum1_accumulate_add_sl")
    pin(app, 0x405EF38C, [0xE59D3014, 0xE0833000, 0xE58D3014],
        "3.cksum2_accumulate")
    s1 = sum(app[0:0x40000]) & 0xFFFF
    s2 = sum(app[0x40000:]) & 0xFFFF
    chk("3.stock_checksums", (s1, s2) == (0x3828, 0x3FA3),
        f"stock split 0x40000 -> cksum1={s1:#06x} cksum2={s2:#06x} (T-483 ground truth)")

    # ---- 4. Slot setter: *(0x413E4684) = device_getter(1) -----------------
    pin(app, 0x405EF86C, [0xE92D4FF0, 0xE59F3334, 0xE24DD01C, 0xE1A05000, 0xE3A00001],
        "4.setter_prologue_getter_call")
    chk("4.setter_blx_getter", W(app, 0x405EF884) == 0xE12FFF33,
        "blx r3 @0x405EF884 (r3=getter 0x40021C7C from pool, r0=1)")
    chk("4.setter_getter_pool", W(app, 0x405EFBAC) == 0x40021C7C
        and 0x405EF870 + 8 + 0x334 == 0x405EFBAC,
        "ldr r3,[pc,#0x334] -> 0x40021C7C (device getter), called with r0=1")
    pin(app, 0x405EF888, [0xE59F4320, 0xE3500000, 0xE5840000],
        "4.setter_slot_store")
    chk("4.setter_slot_pool", 0x405EF888 + 8 + 0x320 == 0x405EFBB0
        and W(app, 0x405EFBB0) == 0x413E4684,
        "str r0,[r4] stores descriptor ptr into *(0x413E4684) (unconditional)")

    # ---- 5. NAND registrar: descriptor+0x60 = dispatcher 0x400BD434 -------
    pin(app, 0x400BD608, [0xE92D4010, 0xE59F20A0, 0xE24DD068, 0xE3A03001],
        "5.registrar_prologue")
    chk("5.registrar_desc60_load", W(app, 0x400BD640) == 0xE59F2080
        and 0x400BD640 + 8 + 0x80 == 0x400BD6C8
        and W(app, 0x400BD6C8) == 0x400BD434,
        "ldr r2,[pc,#0x80] -> 0x400BD434 (dispatcher)")
    chk("5.registrar_desc60_store", W(app, 0x400BD664) == 0xE58D2064,
        "str r2,[sp,#0x64] = descriptor(sp+4)+0x60")
    chk("5.registrar_size_and_register", W(app, 0x400BD648) == 0xE3A01064
        and bl_target(W(app, 0x400BD69C), 0x400BD69C) == 0x4004AF08,
        "desc size 0x64; bl 0x400BD69C -> register 0x4004AF08(r0=desc,r1=0x64)")

    # ---- 6. APP NAND dispatcher 0x400BD434, op-3 stub 0x400BD4F0 ----------
    pin(app, 0x400BD434, [0xE92D000F, 0xE92D401F, 0xE59D3018, 0xE28D201C,
                          0xE58D200C, 0xE3530014, 0x979FF103],
        "6.dispatcher_prologue_cmp_ldrlspc")
    chk("6.dispatcher_table_entry3", W(app, 0x400BD460) == 0x400BD4F0,
        "table base 0x400BD454 (loader+8), entry3 @0x400BD460 = stub 0x400BD4F0")
    pin(app, 0x400BD4F0, [0xE59D300C, 0xE893000F], "6.op3_stub_ldm_r0_r3")
    chk("6.op3_stub_bl", bl_target(W(app, 0x400BD4F8), 0x400BD4F8) == 0x400C808C,
        "stub bl 0x400BD4F8 -> handler 0x400C808C; ldm shifts args: "
        "handler r0=caller r1(size), r1=caller r2(index), r2=caller r3(ck1), "
        "r3=caller stack arg(ck2)")

    # ---- 7. Handler 0x400C808C: arg unpack + header field stores ----------
    pin(app, 0x400C808C,
        [0xE92D47F0, 0xE1A06000, 0xE3A00001, 0xE1A09001, 0xE1A0A002, 0xE1A08003],
        "7.handler_prologue_unpack (r6=r0 size, sb=r1 index, sl=r2 ck1, r8=r3 ck2)")
    chk("7.handler_alloc_bl", bl_target(W(app, 0x400C80BC), 0x400C80BC) == 0x40020D28
        and W(app, 0x400C80B8) == 0xE3A00901,
        "alloc 0x4000 via 0x40020D28 -> header buffer r4")
    chk("7.handler_rsvread_bl", bl_target(W(app, 0x400C80F8), 0x400C80F8) == 0x400C72A4
        and W(app, 0x400C80F0) == 0xE1A00004 and W(app, 0x400C80F4) == 0xE3E01000,
        "read-modify-write: bl @0x400C80F8 -> rsv-header read "
        "0x400C72A4(r0=buf, r1=-1) into r4 before patching")
    pin(app, 0x400C8120, [0xE5953038, 0xE3590000, 0xE5843038],
        "7.handler_index_cmp (cmp sb,#0 @0x400C8124)")
    chk("7.handler_index1_branch", W(app, 0x400C8144) == 0x1A00001F
        and 0x400C8144 + 8 + (0x1F << 2) == 0x400C81C8,
        "bne @0x400C8144 -> index-1 arm 0x400C81C8; fall-through = index 0 (FW1)")
    pin(app, 0x400C8148, [0xE584601C, 0xE1C4A4B2, 0xE1C484B4],
        "7.handler_index0_stores (str r6,[r4,#0x1c]; strh sl,[r4,#0x42]; strh r8,[r4,#0x44])")
    pin(app, 0x400C81C8, [0xE5846020, 0xE1C4A4B6, 0xE1C484B8],
        "7.handler_index1_stores (+0x20/+0x46/+0x48)")
    chk("7.handler_commit_bl", bl_target(W(app, 0x400C8168), 0x400C8168) == 0x400C7394,
        "both arms join commit bl 0x400C8168 -> 0x400C7394")

    # capstone cross-decode of the two decisive sites (independent decoder)
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        site = [(i.mnemonic, i.op_str) for i in
                md.disasm(app[0x405EF584 - BASE:0x405EF5AC - BASE], 0x405EF584)]
        want = [("ldr", "r4, [pc, #0x84]"), ("ldr", "r2, [sp, #0x14]"),
                ("ldr", "r3, [r4]"), ("str", "r2, [sp]"),
                ("ldr", "ip, [r3, #0x60]"), ("ldr", "r2, [sp, #0x18]"),
                ("mov", "r3, sl"), ("mov", "r0, #3"),
                ("ldr", "r1, [sp, #0x20]"), ("blx", "ip")]
        chk("7b.capstone_updater_site", site == want, f"capstone decode = {site}")
        hsite = [(i.mnemonic, i.op_str) for i in
                 md.disasm(app[0x400C8148 - BASE:0x400C8154 - BASE], 0x400C8148)]
        chk("7b.capstone_handler_stores",
            hsite == [("str", "r6, [r4, #0x1c]"), ("strh", "sl, [r4, #0x42]"),
                      ("strh", "r8, [r4, #0x44]")],
            f"capstone decode = {hsite}")
    except ImportError:
        chk("7b.capstone_available", False, "capstone import failed")

    # ---- 8. Commit 0x400C7394: reserved-header signature + buffer write ---
    pin(app, 0x400C73B0, [0xE1D420B8, 0xE30B3EEF],
        "8.commit_beef_check (ldrh [r4,#8]; movw #0xbeef)")
    pin(app, 0x400C73F0, [0xE590C030, 0xE5903028, 0xE58DC010, 0xE590C034,
                          0xE58D300C, 0xE58DC014],
        "8.commit_device_ptrs_to_stack ([dev+0x30]->[sp,#0x10] etc.)")
    pin(app, 0x400C78A0, [0xE1A00007, 0xE1A01005, 0xE3A02020, 0xE1A03004,
                          0xE59DC010, 0xE12FFF3C],
        "8.commit_write_call (r0=dev,r1=block<<shift,r2=0x20 sectors,r3=buf; blx ip)")

    # ---- 9. UPD mirror control (same field semantics, sb/sl registers) ----
    pin(upd, 0x4002DDAC, [0xE1C494B2, 0xE1C4A4B4],
        "9.upd_handler_stores (strh sb,[r4,#0x42]; strh sl,[r4,#0x44])")
    chk("9.upd_stub_bl", bl_target(W(upd, 0x4001BC50), 0x4001BC50) == 0x4002DCE8,
        "UPD dispatcher stub bl -> 0x4002DCE8 (T-302)")

    # ---- 10. Literal census for the slot address --------------------------
    app_hits = [BASE + i for i in range(0, len(app) - 3, 4)
                if struct.unpack_from("<I", app, i)[0] == 0x413E4684]
    upd_hits = [BASE + i for i in range(0, len(upd) - 3, 4)
                if struct.unpack_from("<I", upd, i)[0] == 0x413E4684]
    chk("10.app_slot_literals", len(app_hits) == 9,
        f"APP aligned literal hits for 0x413E4684 = {len(app_hits)}: "
        f"{[hex(h) for h in app_hits]}")
    chk("10.upd_slot_literals", upd_hits == [],
        "UPD aligned literal hits for 0x413E4684 = 0 (UPD uses its own registry)")

    # ---- 11. Rootfs negative census (bounded, aligned ARM words) ----------
    elf_count = 0
    elf_bytes = 0
    ko_count = 0
    pair_total = 0
    lit_total = 0
    pair_files = []
    for dp, _dn, fn in os.walk(ROOTFS):
        for f in fn:
            p = os.path.join(dp, f)
            if f.endswith(".ko"):
                ko_count += 1
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) != b"\x7fELF":
                        continue
                    fh.seek(0, 2)
                    sz = fh.tell()
                    fh.seek(0)
                    d = fh.read()
            except OSError:
                continue
            elf_count += 1
            elf_bytes += sz
            ws = struct.unpack_from(f"<{len(d) // 4}I", d, 0) if len(d) >= 4 else ()
            for idx, w in enumerate(ws):
                if w == 0x413E4684:
                    lit_total += 1
                if is_strh_imm(w, 0x42):
                    rn = (w >> 16) & 0xF
                    for j in range(idx + 1, min(idx + 4, len(ws))):
                        if is_strh_imm(ws[j], 0x44) and ((ws[j] >> 16) & 0xF) == rn:
                            pair_total += 1
                            pair_files.append(os.path.relpath(p, ROOTFS))
                            break
    chk("11.rootfs_census_counts", elf_count == 295 and elf_bytes == 59480592
        and ko_count == 11,
        f"rootfs ELF files={elf_count} bytes={elf_bytes} .ko={ko_count}")
    chk("11.rootfs_no_slot_literal", lit_total == 0,
        "aligned literal 0x413E4684 in any rootfs ELF = 0")
    chk("11.rootfs_no_handler_pair",
        pair_total == 6 and sorted(pair_files) == sorted(
            ["etc/bcm/wl", "usr/sbin/wl", "usr/sbin/AbilityWiFi",
             "usr/sbin/AbilityWiFi", "usr/lib/libabbsa.so", "usr/lib/libabbsa.so"]),
        f"aligned STRH42->STRH44 same-Rn pairs = {pair_total} in {sorted(pair_files)} "
        "(incidental pairs in wl/AbilityWiFi/libabbsa bytes; none references the "
        "0x413E4684 slot, whose literal count above is 0)")

    print(f"SUMMARY: {npas} PASS, {nfail} FAIL")
    if nfail == 0:
        print("VERDICT: PASS - op-3 handler 0x400C808C (via dispatcher 0x400BD434, "
              "slot *(0x413E4684) = getter(1) descriptor) writes header+0x42=checksum1 "
              "(sl, caller r3) and +0x44=checksum2 (r8, caller stack arg); "
              "+0x1C=size, index from caller r2")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
