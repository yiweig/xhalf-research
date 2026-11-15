"""T-119 verification suite: official update-path ordering and boot-hook inventory.

Read-only.  No firmware execution, emulation, extraction, or device action.
Every check recomputes bytes from the hash-pinned 2.00 slices via
``scripts/analysis/xhalf.py``.  Decision-critical words are decoded twice:
once with the small own A32 bit-field decoders in this file and once with
Capstone 5.0.7, and the two must agree.

Run:  python3 scripts/disassembly/t119_verify.py
Exit: 0 = all checks passed, 1 = at least one check failed.
"""

from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))

import xhalf  # noqa: E402

BASE = 0x40000000

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("%s %-42s :: %s" % ("PASS" if ok else "FAIL", name, detail))


def fail(name, detail=""):
    check(name, False, detail)


# ---------------------------------------------------------------------------
# own A32 field decoders (independent of Capstone)
# ---------------------------------------------------------------------------

def sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def is_b_bl(word):
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word):
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 4) & 0x1) == 1


def branch_target(word, va):
    off = sign_extend((word & 0xFFFFFF) << 2, 26)
    if is_blx_imm(word):
        off |= ((word >> 24) & 0x1) << 1
        off &= ~0x3
        return va + 8 + off
    return va + 8 + off


def ldr_lit_target(word, va):
    if (word & 0x0F7F0000) != 0x051F0000:
        return None
    return va + 8 + sign_extend(word & 0xFFF, 12)


def mov_imm(word):
    # MOV (immediate): cond 00 1 1101 0 Rd imm12, S=0
    if (word & 0x0FEF0000) != 0x03A00000:
        return None
    imm = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot:
        imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
    return imm


def addsub_imm(word):
    op = word & 0x0FE00000
    if op not in (0x02800000, 0x02400000):
        return None
    imm = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot:
        imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF
    return ("add" if op == 0x02800000 else "sub", (word >> 12) & 0xF, (word >> 16) & 0xF, imm)


def movw_movt(word):
    op = word & 0x0FF00000
    if op not in (0x03000000, 0x03400000):
        return None
    return ("movw" if op == 0x03000000 else "movt", (word >> 12) & 0xF,
            ((word >> 16) & 0xF) << 12 | (word & 0xFFF))


def capstone_md():
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
        d = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        d.detail = True
        return d
    except Exception:
        return None


MD = capstone_md()


def cs_one(sl, va):
    if MD is None:
        return None
    code = sl.read(va - BASE, 4)
    for ins in MD.disasm(code, va):
        return ins
    return None


def word(sl, va):
    return struct.unpack_from("<I", sl._blob(), va - BASE)[0]


def text(sl, va):
    ins = cs_one(sl, va)
    return "%s %s" % (ins.mnemonic, ins.op_str) if ins else "?"


def lit_targets_in_window(sl, start, end):
    """LDR-literal pool targets inside [start,end) using the own decoder."""
    out = []
    for va in range(start, end, 4):
        w = word(sl, va)
        t = ldr_lit_target(w, va)
        if t is not None:
            out.append((va, t, word(sl, t)))
    return out


def blx_targets(sl, start, end):
    """Resolve `blx rX` sites by the last literal/movw-movt definition of rX.

    Linear within [start,end): a bounded, explicitly imperfect tracker (it does
    not model branch joins), used only for the straight-line checksum prologue.
    """
    if MD is None:
        return []
    from capstone.arm import ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
    regs = {}
    out = []
    for va in range(start, end, 4):
        ins = cs_one(sl, va)
        if ins is None:
            continue
        if ins.mnemonic.startswith("ldr") and len(ins.operands) >= 2:
            dst, mem = ins.operands[0], ins.operands[1]
            if dst.type == ARM_OP_REG and mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC:
                tgt = va + 8 + mem.mem.disp
                regs[dst.reg] = struct.unpack_from("<I", sl._blob(), tgt - BASE)[0]
        elif ins.mnemonic in ("movw", "movt") and len(ins.operands) >= 2:
            dst = ins.operands[0]
            if dst.type == ARM_OP_REG:
                regs.pop(dst.reg, None)
        elif ins.mnemonic in ("blx", "bx") and ins.operands:
            op = ins.operands[0]
            if op.type == ARM_OP_REG and op.reg in regs:
                out.append((va, regs[op.reg]))
    return out


def main():
    upd = xhalf.get_slice("upd")
    app = xhalf.get_slice("app")
    try:
        upd.verify()
        app.verify()
        check("I1.upd_identity", upd.size == UPD_SIZE and upd.sha256 == UPD_SHA,
              "%d B %s" % (upd.size, upd.sha256[:16]))
        check("I2.app_identity", app.size == APP_SIZE and app.sha256 == APP_SHA,
              "%d B %s" % (app.size, app.sha256[:16]))
        import hashlib
        idx_path = os.path.join(xhalf.find_repo_root(HERE), "research", "tooling",
                                "firmware-2.00-app-index.json")
        idx_sha = hashlib.sha256(open(idx_path, "rb").read()).hexdigest()
        check("I3.index_artifact", idx_sha == INDEX_SHA, idx_sha[:16])

        # ---------------- container recognition (parser 0x40016758) --------
        p1 = word(upd, 0x40016BFC)
        p2 = word(upd, 0x40016C04)
        p3 = word(upd, 0x40016C08)
        p4 = word(upd, 0x40016C0C)
        p5 = word(upd, 0x40016C30)
        check("P1.magic_literals",
              p1 == 0x400944FC and p2 == 0x4009450B and p3 == 0x4009451A
              and p4 == 0x4009452A and p5 == 0x4009458B,
              "SUNP/ICAT/HDR1/HDR2/HDR3 literal addresses")
        check("P2.magic_strings",
              xhalf_text(upd, p1) == "SUNP BURN FILE" and xhalf_text(upd, p2) == "ICAT BURN FILE"
              and xhalf_text(upd, p3) == "SUNP BURN HDR 1" and xhalf_text(upd, p4) == "SUNP BURN HDR 2"
              and xhalf_text(upd, p5) == "ICAT BURN HDR 3",
              "exact magic strings")
        check("P3.entry_magic_guard",
              word(upd, 0x400167C0) == 0xE1A00004 and word(upd, 0x400167CC) == 0xE12FFF35
              and word(upd, 0x400167D0) == 0xE3500000 and word(upd, 0x400167D4) == 0x1A000003,
              "cmp r0,#0 / bne 0x400167E8 after the FILE magic compare")
        check("P4.hdr1_guard",
              word(upd, 0x4001683C) == 0xE3500000 and word(upd, 0x40016840) == 0x1A0000E0
              and branch_target(word(upd, 0x40016840), 0x40016840) == 0x40016BC8,
              "HDR1 mismatch -> parser error block 0x40016BC8")
        check("P5.xor_decode",
              word(upd, 0x4001695C) == 0xE5D03000 and word(upd, 0x40016960) == 0xE223307A
              and word(upd, 0x40016964) == 0xE4C03001,
              "ldrb / eor r3,r3,#0x7a / strb r3,[r0],#1 (record block decode)")
        # no medium/FS write-shaped helper is named inside the parser
        write_shaped = {0x40040798, 0x4004241C, 0x400433BC, 0x4004309C, 0x4006B130}
        parser_lits = {t[2] for t in lit_targets_in_window(upd, 0x40016758, 0x40016BF0)}
        check("P6.parser_no_write_shaped_literal",
              not (parser_lits & write_shaped),
              "writer/checksum helpers absent from parser literal targets")

        # ---------------- additive container checksum ----------------------
        check("E1.content_length_load", word(upd, 0x40018330) == 0xE5917010,
              "ldr r7,[r1,#0x10] -> checksum length is container word 0x10")
        check("E2.checksum_helper_slot",
              word(upd, 0x4001833C) == 0xE59FAFCC and word(upd, 0x40019310) == 0x4006B130,
              "engine loads 0x4006B130 (additive word sum)")
        check("E3.checksum_pass_guard",
              word(upd, 0x40018400) == 0xE3580000 and word(upd, 0x40018404) == 0x0A000768
              and branch_target(word(upd, 0x40018404), 0x40018404) == 0x4001A1AC,
              "cmp r8,#0 / beq 0x4001A1AC (sum==0 continues)")
        check("E4.checksum_fail_return",
              word(upd, 0x40018418) == 0xE3A05009 and word(upd, 0x4001841C) == 0xEA000777
              and branch_target(word(upd, 0x4001841C), 0x4001841C) == 0x4001A200
              and mov_imm(word(upd, 0x40018418)) == 9,
              "mov r5,#9 / b 0x4001A200 (epilogue) - return code 9")
        # call audit of the checksum prologue: resolve every blx through its
        # preceding literal load; only checksum, card-read fallback and printf
        allowed = {0x4006B130, 0x40017654, 0x4007AC04}
        pro_calls = blx_targets(upd, 0x4001831C, 0x40018408)
        direct = [0x40018384]  # bl 0x40017654 (card read fallback)
        bl_targets = [branch_target(word(upd, va), va) for va in direct]
        all_calls = set(t for _, t in pro_calls) | set(bl_targets)
        check("E5.no_write_before_checksum_guard",
              all_calls <= allowed and 0x4006B130 in all_calls,
              "calls in [0x1831C,0x18408): blx=%s bl=%s"
              % (sorted(hex(t) for _, t in pro_calls), sorted(hex(t) for t in bl_targets)))
        check("E6.checksum_helper_is_additive",
              word(upd, 0x4006B150) == 0xE49C5004 and word(upd, 0x4006B154) == 0xE0800005
              and word(upd, 0x4006B158) == 0xE15C0004,
              "ldr r5,[ip],#4 / add r0,r0,r5 / cmp ip,r4 (no carry, no polynomial)")

        # ---------------- storage-type compatibility -----------------------
        t0 = word(upd, 0x40018494)
        tbl = [word(upd, 0x4001849C + 4 * i) for i in range(7)]
        check("E7.storage_switch",
              t0 == 0x979FF105 and tbl == [0x400184B8, 0x400184D4, 0x400184E0,
                                           0x4001851C, 0x4001851C, 0x400184B8, 0x400184E0],
              "ldrls pc,[pc,r5,lsl#2] over [container+0x214] clamped to 6")
        check("E8.storage_type_strings",
              word(upd, 0x40019330) == 0x40093EDA and word(upd, 0x40019334) == 0x400915E6
              and word(upd, 0x40019338) == 0x40093EDF and word(upd, 0x40019340) == 0x400936F0,
              "Nand / eMMC / eSD card / SPI literals")
        check("E9.storage_mismatch_abort",
              word(upd, 0x40018660) == 0xE3560000 and word(upd, 0x40018674) == 0xE59F0D0C
              and word(upd, 0x40019388) == 0x40094846
              and branch_target(word(upd, 0x4001867C), 0x4001867C) == 0x4001A180
              and mov_imm(word(upd, 0x4001A180)) == 0x14,
              "storageType mismatch -> 0x4001A180 -> return 0x14 before any firmware write")

        # ---------------- staging order -----------------------------------
        check("E10.backup_guard",
              word(upd, 0x400186E0) == 0xE5948264 and word(upd, 0x400186F0) == 0x0A000051
              and branch_target(word(upd, 0x400186F0), 0x400186F0) == 0x4001883C,
              "backup-file stage only if container+0x264 != 0 (and not already done)")
        check("E11.repair_guard",
              word(upd, 0x40018840) == 0xE3130002 and word(upd, 0x40018844) == 0x0A000023,
              "tst desc+8,#2 / beq - checksum-repair block conditional")
        check("E12.prepare_op0",
              word(upd, 0x40018AB0) == 0xE12FFF3C and word(upd, 0x40018AB4) == 0xE3500001
              and word(upd, 0x40018ABC) == 0xE59F08EC and mov_imm(word(upd, 0x40018AC8)) == 8,
              "driver op 0 returns 1 -> 'Card update FW size not fit' -> code 8")
        check("E13.fw1_guard_then_worker",
              word(upd, 0x40018AE8) == 0xE3550000 and word(upd, 0x40018AF4) == 0x0A00000C
              and word(upd, 0x40018B10) == 0xEBFFFAED
              and branch_target(word(upd, 0x40018B10), 0x40018B10) == 0x400176CC,
              "FW1: container+0x1C != 0 -> worker 0x400176CC")
        check("E14.fw2_guard_after_fw1",
              word(upd, 0x40018B40) == 0xE3550001 and word(upd, 0x40018B44) == 0x1A00000C
              and word(upd, 0x40018B60) == 0xEBFFFAD9
              and 0x40018B60 > 0x40018B10,
              "FW2 guard (container+0x234 == 1) is evaluated only after the FW1 worker call")
        check("E15.res_banner",
              word(upd, 0x400193C4) == 0x400949ED and word(upd, 0x40018B84) == 0xE59F0838,
              "'[CardUpdate]update res files.' printed unconditionally after FW stages")
        check("E16.disk_write_and_verify",
              word(upd, 0x400193E0) == 0x400433BC and word(upd, 0x40018DC0) == 0xE12FFF3C
              and word(upd, 0x40018DC8) == 0xE1A0148C and word(upd, 0x40018DCC) == 0xE1500001
              and word(upd, 0x400193E8) == 0x4004309C,
              "sector write via 0x400433BC; expected sectors<<9; verify via 0x4004309C")
        check("E17.rawc_guard",
              word(upd, 0x4001976C) == 0xE5943020 and word(upd, 0x40019774) == 0x0A000104
              and branch_target(word(upd, 0x40019774), 0x40019774) == 0x40019B8C,
              "rawC stage only if container+0x20 != 0; else skip to DRAM")
        check("E18.rawc_handler_get",
              word(upd, 0x400198C4) == 0xE3A00001 and word(upd, 0x40019470) == 0x4001C708
              and word(upd, 0x4001C730) == 0xE59F3028 and word(upd, 0x4001C734) == 0xE5930004,
              "diskRawCFuncGet(1) returns table[+4] from 0x400A3A6C")
        check("E19.rawc_magic_and_sum",
              word(upd, 0x4001C84C) == 0xE59F10F0 and word(upd, 0x4001C850) == 0xE3A02008
              and word(upd, 0x4001C85C) == 0x1A00000B
              and word(upd, 0x4001C868) == 0xEB013A30,
              "'RawCBoot' 8-byte compare then additive checksum over 0x1000")
        check("E20.dram_guard_and_magic",
              word(upd, 0x40019B8C) == 0xE5946028 and word(upd, 0x40019B94) == 0x0A000086
              and word(upd, 0x40019490) == 0x4008F1AD and word(upd, 0x40019C60) == 0x0A00000A,
              "DRAM stage only if container+0x28 != 0; DRAMPAR3 magic gates op 7")
        check("E21.dram_program_op7",
              word(upd, 0x40019CEC) == 0xE1A01008 and word(upd, 0x40019CF0) == 0xE3A00007
              and word(upd, 0x40019CF4) == 0xE12FFF33,
              "driver method [fd+0x60] called with op 7 and the parameter buffer")

        # ---------------- read-back verification gating --------------------
        check("E22.worker_verify_gate",
              word(upd, 0x40017920) == 0xE59D3030 and word(upd, 0x40017924) == 0xE3530000
              and word(upd, 0x40017928) == 0x0A00004D
              and branch_target(word(upd, 0x40017928), 0x40017928) == 0x40017A64,
              "4th worker argument (container+0x22C) == 0 skips read-back entirely")
        check("E23.worker_write_then_readback",
              word(upd, 0x400178EC) == 0xE3A00006 and word(upd, 0x400178FC) == 0xE12FFF3C
              and word(upd, 0x400179C4) == 0xE3A00005 and word(upd, 0x400179C8) == 0xE12FFF3C
              and word(upd, 0x400179DC) == 0xE12FFF33 and word(upd, 0x40017B70) == 0x40088178,
              "op 6 write, op 5 read-back, memcmp(source, read-back)")
        check("E24.worker_readback_failure",
              word(upd, 0x400179E4) == 0x0A00000F and word(upd, 0x400179F4) == 0xE59F0178
              and word(upd, 0x40017B74) == 0x40094773 and mov_imm(word(upd, 0x40017A20)) == 0x17,
              "mismatch -> '[CardUpdate]verify fw failed' and worker code 0x17")
        check("E25.worker_checksum_op3",
              word(upd, 0x400178A0) == 0xE59F32B4 and word(upd, 0x40017B5C) == 0x4006B108
              and word(upd, 0x40017AE0) == 0xE3A00003,
              "16-bit byte sum over each chunk, stored by driver op 3")
        check("E26.rawc_verify_gate",
              word(upd, 0x40019900) == 0xE59DC03C and word(upd, 0x40019908) == 0x0A000057,
              "rawC read-back verification gated by container+0x22C")
        check("E27.dram_verify_gate",
              word(upd, 0x40019D10) == 0xE59DA03C and word(upd, 0x40019D14) == 0xE35A0000
              and word(upd, 0x40019D18) == 0x0A000025,
              "DRAM read-back verification gated by container+0x22C")

        # ---------------- completion / retry / reboot ----------------------
        check("E31.backup_save_and_verify",
              word(upd, 0x400194C0) == 0x40041974 and word(upd, 0x4001879C) == 0xE59F3D1C
              and word(upd, 0x400187C8) == 0xE35B0000 and word(upd, 0x400187D8) == 0xE59F3CE8
              and word(upd, 0x400194C8) == 0x40041778,
              "backup record: save 0x40041974; verify 0x40041778 only if container+0x22C != 0")
        check("E32.res_file_write_and_readback",
              word(upd, 0x40019264) == 0xE59F31C8 and word(upd, 0x40019434) == 0x40040798
              and word(upd, 0x4001926C) == 0xE150000B
              and word(upd, 0x40019294) == 0xE59DC03C and word(upd, 0x400192A0) == 0xE35C0000,
              "fs write 0x40040798 compared to length; read-back gated by container+0x22C")
        check("E28.retry_budget",
              word(upd, 0x40018690) == 0xE3A0C003 and word(upd, 0x400186B4) == 0xE58DC040
              and word(upd, 0x4001A0CC) == 0xE25AA001 and word(upd, 0x4001A0D4) == 0x1AFFF97B
              and branch_target(word(upd, 0x4001A0D4), 0x4001A0D4) == 0x400186C8,
              "3 attempts of the post-storage-check stage block")
        check("E29.auto_power_off",
              word(upd, 0x4001A04C) == 0xE3570000 and word(upd, 0x4001A054) == 0xE51F0B68
              and word(upd, 0x400194F4) == 0x40094F6E,
              "container+0x230 != 0 -> '[CardUpdate]auto power off.'")
        check("E30.update_reboot_is_console_side",
              word(upd, 0x40001048) == 0xEB003B08 and word(upd, 0x40001054) == 0xE59F00E4
              and word(upd, 0x40001140) == 0x4008F0DA and word(upd, 0x4000106C) == 0xE583203C,
              "the .brn console wrapper prints 'reboot' and stores 1 to 0x1000003C after success")

        # ---------------- APP-side model/project gate ----------------------
        check("A1.project_constant",
              word(app, 0x405AE34C) == 0x40BE109D
              and xhalf_text(app, 0x40BE109D) == "KC36D10",
              "hardcoded project code 'KC36D10'")
        check("A2.project_compare",
              word(app, 0x405AE240) == 0xE59F1104 and word(app, 0x405AE244) == 0xEBE9CD47
              and word(app, 0x405AE248) == 0xE3500000 and word(app, 0x405AE24C) == 0x0A000003,


              "strcmp-shaped 0x40021768(parsed project, 'KC36D10') / beq (target 0x405AE260)")
        check("A3.project_reject",
              word(app, 0x405AE294) == 0xE59F00C4 and word(app, 0x40BE10E7) is not None
              and xhalf_text(app, 0x40BE10E7) == "*** Project Name Different!",
              "mismatch path logs '*** Project Name Different!' and returns status 1")
        check("A4.app_sd_magic",
              word(app, 0x405AE128) == 0xE28D0018 and word(app, 0x405AE334) == 0x40BE100C
              and xhalf_text(app, 0x40BE100C) == "SUNP BURN FILE",
              "APP re-checks the same container magic over the copied 0x20-byte header")
        check("A5.ui_gate_on_status",
              word(app, 0x4048A434) == 0xEB048EFC and word(app, 0x4048A44C) == 0xE3500002
              and word(app, 0x4048A450) == 0x1A000038,
              "only status==2 reaches the 'Press [PLAY] to start' prompt")
        check("A6.project_absent_in_updater",
              upd._blob().count(b"KC36D10") == 0 and app._blob().count(b"KC36D10") > 100,
              "the updater slice contains no project-code constant")

        # ---------------- devId is a drive letter --------------------------
        check("A7.devid_is_backup_drive",
              word(upd, 0x40016E88) == 0xE350003F and word(upd, 0x4001A20C) == 0xE59F3004
              and word(upd, 0x4001A218) == 0x4009DE18
              and word(upd, 0x40018630) == 0xE59F3D44 and word(upd, 0x40018638) == 0xE3520043,
              "devId global is the '?:/IBACKUP' drive letter (0x3F='?', 0x43='C', 0x44='D')")

        # ---------------- boot-time hook table -----------------------------
        table = [word(app, 0x40000BC0 + 4 * i) for i in range(4)]
        check("B1.hook_table_zero", table == [0, 0, 0, 0], "0x40000BC0..0x40000BD0 all zero")
        refs = [BASE + o for o in range(0, app.size - 3, 4)
                if BASE <= struct.unpack_from("<I", app._blob(), o)[0] < BASE + 0x1000
                and 0x40000BC0 <= struct.unpack_from("<I", app._blob(), o)[0] < 0x40000BD0]
        check("B2.hook_table_literals", refs == [0x40000940, 0x4000F000, 0x4000F370, 0x4000F580],
              "only four literal words reference the table: %s" % [hex(r) for r in refs])
        # movw/movt formation of the table address
        pairs = []
        mv = {}
        for o in range(0, app.size - 3, 4):
            m = movw_movt(struct.unpack_from("<I", app._blob(), o)[0])
            if m:
                mv[o] = m
        for o, (kind, rd, imm) in mv.items():
            if kind != "movw":
                continue
            for dlt in (4, -4):
                p = mv.get(o + dlt)
                if p and p[0] == "movt" and p[1] == rd:
                    val = imm | (p[2] << 16)
                    if 0x40000BC0 <= val < 0x40000BD0:
                        pairs.append((BASE + o, val))
        check("B3.no_movw_movt_table", pairs == [], "no movw/movt pairs form the table address")
        check("B4.no_direct_slot_address",
              not any(BASE <= struct.unpack_from("<I", app._blob(), o)[0] < BASE + 0x1000
                      and 0x40000BC8 <= struct.unpack_from("<I", app._blob(), o)[0] < 0x40000BD0
                      for o in range(0, app.size - 3, 4)),
              "no literal word addresses slot +8 or +0xC individually")
        check("B5.slot4_pre_hook",
              word(app, 0x4000F070) == 0xE5933004 and word(app, 0x4000F078) == 0xE3530000
              and word(app, 0x4000F080) == 0x0A000000 and word(app, 0x4000F084) == 0xE12FFF33,
              "ldr [table+4] / cmp #0 / beq (skip when null) / blx")
        check("B6.slot8_trampoline",
              word(app, 0x4000EFEC) == 0xE5933008 and word(app, 0x4000EFF0) == 0xE3530000
              and word(app, 0x4000EFF4) == 0x08BD8008 and word(app, 0x4000EFF8) == 0xE12FFF33,
              "ldr [table+8] / cmp #0 / popeq (silent skip) / blx")
        check("B7.slot0_trampoline",
              word(app, 0x4000F568) == 0xE5933000 and word(app, 0x4000F56C) == 0xE3530000
              and word(app, 0x4000F570) == 0x08BD8008 and word(app, 0x4000F574) == 0xE12FFF33,
              "ldr [table] / cmp #0 / popeq (silent skip) / blx")
        check("B8.slotC_stage_check_fail_closed",
              word(app, 0x4000F244) == 0xE593300C and word(app, 0x4000F248) == 0xE3530000
              and word(app, 0x4000F24C) == 0x0A000003 and word(app, 0x4000F260) == 0xE3E08000
              and word(app, 0x4000F264) == 0xE59F0114 and word(app, 0x4000F380) == 0x40ADC48C,
              "null slot +0xC sets r8=-1 and logs 'stg%d chksum err'")
        check("B9.final_check_and_reboot",
              word(app, 0x4000F318) == 0xE593300C and word(app, 0x4000F320) == 0x0A000003
              and word(app, 0x4000F334) == 0xE59F005C and word(app, 0x4000F398) == 0x40ADC4BB
              and word(app, 0x4000F340) == 0xE15B0003 and word(app, 0x4000F384) == 0x12345678
              and word(app, 0x4000F358) == 0xE583203C,
              "final hook null/fail -> 'final chksum err'; sentinel 0x12345678 -> 'reboot' + 0x1000003C=1")
        check("B10.stage_loop_copy_base",
              word(app, 0x4000F1A0) == 0xE2880101 and word(app, 0x4000F06C) == 0xE59F5300,
              "stage copy destination = 0x40000000 + offset; stage table at 0x40000B00")
        check("B11.boot_strings",
              xhalf_text(app, 0x40ADC45E) == "multiboot/multiboot_api.c"
              and xhalf_text(app, 0x40ADC4E3) == "sigSysIni"
              and xhalf_text(app, 0x40ADC449) == "sigDmaRdy",
              "'sig*' names are ThreadX signal objects, not signatures")
        check("B12.updater_has_no_hook_ref",
              (not any(0x40000BC0 <= struct.unpack_from("<I", upd._blob(), o)[0] < 0x40000BD0
                       for o in range(0, upd.size - 3, 4))),
              "UPD slice has no literal reference to the APP hook table")

        # ---------------- negative controls --------------------------------
        be = struct.unpack(">I", upd.read(0x18404, 4))[0]
        check("N1.neg_big_endian", be != 0x0A000768 and be == 0x6807000A,
              "big-endian reading of the pass guard is not the A32 branch word")
        shifted = branch_target(0x0A000768, 0x40018400)
        check("N2.neg_shifted_base", shifted != 0x4001A1AC,
              "same word at a shifted VA resolves elsewhere (0x%08X)" % shifted)
        check("N3.neg_udf_target",
              word(upd, 0x40017338) == 0xE2850008,
              "the word before the card-path BL is 'add r0,r5,#8', not a branch")
        # Capstone cross-check of own decoders on decision-critical words
        agree = True
        detail = []
        for va, expect_target in ((0x40018404, 0x4001A1AC), (0x40018B10, 0x400176CC),
                                  (0x40018B60, 0x400176CC), (0x40019774, 0x40019B8C),
                                  (0x4001A0D4, 0x400186C8), (0x40001048, 0x4000FC70)):
            ins = cs_one(upd, va)
            ok = ins is not None and ins.mnemonic in ("bl", "beq", "bne", "b") and \
                ins.operands[0].imm == expect_target and \
                branch_target(word(upd, va), va) == expect_target
            agree = agree and ok
            detail.append("0x%X:%s" % (va, ins.op_str if ins else "?"))
        check("N4.capstone_agreement", agree, "; ".join(detail))
        ins = cs_one(upd, 0x40018330)
        check("N5.capstone_ldr_operands",
              ins is not None and ins.op_str == "r7, [r1, #0x10]",
              "Capstone confirms the checksum-length load operands")

        # catch accidental mis-decoding of the table words as code
        check("N6.table_vs_code_offset",
              word(upd, 0x40000BC0) != 0 and word(app, 0x40000BC0) == 0,
              "offset 0xBC0 is code in the UPD slice but zero data in APP (different images)")

        # ---------------- summary -----------------------------------------
        failed = [r for r in RESULTS if not r[1]]
        print("\n%d/%d checks passed; %d failed" % (len(RESULTS) - len(failed), len(RESULTS), len(failed)))
        return 0 if not failed else 1
    finally:
        upd.close()
        app.close()


def xhalf_text(sl, va):
    """ASCII string at a VA, or None."""
    off = va - BASE
    if off < 0 or off >= sl.size:
        return None
    blob = sl._blob()
    end = off
    while end < sl.size and 0x20 <= blob[end] < 0x7F:
        end += 1
    if end <= off:
        return None
    return blob[off:end].decode("ascii", "replace")


if __name__ == "__main__":
    sys.exit(main())
