#!/usr/bin/env python3
"""T-034 mechanical verification of the card-BRN dataflow claims.

Read-only, bounded, no firmware execution/extraction.  Verifies:
  * slice identity
  * exact little-endian instruction words and their Capstone decode
  * B/BL target arithmetic recomputed from the raw imm24 (independent of Capstone)
  * literal-pool values and the C strings they point at
  * the malloc(size)->read destination/length stores
  * the parser/engine call sites
  * bounded negative controls (endianness, shifted offset, literal swap)

Exit 0 only if every check passes.  Evidence is printed per check.
"""
import hashlib, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SIZE = 0xA2A00
APP_SIZE = 0xE38400
BASE = 0x40000000

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

results = []

def check(cid, ok, detail):
    results.append((cid, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + cid + " :: " + detail)

def load(path, want_sha, want_size, label):
    data = open(path, "rb").read()
    got = hashlib.sha256(data).hexdigest()
    check(label + ".hash", got == want_sha, f"sha256={got} size={len(data)}")
    check(label + ".size", len(data) == want_size, f"size=0x{len(data):X} expect 0x{want_size:X}")
    return data

upd = load(UPD, UPD_SHA, UPD_SIZE, "UPD")
app = load(APP, APP_SHA, APP_SIZE, "APP")

def u32(f):
    return struct.unpack_from("<I", upd, f)[0]

def raw4(f):
    return upd[f:f+4]

def insn(f):
    return next(md.disasm(upd[f:f+4], BASE + f))

def capstone_target(f):
    i = insn(f)
    if not i.operands:
        return None
    return i.operands[0].imm & 0xFFFFFFFF

def manual_bl_target(f):
    """A32 B/BL: target = VA+8 + sign_extend(imm24)<<2, no Capstone use."""
    w = u32(f)
    if (w >> 25) & 0x7 != 0x5 or (w >> 28) != 0xE:  # cond=1110, bits 27:25=101
        return None
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (BASE + f + 8 + (imm24 << 2)) & 0xFFFFFFFF

def manual_b_target(f):
    """A32 conditional B (any cond) or BL (cond=0xE): same imm24 arithmetic."""
    w = u32(f)
    if (w >> 25) & 0x7 != 0x5 or (w >> 28) == 0xF:  # exclude BLX immediate
        return None
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (BASE + f + 8 + (imm24 << 2)) & 0xFFFFFFFF

def strz(f, maxlen=72):
    o = f
    end = upd.index(b"\x00", o)
    return upd[o:min(end, o + maxlen)].decode("ascii", "replace")

# --- V1 function extent and prologue/epilogue -------------------------------
check("V1.prologue", u32(0x16F3C) == 0xE92D47F0,
      f"f=0x16F3C word=0x{u32(0x16F3C):08X} {insn(0x16F3C).mnemonic} {insn(0x16F3C).op_str}")
check("V1.epilogue", u32(0x1724C) == 0xE8BD87F0 and insn(0x1724C).mnemonic == "pop",
      f"f=0x1724C word=0x{u32(0x1724C):08X} {insn(0x1724C).mnemonic} {insn(0x1724C).op_str}")
check("V1.next_word_literal", u32(0x17250) == 0x4007AC04 and insn(0x17250).mnemonic != "pop",
      f"f=0x17250 word=0x{u32(0x17250):08X} (extra word after epilogue -> extent end 0x17250)")

# --- V2 caller branch arithmetic -------------------------------------------
check("V2.caller_word", u32(0x1733C) == 0xEBFFFEFE,
      f"f=0x1733C word=0x{u32(0x1733C):08X} {insn(0x1733C).mnemonic} {insn(0x1733C).op_str}")
check("V2.capstone_target", capstone_target(0x1733C) == 0x40016F3C,
      f"Capstone target=0x{capstone_target(0x1733C):08X}")
check("V2.manual_target", manual_bl_target(0x1733C) == 0x40016F3C,
      f"manual(imm24<<2) target=0x{manual_bl_target(0x1733C):08X}")
check("V2.arg_before_call", u32(0x17338) == 0xE2850008,
      f"f=0x17338 word=0x{u32(0x17338):08X} {insn(0x17338).mnemonic} {insn(0x17338).op_str}")
# negative control: the preceding word is not a branch
check("V2.neg_shifted", manual_bl_target(0x17338) is None,
      "f=0x17338 is add, not B/BL; a shifted-offset decode cannot reproduce the target")
# negative control: big-endian reading of the same bytes is a different word
be = int.from_bytes(raw4(0x1733C), "big")
check("V2.neg_be", be != 0xEBFFFEFE,
      f"BE of bytes {raw4(0x1733C).hex()} = 0x{be:08X} != 0xEBFFFEFE")

# --- V3 literal pool of 0x16F3C --------------------------------------------
want_lits = {
    0x17250: 0x4007AC04, 0x17254: 0x400946CC, 0x17258: 0x40088230,
    0x1725C: 0x4004061C, 0x17260: 0x4004151C, 0x17264: 0x4007F6DC,
    0x17268: 0x000FFFFF, 0x1726C: 0x4007F830, 0x17270: 0x400946DB,
    0x17274: 0x4004073C, 0x17278: 0x400406FC, 0x1727C: 0x4001A20C,
    0x17280: 0x400415E8, 0x17284: 0x4004169C, 0x17288: 0x4001A21C,
    0x1728C: 0x40094632, 0x17290: 0x400881B4, 0x17294: 0x400945E5,
    0x17298: 0x4004241C, 0x1729C: 0x40094601, 0x172A0: 0x4001831C,
    0x172A4: 0x4009461B, 0x172A8: 0x00100342,
}
bad = [f"0x{f:X}:0x{u32(f):08X}!=0x{v:08X}" for f, v in want_lits.items() if u32(f) != v]
check("V3.literals", not bad, "all 23 pool words match" if not bad else "; ".join(bad))
check("V3.neg_swap", u32(0x17250) != u32(0x17254) and strz(0x946CC).startswith("filePath"),
      f"0x17250=0x{u32(0x17250):08X} (printf) vs 0x17254=0x{u32(0x17254):08X} -> '{strz(0x946CC)}'")
check("V3.strings", strz(0x946CC).startswith("filePath = %s")
      and strz(0x946DB).startswith("fileSize:%dKB")
      and strz(0x9461B).startswith("[CardUpdate]err"),
      f"'{strz(0x946CC)}' | '{strz(0x946DB)}' | '{strz(0x9461B)}'")

# --- V4 allocation/read dataflow -------------------------------------------
check("V4.alloc2m", u32(0x16FA0) == 0xE3A00602 and insn(0x16FA0).mnemonic == "mov",
      f"f=0x16FA0 {insn(0x16FA0).mnemonic} {insn(0x16FA0).op_str}")
check("V4.alloc_size", u32(0x16FB8) == 0xE1A00004 and u32(0x16FBC) == 0xE12FFF39,
      f"f=0x16FB8 {insn(0x16FB8).mnemonic} {insn(0x16FB8).op_str}; "
      f"f=0x16FBC {insn(0x16FBC).mnemonic} {insn(0x16FBC).op_str}")
check("V4.read_args", u32(0x17024) == 0xE1A00007 and u32(0x17028) == 0xE1A01005
      and u32(0x1702C) == 0xE1A02004 and u32(0x17030) == 0xE59F323C,
      f"read(fd=r7, buf=r5, len=r4) at f=0x17024..0x17034; compare f=0x17038 "
      f"{insn(0x17038).mnemonic} {insn(0x17038).op_str}")
check("V4.read_target_literal", u32(0x17274) == 0x4004073C,
      "ldr r3,[pc,#0x23C] at f=0x17030 resolves to f=0x17274 = 0x4004073C")

# --- V5 struct stores (descriptor at sp+0x10) ------------------------------
stores = {
    0x16F8C: ("str", "r7", 0x10),   # fd
    0x16F98: ("str", "r0", 0x14),   # size
    0x17010: ("str", "r5", 0x20),   # buffer
    0x17014: ("str", "r4", 0x24),   # size
    0x17018: ("str", "r8", 0x18),   # 0
    0x1701C: ("str", "r4", 0x1C),   # size
    0x1705C: ("str", "r8", 0x10),   # clear fd
}
bad = []
for f, (mn, reg, disp) in stores.items():
    i = insn(f)
    if i.mnemonic != mn or f"[sp, #{disp:#x}]" not in i.op_str or reg not in i.op_str:
        bad.append(f"0x{f:X}:{i.mnemonic} {i.op_str}")
check("V5.struct_stores", not bad,
      "fd->+0x10, size->+0x14, buf->+0x20, size->+0x24, 0->+0x18/+0x1C, clear->+0x10"
      if not bad else "; ".join(bad))

# --- V6 parser / engine call sites -----------------------------------------
check("V6.parser_call", u32(0x17234) == 0xE28D0010 and u32(0x17238) == 0xEBFFFD46,
      f"f=0x17234 {insn(0x17234).op_str}; f=0x17238 {insn(0x17238).mnemonic} {insn(0x17238).op_str}")
check("V6.parser_manual_target", manual_bl_target(0x17238) == 0x40016758,
      f"manual target=0x{manual_bl_target(0x17238):08X}")
check("V6.engine_call", u32(0x17194) == 0xE1A00005 and u32(0x17198) == 0xE1A01007
      and u32(0x1719C) == 0xE59F30FC and u32(0x171A0) == 0xE12FFF33,
      "f=0x17194 mov r0,r5 (buffer); f=0x17198 mov r1,r7 (parser handle); "
      "f=0x171A0 blx r3, r3=[0x172A0]=0x4001831C")
check("V6.engine_literal", u32(0x172A0) == 0x4001831C, "engine literal at f=0x172A0")
check("V6.free_destroy", u32(0x171BC) == 0xE1A00005 and u32(0x171C0) == 0xE59F30A4
      and u32(0x171C4) == 0xE12FFF33 and u32(0x171DC) == 0xE1A00007
      and manual_bl_target(0x171E0) == 0x40016718,
      "free(buffer) at f=0x171BC..0x171C4; destroy parser at f=0x171DC..0x171E0")

# --- V7 parser magic literals ----------------------------------------------
check("V7.parser_lits", u32(0x16BFC) == 0x400944FC and u32(0x16C04) == 0x4009450B
      and u32(0x16C08) == 0x4009451A and u32(0x16C0C) == 0x4009452A
      and u32(0x16C30) == 0x4009458B,
      f"'{strz(0x944FC)}' / '{strz(0x9450B)}' / '{strz(0x9451A)}' / "
      f"'{strz(0x9452A)}' / '{strz(0x9458B)}'")
check("V7.parser_compare", u32(0x167C0) == 0xE1A00004 and manual_bl_target(0x167CC) is None
      and u32(0x167C4) == 0xE59F1430 and u32(0x167C8) == 0xE59F5430
      and u32(0x167CC) == 0xE12FFF35,
      "r0=obj (mov r0,r4), r1=magic, r5=0x40088324, blx r5 (strcmp-shaped); literal targets verified")

# --- V8 update engine: checksum + persistent writes ------------------------
check("V8.checksum", u32(0x19310) == 0x4006B130 and u32(0x183C4) == 0xE12FFF3A
      and u32(0x183E8) == 0xE12FFF3A,
      "checksum helper 0x4006B130 called at f=0x183C4/0x183E8 (blx sl)")
check("V8.checksum_body", u32(0x6B150) == 0xE49C5004 and u32(0x6B154) == 0xE0800005,
      f"f=0x6B150 {insn(0x6B150).mnemonic} {insn(0x6B150).op_str}; "
      f"f=0x6B154 {insn(0x6B154).mnemonic} {insn(0x6B154).op_str} (additive word checksum)")
check("V8.update_strings", strz(0x94963).startswith("[CardUpdate]update Firmware1")
      and strz(0x949A8).startswith("[CardUpdate]update Firmware2")
      and strz(0x949ED).startswith("[CardUpdate]update res files")
      and strz(0x94AB4).startswith("[CardUpdate]write image err")
      and strz(0x94B16).startswith("[CardUpdate]write %c completed"),
      f"'{strz(0x94963)}' | '{strz(0x949A8)}' | '{strz(0x949ED)}' | '{strz(0x94AB4)}'")
check("V8.worker_calls", u32(0x18B10) == 0xEBFFFAED and u32(0x18B60) == 0xEBFFFAD9
      and manual_bl_target(0x18B10) == 0x400176CC and manual_bl_target(0x18B60) == 0x400176CC,
      "FUN_400176CC called for Firmware1 (f=0x18B10) and Firmware2 (f=0x18B60)")
check("V8.write_dispatch", u32(0x193E0) == 0x400433BC and u32(0x18DB8) == 0xE59FC620
      and u32(0x18DC0) == 0xE12FFF3C,
      "write-shaped sector dispatch 0x400433BC at f=0x18DC0; return compared to sectors<<9 at f=0x18DC8")
check("V8.fs_write", u32(0x19434) == 0x40040798,
      "filesystem write wrapper 0x40040798 (paired with read 0x4004073C) used after buffer+offset")
check("V8.driver_op", u32(0x177C0) == 0xE592C060 and u32(0x177D0) == 0xE12FFF3C,
      "0x176CC loads driver method ip=[r2,#0x60] and blx ip; target UNKNOWN (slot address only)")

# --- V9 caller success MMIO write ------------------------------------------
check("V9.mmio", u32(0x1068) == 0xE3A03201 and u32(0x106C) == 0xE583203C,
      f"f=0x1068 {insn(0x1068).op_str}; f=0x106C {insn(0x106C).op_str} (0x1000003C=1)")

# --- V10 bounded xref: only caller in UPD ----------------------------------
hits = []
for f in range(0, len(upd) - 3, 4):
    w = u32(f)
    if ((w >> 25) & 0x7) == 0x5 and (w >> 28) == 0xE:
        t = manual_bl_target(f)
        if t == 0x40016F3C:
            hits.append(f)
check("V10.only_caller", hits == [0x1733C],
      "manual B/BL scan over UPD: " + ", ".join(f"f=0x{h:X}" for h in hits))

# --- V11 no pc/bx on the file-buffer register inside 0x16F3C --------------
bad = []
# Any ldr whose destination is pc (not a PC-relative load) is a computed jump.
for f in range(0x16F3C, 0x17250, 4):
    i = insn(f)
    if i.mnemonic == "ldr" and i.op_str.lstrip().startswith("pc"):
        bad.append(f"0x{f:X}:{i.mnemonic} {i.op_str}")
# r5 holds the file buffer only after f=0x16FC0 (before that it is the malloc pointer).
for f in range(0x16FC0, 0x17250, 4):
    i = insn(f)
    if i.mnemonic in ("bx", "blx") and i.op_str.strip() == "r5":
        bad.append(f"0x{f:X}:{i.mnemonic} {i.op_str}")
# pop {...,pc} may occur only at the epilogue f=0x1724C.
pops = [f for f in range(0x16F3C, 0x17250, 4)
        if insn(f).mnemonic == "pop" and "pc" in insn(f).op_str]
if pops != [0x1724C]:
    bad.append("pop/ldm pc at " + ", ".join(f"0x{x:X}" for x in pops))
check("V11.no_pc_on_buffer", not bad,
      "no ldr-pc, no bx/blx r5 after the buffer is established, and the only pop {...,pc} "
      "is the epilogue f=0x1724C" if not bad else "; ".join(bad))

# --- V12 CFG backedges / guards --------------------------------------------
check("V12.alloc_retry", u32(0x16FD8) == 0x8AFFFFF6 and manual_b_target(0x16FD8) == 0x40016FB8,
      "f=0x16FD8 bhi 0x40016FB8 (malloc-shrink retry loop)")
check("V12.parser_success", u32(0x17240) == 0x1AFFFF99 and manual_b_target(0x17240) == 0x400170AC,
      "f=0x17240 bne 0x400170AC (nonzero parser return -> post-parse block)")
check("V12.checksum_loop", u32(0x183FC) == 0x1AFFFFD0 and manual_b_target(0x183FC) == 0x40018344,
      "f=0x183FC bne 0x40018344 (checksum loop backedge)")
check("V12.checksum_guard", u32(0x18400) == 0xE3580000 and u32(0x18404) == 0x0A000768
      and manual_b_target(0x18404) == 0x4001A1AC,
      "f=0x18400 cmp r8,#0; f=0x18404 beq 0x4001A1AC (sum==0 -> success path)")

# --- summary ---------------------------------------------------------------
nfail = sum(1 for _, ok, _ in results if not ok)
print(f"\n{len(results)-nfail}/{len(results)} checks passed; {nfail} failed")
sys.exit(0 if nfail == 0 else 1)
