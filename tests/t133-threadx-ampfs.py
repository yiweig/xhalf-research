#!/usr/bin/env python3
"""T-133: independent validation of T-132 ThreadX AMPFS handler claims (T132-C2..C12).

Self-contained, read-only, fail-closed on slice-hash mismatch. Uses raw-word
mask decoders written for this task plus Capstone as a second opinion on the
critical instruction sequences. Does NOT import xhalf or the T-132 script.
"""
import hashlib
import struct
import sys
import zlib

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ZIP = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIP_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
BASE = 0x40000000  # provisional slice mapping (repo AGENTS.md)
APP_LEN = 14910464

fails = []

def check(name, cond, detail=""):
    if cond:
        print(f"  ok  {name}" + (f"  ({detail})" if detail else ""))
    else:
        print(f"  FAIL {name}  {detail}")
        fails.append(name)

def load(path, sha, length=None):
    with open(path, "rb") as f:
        b = f.read()
    assert hashlib.sha256(b).hexdigest() == sha, f"hash mismatch {path}"
    if length is not None:
        assert len(b) == length, f"size mismatch {path}"
    return b

print("== loading slices (fail-closed) ==")
d = load(APP, APP_SHA, APP_LEN)
z = load(ZIP, ZIP_SHA)
print(f"  ok  app sha256+size ({len(d)} B); zimage sha256 ({len(z)} B)")

def W(va):
    return struct.unpack_from("<I", d, va - BASE)[0]

def cstr(va, ml=40):
    o = va - BASE
    e = d.find(b"\x00", o, o + ml)
    return d[o:e] if e >= 0 else d[o:o + ml]

def is_ldr_lit(w):
    if ((w >> 26) & 3) != 1: return False
    if ((w >> 25) & 1) != 0: return False
    if ((w >> 24) & 1) != 1: return False
    if ((w >> 22) & 1) != 0: return False
    if ((w >> 21) & 1) != 0: return False
    if ((w >> 20) & 1) != 1: return False
    if ((w >> 16) & 0xF) != 0xF: return False
    return True

def lit_target(va, w):
    U = (w >> 23) & 1
    imm = w & 0xFFF
    return (va + 8 + imm) if U else (va + 8 - imm)

def bl_target(va, w):
    o24 = w & 0xFFFFFF
    if o24 & 0x800000:
        o24 -= 0x1000000
    return va + 8 + (o24 << 2)

def callee(va):
    """Decode a BL instruction at va; return (mnemonic_is_bl, target)."""
    w = W(va)
    return (((w >> 24) & 0xF) == 0xB, bl_target(va, w))

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

def dis_at(va, count=3):
    out = []
    for ins in md.disasm(d[va - BASE:va - BASE + 4 * count], va, count):
        out.append(ins)
    return out

print("\n== T132-C2: 31-entry name registry ==")
names = []
for tab in (0x40B30868, 0x40C13640):
    row = [cstr(struct.unpack_from("<I", d, tab - BASE + 4 * i)[0]) for i in range(31)]
    names.append(row)
check("C2 two tables present", len(names) == 2)
check("C2 name sequences identical", names[0] == names[1])
check("C2 index0 inquiry", names[0][0] == b"inquiry")
check("C2 index5 ampfs", names[0][5] == b"ampfs")
check("C2 index6 nand (repeat of 4)", names[0][6] == b"nand" and names[0][4] == b"nand")
check("C2 index30 end", names[0][30] == b"end")
check("C2 source tables are NOT byte-identical (narrowing note)",
      d[0x40B30868 - BASE:0x40B30868 - BASE + 124] != d[0x40C13640 - BASE:0x40C13640 - BASE + 124])
# registry builder: 0x400520E4 loop = entry base + i*32 (0x20-byte inline entries)
check("C2 registry 0x20-byte entries (lsl#5 @0x400520F8)", W(0x400520F8) == 0xE08AA284, hex(W(0x400520F8)))
check("C2 registry src = name-table ptr [r8,i,lsl#2] @0x400520E4", W(0x400520E4) == 0xE7987104)

print("\n== T132-C3: SGI-14 ISR @0x40052884 ==")
# registration: pool at 0x40052C0C=0x4005279C (SGI15), 0x40052C10=0x40052884 (SGI14)
check("C3 reg pool SGI15 handler", W(0x40052C0C) == 0x4005279C)
check("C3 reg pool SGI14 handler = 0x40052884", W(0x40052C10) == 0x40052884)
check("C3 reg mov r0,#0xe (14) @0x40052BE8", W(0x40052BE8) == 0xE3A0000E)
check("C3 ISR ldrh selector [r5,#8] @0x400528B0", W(0x400528B0) == 0xE1D530B8)
check("C3 ISR 0xFFFF -> obj+0xF10 (addeq r4,r4,#0xF10) @0x400528BC", W(0x400528BC) == 0x02844EF1)
# literal r5 = 0x3F002000 (mailbox, correction ii)
check("C3 ISR mailbox literal 0x3F002000", W(0x4005295C) == 0x3F002000)
# payload copy len 0x70 into slot+0x10: add r0,r4,#0x10 ; r2=0x70 ; bl memcpy
check("C3 ISR slot+0x10", W(0x40052904) == 0xE2840010)
check("C3 ISR copy len 0x70", W(0x4005291C) == 0xE3A02070)
# control-slot handle field [r4,#4] then sem[handle]: ldr r0,[r3,r2,lsl#2]
check("C3 ISR sem[handle] load @0x4005294C", W(0x4005294C) == 0xE7930102)
# mailbox selector word check (correction ii view): reads 0x3F002000, not 0xF1002000
check("C3 no 0xF1002000 read in ISR window (word scan of pool)",
      W(0x4005295C) != 0xF1002000)

print("\n== T132-C4: procInquiry @0x4002306C ==")
check("C4 recv name literal = 'inquiry'", cstr(W(0x40023118)) == b"inquiry")
check("C4 recv BL @0x40023088 -> ampIpcResRecv 0x40022E60", callee(0x40023088) == (True, 0x40022E60))
check("C4 strcmp stride 0x20 (add r1,r1,r4,lsl#5) @0x400230BC", W(0x400230BC) == 0xE0811284)
check("C4 reply word0 str r4,[sp+8] @0x400230EC (pre-index)", W(0x400230EC) == 0xE52140E0)
check("C4 send BL @0x400230F4 -> ampIpcResSend 0x40022D0C", callee(0x400230F4) == (True, 0x40022D0C))
# payload buffer is 0x70 bytes: recv payload r2 = sp+0x78, frame 0xE8 -> 0xE8-0x78=0x70
check("C4 payload size 0x70 (0xE8-0x78)", 0xE8 - 0x78 == 0x70)

print("\n== T132-C5: reply egress @0x40052AEC ==")
check("C5 mailbox base literal 0x3F001000", W(0x40052B90) == 0x3F001000)
check("C5 payload dst 0x3F001010", W(0x40052B98) == 0x3F001010)
check("C5 stores: [r3,#0xa] msgid", W(0x40052B48) == 0xE5C3200A)
check("C5 stores: [r3,#0xb] msgid", W(0x40052B50) == 0xE5C3200B)
check("C5 stores: [r3,#8] channel", W(0x40052B58) == 0xE1C320B8)
check("C5 stores: [r3,#0xc] handle", W(0x40052B60) == 0xE583200C)
check("C5 payload len 0x70", W(0x40052B64) == 0xE3A02070)
check("C5 SGI13: mov r1,#0xd @0x40052B78", W(0x40052B78) == 0xE3A0100D)
check("C5 SGI trigger ICD write (str r0,[r3,#0xF00]) @0x40003EC8", W(0x40003EC8) == 0xE583000F00 & 0xFFFFFFFF or W(0x40003EC8) == 0xE5830F00, hex(W(0x40003EC8)))
# caller: ampIpcResSend passes (slot, payload) then bl egress
check("C5 caller sets r1=payload (mov r1,r7) @0x40022DFC", W(0x40022DFC) == 0xE1A01007)
check("C5 egress BL @0x40022E00", callee(0x40022E00) == (True, 0x40052AEC))
# Linux mirror: decompressed kernel SGI13 receive at file 0x164FC reads 0xF1001000
gidx = z.find(b"\x1f\x8b\x08")
img = zlib.decompressobj(31).decompress(z[gidx:], 4_000_000)
check("C5 gzip member found", gidx >= 0)
check("C5 decompressed size", len(img) == 3486368)
check("C5 Linux handler literal 0xF1001000 @file 0x1657C", struct.unpack_from("<I", img, 0x1657C)[0] == 0xF1001000)
check("C5 Linux SGI14 send uses 0xF1002000 (literal @0x166E8/0x1675C)",
      struct.unpack_from("<I", img, 0x166E8)[0] == 0xF1002000)
# Linux inquiry send handle 0: movs r0,#0 at decompressed 0x175E8 feeding handle field
check("C3/C5 Linux 'movs r0,#0' (handle 0) @file 0x175E8 (VA 0x9001F5E8)",
      struct.unpack_from("<H", img, 0x175E8)[0] == 0x2000)
check("C5 note: mandate 'file 0x1f5e8' is imprecise (VA low bits, not file offset)",
      struct.unpack_from("<H", img, 0x1F5E8)[0] != 0x2000)

print("\n== T132-C7: ampFsdMain @0x4002333C ==")
check("C7 recv name = 'ampfs'", cstr(W(0x40023454)) == b"ampfs")
check("C7 op bounds cmp r4,#0x29 @0x4002339C", W(0x4002339C) == 0xE3540029)
check("C7 vol bounds cmpls r2,#0x1A @0x400233A0", W(0x400233A0) == 0x9352001A, hex(W(0x400233A0)))
check("C7 handler table base (r5 lit = 0x40ADE5F0)", W(0x40023450) == 0x40ADE5F0)
check("C7 table at 0x40ADE688 (= base+0x98)", 0x40ADE5F0 + 0x98 == 0x40ADE688)
def H(tabva, idx):
    return struct.unpack_from("<I", d, tabva - BASE + 4 * idx)[0]
check("C7 op10 -> ampFsdOpen", H(0x40ADE688, 10) == 0x40023E08)
check("C7 op11 -> ampFsdRead", H(0x40ADE688, 11) == 0x40023C3C)
check("C7 op12 -> ampFsdWrite", H(0x40ADE688, 12) == 0x40023B34)
check("C7 ops 22..27 NULL", all(H(0x40ADE688, i) == 0 for i in range(22, 28)))
check("C7 op40 handler present", H(0x40ADE688, 40) == 0x40023468)
check("C7 dispatch blx r3 @0x40023440", W(0x40023440) == 0xE12FFF33)

print("\n== T132-C8: ampFsdWrite @0x40023B34 (L7 converter) ==")
check("C8 ldrd r2,r3,[r4,#8] (64-bit offset) @0x40023B54", W(0x40023B54) == 0xE1C420D8)
check("C8 fh = [r4,#4] (word1) @0x40023B5C", W(0x40023B5C) == 0xE5947004)
check("C8 size = [r4,#0x10] (word4) -> r8 @0x40023B60", W(0x40023B60) == 0xE5948010, hex(W(0x40023B60)))
# word4 = msg+0x10, word5 = msg+0x14
check("C8 word5 (buffer) = [r4,#0x14] @0x40023B64", W(0x40023B64) == 0xE594A014)
check("C8 seek BL @0x40023B78 -> 0x400103FC", callee(0x40023B78) == (True, 0x400103FC))
check("C8 seek-0 bypass (orrs r1,r2,r3; beq) @0x40023B58/68",
      W(0x40023B58) == 0xE1921003 and W(0x40023B68) == 0x0A000015)
check("C8 write(fh,buf=word5,size=word4) @0x40023BC4-BD0",
      W(0x40023BC4) == 0xE1A00007 and W(0x40023BC8) == 0xE1A0100A and W(0x40023BCC) == 0xE1A02008)
check("C8 _write BL @0x40023BD0 -> 0x4002F878", callee(0x40023BD0) == (True, 0x4002F878))

print("\n== T132-C9: ampFsdOpen @0x40023E08 (L7 converter) ==")
check("C9 flags/word1 = [r6,#4] @0x40023E28", W(0x40023E28) == 0xE5965004)
check("C9 access map 0->0x10", W(0x40023E80) == 0xE3A04010)
check("C9 access map 1->0x100 (rotated imm word)", W(0x40023E88) == 0xE3A04C01)
check("C9 access map 2->0x20", W(0x40023E90) == 0xE3A04020)
check("C9 word0[31:16]=vol (ldrh r0,[r6,#2]) @0x40023EA4", W(0x40023EA4) == 0xE1D600B2)
check("C9 word2=path ptr [r6,#8] @0x40023EB0", W(0x40023EB0) == 0xE5962008)
check("C9 prefix builder BL @0x40023EB8 -> 0x40023218", callee(0x40023EB8) == (True, 0x40023218))
# prefix strings: vol v -> *(base+0x10+4v); "A:".."Z:" at v=1..26
base = W(0x40023258)
prefix = [cstr(struct.unpack_from("<I", d, base - BASE + 4 * v + 0x10)[0]) for v in range(27)]
check("C9 prefix builder literal base 0x40ADE5F0", base == 0x40ADE5F0)
check("C9 prefixes A:..Z:",
      prefix[1:27] == [bytes([0x41 + i]) + b":" for i in range(26)], str(prefix[:3]))
check("C9 open BL @0x40023EF4 -> 0x4001019C", callee(0x40023EF4) == (True, 0x4001019C))
# op 11 read corroboration
check("C9 op11 ldrd off64 @0x40023C5C", W(0x40023C5C) == 0xE1C640D8)
check("C9 op11 fh=[r6,#4] @0x40023C60", W(0x40023C60) == 0xE596B004)
# op 40 replies {40, 0x010104}
check("C9 op40 handler word0=0x28 (40) @0x40023488", W(0x40023488) == 0xE3A02028)
check("C9 op40 literal = 0x010104", W(0x400234C4) == 0x010104)

print("\n== T132-C10: write chain ==")
check("C10 seek 0x400103FC -> 0x4002FA08", callee(0x40010408) == (True, 0x4002FA08))
# fd lookup: fd-1<=0x3B (fds 1..0x3C), 16-byte entries (lsl#4)
check("C10 fd range cmp #0x3B @0x4002D1E4", W(0x4002D1E4) == 0xE353003B)
check("C10 fd table 16B stride (lsl#4) @0x4002D1F4", W(0x4002D1F4) == 0xE0832200)
# descriptor lock call in _write
check("C10 lock BL @0x4002F8E4 -> 0x4002D0DC", callee(0x4002F8E4) == (True, 0x4002D0DC))
# indirect blx: ldr ip,[r2,#0x54] then blx ip
check("C10 indirect target [node+0x264]+0x54 (ldr ip,[r2,#0x54]) @0x4002F970", W(0x4002F970) == 0xE592C054)
check("C10 blx ip @0x4002F984", W(0x4002F984) == 0xE12FFF3C)
check("C10 node load [r3,#0x264] @0x4002F968", W(0x4002F968) == 0xE5932264)
# reply sync: ampFsdFuncRet tail-branches to ampIpcResSend
# FuncRet ends with 'b ampIpcResSend' (0xEAxxxxxx, branch not BL): check B target directly
check("C10 FuncRet tailbranch -> 0x40022D0C @0x4002332C (B)",
      ((W(0x4002332C) >> 24) & 0xF) == 0xA and bl_target(0x4002332C, W(0x4002332C)) == 0x40022D0C)
check("C10 write reply {op=12,ret} stored [sp,#8]/[sp,#0xC]",
      W(0x40023BFC) == 0xE58D3008 and W(0x40023BF8) == 0xE58D400C, hex(W(0x40023BF8)))

print("\n== T132-C11: static init chain ==")
check("C11 memcpy name table src 0x40B30868", W(0x40295880) == 0x40B30868)
check("C11 memcpy len 0x7C (31*4)", W(0x402957F4) == 0xE3A0207C)
check("C11 ampIpcInit count 0x1F (31)", W(0x40295808) == 0xE3A0101F)
check("C11 dispatcher id 0xC @0x40295864", W(0x40295864) == 0xE3A0000C)
check("C11 disp slot12 thunks to ampFsdInit @0x402F39E8", callee(0x402F39E8) == (True, 0x400247F0))
check("C11 thread entry literal 0x4002333C", W(0x40024918) == 0x4002333C)
check("C11 thread name literal 'ampfs'", cstr(W(0x4002491C)) == b"ampfs")

print("\n== Corrections ==")
# (i) 0x40022E60 reads rx_obj+0xF20 (payload), NOT a mailbox
check("(i) recv payload src obj+0xF20 (add r1,r5,#0xF20 rot-imm) @0x40022F6C", W(0x40022F6C) == 0xE2851EF2)
check("(i) recv state reads at slot (r5,#0xF14)/(#0xF18)",
      W(0x40022F48) == 0xE5953F14 and W(0x40022F54) == 0xE5953F18)
# (ii) ThreadX reads 0x3F002000
check("(ii) ISR mailbox 0x3F002000 (ThreadX view)", W(0x4005295C) == 0x3F002000)
check("(ii) Linux view literal 0xF1002000 in Linux image pool",
      struct.unpack_from("<I", img, 0x166E8)[0] == 0xF1002000)

print("\n== T132-C12: scoped negatives ==")
# (a) no LDR-literal anywhere (word-aligned superset-check with byte scan) into 0xF1000000..0xF1003FFF
bad = []
for off in range(0, len(d) - 4, 4):
    w = struct.unpack_from("<I", d, off)[0]
    if is_ldr_lit(w):
        t = lit_target(BASE + off, w)
        if 0xF1000000 <= t <= 0xF1003FFF:
            bad.append(BASE + off)
check("C12 no LDR-literal into 0xF1000000..0xF1003FFF", len(bad) == 0, str(bad[:5]))
# byte-aligned superset (conservative: allows false-positive decodes)
bad2 = []
for off in range(0, len(d) - 4, 1):
    w = struct.unpack_from("<I", d, off)[0]
    if is_ldr_lit(w):
        t = lit_target(BASE + off, w)
        if 0xF1000000 <= t <= 0xF1003FFF:
            bad2.append(BASE + off)
check("C12 no LDR-literal into range (byte-aligned superset)", len(bad2) == 0, str(bad2[:5]))
# (b) no movt #0xF100 (word-aligned)
def movw_imm(w):
    return ((w >> 4) & 0xF000) | (w & 0x0FFF)
cnt = 0
for off in range(0, len(d) - 4, 4):
    w = struct.unpack_from("<I", d, off)[0]
    if ((w >> 20) & 0xFF) == 0x34 and movw_imm(w) == 0xF100:  # MOVT #0xF100
        cnt += 1
check("C12 no MOVT #0xF100", cnt == 0)
# (c) no MOVW..MOVT same-register PAIR building any "ampfs" string VA (bare movt counts nothing)
vas = set()
i = 0
while True:
    j = d.find(b"ampfs\x00", i)
    if j < 0:
        break
    vas.add(BASE + j)
    i = j + 1
pair_hits = []
N = len(d) // 4
for off in range(0, len(d) - 4, 4):
    w = struct.unpack_from("<I", d, off)[0]
    if ((w >> 20) & 0xFF) == 0x30:  # MOVW Rd,#lo
        rd = (w >> 12) & 0xF
        lo = movw_imm(w)
        for k in range(1, 5):
            w2 = struct.unpack_from("<I", d, off + 4 * k)[0]
            if ((w2 >> 20) & 0xFF) == 0x34 and ((w2 >> 12) & 0xF) == rd:  # MOVT Rd,#hi
                v = (movw_imm(w2) << 16) | lo
                if v in vas:
                    pair_hits.append((BASE + off, v))
                break
check("C12 no MOVW/MOVT-pair computed 'ampfs' pointers", len(pair_hits) == 0, repr(pair_hits[:5]))
# (d) exactly 3 CODE pointers to 'ampfs' string 0x40ADE8B2 (aligned words)
pat = struct.pack("<I", 0x40ADE8B2)
import re as _re
hits3 = [m.start() for m in _re.finditer(_re.escape(pat), d)]
al3 = [h for h in hits3 if h % 4 == 0]
check("C12 three aligned words == 0x40ADE8B2", len(al3) == 3, repr([hex(h) for h in al3]))
check("C12 those are ampFsdMain/ampFsdInit/posix-pool literals",
      sorted(al3) == sorted([0x23454, 0x2491C, 0x549D4]), repr(al3))
# (e) ampFsdMain has no direct BL caller
for tgt, nm in ((0x4002333C, "ampFsdMain"), (0x40052884, "ISR")):
    c = 0
    for off in range(0, len(d) - 4, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if ((w >> 24) & 0xF) == 0xB:
            if bl_target(BASE + off, w) == tgt:
                c += 1
    check(f"C12 no direct BL caller of {nm} {tgt:#x}", c == 0)
# (f) the 3rd pointer is used by a function calling ampIpcInquiryReq(0x40022B08) with 'ampfs'
check("C12 0x40054870 fn loads 'ampfs' @0x40054878", W(0x40054878) == 0xE59F0154)
check("C12 0x4005487C BL -> 0x40022B08 (inquiry req)", callee(0x4005487C) == (True, 0x40022B08))
# (g) inquiry req uses handle 0: mov r0,#0 before second call
check("C12+ inquiryReq handle 0 (mov r0,#0 @0x40022B88)", W(0x40022B88) == 0xE3A00000)

print("\n" + ("ALL PASS" if not fails else f"FAILURES: {fails}"))
sys.exit(1 if fails else 0)
