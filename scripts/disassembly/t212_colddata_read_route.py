#!/usr/bin/env python3
"""T-212: routes to READ / RESTORE A:\\RO_RES\\COLDDATA.BIN (static, read-only).

Built on scripts/analysis/xhalf.py (hash-verified slice).  Exit 2 on slice
mismatch, exit 1 on any FAIL, else 0.  va = 0x40000000 + file offset
(PROVISIONAL).  Run: python3 -I scripts/disassembly/t212_colddata_read_route.py
Report: research/disassembly/T-212-colddata-read-route.md
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))
import xhalf  # noqa: E402

try:
    SL = xhalf.load_slice("app")
except xhalf.ArtifactError as exc:
    print("SLICE VERIFICATION FAILED: %s" % exc)
    sys.exit(2)

B = 0x40000000
DATA = SL.read(0, SL.size)
NW = len(DATA) // 4
WORDS = struct.unpack("<%dI" % NW, DATA)
P = F = 0


def chk(name, cond, detail=""):
    global P, F
    if cond:
        P += 1
        print("PASS  %s %s" % (name, detail))
    else:
        F += 1
        print("FAIL  %s %s" % (name, detail))


def w(va):
    return WORDS[(va - B) // 4]


def cstr(va):
    o = (va - B)
    e = DATA.index(b"\0", o)
    return DATA[o:e].decode("latin1")


def edges_to(t):
    """All B/BL (any condition) whose target is t."""
    out = []
    for i, x in enumerate(WORDS):
        if ((x >> 24) & 0xE) == 0xA:
            imm = x & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            if B + 4 * i + 8 + imm * 4 == t:
                out.append(B + 4 * i)
    return out


def wordrefs(t):
    pat = struct.pack("<I", t)
    out, i = [], 0
    while True:
        i = DATA.find(pat, i)
        if i < 0:
            return out
        out.append(B + i)
        i += 1


def movwt(t):
    lo, hi = t & 0xFFFF, t >> 16
    a = [B + 4 * i for i, x in enumerate(WORDS) if (x & 0xFFF00000) == 0xE3000000 and ((((x >> 16) & 0xF) << 12) | (x & 0xFFF)) == lo]
    b = [B + 4 * i for i, x in enumerate(WORDS) if (x & 0xFFF00000) == 0xE3400000 and ((((x >> 16) & 0xF) << 12) | (x & 0xFFF)) == hi]
    return [x for x in a for y in b if 0 < y - x <= 16]


def unref(t):
    return not edges_to(t) and not wordrefs(t) and not wordrefs(t + 1) and not movwt(t)


# ---- 1. cold shell command (row 51, 0x406777EC) ---------------------------
chk("C1 cold row 51 handler", w(0x40E17AC4 + 12 * 51 + 8) == 0x406777EC)
tbl = [cstr(w(0x40C20E34 + 4 * i)) for i in range(12)]
chk("C1 cold table = 12 paths, loop bound 0x30", w(0x406778DC) == 0xE3560030 and len(tbl) == 12, tbl[0] + " .. " + tbl[-1])
chk("C1 COLDDATA.BIN not in cold table (COLD.BIN is, different name)",
    not any("COLDDATA" in s for s in tbl) and "A:\\RO_RES\\COLD.BIN" in tbl)
chk("C1 cold: restore strcmp literal + copy(r0=r8,r1=r7) via 0x401316B8",
    cstr(w(0x40677904)) == "restore" and w(0x406778C8) == 0xEBEAE77A and w(0x406778A4) == 0x01A08007)
chk("C1 0x401316B8 is b 0x40011838 (file copy)", w(0x401316B8) == 0xEAFB805E)

# ---- 2. other fixed-name shell copiers ------------------------------------
chk("C2 t: reads A:\\RO_RES\\IQ\\LSCIQN%d.BIN, writes D:\\LSCIQN%d.BIN",
    cstr(0x40CDFA15) == "A:\\RO_RES\\IQ\\LSCIQN%d.BIN" and cstr(0x40CDFA38) == "D:\\LSCIQN%d.BIN")
chk("C2 vqlsc BL 0x401EFD50 sites exist", 0x405DEE18 in edges_to(0x401EFD50) and 0x405DEE28 in edges_to(0x401EFD50))
chk("C2 backup UI list (17+2+2) has no COLDDATA",
    all("COLDDATA" not in cstr(w(0x40C079E4 + 4 * i)) for i in range(17)) and cstr(w(0x40C07A28)) == "BOOTLSC.BIN")
chk("C2 backup UI gated by D:\\CheckBP.txt, enters from Clbt table only",
    cstr(0x40C080E1) == "D:\\CheckBP.txt" and edges_to(0x405F60A0) == [0x405F68D4] and edges_to(0x405F68C0) == [0x405DB9D4])

# ---- 3. base SDK shell tables (dk*, copy, dir, dump) ----------------------
def rec(va):
    return cstr(w(va)), w(va + 4)
for nm, va, h in (("copy", 0x40DF8CCC, 0x402FA95C), ("dir", 0x40DF8C3C, 0x402FAB1C),
                  ("dump", 0x40DF8ACC, 0x402F9E20), ("read", 0x40DF8C9C, 0x402FAA08),
                  ("dkcpy", 0x40DF8F54, 0x4033BD84), ("dkimg", 0x40DF8F64, 0x4033B84C),
                  ("dkrd", 0x40DF8F14, 0x4033B434), ("nandpr", 0x40DF8FF4, 0x40300040)):
    chk("C3 base-table record %s" % nm, rec(va) == (nm, h), hex(h))
chk("C3 table registrar: 0x402FFC04 loads 0x40DF8EF4 then b 0x401EFC18",
    w(0x402FFC04) == 0xE59F0000 and w(0x402FFC0C) == 0x40DF8EF4 and w(0x402FFC08) == 0xEAFBC002)
chk("C3 registrar 0x402FFC04 called only from 0x40295888 (direct)", edges_to(0x402FFC04) and all(0x40295888 <= a < 0x40295960 for a in edges_to(0x402FFC04)))
chk("C3 dkcpy help string and src0/dst0 prints", "dkcpy <src1> <dst1>" in cstr(0x40B4EC5B) and cstr(0x40B5A3D0) == "src0 %s\n")
chk("C3 dkimg: drive-letter device read, help text", cstr(0x40B5A818).startswith("Please specify dirve letter"))
chk("C3 shell executor 0x401EFD50 = strcpy then bl 0x401EFACC", w(0x401EFD68) == 0xEBFFFF57)

# ---- 4. shell line sources -------------------------------------------------
callers = edges_to(0x401EFACC)
chk("C4 parser 0x401EFACC callers", set(callers) == {0x401EFB2C, 0x401EFD68, 0x4031A9B4, 0x4031A9C8, 0x4031A9E4, 0x4031AA24, 0x40645970},
    " ".join(hex(a) for a in callers))
chk("C4 executor 0x401EFD50 has no pointer/literal refs", not wordrefs(0x401EFD50))
chk("C4 dm 'execute cmd' site 0x405E4C78 calls executor", 0x405E4C78 in edges_to(0x401EFD50))
chk("C4 console default handler enable word literal 0x40296A60", wordrefs(0x40296A60) == [0x401EFB18])
chk("C4 UART path: getc override literal 0x40296BB8 at 0x401EFB80", w(0x401EFB80) == 0x40296BB8)

# ---- 5. SD-file triggers ---------------------------------------------------
chk("C5 Audio_ReadCmdFromFile (D:\\CMD_LIST.TXT reader) feeds executor", 0x40475FAC in edges_to(0x401EFD50))
chk("C5 ...but has NO branch/literal/movw-movt reference anywhere", unref(0x40475D8C))
chk("C5 CMD_LIST.TXT literal only in that function", wordrefs(0x40BA6281) == [0x40475FF0])
chk("C5 D:\\EnableTest_PSAM.txt: one pool ref, exists-check wrapper only", cstr(0x40B32D44) == "D:\\EnableTest_PSAM.txt" and wordrefs(0x40B32D44) == [0x4029D5B0] and w(0x4029D5A0) == 0xEBFAFBE1)
chk("C5 D:\\EnablePTPAP.txt: exists-check only, one caller 0x405C9030", edges_to(0x405219CC) == [0x405C9030] and w(0x405219D4) == 0xEBF0EAD4)
chk("C5 USBSTR.TXT is A:\\RO_RES\\USBSTR.TXT (not D:)", cstr(0x40D7369C) == "A:\\RO_RES\\USBSTR.TXT")
chk("C5 D:\\COLDDATA.BIN literal used only by 0x4051B7A8", wordrefs(0x40BC62B9) == [0x4051B914])
chk("C5 0x4051B6B8 compares arg to A:\\RO_RES\\COLDDATA.BIN, dest D:\\COLDDATA.BIN, read mode 0x10/create 0x25",
    w(0x4051B910) == 0x40C0366E and w(0x4051B914) == 0x40BC62B9 and w(0x4051B804) == 0xE3A01010 and w(0x4051B840) == 0xE3A01025)
chk("C5 0x4051B6B8 chunk copy 0x800 (read, write)", w(0x4051B88C) == 0xE3A02B02 and w(0x4051B898) == 0xEBF08F3E and w(0x4051B8AC) == 0xEBF0940D)
chk("C5 0x4051B6B8 UNREFERENCED (no B/BL/literal/movw-movt/pointer)", unref(0x4051B6B8))
chk("C5 0x4051B6B8 gate byte [0x40E65950+0x101F]==0 -> 'No Card'", w(0x4051B6D8) == 0xE301301F and w(0x4051B6E0) == 0xE3530000)

# ---- 6. COLDDATA path users ---------------------------------------------------
refs = wordrefs(0x40B000B5)
chk("C6 path string 0x40B000B5 pool refs", len(refs) >= 5, " ".join(hex(a) for a in refs))
chk("C6 save helper 0x40125E4C: 68+ direct sites (normal firmware writes the file)", len(edges_to(0x40125E4C)) >= 60, str(len(edges_to(0x40125E4C))))
chk("C6 0x40125F00 getter: if +0xF0..F4 all zero, init and SAVE (BL 0x40125E4C)", w(0x40125F6C) == 0xEBFFFFB6 and edges_to(0x40125F00) == [0x40448FC8, 0x404CB94C])

# ---- 7. USB personalities and stores ---------------------------------------
chk("C7 mode->idx map FF 03 01 02 00 01 04", DATA[0x40B74837 - B:0x40B74837 - B + 7] == bytes([0xFF, 3, 1, 2, 0, 1, 4]))
chk("C7 WebCam menu callback 0x404DE9E4 = log + b 0x4044B668 (-> OSD refresh 0x401FD800), no USB call",
    w(0x404DE9F8) == 0xEAFDB31A and w(0x4044B668) == 0xEAF6C864)
chk("C7 normal attach fn: PTP store cfg 0x206 with idx 1|2 'External Memory', MSDC cfg 0x300 disk 1|2",
    cstr(0x40BC91CB) == "External Memory" and w(0x405C90C0) == 0xE3A01002 and w(0x405C90DC) == 0xE3A01001)
chk("C7 SD-detect strap [0x10009000+0x4C] bit5 read in attach fn", w(0x405C90B0) == 0xE2022020)
chk("C7 no aligned pool word 0x9040/0x9812 (0x9812 also has no movw)", not [a for a in wordrefs(0x9040) + wordrefs(0x9812) if a % 4 == 0])

# ---- 8. Wi-Fi (cited) -------------------------------------------------------
print("NOTE  C7 slot-3=0x401BC540 (T-081) and C8 /media mounts C,B,H only (T-125/T-136) are cited, not re-derived")

print("summary: %d PASS, %d FAIL" % (P, F))
sys.exit(1 if F else 0)
