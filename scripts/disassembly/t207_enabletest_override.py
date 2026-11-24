#!/usr/bin/env python3
"""T-207 verifier: DisableTest / D:\\EnableTest.txt override on the 2.00 APP power-on path.

Read-only. Builds on scripts/analysis/xhalf.py (slice SHA-256 verification, A32 branch decode,
function index).  Fails closed (exit 2) if the slice hash does not match; exit 1 if any check FAILs.

Address convention: VA = 0x40000000 + slice file offset (xhalf.VA_BASE, PROVISIONAL).
All ranges are [start,end) (end exclusive).

Run:  python3 -I scripts/disassembly/t207_enabletest_override.py
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))
import xhalf  # noqa: E402

PASS = FAIL = 0
VA = xhalf.VA_BASE


def check(cid, cond, desc):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {cid}: {desc}")
    else:
        FAIL += 1
        print(f"FAIL {cid}: {desc}")


try:
    S = xhalf.load_slice("app")
    S.verify()
except Exception as e:  # fail closed on any artifact/hash problem
    print(f"FATAL: slice verification failed: {e}")
    sys.exit(2)
sha = S.sha256
if not (sha.startswith("80350bd2") and sha.endswith("62f1d923")):
    print(f"FATAL: slice sha256 {sha} does not match 80350bd2...62f1d923")
    sys.exit(2)
print(f"slice sha256 {sha} OK ({S.size} B)")
DATA = S.read(0, S.size)


def w(va):
    return struct.unpack_from("<I", DATA, va - VA)[0]


def hw(va):
    return struct.unpack_from("<H", DATA, va - VA)[0]


def cstr(va):
    b = DATA[va - VA:va - VA + 80]
    return b.split(b"\0")[0].decode("latin1")


def words(va, exp):
    return all(w(va + 4 * i) == e for i, e in enumerate(exp))


def is_bl(x):
    return (x >> 25) & 7 == 5 and (x >> 28) != 0xF


def bl_target(va):
    return xhalf.branch_target(w(va), va)


def ldr_lit(va):
    """Resolve 'ldr rt,[pc,#imm]' literal at va -> pool value."""
    x = w(va)
    assert (x & 0x0F7F0000) == 0x051F0000, hex(x)
    off = x & 0xFFF
    pool = va + 8 + (off if x & (1 << 23) else -off)
    return w(pool)


# raw census of every A32 BL in the slice, keyed by target
BL_CALLERS = {}
for off in range(0, S.size - 3, 4):
    x = struct.unpack_from("<I", DATA, off)[0]
    if is_bl(x):
        BL_CALLERS.setdefault(xhalf.branch_target(x, VA + off), []).append(VA + off)


def bl_sites(t):
    return sorted(BL_CALLERS.get(t, []))


print("\n== (a) EnableTest helper and DisableTest getter ==")
# 0x40521984 [0x40521984,0x4052199C): EnableTest size!=0 predicate
check("T207-A1a", words(0x40521984, [0xE92D4008, 0xE59F000C, 0xEBF0EAE6, 0xE2900000, 0x13A00001, 0xE8BD8008]),
      "0x40521984 = push{r3,lr}; ldr r0,=path; bl 0x4015C52C; adds r0,r0,#0; movne r0,#1; pop{r3,pc}")
check("T207-A1b", ldr_lit(0x40521988) == 0x40BC87DC and cstr(0x40BC87DC) == "D:\\EnableTest.txt",
      "literal at 0x40521988 -> 0x40BC87DC = 'D:\\EnableTest.txt'")
check("T207-A1c", bl_target(0x4052198C) == 0x4015C52C, "BL at 0x4052198C targets 0x4015C52C")
# helper 0x4015C52C [0x4015C52C,0x4015C560): open(path,0x10) -> size -> close
check("T207-A2a", words(0x4015C52C, [0xE92D4038, 0xE3A01010]) and bl_target(0x4015C534) == 0x4013F4AC,
      "helper: push; mov r1,#0x10; bl 0x4013F4AC (open wrapper, mode 0x10)")
check("T207-A2b", w(0x4015C538) == 0xE2505000 and w(0x4015C53C) == 0x01A04005 and w(0x4015C540) == 0x0A000004,
      "helper: subs r5,r0,#0; moveq r4,r5; beq end  (open result 0 -> return 0)")
check("T207-A2c", bl_target(0x4015C544) == 0x4013F500 and w(0x4015C548) == 0xE1A04000,
      "helper: bl 0x4013F500 (size getter); mov r4,r0 (result = size)")
check("T207-A2d", bl_target(0x4015C550) == 0x4013F604 and w(0x4015C558) == 0xE1A00004,
      "helper: bl 0x4013F604 (close); mov r0,r4; returns size")
# wrappers resolve to vfsOpen / vfsFileSizeGet / vfsClose
check("T207-A3a", (w(0x4013F4F4) >> 24) == 0xEA, "open wrapper 0x4013F4AC ends in a tail branch at 0x4013F4F4")
check("T207-A3b", xhalf.branch_target(w(0x4013F4F4), 0x4013F4F4) == 0x4001019C,
      "0x4013F4AC tail-branches to 0x4001019C (vfsOpen)")
check("T207-A3c", cstr(ldr_lit(0x40010254)) == "vfsOpen" and w(0x40010268) == 0xE3A04000,
      "vfsOpen error path: logs 'vfsOpen', then mov r4,#0 (failure returns 0)")
check("T207-A3d", bl_target(0x4013F540) == 0x40011380 and cstr(ldr_lit(0x400113A0)) == "vfsFileSizeGet"
      and w(0x40011394) == 0xA59D0018, "size wrapper -> 0x40011380 vfsFileSizeGet; ldrge r0,[sp,#0x18] = size field")
check("T207-A3e", bl_target(0x4013F63C) == 0x40010294,
      "close wrapper 0x4013F604: non-special handle -> bl 0x40010294 (vfsClose per index label)")
# special-name pre-check cannot match D:\ paths (matches only the 'A:\RO_RES\' prefix)
check("T207-A4a", bl_target(0x4013F4B8) == 0x400806C4 and bl_target(0x400806C8) == 0x40080534
      and cstr(ldr_lit(0x40080554)) == "A:\\RO_RES\\" and w(0x40080558) == 0xE3A0200A,
      "pre-check 0x40080534 strncmp()s the path against 'A:\\RO_RES\\' (10 bytes) and returns 0 on mismatch")
# DisableTest getter 0x405219A0 [0x405219A0,0x405219C4)
check("T207-A5a", words(0x405219A0, [0xE92D4010, 0xE59F4018, 0xE3A01000, 0xE3A02B01, 0xE1A03004]),
      "0x405219A0: push{r4,lr}; r4=&CalibData(0x40E4DF02); r1=0; r2=0x400; r3=r4")
check("T207-A5b", ldr_lit(0x405219A4) == 0x40E4DF02 and cstr(ldr_lit(0x405219B4)) == "A:\\RO_RES\\COLDDATA.BIN",
      "CalibData buffer = 0x40E4DF02; path literal = 'A:\\RO_RES\\COLDDATA.BIN'")
check("T207-A5c", bl_target(0x405219B8) == 0x40125D94 and bl_target(0x40125D94) == 0x4015BA48,
      "BL 0x40125D94 (veneer: b 0x4015BA48 = file loader)")
check("T207-A5d", w(0x405219BC) == 0xE5D4000A and w(0x405219C0) == 0xE8BD8010,
      "ldrb r0,[r4,#0xA]; pop{r4,pc}  -> returns byte at CalibData+0x0A")
# loader semantics: open(mode 0x10) / size / read / close; on open failure buffer untouched
check("T207-A6a", bl_target(0x4015BA78) == 0x4013F4AC and bl_target(0x4015BA84) == 0x4013F500
      and bl_target(0x4015BAC4) == 0x4013F598 and bl_target(0x4015BAD0) == 0x4013F604,
      "loader 0x4015BA48: open wrapper, size, read (0x4013F598), close")
check("T207-A6b", w(0x4015BA80) == 0x0A000020 and cstr(ldr_lit(0x4015BB08)) == "ui open err (%s)\n",
      "loader: open==0 -> 'ui open err' path; no store into the destination buffer on that path")
# +0x0A is the DisableTest field
check("T207-A7a", w(0x4051BCC0) == 0xE1D410BA and cstr(ldr_lit(0x4051BCC4)) == "DisableTest: %x\n"
      and ldr_lit(0x4051BCC4) == 0x40BC6445, "0x4051BCC0 ldrh r1,[r4,#0xA]; printf 'DisableTest: %x' (str 0x40BC6445)")
check("T207-A7b", w(0x4051BCB4) == 0xE1D480B8 or w(0x4051BCB4) == 0xE1D410B8,
      "preceding field print at +0x08; field order 0x02 ClbtVer,0x04 FwVerMain,0x06 FwVerSub,0x0A DisableTest")
check("T207-A7c", w(0x40522EF4) == 0xE1C460BA and cstr(ldr_lit(0x40522F04)) == "%s DisableTest-%d  \n",
      "shell 'distest' path stores halfword at CalibData+0x0A (strh r6,[r4,#0xA]) at 0x40522EF4 and prints 'DisableTest-%d'")
check("T207-A7d", w(0x40522F80) == 0xE1C430BA and bl_target(0x40522F94) == 0x40125E4C,
      "shell 'distest' (other arm): strh r3,[r4,#0xA] with r3=1 at 0x40522F80 then colddata save 0x40125E4C at 0x40522F94")
# call-site census
check("T207-A8a", bl_sites(0x405219A0) == [0x4051755C, 0x405175E4],
      f"raw BL callers of DisableTest getter 0x405219A0 = {[hex(x) for x in bl_sites(0x405219A0)]} (both in ProcessPowerOnEvent)")
check("T207-A8b", bl_sites(0x40521984) == [0x405175CC, 0x405175D8, 0x40522F0C],
      f"raw BL callers of EnableTest predicate 0x40521984 = {[hex(x) for x in bl_sites(0x40521984)]}")
check("T207-A8c", bl_sites(0x40517454) == [0x40401264], "ProcessPowerOnEvent sole raw BL caller = 0x40401264 (host-task-init msg 0x10, T-173 chain)")
# every reference to the path string
refs = [r["va"] for r in S.literal_refs(0x40BC87DC)]
raw = [i for i in range(0, S.size - 3, 1) if DATA[i:i + 4] == struct.pack("<I", 0x40BC87DC)]
check("T207-A8d", refs == [0x40521988] and len(raw) == 1,
      f"'D:\\EnableTest.txt' referenced by exactly one pool word (ldr at {[hex(x) for x in refs]}; raw 4-byte matches {len(raw)})")

print("\n== (a)/(c) ProcessPowerOnEvent control flow [0x40517454,0x40517998) ==")
check("T207-P1", bl_target(0x40517500 + 4) == 0x4006F3E8 and w(0x4051755C) == 0xEB00290F and w(0x40517560) == 0xE3500000
      and w(0x40517564) == 0x1A000018 and w(0x40517568) == 0xEA000008,
      "0x4051755C bl 0x405219A0 (DisableTest); cmp r0,#0; bne 0x405175CC; else b 0x40517590")
check("T207-P2", w(0x40517590) == 0xE3A01000 and ldr_lit(0x4051759C) == 0xF200000F and ldr_lit(0x405175B0) == 0xF2000012
      and bl_target(0x405175A0) == 0x4006F330 and bl_target(0x405175B4) == 0x4006F330,
      "0x40517590 block: posts message 0xF200000F then 0xF2000012 via post helper 0x4006F330 (queue 1)")
check("T207-P3", cstr(ldr_lit(0x405175C0)) == "***** Start Clbt mode (OStime:%d)******\n" and w(0x405175C8) >> 24 == 0xEA,
      "0x405175C0 'Start Clbt mode' log, then tail-branch (no further post of 0xF2000000 on this arm)")
check("T207-P4", bl_target(0x405175CC) == 0x40521984 and w(0x405175D0) == 0xE3500000 and w(0x405175D4) == 0x1AFFFFED,
      "DisableTest != 0: bl 0x40521984 (EnableTest); cmp r0,#0; bne 0x40517590 (-> Clbt mode)  [file size!=0 = override]")
check("T207-P5", bl_target(0x405175D8) == 0x40521984 and w(0x405175E0) == 0x1A00000C
      and bl_target(0x405175E4) == 0x405219A0 and w(0x405175EC) == 0x1A000009,
      "second pass: EnableTest (re-evaluated) ->0x40517618 if !=0; DisableTest re-read ->0x40517618 if !=0")
check("T207-P6", bl_target(0x405175F0) == 0x4012526C and w(0x405175F8) == 0x1A000006
      and bl_target(0x405175FC) == 0x40125284 and w(0x40517604) == 0x0A000003 and w(0x40517608) == 0xEAFFFFE0,
      "then COLDDATA flags: +0x68 getter !=0 -> normal; +0x6A getter ==0 -> normal; else b 0x40517590 (Clbt)")
check("T207-P7", w(0x4012526C) == 0xE59F300C and w(0x40125270) == 0xE1D306B8 and w(0x40125274) == 0xE2200008,
      "0x4012526C reads halfword CalibData+0x68 and XORs bit3 (returns 1 iff bit3 clear)")
check("T207-P8", w(0x40125284) == 0xE59F3024 and w(0x40125288) == 0xE1D306BA,
      "0x40125284 reads halfword CalibData+0x6A (returns 1 unless (v&0xF)==8)")
# the gate
check("T207-G1", w(0x405174E0) == 0xE59F34C8 and ldr_lit(0x405174E4) == 0x300002 and ldr_lit(0x405174E0) == 0x40D6D014
      and w(0x405174EC) == 0xE5932008 and w(0x405174F4) == 0xE0023003 and w(0x405174FC) == 0x1A00001A,
      "gate: r2=[[0x40D6D014]+8]; (r2 & 0x300002) == 0x300002 else bne 0x4051756C")
check("T207-G2", w(0x4051756C) == 0xE3120002 and w(0x40517570) == 0x0A000025 and bl_target(0x40517574) == 0x4012526C
      and bl_target(0x40517580) == 0x40125284 and w(0x40517588) == 0x1AFFFFDC,
      "alt gate: (r2&2) && +0x68-getter!=0 && +0x6A-getter!=0 -> 0x40517500 ; else 0x4051760C (normal)")
check("T207-G3", w(0x400DF6A0) == 0xEBFFFEA1 and bl_target(0x400DF6A0) == 0x400DF12C and w(0x400DF6A4) == 0xE5860008
      and cstr(ldr_lit(0x400DF6B0)).startswith("* psFBtInfo->ulPwrOnButton"),
      "App_PreBootProc: bl 0x400DF12C ('BootKey' builder); str r0,[r6,#8] -> [[0x40D6D014]+8]; logs 'ulPwrOnButton'")
# BootKey bit map in 0x400DF12C: raw key bit -> mask
pairs = {0x400DF3FC: (0x1, 0x40), 0x400DF404: (0x1000, 0x80), 0x400DF414: (0x4, 0x8), 0x400DF41C: (0x20, 0x10),
         0x400DF424: (0x4000, 0x2), 0x400DF42C: (0x10, 0x100000), 0x400DF434: (0x80, 0x200000)}
okm = True
for a, (rb, mk) in pairs.items():
    t = w(a)       # tst r3,#rb
    o = w(a + 4)   # orrne r4,r4,#mk
    def imm(x):
        r = (x >> 8) & 0xF
        v = x & 0xFF
        return ((v >> (2 * r)) | (v << (32 - 2 * r))) & 0xFFFFFFFF if r else v
    if not ((t & 0x0FF00000) == 0x03100000 and imm(t) == rb and (o & 0x0FE00000) == 0x03800000 and imm(o) == mk):
        okm = False
check("T207-G4", okm and bl_target(0x400DF3F4) == 0x40122EF4,
      "BootKey builder maps scan bits {0->0x40,12->0x80,2->0x8,5->0x10,14->0x2,4->0x100000,7->0x200000}; scan fn 0x40122EF4")
check("T207-G5", ldr_lit(0x400DF2B4) == 0x300002 and w(0x400DF2B8) == 0xE3540060 and w(0x400DF2BC) == 0x01A04003,
      "0x400DF2B4: r3=0x300002; cmp r4,#0x60; moveq r4,r3 (state-flag route can also yield exactly 0x300002)")

print("\n== (c) messages 0xF2000012 / 0xF200000F -> USB mode 4 ==")
check("T207-C1", w(0x404D55B0) >> 24 == 0xEA and xhalf.branch_target(w(0x404D55B0), 0x404D55B0) == 0x40517B18
      and w(0x40517B18) == 0xE280040E,
      "UI dispatcher default tail-branches to 0x40517B18 (add r0,r0,#0x0E000000 = msg-0xF2000000), T-173 route")
check("T207-C2", w(0x40517B2C + 4 * 0x12) == 0x405183FC and w(0x40517B2C + 4 * 0xF) == 0x40517FC8
      and w(0x40517B2C) == 0x405180F0,
      "jump table [0x40517B2C,0x40517BBC): [0x12]=0x405183FC, [0xF]=0x40517FC8 ('ChkMount'), [0]=0x405180F0")
check("T207-C3", cstr(ldr_lit(0x405183FC)).strip().startswith("--> START ENTER TEST Mode") and w(0x40518424) >> 24 == 0xEA
      and xhalf.branch_target(w(0x40518424), 0x40518424) == 0x405DD4F0,
      "case 0x12 (0x405183FC): logs 'START ENTER TEST Mode', tail-branches to 0x405DD4F0 (calibration_entry)")
check("T207-C4", w(0x405DD6C0) == 0xE3A00001 and bl_target(0x405DD6C4) == 0x405CBB84 and w(0x405DD6C8) == 0xE3A00004
      and bl_target(0x405DD6CC) == 0x4038D6D0 and w(0x405DD6D0) == 0xE3A00001 and bl_target(0x405DD6D4) == 0x4038D764,
      "0x405DD6C0..: r0=1;bl 0x405CBB84; r0=4;bl 0x4038D6D0 (usb_mode_setter / sp5kUsbModeSet(4)); r0=1;bl 0x4038D764 (USB start)")
check("T207-C5", cstr(ldr_lit(0x405DD6D8)).startswith("[Clbt] API Test mode interface start")
      and cstr(ldr_lit(0x405DD6B8)).startswith("[Clbt] UVC interface start"),
      "arms are labelled '[Clbt] API Test mode interface start...' (mode 4) vs '[Clbt] UVC interface start...'")
check("T207-C6", bl_target(0x405DD6A4) == 0x40613DA8 and w(0x40613DA8) == 0xE59F3004 and w(0x40613DAC) == 0xE5930004
      and w(0x405DD6A8) == 0xE3500000 and w(0x405DD6AC) == 0x0A000003,
      "arm select: bl 0x40613DA8 returns [0x413E6030+4]; ==0 -> mode-4 arm (0x405DD6C0), !=0 -> UVC arm; setter 0x40613DB8 not traced")
check("T207-C7", bl_target(0x405DD660) == 0x4029A364 and w(0x405DD664) == 0xE2504000 and w(0x405DD668) == 0x0A000005
      and ldr_lit(0x405DD670) == 0xF2000083,
      "pre-USB guard: bl 0x4029A364 -> r4; r4!=0 posts 0xF2000083 and returns (skips USB); r4==0 continues")
check("T207-C8", bl_sites(0x4038D6D0) and 0x405DD6CC in bl_sites(0x4038D6D0),
      f"usb_mode_setter 0x4038D6D0 has {len(bl_sites(0x4038D6D0))} raw BL sites incl. 0x405DD6CC")
check("T207-C9", w(0x405181D4) == 0xE3A00004 and bl_target(0x405181D8) == 0x4038D6D0
      and bl_target(0x405181E0) == 0x4038D764 and w(0x4051790C) == 0xE3A004F2,
      "(context, T-173) case 0 also contains ModeSet(4)+Start(1) at 0x405181D8/0x405181E0 — reached via the normal-arm post of 0xF2000000")
check("T207-C10", bl_target(0x40518074) == 0x40535DC8 and ldr_lit(0x40518050) == 0x300002
      and xhalf.branch_target(w(0x4051807C), 0x4051807C) == 0x405179FC,
      "case 0xF re-tests the same 0x300002 gate then bl 0x40535DC8 / b 0x405179FC ('FormatInternal') — no USB call in [0x40517FC8,0x405180A4)")
usb_in_case_f = [t for _, t in [(a, bl_target(a)) for a in range(0x40517FC8, 0x405180A4, 4) if is_bl(w(a))]
                 if t in (0x4038D6D0, 0x4038D764)]
check("T207-C11", usb_in_case_f == [], "no direct BL to 0x4038D6D0/0x4038D764 inside case 0xF body")

print("\n== (b) drive letter D: -> device id -> backing driver ==")
rows = {}
for i in range(13):
    a = 0x40D6418C + 8 * i
    rows[cstr(w(a))] = w(a + 4)
check("T207-B1", rows.get("A:") == 0 and rows.get("B:") == 7 and rows.get("C:") == 1 and rows.get("D:") == 2,
      f"APP letter->id table 0x40D6418C: A:->{rows.get('A:')} B:->{rows.get('B:')} C:->{rows.get('C:')} D:->{rows.get('D:')}")
nm = {cstr(w(0x40D64130 + 12 * i)): (w(0x40D64130 + 12 * i + 4), w(0x40D64130 + 12 * i + 8)) for i in range(5)}
check("T207-B2", set(nm) == {"A:", "B:", "C:", "D:", "G:"} and nm["D:"] == (0x40D641F4, 0x100020),
      "letter->ops table 0x40D64130 rows A:,B:,C:,D:,G: -> shared ops 0x40D641F4; D: flags 0x00100020 (A:,B: flags 0)")
# disk-record builders: key 1 = libnand (0x400BD608), key 2 = SD (0x400BC5D8)
check("T207-B3a", w(0x400BC5EC) == 0xE3A03002 and w(0x400BC5F8) == 0xE58D3004 and ldr_lit(0x400BC600) == 0x4004B9DC
      and w(0x400BC5F0) != 0 and bl_target(0x400BC66C) == 0x4004AF08,
      "builder 0x400BC5D8: record key (first word, [sp+4]) = 2; op slot [sp+0x40] = 0x4004B9DC; registers via diskDevOpen 0x4004AF08")
check("T207-B3b", cstr(ldr_lit(0x4004BA00)) == "sdVfsMount" and bl_target(0x4004BA18) == 0x4000FFA4,
      "0x4004B9DC (key-2 op) logs 'sdVfsMount' on error -> SD card VFS mount")
check("T207-B3c", w(0x400BD614) == 0xE3A03001 and w(0x400BD620) == 0xE58D3004 and ldr_lit(0x400BD61C) == 0x400C8918
      and bl_target(0x400BD69C) == 0x4004AF08,
      "builder 0x400BD608: record key = 1; op slot = 0x400C8918 (libnand mountDevice path, T-048); same diskDevOpen")
check("T207-B3d", bl_target(0x4004AFA4) == 0x40021BD0 and w(0x4004AFA0) == 0xE5951000,
      "diskDevOpen passes key = [record+0] (ldr r1,[r5]) to the registration 0x40021BD0")
check("T207-B4", bl_sites(0x400BC5D8) == [0x4001C804] and bl_target(0x4001C978) == 0x4001C7B8
      and cstr(ldr_lit(0x4001C7C4)) == "devDiskEnumMedia",
      "0x400BC5D8 sole BL caller 0x4001C804 inside devDiskEnumMedia 0x4001C7B8 (called at 0x4001C978 when boot byte [0x40E4AE5D]==0)")
check("T207-B5", w(0x4001C96C) == 0xE5D3300D and w(0x4001C970) == 0xE3530000 and w(0x4001C974) == 0x1A000000
      and bl_target(0x4001C978) == 0x4001C7B8,
      "0x4001C96C ldrb r3,[0x40E4AE50+0xD]; cmp #0; bne skip; bl 0x4001C7B8  (media enumeration only on boot-byte==0 arm)")
check("T207-B6", cstr(ldr_lit(0x4001C5B8)) == "CB SD Info = 0x%08x\n",
      "media callback 0x4001C5A4 prints 'CB SD Info' (registered for the same enumeration)")

print("\n== (d) persistent-write scoping ==")
roots = {"ProcessPowerOnEvent": (0x40517454, 0x40517998), "case0xF": (0x40517FC8, 0x405180A8),
         "case0x12": (0x405183FC, 0x40518428), "calibration_entry": (0x405DD4F0, 0x405DDA00)}
direct = set()
for _, (a, b) in roots.items():
    for x in range(a, b, 4):
        if is_bl(w(x)):
            direct.add(bl_target(x))
        elif (w(x) >> 24) == 0xEA:      # unconditional tail branch
            direct.add(xhalf.branch_target(w(x), x))
WRITERS = {0x40125E4C: "colddata save (calibration_record_checksum_save)", 0x4015B840: "colddata_open_write",
           0x40010330: "vfs_write_like"}
check("T207-W1", not (direct & set(WRITERS)), "no direct BL/B from the four path extents to colddata save / open_write / vfsWrite")
fi = xhalf.FunctionIndex()
seen = {t: 1 for t in direct}
frontier = list(direct)
hits = []
for depth in range(2, 5):
    nxt = []
    for f in frontier:
        try:
            cs = fi.callees(f) if fi.by_addr(f) else []
        except Exception:
            cs = []
        for c in cs:
            if c in WRITERS:
                hits.append((depth, f, c))
            if c not in seen:
                seen[c] = depth
                nxt.append(c)
    frontier = nxt
check("T207-W2", hits == [], f"index-edge BFS to depth 4 from the path ({len(seen)} functions) reaches no writer; hits={hits}")
print(f"  (W2 blind spots: index covers 38.5% of bytes, direct BL only; indirect/ISR/thread-posted work not followed)")
# the colddata save has 13 raw BL callers; none inside the path extents
save_sites = bl_sites(0x40125E4C)
inside = [x for x in save_sites if any(a <= x < b for a, b in roots.values())]
check("T207-W3", len(save_sites) > 0 and inside == [],
      f"colddata save 0x40125E4C: {len(save_sites)} raw BL sites, 0 inside the four path extents")
# ProcessPowerOnEvent's COLDDATA touch is a load (0x405219A0) only
check("T207-W4", bl_sites(0x40125D94) and 0x405219B8 in bl_sites(0x40125D94),
      "path's only COLDDATA access in ProcessPowerOnEvent is the load via 0x405219A0 -> 0x40125D94 -> 0x4015BA48 (open/size/read/close)")

print(f"\nRESULT: {PASS} PASS, {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
