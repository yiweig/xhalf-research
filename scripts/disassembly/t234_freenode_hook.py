#!/usr/bin/env python3
"""T-234 -- the VFS +0x890 (FreeNode) consumer: contract, target ranking, round.

Read-only, offline.  Loads the hash-pinned 2.00 APP slice through ``xhalf``,
re-pins every quoted instruction word, recomputes every quoted branch target
from the instruction, and mechanically derives the contract of the hook that
``FreeNode 0x4005C490`` calls through ``[rec + 0x890]``.

No file is written.  No device, no firmware, no payload.

Exit codes: 0 = all self-checks passed; 1 = a self-check failed; 2 = the slice
or the analysis library is missing/hash-mismatched.

Usage::

    python3 -I scripts/disassembly/t234_freenode_hook.py
    python3 -I scripts/disassembly/t234_freenode_hook.py --check
"""

from __future__ import annotations

import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

SLICE_NAME = "app"
EXPECT_SIZE = 14_910_464
EXPECT_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

VFS = 0x40E4E8A0          # record 0 object (BSS); slot k = VFS + 32*k
REC = 0x40E4DF02          # 0x1027 window base
WINDOW_END = 0x40E5DF11   # exclusive end: last byte written is REC+0xFFFF+15

C4_OFF = 0x122A           # +0x88C  AllocNode consumer (installed 0x4005B8E4)
G_OFF = 0x122E            # +0x890  FreeNode consumer  (installed 0x4005B90C)
F_OFF = 0x1232            # +0x894  drained-pool finder (installed 0x4005B72C)
S1_OFF = 0x1236           # +0x898  record-1 pool base

FREE_HEAD_OFF = 0x121A    # +0x87C
INUSE_HEAD_OFF = 0x121E   # +0x880
STRIDE_OFF = 0x1222       # +0x884
COUNT_OFF = 0x1226        # +0x888

FREE_NODE = 0x4005C490
ALLOC_NODE = 0x4005C5F4
HOOK_G = 0x4005B90C
VALIDATOR = 0x4005C0BC
FREE_RESOURCE = 0x4005D1C0
FS_UNMOUNT_FAT = 0x40032E68
PRE_TEAR = 0x40062A4C
HOOK_FIRST_STAGE = 0x40063BA0
STUB_ONE = 0x4006802C          # mov r0,#1 ; bx lr
STUB_ONE_ALT = 0x4007C804      # mov r0,#1 ; bx lr
STUB_ZERO = 0x40059634         # mov r0,#0 ; bx lr (RAM FS probe)
NEG_STUB = 0x40012A10          # mvn r0,#0 ; bx lr

# ---------------------------------------------------------------------------
# Pinned instruction words.  Every word below is read from the slice and
# compared to the constant; any mismatch is a FAIL.
# ---------------------------------------------------------------------------

FREE_NODE_WORDS = {
    0x4005C490: 0xE92D45F8, 0x4005C494: 0xE2508000, 0x4005C498: 0xE1A06001,
    0x4005C49C: 0xE1A04002, 0x4005C4A0: 0x03E00FE6, 0x4005C4A4: 0x059F112C,
    0x4005C4A8: 0x0300256D, 0x4005C4AC: 0x0A000004, 0x4005C4B0: 0xE3520000,
    0x4005C4B4: 0x1A000005, 0x4005C4B8: 0xE59F011C, 0x4005C4BC: 0xE59F1114,
    0x4005C4C0: 0xE3002572, 0x4005C4C4: 0xEBFF4274, 0x4005C4C8: 0xE3E05000,
    0x4005C4CC: 0xEA00003F, 0x4005C4D0: 0xE59F7108, 0x4005C4D4: 0xE59F3108,
    0x4005C4D8: 0xE3E01000, 0x4005C4DC: 0xE7973003, 0x4005C4E0: 0xE597000C,
    0x4005C4E4: 0xE12FFF33, 0x4005C4E8: 0xE1A00008, 0x4005C4EC: 0xE1A01006,
    0x4005C4F0: 0xE1A02004, 0x4005C4F4: 0xEBFFFEF0, 0x4005C4F8: 0xE2505000,
    0x4005C4FC: 0xE1A0A007, 0x4005C500: 0xB59F00E0, 0x4005C504: 0xB59F10CC,
    0x4005C508: 0xB30025A2, 0x4005C50C: 0xBA00000B, 0x4005C510: 0xE0877286,
    0x4005C514: 0xE5973890, 0x4005C518: 0xE3530000, 0x4005C51C: 0x0A000009,
    0x4005C520: 0xE1A00008, 0x4005C524: 0xE1A01004, 0x4005C528: 0xE12FFF33,
    0x4005C52C: 0xE2505000, 0x4005C530: 0xAA000004, 0x4005C534: 0xE59F00B0,
    0x4005C538: 0xE59F1098, 0x4005C53C: 0xE30025A8, 0x4005C540: 0xEBFF4255,
    0x4005C544: 0xEA00001C, 0x4005C548: 0xE2862044, 0x4005C54C: 0xE79A3282,
    0x4005C550: 0xE3530000, 0x4005C554: 0x1A000005, 0x4005C558: 0xE3E00FE7,
    0x4005C55C: 0xE59F1074, 0x4005C560: 0xE30025AF, 0x4005C564: 0xEBFF424C,
    0x4005C568: 0xE3E05000, 0x4005C56C: 0xEA000012, 0x4005C570: 0xE1530004,
    0x4005C574: 0x05941000, 0x4005C578: 0x059F3060, 0x4005C57C: 0x07831282,
    0x4005C580: 0x0A000006, 0x4005C584: 0xE5932000, 0x4005C588: 0xE1520004,
    0x4005C58C: 0x05942000, 0x4005C590: 0x05832000, 0x4005C594: 0x0A000001,
    0x4005C598: 0xE2523000, 0x4005C59C: 0x1AFFFFF8, 0x4005C5A0: 0xE59F3038,
    0x4005C5A4: 0xE0836286, 0x4005C5A8: 0xE596387C, 0x4005C5AC: 0xE5843000,
    0x4005C5B0: 0xE586487C, 0x4005C5B4: 0xE2866E87, 0x4005C5B8: 0xE2866008,
    0x4005C5BC: 0xE59F301C, 0x4005C5C0: 0xE59F2028, 0x4005C5C4: 0xE593000C,
    0x4005C5C8: 0xE7932002, 0x4005C5CC: 0xE12FFF32, 0x4005C5D0: 0xE1A00005,
    0x4005C5D4: 0xE8BD85F8,
}

VALIDATOR_WORDS = {
    0x4005C0BC: 0xE3500000, 0x4005C0C0: 0xE92D4038, 0x4005C0C4: 0x059F00AC,
    0x4005C0C8: 0x059F10AC, 0x4005C0CC: 0x03A02FC6, 0x4005C0D0: 0x0A000023,
    0x4005C0D4: 0xE3520000, 0x4005C0D8: 0x059F00A0, 0x4005C0DC: 0x059F1098,
    0x4005C0E0: 0x0300231D, 0x4005C0E4: 0x0A00001E, 0x4005C0E8: 0xE59F3094,
    0x4005C0EC: 0xE0834281, 0x4005C0F0: 0xE5940878, 0x4005C0F4: 0xE2811044,
    0x4005C0F8: 0xE083C281, 0x4005C0FC: 0xE0600002, 0x4005C100: 0xE59C5004,
    0x4005C104: 0xE3500000, 0x4005C108: 0xE73CF510, 0x4005C10C: 0xBA000007,
    0x4005C110: 0xE0600C95, 0x4005C114: 0xE3500000, 0x4005C118: 0x1A000004,
    0x4005C11C: 0xE5940888, 0x4005C120: 0xE2400001, 0x4005C124: 0xE15C0000,
    0x4005C128: 0xD7933281, 0x4005C12C: 0xDA000004, 0x4005C130: 0xE3E00E39,
    0x4005C134: 0xE59F1040, 0x4005C138: 0xE3002335, 0x4005C13C: 0xEA000008,
    0x4005C140: 0xE5933000, 0x4005C144: 0xE1530002, 0x4005C148: 0x13530000,
    0x4005C14C: 0x1AFFFFFB, 0x4005C150: 0xE3530000, 0x4005C154: 0x1A000005,
    0x4005C158: 0xE59F0028, 0x4005C15C: 0xE59F1018, 0x4005C160: 0xE3A02D0D,
    0x4005C164: 0xEBFF434C, 0x4005C168: 0xE3E00000, 0x4005C16C: 0xE8BD8038,
    0x4005C170: 0xE3A00001, 0x4005C174: 0xE8BD8038,
}

HOOK_WORDS = {
    0x4005B90C: 0xE92D4038, 0x4005B910: 0xE2505000, 0x4005B914: 0xE1A04001,
    0x4005B918: 0x059F00D4, 0x4005B91C: 0x059F10D4, 0x4005B920: 0x030026D3,
    0x4005B924: 0x0A00002B, 0x4005B928: 0xE3510000, 0x4005B92C: 0x059F00C8,
    0x4005B930: 0x059F10C0, 0x4005B934: 0x030026D8, 0x4005B938: 0x0A000026,
    0x4005B93C: 0xEB002097, 0x4005B940: 0xE59532A0, 0x4005B944: 0xE594200C,
    0x4005B948: 0xE1540003, 0x4005B94C: 0x0A000026, 0x4005B950: 0xE5D43071,
    0x4005B954: 0xE3530001, 0x4005B958: 0x1A00000E, 0x4005B95C: 0xE3520000,
    0x4005B960: 0x11520004, 0x4005B964: 0x0A000002, 0x4005B968: 0xE5923008,
    0x4005B96C: 0xE3530000, 0x4005B970: 0x1A000003, 0x4005B974: 0xE59F0084,
    0x4005B978: 0xE59F1078, 0x4005B97C: 0xE30026E8, 0x4005B980: 0xEA000014,
    0x4005B984: 0xE594306C, 0x4005B988: 0xE59312B0, 0x4005B98C: 0xE1510004,
    0x4005B990: 0x059312A0, 0x4005B994: 0x058312B0, 0x4005B998: 0xE5923008,
    0x4005B99C: 0xE1530004, 0x4005B9A0: 0x05943004, 0x4005B9A4: 0x05823008,
    0x4005B9A8: 0x0A00000F, 0x4005B9AC: 0xEA000000, 0x4005B9B0: 0xE1A03002,
    0x4005B9B4: 0xE3530000, 0x4005B9B8: 0x0A000003, 0x4005B9BC: 0xE5932004,
    0x4005B9C0: 0xE1520004, 0x4005B9C4: 0x1AFFFFF9, 0x4005B9C8: 0xEA000005,
    0x4005B9CC: 0xE59F1024, 0x4005B9D0: 0xE3E00FE9, 0x4005B9D4: 0xE3002702,
    0x4005B9D8: 0xEBFF452F, 0x4005B9DC: 0xE3E00000, 0x4005B9E0: 0xE8BD8038,
    0x4005B9E4: 0xE5942004, 0x4005B9E8: 0xE5832004, 0x4005B9EC: 0xE3A00001,
    0x4005B9F0: 0xE8BD8038,
}

BA0_WORDS = {
    0x40063BA0: 0xE92D4038, 0x40063BA4: 0xE3A03000, 0x40063BA8: 0xE5813024,
    0x40063BAC: 0xE5913020, 0x40063BB0: 0xE1A05000, 0x40063BB4: 0xE3530000,
    0x40063BB8: 0xE1A04001, 0x40063BBC: 0x1A000001, 0x40063BC0: 0xE3A00001,
    0x40063BC4: 0xE8BD8038, 0x40063BC8: 0xE590303C, 0x40063BCC: 0xE593300C,
    0x40063BD0: 0xE3530000, 0x40063BD4: 0x1A000005, 0x40063BD8: 0xEA000008,
    0x40063BDC: 0xE590208C, 0x40063BE0: 0xE5842020, 0x40063BE4: 0xE595203C,
    0x40063BE8: 0xE592200C, 0x40063BEC: 0xE12FFF32, 0x40063BF0: 0xE5940020,
    0x40063BF4: 0xE3500000, 0x40063BF8: 0x1AFFFFF7, 0x40063BFC: 0xEAFFFFEF,
    0x40063C00: 0xE3E00000, 0x40063C04: 0xE8BD8038,
}

STUB_WORDS = {
    0x4006802C: 0xE3A00001, 0x40068030: 0xE12FFF1E,
    0x4007C804: 0xE3A00001, 0x4007C808: 0xE12FFF1E,
    0x40059634: 0xE3A00000, 0x40059638: 0xE12FFF1E,
    0x4005963C: 0xE3A00000, 0x40059640: 0xE12FFF1E,
    0x40012A10: 0xE3E00000, 0x40012A14: 0xE12FFF1E,
}

FS_UNMOUNT_WORDS = {
    0x40032E68: 0xE92D4070, 0x40032E6C: 0xE1A06000, 0x40032E70: 0xEB00A416,
    0x40032E74: 0xE2504000, 0x40032E78: 0x03E0006A, 0x40032E7C: 0x059F1080,
    0x40032E80: 0x03002142, 0x40032E84: 0x0A000019, 0x40032E88: 0xE3A05D53,
    0x40032E8C: 0xEB00BEEE, 0x40032E90: 0xE7940005, 0x40032E94: 0xE3500000,
    0x40032E98: 0x0A00000D, 0x40032E9C: 0xE59F2064, 0x40032EA0: 0xE5921000,
    0x40032EA4: 0xE1500001, 0x40032EA8: 0x03A03000, 0x40032EAC: 0x07843005,
    0x40032EB0: 0x05823004, 0x40032EB4: 0x0A000006, 0x40032EB8: 0xE594203C,
    0x40032EBC: 0xE592200C, 0x40032EC0: 0xE3520000, 0x40032EC4: 0x0A000002,
    0x40032EC8: 0xE12FFF32, 0x40032ECC: 0xE3A03000, 0x40032ED0: 0xE7843005,
    0x40032ED4: 0xE1A00006, 0x40032ED8: 0xEB00A8B8, 0x40032EDC: 0xE3500000,
}

PRE_TEAR_WORDS = {
    0x40062A4C: 0xE92D4038, 0x40062A50: 0xE3A01000, 0x40062A54: 0xE1A05000,
    0x40062A58: 0xEBFFE792, 0x40062A5C: 0xE1A04000, 0x40062A60: 0xEA000009,
    0x40062A64: 0xE5D43071, 0x40062A68: 0xE3530000, 0x40062A6C: 0x1A000005,
    0x40062A70: 0xE594306C, 0x40062A74: 0xE1530005, 0x40062A78: 0x1A000002,
    0x40062A7C: 0xE1A00005, 0x40062A80: 0xE1A01004, 0x40062A84: 0xEBFFFFB1,
    0x40062A88: 0xE5944000, 0x40062A8C: 0xE3540000, 0x40062A90: 0x1AFFFFF3,
    0x40062A94: 0xE1A01004, 0x40062A98: 0xE1A00005, 0x40062A9C: 0xEB000F78,
    0x40062AA0: 0xE3500000, 0x40062AA4: 0xA3A04001, 0x40062AA8: 0xAA000005,
    0x40062AAC: 0xE59F0038, 0x40062AB0: 0xE59F1038, 0x40062AB4: 0xE30023B5,
    0x40062AB8: 0xEBFF28F7, 0x40062ABC: 0xE3E04000, 0x40062AC0: 0xEAFFFFFF,
    0x40062AC4: 0xE1A00005, 0x40062AC8: 0xEB001557, 0x40062ACC: 0xE3500000,
}

FREE_RES1_WORDS = {
    0x4005D244: 0xEBFFFED4, 0x4005D248: 0xE59F31AC, 0x4005D24C: 0xE5846400,
    0x4005D250: 0xE59328A0, 0x4005D254: 0xEA00000A, 0x4005D258: 0xE5923014,
    0x4005D25C: 0xE5926000, 0x4005D260: 0xE3530000, 0x4005D264: 0x0A000005,
    0x4005D268: 0xE593306C, 0x4005D26C: 0xE1530004, 0x4005D270: 0x1A000002,
    0x4005D274: 0xE1A00004, 0x4005D278: 0xE3A01001, 0x4005D27C: 0xEBFFFC83,
    0x4005D280: 0xE1A02006, 0x4005D284: 0xE3520000, 0x4005D288: 0x1AFFFFF2,
    0x4005D28C: 0xE59F3168, 0x4005D290: 0xE5932880, 0x4005D294: 0xEA000007,
    0x4005D298: 0xE592306C, 0x4005D29C: 0xE5926000, 0x4005D2A0: 0xE1530004,
    0x4005D2A4: 0x1A000002, 0x4005D2A8: 0xE1A00004, 0x4005D2AC: 0xE3A01000,
    0x4005D2B0: 0xEBFFFC76, 0x4005D2B4: 0xE1A02006, 0x4005D2B8: 0xE3520000,
    0x4005D2BC: 0x1AFFFFF5,
}

FREE_RES2_WORDS = {
    0x4005D2C0: 0xE5943000, 0x4005D2C4: 0xE5946008, 0x4005D2C8: 0xE2433001,
    0x4005D2CC: 0xE5947038, 0x4005D2D0: 0xE59413AC, 0x4005D2D4: 0xE59F0130,
    0x4005D2D8: 0xE5843000, 0x4005D2DC: 0xE790C182, 0x4005D2E0: 0xE1A03182,
    0x4005D2E4: 0xE151000C, 0x4005D2E8: 0x0A000036, 0x4005D2EC: 0xE2822001,
    0x4005D2F0: 0xE3520005, 0x4005D2F4: 0x1AFFFFF8, 0x4005D2F8: 0xEA000002,
    0x4005D2FC: 0xE3A02000, 0x4005D300: 0xE58423AC, 0x4005D304: 0xE58329FC,
    0x4005D308: 0xE59403AC, 0x4005D30C: 0xE3500000, 0x4005D310: 0x0A00000A,
    0x4005D314: 0xE59F30F4, 0x4005D318: 0xE59F20DC, 0x4005D31C: 0xE7923003,
    0x4005D320: 0xE3530000, 0x4005D324: 0x03E00FE3, 0x4005D328: 0x059F10D8,
    0x4005D32C: 0x030022B1, 0x4005D330: 0x0A000021, 0x4005D334: 0xE12FFF33,
    0x4005D338: 0xE3A03000, 0x4005D33C: 0xE58433AC, 0x4005D340: 0xE59F30B4,
    0x4005D344: 0xE2852C29, 0x4005D348: 0xE0832182, 0x4005D34C: 0xE592015C,
    0x4005D350: 0xE1A04003, 0x4005D354: 0xE3500000, 0x4005D358: 0x0A000007,
    0x4005D35C: 0xE59F20AC, 0x4005D360: 0xE7933002, 0x4005D364: 0xE3530000,
    0x4005D368: 0x03E00FE3, 0x4005D36C: 0x059F1094, 0x4005D370: 0x030022BD,
    0x4005D374: 0x0A000010, 0x4005D378: 0xE12FFF33, 0x4005D37C: 0xE2855C29,
    0x4005D380: 0xE285502B, 0x4005D384: 0xE0845185, 0x4005D388: 0xE3A03000,
    0x4005D38C: 0xE5853004, 0x4005D390: 0xE5943008, 0x4005D394: 0xE1A00006,
}

PTP_WORDS = {
    0x405CAC90: 0xE5945004, 0x405CAC94: 0xE1A04825, 0x405CAC98: 0xE1A04804,
    0x405CAC9C: 0xE3540000, 0x405CACA0: 0xE6FF5075, 0x405CACA4: 0x1A000022,
    0x405CACB0: 0xE59F10EC, 0x405CACB4: 0xE3A02010, 0x405CACB8: 0xE0811005,
    0x405CACBC: 0xE28D0018, 0x405CACC0: 0xE58D4014, 0x405CACC4: 0xEBE8F7B0,
    0x405CAD04: 0xE59D301C, 0x405CAD08: 0xE3A01005, 0x405CAD0C: 0xE58D3000,
    0x405CAD10: 0xE59D3020, 0x405CAD14: 0xE59D2014, 0x405CAD18: 0xE58D3004,
    0x405CAD1C: 0xE59D3024, 0x405CAD20: 0xE3020001, 0x405CAD24: 0xE58D3008,
    0x405CAD28: 0xE59D3018, 0x405CAD2C: 0xEB006F63, 0x405CAD34: 0xE3540801,
    0x405CAD38: 0x1A000007, 0x405CAD44: 0xE59F0058, 0x405CAD48: 0xE59F1134,
    0x405CAD4C: 0xE0800005, 0x405CAD50: 0xE3A02010, 0x405CAD54: 0xEBE8F78C,
    0x405CAD64: 0xE3020001, 0x405CAD68: 0xE3A01000, 0x405CAD6C: 0xEB006F53,
    0x405CAD84: 0x413E3308, 0x405CADA4: 0x40E4DF02, 0x405CAE84: 0x413E3310,
}

INIT_WORDS = {
    0x4005BE04: 0xE59F4090, 0x4005BE18: 0xE59F3098, 0x4005BE20: 0xE5843878,
    0x4005BE24: 0xE3A03E2A, 0x4005BE28: 0xE5843884, 0x4005BE2C: 0xE3A03078,
    0x4005BE30: 0xE5843888, 0x4005BE34: 0xE59F3080, 0x4005BE38: 0xE584587C,
    0x4005BE3C: 0xE584388C, 0x4005BE40: 0xE59F3078, 0x4005BE44: 0xE5845880,
    0x4005BE48: 0xE5843890, 0x4005BE4C: 0xE59F3070, 0x4005BE54: 0xE5843894,
    0x4005BE5C: 0xE59F3064, 0x4005BE64: 0xE5843898, 0x4005BE84: 0xE58438AC,
    0x4005BE88: 0xE58458B0, 0x4005BE8C: 0xE58458B4,
    0x4005BEB8: 0x40E4F158, 0x4005BEBC: 0x4005B8E4, 0x4005BEC0: 0x4005B90C,
    0x4005BEC4: 0x4005B72C, 0x4005BEC8: 0x40E62C58, 0x4005BECC: 0x4005B8C4,
    0x4005C5E0: 0x40E4E8A0, 0x4005C5E4: 0x00014994, 0x4005C5F0: 0x00014998,
}

EXFAT_WORDS = {
    0x4005F740: 0xE92D4008, 0x4005F744: 0xEB007524,
    0x4007CBFC: 0xEBFF9792, 0x4007CC5C: 0xEBFF8157,
}

ALL_WORDS = {}
for _t in (FREE_NODE_WORDS, VALIDATOR_WORDS, HOOK_WORDS, BA0_WORDS, STUB_WORDS,
           FS_UNMOUNT_WORDS, PRE_TEAR_WORDS, FREE_RES1_WORDS, FREE_RES2_WORDS,
           PTP_WORDS, INIT_WORDS, EXFAT_WORDS):
    ALL_WORDS.update(_t)

# (site, target) of every direct BL/BLX(imm) branch this report quotes.
BRANCHES = {
    0x4005C4AC: 0x4005C4C4, 0x4005C4B4: 0x4005C4D0, 0x4005C4CC: 0x4005C5D0,
    0x4005C4F4: VALIDATOR, 0x4005C50C: 0x4005C540, 0x4005C51C: 0x4005C548,
    0x4005C530: 0x4005C548, 0x4005C544: 0x4005C5BC, 0x4005C554: 0x4005C570,
    0x4005C580: 0x4005C5A0, 0x4005C594: 0x4005C5A0, 0x4005C59C: 0x4005C584,
    0x4005B924: 0x4005B9D8, 0x4005B938: 0x4005B9D8, 0x4005B93C: HOOK_FIRST_STAGE,
    0x4005B94C: 0x4005B9EC, 0x4005B958: 0x4005B998, 0x4005B980: 0x4005B9D8,
    0x4005B9A8: 0x4005B9EC, 0x4005B9AC: 0x4005B9B4, 0x4005B9B8: 0x4005B9CC,
    0x4005B9C4: 0x4005B9B0, 0x4005B9C8: 0x4005B9E4,
    0x40063BBC: 0x40063BC8, 0x40063BD4: 0x40063BF0, 0x40063BD8: 0x40063C00,
    0x40063BF8: 0x40063BDC, 0x40063BFC: 0x40063BC0,
    0x4005D27C: FREE_NODE, 0x4005D2B0: FREE_NODE, 0x40032E8C: PRE_TEAR,
    0x40032ED8: FREE_RESOURCE, 0x4005F744: 0x4007CBDC, 0x4007CBFC: PRE_TEAR,
    0x4007CC5C: FREE_RESOURCE,
    0x40062A58: 0x4005C8A8, 0x40062A84: 0x40062950,
    0x40062A9C: 0x40066884,
}

# The 16 direct BL callers of FreeNode and the value test each applies.  The
# class is derived mechanically from the words after the call (see classify()).
FREE_NODE_CALLERS = (
    0x40031E8C, 0x40032DD4, 0x40033520, 0x40033C1C, 0x40033D04, 0x40033D48,
    0x40034A44, 0x400354D4, 0x400354EC, 0x4003567C, 0x40035838, 0x4005C690,
    0x4005D27C, 0x4005D2B0, 0x40064F38, 0x4007CB38,
)

FAILS: list[str] = []


def fail(msg: str) -> None:
    FAILS.append(msg)


def _base_chk(cond: bool, msg: str) -> None:
    if not cond:
        fail(msg)


def word(sl: xhalf.Slice, va: int) -> int:
    return sl.read_u32(sl.va_to_off(va))


def ldr_lit_target(w: int, va: int) -> int | None:
    """Target of an A32 LDR-literal word, else None (U=0 handled)."""
    if (w >> 28) == 0xF or (w >> 26) & 3 != 1 or (w >> 25) & 1 or not (w >> 24) & 1:
        return None
    if (w >> 21) & 1 or not (w >> 20) & 1 or (w >> 16) & 0xF != 0xF:
        return None
    off = w & 0xFFF
    return va + 8 + (off if (w >> 23) & 1 else -off)


def classify_after_call(sl: xhalf.Slice, site: int) -> tuple[str, int | None]:
    """Classify how a FreeNode caller consumes r0 (words at site+4..+12)."""
    words = [word(sl, site + 4), word(sl, site + 8), word(sl, site + 12)]
    if 0xE3500001 in words:
        return "==1", 0xE3500001
    if 0xE3500000 in words:
        return ">=0", 0xE3500000
    return "ignored", None


def main() -> int:
    quiet = "--check" in sys.argv[1:]

    sl = xhalf.load_slice(SLICE_NAME)
    try:
        chk(sl.size == EXPECT_SIZE, "slice size %d != %d" % (sl.size, EXPECT_SIZE))
        chk(sl.sha256 == EXPECT_SHA256, "slice SHA-256 mismatch: %s" % sl.sha256)
        if FAILS:
            print("SLICE FAIL: " + "; ".join(FAILS))
            return 2

        # ---- pin every quoted word -----------------------------------------
        for va, exp in sorted(ALL_WORDS.items()):
            got = word(sl, va)
            chk(got == exp, "word %08X: got %08X want %08X" % (va, got, exp))

        # ---- recompute every quoted branch target --------------------------
        for site, target in sorted(BRANCHES.items()):
            got = xhalf.branch_target(word(sl, site), site)
            chk(got == target, "branch %08X -> %08X want %08X" % (site, got, target))

        # ---- FreeNode structure -------------------------------------------
        chk(word(sl, 0x4005C514) == 0xE5973890, "hook load is not ldr r3,[r7,#0x890]")
        chk(word(sl, 0x4005C518) == 0xE3530000, "hook null test missing")
        chk(word(sl, 0x4005C51C) == 0x0A000009, "hook-null branch missing")
        chk(word(sl, 0x4005C520) == 0xE1A00008, "arg0 is not r8 (rec)")
        chk(word(sl, 0x4005C524) == 0xE1A01004, "arg1 is not r4 (node)")
        chk(word(sl, 0x4005C528) == 0xE12FFF33, "hook call is not blx r3")
        chk(word(sl, 0x4005C52C) == 0xE2505000, "return not tested with subs r5,r0,#0")
        chk(word(sl, 0x4005C530) == 0xAA000004, "return test is not bge (>=0)")
        chk(word(sl, 0x4005C5D0) == 0xE1A00005, "FreeNode does not return r5")
        chk(word(sl, 0x4005C4FC) == 0xE1A0A007, "sl is not the VFS base")

        # The slot load bases on VFS + 32*k; record 0 (k=0) is [VFS+0x890].
        chk(word(sl, 0x4005C4D0) == 0xE59F7108, "VFS base load word changed")
        chk(ldr_lit_target(0xE59F7108, 0x4005C4D0) == 0x4005C5E0,
            "VFS literal target arithmetic changed")
        chk(word(sl, 0x4005C5E0) == VFS, "VFS literal is not 0x40E4E8A0")

        # Lock held across the hook: lock at [VFS+0x14994], unlock [VFS+0x14998].
        chk(word(sl, 0x4005C5E4) == 0x00014994, "lock offset literal changed")
        chk(word(sl, 0x4005C5F0) == 0x00014998, "unlock offset literal changed")
        chk(word(sl, 0x4005C4E4) == 0xE12FFF33, "lock call is not blx")
        chk(word(sl, 0x4005C5CC) == 0xE12FFF32, "unlock call is not blx")

        # ---- the installed hook -------------------------------------------
        chk(word(sl, HOOK_G) == 0xE92D4038, "hook prologue changed")
        chk(word(sl, 0x4005B93C) == 0xEB002097, "hook does not call 0x40063BA0")
        chk(word(sl, 0x4005B9EC) == 0xE3A00001, "hook success return is not 1")
        chk(word(sl, 0x4005B9DC) == 0xE3E00000, "hook failure return is not -1")
        chk(word(sl, 0x4005B9F0) == 0xE8BD8038, "hook epilogue changed")

        # ---- validator -----------------------------------------------------
        chk(word(sl, 0x4005C168) == 0xE3E00000, "validator failure return is not -1")
        chk(word(sl, 0x4005C170) == 0xE3A00001, "validator success return is not 1")
        chk(word(sl, 0x4005C0EC) == 0xE0834281, "validator slot base changed")

        # ---- the 16 FreeNode callers --------------------------------------
        idx = xhalf.FunctionIndex()
        classes = {}
        for site in FREE_NODE_CALLERS:
            got = xhalf.branch_target(word(sl, site), site)
            chk(got == FREE_NODE, "site %08X does not BL FreeNode" % site)
            cls, test = classify_after_call(sl, site)
            classes[site] = cls
            if cls == "==1":
                nxt = word(sl, site + 8)
                chk(nxt == 0x0A000005, "==1 site %08X is not followed by beq" % site)
        eq1 = [s for s, c in classes.items() if c == "==1"]
        ge0 = [s for s, c in classes.items() if c == ">=0"]
        ign = [s for s, c in classes.items() if c == "ignored"]
        chk(len(FREE_NODE_CALLERS) == 16, "caller census is not 16")
        chk(eq1 == [0x40064F38], "expected exactly one ==1 caller at 0x40064F38, got %r" % eq1)
        chk(len(ge0) >= 8, "unexpectedly few >=0 callers: %r" % ge0)
        chk(len(ign) >= 4, "unexpectedly few ignored callers: %r" % ign)

        # ---- installed-slot provenance ------------------------------------
        chk(word(sl, 0x4005BE40) == 0xE59F3078, "initializer +0x890 literal load changed")
        chk(ldr_lit_target(0xE59F3078, 0x4005BE40) == 0x4005BEC0,
            "initializer +0x890 literal target arithmetic changed")
        chk(word(sl, 0x4005BEC0) == HOOK_G, "initializer does not install 0x4005B90C")
        chk(word(sl, 0x4005BE48) == 0xE5843890, "initializer store is not [r4,#0x890]")
        chk(word(sl, 0x4005BE8C) == 0xE58458B4, "record-1 +0x8B4 store changed")

        # Scoped slot census: base register loaded from the VFS literal within
        # 0xA0 bytes.  Expect one store (the initializer) and one load
        # (FreeNode).  Blind spots: base built by other means, longer windows.
        vfs_literals = {}
        for off in range(0, sl.size, 4):
            va = sl.off_to_va(off)
            w = sl.read_u32(off)
            if (w & 0x0F7F0000) == 0x051F0000:  # ldr Rt,[pc,#imm], cond AL
                tgt = va + 8 + (w & 0xFFF)
                if tgt + 4 <= 0x40000000 + sl.size and 0x40000000 <= tgt:
                    if word(sl, tgt) == VFS:
                        vfs_literals[va] = (w >> 12) & 0xF
        stores = []
        loads = []
        for off in range(0, sl.size, 4):
            va = sl.off_to_va(off)
            w = sl.read_u32(off)
            if (w & 0x0C000000) != 0x04000000 or (w & 0xFFF) != 0x890:
                continue
            rn = (w >> 16) & 0xF
            is_load = (w >> 20) & 1
            for la, rt in vfs_literals.items():
                if rt == rn and 0 <= va - la <= 0xA0:
                    (loads if is_load else stores).append(va)
                    break
        chk(stores == [0x4005BE48], "scoped +0x890 store census: %r" % stores)
        chk(loads == [0x4005C514], "scoped +0x890 load census: %r" % loads)

        # ---- target classes ----------------------------------------------
        chk(word(sl, STUB_ONE) == 0xE3A00001 and word(sl, STUB_ONE + 4) == 0xE12FFF1E,
            "0x4006802C is not mov r0,#1; bx lr")
        chk(word(sl, STUB_ONE_ALT) == 0xE3A00001 and word(sl, STUB_ONE_ALT + 4) == 0xE12FFF1E,
            "0x4007C804 is not mov r0,#1; bx lr")
        chk(word(sl, STUB_ZERO) == 0xE3A00000 and word(sl, STUB_ZERO + 4) == 0xE12FFF1E,
            "0x40059634 is not mov r0,#0; bx lr")
        chk(word(sl, NEG_STUB) == 0xE3E00000 and word(sl, NEG_STUB + 4) == 0xE12FFF1E,
            "0x40012A10 is not mvn r0,#0; bx lr")
        for va, size in ((STUB_ONE, 8), (STUB_ONE_ALT, 8), (NEG_STUB, 8)):
            rec = idx.by_addr(va)
            chk(rec is not None and rec.get("size") == size,
                "target %08X is not an indexed %d-byte entry" % (va, size))
        chk(idx.by_addr(STUB_ZERO) is None, "0x40059634 unexpectedly indexed")

        # ---- class (c): no indexed pure marker stub ------------------------
        marker_scan = "SKIP (capstone unavailable)"
        try:
            import capstone  # noqa: WPS433
        except ImportError:
            capstone = None
        if capstone is not None:
            md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            cands = []
            for r in idx.all():
                va = r.get("addr")
                size = r.get("size") or 0
                if not va or not (8 <= size <= 200):
                    continue
                try:
                    ins = list(md.disasm(sl.read(sl.va_to_off(va), size), va))
                except Exception:
                    continue
                if len(ins) < 2:
                    continue
                retpos = None
                for k, i in enumerate(ins):
                    if i.mnemonic == "bx" and i.op_str == "lr":
                        retpos = k
                        break
                    if i.mnemonic == "pop" and "pc" in i.op_str:
                        retpos = k
                        break
                if retpos is None:
                    continue
                body = ins[: retpos + 1]
                if any(i.mnemonic in ("bl", "blx") for i in body):
                    continue
                r0w = [i for i in body if i.mnemonic in ("mov", "movw")
                       and i.op_str.startswith("r0")]
                if not r0w or r0w[-1].op_str != "r0, #1":
                    continue
                stores = [i.op_str for i in body
                          if i.mnemonic in ("str", "strb", "strh")]
                if not any("[r1" in st for st in stores):
                    continue
                if any("[r0" in st for st in stores):
                    continue
                cands.append(va)
            marker_scan = "%d candidate(s)" % len(cands)
            chk(not cands, "unexpected marker candidates: %r" % cands[:8])
        else:
            marker_scan = "SKIP (capstone unavailable)"

        # ---- window arithmetic --------------------------------------------
        def off_of(va: int) -> int:
            return va - REC

        chk(off_of(0x40E4F11C) == FREE_HEAD_OFF, "free-head offset arithmetic")
        chk(off_of(0x40E4F120) == INUSE_HEAD_OFF, "in-use-head offset arithmetic")
        chk(off_of(0x40E4F12C) == C4_OFF, "C4 slot offset arithmetic")
        chk(off_of(0x40E4F130) == G_OFF, "+0x890 slot offset arithmetic")
        chk(off_of(0x40E4F134) == F_OFF, "+0x894 slot offset arithmetic")
        chk(off_of(0x40E4F138) == S1_OFF, "+0x898 offset arithmetic")
        chk(REC + 0xFFFF + 16 == WINDOW_END, "window end arithmetic")
        chk(G_OFF - C4_OFF == 4 and F_OFF - G_OFF == 4 and S1_OFF - F_OFF == 4,
            "16-byte block is not four consecutive words")

        # ---- 0x1027 handler ----------------------------------------------
        chk(word(sl, 0x405CAD34) == 0xE3540801, "write-arm hi16 test changed")
        chk(word(sl, 0x405CAD4C) == 0xE0800005, "write dst arithmetic changed")
        chk(word(sl, 0x405CAD50) == 0xE3A02010, "write length is not 0x10")
        chk(ldr_lit_target(0xE59F0058, 0x405CAD44) == 0x405CADA4,
            "write dst literal arithmetic changed")
        chk(word(sl, 0x405CADA4) == REC, "window base literal is not 0x40E4DF02")
        chk(ldr_lit_target(0xE59F1134, 0x405CAD48) == 0x405CAE84,
            "write src literal arithmetic changed")
        chk(word(sl, 0x405CAE84) == 0x413E3310, "write payload buffer literal changed")
        chk(ldr_lit_target(0xE59F10EC, 0x405CACB0) == 0x405CADA4,
            "Send src literal arithmetic changed")
        chk(word(sl, 0x405CAD20) == 0xE3020001, "Send reply is not 0x2001")
        chk(word(sl, 0x405CAD64) == 0xE3020001, "Write reply is not 0x2001")
        chk(word(sl, 0x405CAD68) == 0xE3A01000, "Write reply is not zero-parameter")

        # ---- report -------------------------------------------------------
        if not quiet:
            print("=" * 78)
            print("T-234  VFS +0x890 (FreeNode) consumer -- contract, ranking, round")
            print("=" * 78)
            print("slice : %s  %d B  sha256 %s" % (SLICE_NAME, sl.size, sl.sha256))
            print("VFS   : 0x%08X   window base 0x%08X [0x%08X,0x%08X)"
                  % (VFS, REC, REC, WINDOW_END))
            print()
            print("(a) CONTRACT")
            print("  call site     : 0x4005C528  blx r3   (r3 = [rec + 32k + 0x890])")
            print("  args          : r0 = rec (r8), r1 = node (r4); r2 = node (incidental)")
            print("  lr            : 0x4005C52C   sp = FreeNode frame (8 regs)")
            print("  live          : r4=node  r5=validator rc  r6=k  r7=sl=VFS  r8=rec")
            print("  lock          : VFS+0xC locked via [VFS+0x14994] across the call")
            print("  return        : subs r5,r0,#0 ; bge  -> signed r0 >= 0")
            print("  propagation   : FreeNode returns r5 = hook r0")
            print("  binding test  : 0x40064F3C  cmp r0,#1 ; beq  -> one caller wants 1")
            print("  installed     : 0x4005B90C returns 1 (root and non-root success),")
            print("                  -1 on three assertion paths")
            print("  root case     : only 0x40063BA0(rec,node) runs, then return 1")
            print()
            print("  FreeNode caller return-use census (%d sites):" % len(classes))
            for site in FREE_NODE_CALLERS:
                print("    0x%08X  %s" % (site, classes[site]))
            print()
            print("(b) RANKING")
            print("  1  0x4006802C  mov r0,#1; bx lr   LOW          recommended")
            print("  2  0x40059634  mov r0,#0; bx lr   LOW-MEDIUM   fails the ==1 caller")
            print("  3  0x40063BA0  installed stage 1  MEDIUM       can return -1; callback")
            print("  X  0x4005B8E4  C4 worker          HIGH         returns node; memsets links")
            print("  c  readable marker class          EMPTY        %s" % marker_scan)
            print("  -  0x40012A10  mvn r0,#0; bx lr   MEDIUM       negative probe only")
            print()
            print("(c) ROUND BLOCK at off 0x%04X (VA 0x%08X)" % (C4_OFF, REC + C4_OFF))
            print("  window off 0x%04X : C4      = 0x4005B8E4  (unchanged)" % C4_OFF)
            print("  window off 0x%04X : +0x890  = 0x4006802C  (TARGET)" % G_OFF)
            print("  window off 0x%04X : +0x894  = 0x4005B72C  (unchanged)" % F_OFF)
            print("  window off 0x%04X : +0x898  = 0x40E62C58  (unchanged)" % S1_OFF)
            print("  write params      : [0x0001%04X, 0x4005B8E4, 0x4006802C,"
                  " 0x4005B72C, 0x40E62C58]" % C4_OFF)
            print("  restore params    : [0x0001%04X, 0x4005B8E4, 0x4005B90C,"
                  " 0x4005B72C, 0x40E62C58]" % C4_OFF)
            print()
            print("  predicted post-event (one-free case):")
            print("    free head = pre-event in-use head U0 (the freed root R)")
            print("    in-use head = [U0]  (R->next)")
            print("    free count +1, in-use count -1 (window-bounded walks)")
            print()
        if FAILS:
            for msg in FAILS:
                print("FAIL: " + msg)
        print("%d PASS, %d FAIL" % (_checks[0], len(FAILS)))
        return 0 if not FAILS else 1
    finally:
        sl.close()


_checks = [0]


def _counted_chk(cond: bool, msg: str) -> None:
    _checks[0] += 1
    _base_chk(cond, msg)


# Re-bind the counting wrapper (kept simple: module-level counter).
chk = _counted_chk  # type: ignore[assignment]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print("EXIT 2: %s" % exc)
        sys.exit(2)
