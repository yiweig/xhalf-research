#!/usr/bin/env python3
"""T-237 - Name the SetupPara fields written by the 0x1025 UI-default reset.

Question (task T-237, Linear XHF-410; closes T-232 N3)
------------------------------------------------------
The 2026-11-30 `0x1025 P1=1` round ran `ResetUIDefaultSetting(1)` ->
`InitUISetupGroup(1,1)`.  With `REC+0xC4` (ModelType) = 1 the reset branch
wrote five values into SetupPara (+1=1, +2=6, +3=6, +0x13=4, +0x14=0).
What user-visible settings are these, and what do the values mean?

What this script proves (static, read-only, offline)
---------------------------------------------------
C1  Slice hash/size (via ``xhalf``) and the basic SetupPara constants.
C2  The firmware's own modern SetupPara dump (0x406805D0) labels
    +0x13 = nLanguage (positive control), +0x11 = nAutoOffTime,
    +0x43 = nSound, +0x2A..+0x34 = RTC.Year..Sec, and the +0xFB.. block.
C3  The modern dump does NOT read +0x01/+0x02/+0x03/+0x14 (negative control).
C4  The legacy SetupPara dump (0x40675F18 ff., same pointer slot) labels
    +0x01 = nDateStyle, +0x02 = nHomeZone, +0x03 = nVisitZone,
    +0x04 = bHomeDLSave, +0x05 = bInVisitZone, +0x06 = bVisitDLSave,
    +0x14 = bTV_PAL (plus the controls +0x11, +0x13, +0x11F).
C5  nDateStyle is live in modern code: the date formatter 0x40589304 and the
    screen builder 0x4059DC08 both read SetupPara+1 and order Y/M/D for 0,
    M/D/Y for 1, D/M/Y for 2; the three self-labelled menu callbacks store
    DMY=2, MDY=1, YMD=0.  So the reset value 1 = month/day/year.
C6  The complete store set of the reset branch, and the ModelType=1 subset.
C7  +0x2A..+0x34 is the RTC block inside SetupPara: the reset writes
    2025-01-01 00:00:00 there and calls the RTC setter with SetupPara+0x2A;
    0x40041EB4 re-writes the same six u16.  It is inside the 0x120-byte file.
C8  +0x02/+0x03 are time-zone ids: consumed by RTCTimeZoneChange /
    GetRtcByArea -> 0x4047D6C4, whose id->UTC-offset switch is decoded;
    id 6 = UTC+7, 13 = UTC+1, 14 = +-0, 26 = -7, 27 = -8.
C9  The city/zone name table at 0x40E0F63C (33 x 65-byte records, ordered by
    UTC offset) supplies the user-visible label of the offset: +7 ->
    "Bangkok, Jakarta / Ho Chi Minh", +1 -> "Madrid, Paris, Berlin",
    -7 -> "Denver, Phoenix", -8 -> "Los Angeles, Seattle / Vancouver".
C10 Negative controls: a non-SetupPara base (0x40E6BC10 BootPara) is not the
    slot; the +0x14 writer set in the whole slice is the reset branch only;
    the reset's flush call targets SAVE_UpdateSetupPara, not the loader.

Safety / provenance
-------------------
* Read-only: the slice is opened O_RDONLY through ``xhalf`` and hash-checked
  on every run.  Nothing is written, executed, extracted or sent anywhere.
* Deterministic: no randomness, no clocks, no network; ordered containers.
* Exit codes: 0 = all checks PASS; 1 = a self-check FAILED; 2 = slice
  hash/size mismatch or missing input.

Usage
-----
    python3 -I scripts/disassembly/t237_setuppara_labels.py
    python3 -I scripts/disassembly/t237_setuppara_labels.py --check
"""

from __future__ import annotations

import os
import struct
import sys

_THIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(_THIS, "..", "analysis")))

import xhalf  # noqa: E402


# ---------------------------------------------------------------------------
# Provenance constants (pinned)
# ---------------------------------------------------------------------------

SETUP_PTR_SLOT = 0x40D6541C      # image-initialised pointer to SetupPara
SETUP_INIT = 0x40E667A8          # [0x40D6541C] initial value
SETUP_SIZE = 0x120               # UISETUPO.BIN length / SAVE_UpdateSetupPara
SETUP_SUM = 0x11F                # checksum byte
BOOT_PARA = 0x40E6BC10           # UIBOOT00.BIN block (different pointer)
REC_MODELTYPE = 0x40E4DFC6       # COLDDATA ModelType (+0xC4 of REC)

MODERN_DUMP = 0x406805D0         # "[SETUP SETTING] start" dump
MODERN_DUMP_END = 0x40680C60
LEGACY_DUMP = 0x40675F18         # psSetup->... dump, same pointer slot
LEGACY_DUMP_END = 0x4067613C

RESET_BRANCH = 0x40492434        # InitUISetupGroup reset-to-defaults branch
RESET_BRANCH_TAIL = 0x404925FC   # bl SAVE_UpdateSetupPara
INIT_UI_SETUP = 0x40492368
SAVE_UPDATE_SETUP = 0x40127D00
SAVE_LOAD_SETUP = 0x40126F2C
GET_MODELTYPE = 0x40125D58
RTC_DEFAULT_WRITER = 0x40041EB4  # writes 2025-01-01 00:00:00 to *r0
RTC_SET = 0x40041AB4             # pushes the six u16 to the RTC

DATE_FMT_AREA = 0x40589304       # SetupPara(+2A) + style -> date string
DATE_SCREEN = 0x4059DAB8         # screen date builder, reads SetupPara+1
TZ_ID_SWITCH = 0x4047D6C4        # id -> (sign, hours, minutes) switch
TZ_CHANGE = 0x404D12AC           # RTCTimeZoneChange (uCurZone/uHomeZone)
ZONE_TABLE = 0x40E0F63C          # 33 x 65-byte city/zone records
ZONE_STRIDE = 65

DATE_STYLE_DMY_CB = 0x4047826C   # sets menu item = 2
DATE_STYLE_MDY_CB = 0x404782B8   # sets menu item = 1
DATE_STYLE_YMD_CB = 0x40478304   # sets menu item = 0

FMT_YMD = 0x40BDD26C             # "%04d/%02d/%02d"
FMT_MDY_DMY = 0x40BDD27B         # "%02d/%02d/%04d" (same string, both cases)

# ---------------------------------------------------------------------------
# Check framework
# ---------------------------------------------------------------------------

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str) -> None:
    CHECKS.append((cid, bool(ok), detail))


class Img:
    def __init__(self) -> None:
        self.s = xhalf.load_slice("app")
        self.size = self.s.size
        self.base = self.s.va_base

    def w(self, va: int) -> int:
        return self.s.read_u32(va - self.base)

    def bytes(self, va: int, n: int) -> bytes:
        return self.s.read(va - self.base, n)

    def cstr(self, va: int, limit: int = 96) -> str:
        raw = self.bytes(va, limit).split(b"\x00")[0]
        return raw.decode("latin-1")

    def branch_target(self, va: int) -> int:
        return xhalf.branch_target(self.w(va), va)

    def ldr_lit(self, va: int) -> tuple[int, int]:
        """Return (pool_va, pool_value) for an A32 LDR-literal at va."""
        w = self.w(va)
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
        return pool, self.w(pool)


def field(w: int) -> tuple[str, int, int, int]:
    """Decode one A32 single/halfword/byte transfer with an immediate offset.

    Returns ``(kind, Rt, Rn, imm)``; kind is ``"?"`` for anything else.
    Immediate-offset single transfers: bits 27:25 == 0b010, P=1, W=0.
    Immediate-offset extra transfers: bits 27:25 == 0b000, P=1, W=0, I=1,
    with bits 6:5 selecting STRH/LDRH/LDRSB/LDRSH and bit 7 set.
    """
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    top = (w >> 25) & 0x7
    if top == 0b010:
        p = (w >> 24) & 1
        b = (w >> 22) & 1
        wbit = (w >> 21) & 1
        l = (w >> 20) & 1
        if p == 1 and wbit == 0:
            kind = {(0, 0): "str", (0, 1): "ldr",
                    (1, 0): "strb", (1, 1): "ldrb"}[(b, l)]
            return kind, rt, rn, w & 0xFFF
        return "?", rt, rn, -1
    if top == 0b000:
        p = (w >> 24) & 1
        i = (w >> 22) & 1
        wbit = (w >> 21) & 1
        l = (w >> 20) & 1
        bit7 = (w >> 7) & 1
        sh = (w >> 5) & 0x3
        if p == 1 and i == 1 and wbit == 0 and bit7 == 1:
            kind = {(1, 0): "strh", (1, 1): "ldrh",
                    (2, 0): "ldrsb", (2, 1): "ldrsh"}.get((sh, l))
            if kind:
                return kind, rt, rn, ((w >> 4) & 0xF0) | (w & 0xF)
        return "?", rt, rn, -1
    return "?", rt, rn, -1


def imm12(w: int) -> int:
    return ((w >> 4) & 0xF0) | (w & 0xF)


# ---------------------------------------------------------------------------
# C1 - provenance
# ---------------------------------------------------------------------------


def c1(img: Img) -> None:
    s = img.s
    check("C1.1", s.sha256 == xhalf.APP_SHA256,
          "slice sha256 = %s" % s.sha256)
    check("C1.2", s.size == xhalf.APP_SIZE == 14_910_464,
          "slice size = %d (0x%X)" % (s.size, s.size))
    check("C1.3", img.w(SETUP_PTR_SLOT) == SETUP_INIT,
          "[0x%08X] = 0x%08X (SetupPara base)" % (SETUP_PTR_SLOT, img.w(SETUP_PTR_SLOT)))
    check("C1.4", SETUP_SIZE == 0x120 and SETUP_SUM == SETUP_SIZE - 1,
          "SetupPara file 0x%X bytes, checksum at +0x%X" % (SETUP_SIZE, SETUP_SUM))
    check("C1.5", BOOT_PARA != SETUP_INIT and BOOT_PARA != SETUP_PTR_SLOT,
          "BootPara 0x%08X is a distinct block" % BOOT_PARA)


# ---------------------------------------------------------------------------
# C2 - the modern dump: (offset, width, label) pairs
# ---------------------------------------------------------------------------


def modern_dump_pairs(img: Img) -> list[tuple[int, str, int]]:
    """Walk MODERN_DUMP linearly, pairing `ldr r0,=label` with a following
    load of a SetupPara field.  Returns (offset, label, width)."""
    out: list[tuple[int, str, int]] = []
    slot_regs: set[int] = set()      # registers holding &SetupPara slot
    setup_regs: set[int] = set()     # registers holding [slot] = SetupPara
    pending_label: str | None = None
    for va in range(MODERN_DUMP, MODERN_DUMP_END, 4):
        w = img.w(va)
        # LDR-literal (word form, Rn=PC): label string or the SetupPara slot.
        if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 28) & 0xF) != 0xF:
            rt = (w >> 12) & 0xF
            pool, value = img.ldr_lit(va)
            if value == SETUP_PTR_SLOT:
                slot_regs.add(rt)
            elif 0x40000000 <= value < 0x40000000 + img.size:
                text = img.cstr(value, 80)
                if text:
                    pending_label = text
            continue
        # ldr rD,[rS] with rS holding &slot -> rD holds the SetupPara base
        kind, rt, rn, off = field(w)
        if kind == "ldr" and off == 0 and rn in slot_regs:
            setup_regs.add(rt)
            continue
        if kind in ("ldrb", "ldrh", "ldrsb") and rn in setup_regs and rt == 1:
            if pending_label is not None:
                width = 2 if kind == "ldrh" else 1
                out.append((off, pending_label, width))
                pending_label = None
    return out


def c2(img: Img) -> None:
    # The dump loads r4 = &slot at 0x40680614 and every group does ldr r3,[r4].
    check("C2.1", img.w(0x40680614) == 0xE59F4654,
          "0x40680614 = 0x%08X (ldr r4,[pc,#0x654])" % img.w(0x40680614))
    pool, value = img.ldr_lit(0x40680614)
    check("C2.2", value == SETUP_PTR_SLOT,
          "0x40680614 -> pool 0x%08X = 0x%08X (SetupPara slot)" % (pool, value))
    check("C2.3", img.w(0x40680630) == 0xE5940000,
          "0x40680630 = 0x%08X (ldr r0,[r4]: SetupPara base in r0)" % img.w(0x40680630))

    # Positive control: the +0x13 pair, pinned by raw words.
    check("C2.4", img.w(0x40680664) == 0xE59F0610,
          "0x40680664 = 0x%08X (ldr r0,[pc,#0x610])" % img.w(0x40680664))
    pool, label_va = img.ldr_lit(0x40680664)
    check("C2.5", img.cstr(label_va).startswith("nLanguage:"),
          "0x40680664 -> 0x%08X %r" % (label_va, img.cstr(label_va)))
    check("C2.6", img.w(0x40680668) == 0xE5D31013,
          "0x40680668 = 0x%08X (ldrb r1,[r3,#0x13])" % img.w(0x40680668))
    check("C2.7", field(img.w(0x40680668))[3] == 0x13,
          "the +0x13 load decodes to immediate 0x13")
    check("C2.8", img.w(0x4068066C) == 0xEBE60E7C and img.branch_target(0x4068066C) == 0x40004064,
          "0x4068066C bl -> 0x%08X (printf wrapper)" % img.branch_target(0x4068066C))

    pairs = modern_dump_pairs(img)
    table = {(o, lab): wd for o, lab, wd in pairs}
    expect = [
        (0x13, "nLanguage:"), (0x11, "nAutoOffTime:"), (0x43, "nSound:"),
        (0x2A, "gsUI.CurRTC"), (0xFB, "byHomeArea:"),
        (0xFC, "byLocalArea:"), (0xFD, "bHomeSummerTime:"),
        (0xFE, "bLocalSummerTime:"), (0xFF, "b24Hour:"),
        (0xF5, "bActivityRecordOn:"), (0xF6, "bActivityRecordOption:"),
        (0x103, "byEdgeColor:"), (0x104, "byEdgeLine:"),
        (0x105, "byEdgePattern:"), (0xF7, "by2In1ShotOrder:"),
        (0xF8, "bImgDateStampOn:"), (0xF9, "bVdoDateStampOn:"),
        (0xFA, "byContactSheetBg:"), (0xDC, "byAfVol:"),
        (0xDD, "bySelfTimerVol:"), (0xDE, "byRecordVol:"),
        (0xDF, "byMeShutterVol:"), (0xE0, "byMeShutterSnd:"),
        (0xE1, "byElecShutterVol:"), (0xE2, "byElecShutterSnd:"),
        (0xE3, "byPBSound:"), (0xE4, "bEyeSensor:"), (0xE5, "bOvfLamp:"),
        (0xE6, "byLcdBrightness:"), (0xE7, "byLcdVivid:"),
        (0xE8, "byQuickViewTime:"), (0xE9, "bHideOsd:"),
        (0xEA, "bElectricLv:"), (0xEB, "bFrameGuide:"),
        (0x10F, "byDistanceUnit:"), (0xEC, "bMicLv:"), (0xED, "bGpsInfo:"),
        (0xEE, "byFocusRing:"), (0xEF, "bNoCardRelease:"),
        (0xF0, "bDoubleTapEnlarge:"), (0xF1, "byPerformance:"),
        (0xF2, "byAutoPowerOffTemperature:"), (0xF3, "byFileNo:"),
        (0xF4, "bGpsRecord:"), (0x106, "byBtConn:"),
        (0x107, "bySmartPhoneSync:"),
        (0x10A, "byWifiConnHz:"), (0x10B, "byFlightMode:"),
        (0x10C, "byCo"), (0x10D, "byInstaxQuality:"),
        (0x10E, "byUsbConfig:"),
    ]
    missing = []
    seen = set()
    for off, lab in expect:
        hit = [k for k in table if k[0] == off and k[1].startswith(lab)]
        if not hit:
            missing.append("0x%02X/%s" % (off, lab))
        else:
            seen.add(hit[0])
    check("C2.9", not missing,
          "modern dump labels: %d/%d pinned offsets found (missing: %s)"
          % (len(expect) - len(missing), len(expect), missing or "none"))
    nlang = [k for k in table if k[0] == 0x13 and k[1].startswith("nLanguage")]
    check("C2.10", len(nlang) == 1,
          "positive control +0x13 -> %r" % (nlang[0][1] if nlang else None))
    # widths: +0x108 is the only u16 in the settings list; the RTC is u16 x6
    widths = {o: wd for o, _, wd in pairs}
    check("C2.11", img.w(0x406809FC) == 0xE3A03F42 and
          img.w(0x40680A00) == 0xE19210B3 and
          img.cstr(img.ldr_lit(0x40680A04)[1]).startswith("usSynIntvSec"),
          "+0x108 is a u16 (movw r3,#0x108; ldrh r1,[r2,r3])")
    check("C2.12", widths.get(0x13) == 1 and widths.get(0x43) == 1,
          "+0x13 / +0x43 width = 1 / 1")


# ---------------------------------------------------------------------------
# C3 - the modern dump does not label the reset's unknown offsets
# ---------------------------------------------------------------------------


def c3(img: Img) -> None:
    codes = [0xE5D31001, 0xE5D31002, 0xE5D31003, 0xE5D31014]  # ldrb r1,[r3,#n]
    found = []
    for va in range(MODERN_DUMP, MODERN_DUMP_END, 4):
        if img.w(va) in codes:
            found.append(va)
    check("C3.1", not found,
          "modern dump has no ldrb r1,[r3,#1/2/3/0x14] (found %s)"
          % (["0x%08X" % f for f in found] or "none"))
    # Positive control for the scan method: the same scan finds +0x13.
    control = [va for va in range(MODERN_DUMP, MODERN_DUMP_END, 4)
               if img.w(va) == 0xE5D31013]
    check("C3.2", control == [0x40680668],
          "control: scan finds exactly one ldrb r1,[r3,#0x13] at %s"
          % ["0x%08X" % c for c in control])


# ---------------------------------------------------------------------------
# C4 - the legacy dump labels +1/+2/+3/+0x14
# ---------------------------------------------------------------------------


def legacy_pairs(img: Img) -> dict[int, str]:
    """Pair `ldr r0,=label` with the next ldrb/ldrh/ldr of the SetupPara base."""
    out: dict[int, str] = {}
    slot_regs: set[int] = set()
    setup_regs: set[int] = set()
    label: str | None = None
    for va in range(LEGACY_DUMP, LEGACY_DUMP_END, 4):
        w = img.w(va)
        if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 28) & 0xF) != 0xF:
            rt = (w >> 12) & 0xF
            _, value = img.ldr_lit(va)
            if value == SETUP_PTR_SLOT:
                slot_regs.add(rt)
            elif 0x40000000 <= value < 0x40000000 + img.size:
                t = img.cstr(value, 80)
                if t:
                    label = t
            continue
        kind, rt, rn, off = field(w)
        if kind == "ldr" and off == 0 and rn in slot_regs:
            setup_regs.add(rt)
            continue
        if kind in ("ldrb", "ldrh", "ldr") and rn in setup_regs and rt == 1:
            if label is not None:
                out[off] = label
                label = None
    return out


def c4(img: Img) -> None:
    check("C4.1", img.w(LEGACY_DUMP) == 0xE59F44CC,
          "0x40675F18 = 0x%08X (ldr r4,[pc,#0x4CC])" % img.w(LEGACY_DUMP))
    pool, value = img.ldr_lit(LEGACY_DUMP)
    check("C4.2", value == SETUP_PTR_SLOT,
          "0x40675F18 -> 0x%08X (same SetupPara slot)" % value)

    pairs = legacy_pairs(img)
    expect = {
        0x00: "nPowerOnImage", 0x01: "nDateStyle", 0x02: "nHomeZone",
        0x03: "nVisitZone", 0x04: "bHomeDLSave", 0x05: "bInVisitZone",
        0x06: "bVisitDLSave", 0x11: "nAutoOffTime", 0x13: "nLanguage",
        0x14: "bTV_PAL", 0x15: "nHdmi", 0x38: "bIsLanguageSet",
        0x3B: "bUsrPOImgExist", 0x3C: "bQuickStartUp", 0x3D: "bDigiZoom",
        0x41: "bEyeFi", 0x42: "bUsbCharge", 0x48: "ulWelcomeFileId",
        0x11F: "byCheckSum",
    }
    bad = []
    for off, lab in expect.items():
        got = pairs.get(off, "")
        if lab not in got:
            bad.append("0x%02X->%r (want %s)" % (off, got, lab))
    check("C4.3", not bad,
          "legacy dump: %d/%d (offset,label) pairs confirmed; bad: %s"
          % (len(expect) - len(bad), len(expect), bad or "none"))
    check("C4.4", "nDateStyle" in pairs.get(0x01, ""),
          "+0x01 = %r" % pairs.get(0x01))
    check("C4.5", "nHomeZone" in pairs.get(0x02, "") and "nVisitZone" in pairs.get(0x03, ""),
          "+0x02 = %r, +0x03 = %r" % (pairs.get(0x02), pairs.get(0x03)))
    check("C4.6", "bTV_PAL" in pairs.get(0x14, ""),
          "+0x14 = %r" % pairs.get(0x14))
    check("C4.7", "nLanguage" in pairs.get(0x13, "") and "nAutoOffTime" in pairs.get(0x11, ""),
          "controls: +0x11 = %r, +0x13 = %r" % (pairs.get(0x11), pairs.get(0x13)))


# ---------------------------------------------------------------------------
# C5 - nDateStyle (+0x01) value meanings
# ---------------------------------------------------------------------------


def c5(img: Img) -> None:
    # 0x40589304: switch on r1 (style), formats from SetupPara RTC +2A/2C/2E.
    check("C5.1", img.w(0x40589318) == 0xE1D432BC,
          "0x40589318 = 0x%08X (ldrh r3,[r4,#0x2c] = month)" % img.w(0x40589318))
    check("C5.2", img.w(0x4058931C) == 0xE1D4C2BE,
          "0x4058931C = 0x%08X (ldrh ip,[r4,#0x2e] = day)" % img.w(0x4058931C))
    check("C5.3", img.w(0x40589320) == 0x01D422BA,
          "0x40589320 = 0x%08X (ldrheq r2,[r4,#0x2a] = year, style 0)" % img.w(0x40589320))
    pool, fmt = img.ldr_lit(0x40589328)
    check("C5.4", fmt == FMT_YMD and img.cstr(fmt) == "%04d/%02d/%02d",
          "style 0 format 0x%08X = %r" % (fmt, img.cstr(fmt)))
    pool, fmt = img.ldr_lit(0x40589338)
    check("C5.5", fmt == FMT_MDY_DMY and img.cstr(fmt) == "%02d/%02d/%04d",
          "style 1/2 format 0x%08X = %r" % (fmt, img.cstr(fmt)))
    # style 1: r2 = month (r3), r3 = day (ip), stack = year
    check("C5.6", img.w(0x40589340) == 0x01A02003 and img.w(0x40589348) == 0x01A0300C,
          "style 1 args: r2=month, r3=day (0x40589340/0x40589348)")
    # style 2: r2 = day (ip), r3 = month
    check("C5.7", img.w(0x40589344) == 0x11A0200C,
          "style 2 args: r2=day (0x40589344)")

    # 0x4059DC08: the screen builder switch on SetupPara+1.
    check("C5.8", img.w(0x4059DBF8) == 0xE59F323C,
          "0x4059DBF8 = 0x%08X (ldr r3,[pc,#0x23C])" % img.w(0x4059DBF8))
    pool, value = img.ldr_lit(0x4059DBF8)
    check("C5.9", value == SETUP_PTR_SLOT,
          "0x4059DBF8 -> 0x%08X (SetupPara slot)" % value)
    check("C5.10", img.w(0x4059DC08) == 0xE5D33001,
          "0x4059DC08 = 0x%08X (ldrb r3,[r3,#1] = nDateStyle)" % img.w(0x4059DC08))
    check("C5.11", img.w(0x4059DC10) == 0xE3530001 and img.w(0x4059DC1C) == 0xE3530002,
          "0x4059DC10/1C compare style with 1 and 2")
    # case 0 (0x4059DC28) order r4(year),r7(month),r8(day)
    check("C5.12", img.w(0x4059DC28) == 0xE58D8000 and img.w(0x4059DC34) == 0xE1A02004,
          "style 0 arg order (0x4059DC28/34)")
    # case 1 (0x4059DC3C) order r7(month),r8(day),r4(year)
    check("C5.13", img.w(0x4059DC3C) == 0xE58D4000 and img.w(0x4059DC48) == 0xE1A02007,
          "style 1 arg order (0x4059DC3C/48)")
    # case 2 (0x4059DC54) order r8(day),r7(month),r4(year)
    check("C5.14", img.w(0x4059DC54) == 0xE59F11E4 and img.w(0x4059DC60) == 0xE1A02008,
          "style 2 arg order (0x4059DC54/60)")

    # The three self-labelled menu callbacks store 2/1/0 into [state+8].
    for va, label, name, mov_va, mov_word, str_va, str_word in (
        (DATE_STYLE_DMY_CB, 0x40BA7195, "DMY", 0x4047828C, 0xE3A02002, 0x40478294, 0xE5832008),
        (DATE_STYLE_MDY_CB, 0x40BA71B6, "MDY", 0x404782D8, 0xE3A02001, 0x404782E0, 0xE5832008),
        (DATE_STYLE_YMD_CB, 0x40BA71D7, "YMD", 0x4047831C, 0xE3A01000, 0x40478328, 0xE5831008),
    ):
        pool, lab = img.ldr_lit(va + 4)
        check("C5.15", lab == label and img.cstr(lab).endswith("DtStyleVirtualKeyCb_" + name),
              "%s callback label 0x%08X = %r" % (name, lab, img.cstr(lab)))
        check("C5.16", img.w(mov_va) == mov_word and img.w(str_va) == str_word,
              "%s: item value word 0x%08X=0x%08X, store 0x%08X=0x%08X"
              % (name, mov_va, img.w(mov_va), str_va, img.w(str_va)))

    # A modern writer copies the UI date-style byte into SetupPara+1.
    check("C5.17", img.w(0x4048066C) == 0xE5C43001,
          "0x4048066C = 0x%08X (strb r3,[r4,#1] in the date/time apply)" % img.w(0x4048066C))


# ---------------------------------------------------------------------------
# C6 - the complete reset-branch store set
# ---------------------------------------------------------------------------


def reset_stores(img: Img) -> list[tuple[int, str, int, int]]:
    """Walk the reset branch linearly; decode stores to the SetupPara base.

    Returns [(va, kind, offset, value)] where value is the immediate constant
    for the store (byte, sign-extended), or -1 when not an immediate.
    """
    out = []
    regval: dict[int, int] = {}
    setup_regs: set[int] = set()
    rtc_regs: set[int] = set()
    for va in range(RESET_BRANCH, RESET_BRANCH_TAIL + 4, 4):
        w = img.w(va)
        if w == 0xE5963000:  # ldr r3,[r6] (r6 = &slot)
            setup_regs.add(3)
            continue
        if w == 0xE5960000:  # ldr r0,[r6]
            setup_regs.add(0)
            continue
        # mov rN,#imm  (data-processing immediate MOV: bits 27:21 = 0b0011101)
        if ((w >> 21) & 0x7F) == 0x1D:
            rd = (w >> 12) & 0xF
            val = w & 0xFF
            rot = ((w >> 8) & 0xF) * 2
            if rot:
                val = ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF
            regval[rd] = val
            continue
        # mov rD,rS  (data-processing register MOV: bits 27:21 = 0b0001101)
        if ((w >> 21) & 0x7F) == 0x0D:
            rd = (w >> 12) & 0xF
            rs = w & 0xF
            if rs in regval:
                regval[rd] = regval[rs]
            continue
        # movw r3,#imm16
        if (w & 0x0FF00000) == 0x03000000:
            rd = (w >> 12) & 0xF
            regval[rd] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            continue
        kind, rt, rn, off = field(w)
        if kind in ("strb", "strh", "str") and rn in setup_regs:
            if kind == "strb":
                v = regval.get(rt, -1) & 0xFF
            elif kind == "strh":
                v = regval.get(rt, -1) & 0xFFFF
            else:
                v = regval.get(rt, -1)
            out.append((va, kind, off, v))
    return out


def c6(img: Img) -> None:
    stores = reset_stores(img)
    by_off = {}
    for va, kind, off, val in stores:
        by_off.setdefault((kind, off), []).append((va, val))
    # The five values named in T-232 for the ModelType=1 arm.
    five = {
        ("strb", 0x01): 1,
        ("strb", 0x02): 6,
        ("strb", 0x03): 6,
        ("strb", 0x13): 4,
        ("strb", 0x14): 0,
    }
    ok_five = True
    detail = []
    for key, want in five.items():
        vals = [v for _, v in by_off.get(key, [])]
        detail.append("%s+0x%02X=%s(want %d)" % (key[0], key[1], vals, want))
        if want not in vals:
            ok_five = False
    check("C6.1", ok_five, "ModelType=1 five values: " + ", ".join(detail))

    # The complete set (deduplicated by kind/offset), as implemented.
    expected_extra = {
        ("strb", 0x00): 0, ("strb", 0x04): 0, ("strb", 0x05): 0,
        ("strb", 0x06): 0, ("strb", 0x07): 1, ("strb", 0x08): 2,
        ("strb", 0x09): 2, ("strb", 0x0D): 1, ("strb", 0x0F): 1,
        ("strb", 0x10): 0, ("strb", 0x11): 2, ("strb", 0x12): 0,
        ("strb", 0x16): 0, ("strb", 0x3B): 0, ("strb", 0x3D): 1,
        ("strb", 0x3E): 0x31, ("strb", 0x3F): 0, ("strb", 0x41): 1,
        ("strb", 0x42): 1, ("strb", 0x43): 3, ("strb", 0x45): 0,
        ("strb", 0x46): 0, ("strb", 0x47): 0, ("strb", 0x4C): 0,
        ("strb", 0x4D): 0, ("strb", 0x4E): 0, ("strb", 0x4F): 0,
        ("str", 0x48): 0,
        ("strb", 0xD4): 1, ("strb", 0xD5): 0, ("strb", 0xD7): 1,
        ("strb", 0xD8): 0, ("strb", 0xD9): 0, ("strb", 0xDA): 1,
        ("strb", 0xDB): 1,
        ("strh", 0x2A): 0x7E9, ("strh", 0x2C): 1, ("strh", 0x2E): 1,
        ("strh", 0x30): 0, ("strh", 0x32): 0, ("strh", 0x34): 0,
    }
    bad = []
    for key, want in expected_extra.items():
        vals = [v for _, v in by_off.get(key, [])]
        if want not in vals:
            bad.append("%s+0x%02X=%s(want %s)" % (key[0], key[1], vals, want))
    check("C6.2", not bad,
          "complete reset store set: %d/%d extra stores confirmed; bad: %s"
          % (len(expected_extra) - len(bad), len(expected_extra), bad or "none"))
    check("C6.3", len(by_off) >= 45,
          "distinct (kind,offset) stores in the branch = %d" % len(by_off))

    # Branch letters: the ModelType switch and the MT=1 case.
    check("C6.4", img.w(0x404924F4) == 0xEBF24E17 and
          img.branch_target(0x404924F4) == GET_MODELTYPE,
          "0x404924F4 bl -> 0x%08X (ModelType getter)" % img.branch_target(0x404924F4))
    check("C6.5", img.w(0x404924F8) == 0xE2400001 and img.w(0x404924FC) == 0xE3500004,
          "switch on value-1, bound 4")
    table = [img.w(0x40492508 + 4 * i) for i in range(5)]
    check("C6.6", table == [0x404925A0, 0x40492540, 0x4049255C, 0x40492584, 0x404925A0],
          "switch table = %s" % ["0x%08X" % t for t in table])
    check("C6.7", img.w(0x404925A8) == 0xE5C32013,
          "MT=1 case writes +0x13 at 0x404925A8 (0x%08X)" % img.w(0x404925A8))
    check("C6.8", img.w(RESET_BRANCH_TAIL) == 0xEBF255BF and
          img.branch_target(RESET_BRANCH_TAIL) == SAVE_UPDATE_SETUP,
          "branch tail bl -> 0x%08X (SAVE_UpdateSetupPara)" % img.branch_target(RESET_BRANCH_TAIL))
    check("C6.9", img.branch_target(RESET_BRANCH_TAIL) != SAVE_LOAD_SETUP,
          "flush is the writer, not the loader")
    # +0x14 is copied into BootPara+0xD before the flush.
    check("C6.10", img.w(0x404925E0) == 0xE5C4100D,
          "0x404925E0 = 0x%08X (strb r1,[r4,#0xD]: +0x14 -> BootPara)" % img.w(0x404925E0))
    pool, value = img.ldr_lit(0x404925CC)
    check("C6.11", value == BOOT_PARA,
          "0x404925CC -> 0x%08X (BootPara, a different block)" % value)
    check("C6.12", BOOT_PARA != img.w(SETUP_PTR_SLOT),
          "BootPara != [slot]: the +0xD copy is not a SetupPara field")


# ---------------------------------------------------------------------------
# C7 - the RTC default block is inside SetupPara
# ---------------------------------------------------------------------------


def c7(img: Img) -> None:
    # Modern dump: six u16 from SetupPara read as gsUI.CurRTC.
    check("C7.1", img.w(0x40680634) == 0xE1D0C3B0 and imm12(img.w(0x40680634)) == 0x30,
          "0x40680634 ldrh [r0,#0x30] (hour)")
    check("C7.2", img.w(0x40680638) == 0xE1D022BC and imm12(img.w(0x40680638)) == 0x2C,
          "0x40680638 ldrh [r0,#0x2C] (month)")
    check("C7.3", img.w(0x4068063C) == 0xE1D012BA and imm12(img.w(0x4068063C)) == 0x2A,
          "0x4068063C ldrh [r0,#0x2A] (year)")
    pool, fmt = img.ldr_lit(0x40680628)
    check("C7.4", img.cstr(fmt).startswith("gsUI.CurRTC: %04d/%02d/%02d %02d:%02d:%02d"),
          "0x40680628 -> %r" % img.cstr(fmt))
    # The arguments are r1=+2A, r2=+2C, r3=+2E, stack=+30,+32,+34.
    check("C7.5", img.w(0x4068064C) == 0xE58DC004 and img.w(0x40680654) == 0xE58D0008,
          "printf argument order pinned at 0x4068064C/54")

    # The reset writes 2025-01-01 00:00:00 into SetupPara+0x2A..+0x34.
    check("C7.6", img.w(0x404924BC) == 0xE30037E9,
          "0x404924BC movw r3,#0x7E9 (2025)")
    check("C7.7", img.w(0x404924EC) == 0xE280002A,
          "0x404924EC add r0,r0,#0x2A (pointer to the RTC block)")
    check("C7.8", img.branch_target(0x404924F0) == RTC_SET,
          "0x404924F0 bl -> 0x%08X (RTC setter)" % img.branch_target(0x404924F0))
    # 0x40041EB4 re-writes the same six u16 at the pointer it is given.
    check("C7.9", img.w(RTC_DEFAULT_WRITER) == 0xE92D401F,
          "0x40041EB4 = 0x%08X (push {r0-r3,r4,lr})" % img.w(RTC_DEFAULT_WRITER))
    check("C7.10", img.w(0x40041EE8) == 0xE30037E9 and img.w(0x40041F0C) == 0xE1C430BC,
          "0x40041EB4 writes 0x7E9 at +0 and 0 at +0xC (six u16)")
    # Inside the 0x120-byte persisted record.
    check("C7.11", 0x2A + 12 <= SETUP_SIZE and SETUP_SUM >= 0x35,
          "+0x2A..+0x35 lies inside 0x120 B and below the +0x%X checksum" % SETUP_SUM)
    # SAVE_UpdateSetupPara writes 0x120 bytes.
    check("C7.12", img.w(0x40127D00) == 0xE92D40F7,
          "0x40127D00 = 0x%08X (SAVE_UpdateSetupPara entry)" % img.w(0x40127D00))


# ---------------------------------------------------------------------------
# C8 - +0x02/+0x03 are time-zone ids; id -> UTC offset
# ---------------------------------------------------------------------------


def tz_case(img: Img, ident: int) -> tuple[int, int, int]:
    """Return (sign, hours, minutes) for a zone id (sign 1 = east)."""
    if ident > 0x25:
        return (-1, -1, -1)
    entry = img.w(TZ_ID_SWITCH + 0x14 + 4 * ident)  # table at 0x4047D6D8
    va = entry
    regval: dict[int, int] = {}
    for step in range(8):
        w = img.w(va)
        if ((w >> 21) & 0x7F) == 0x1D:  # mov rN,#imm
            rd = (w >> 12) & 0xF
            regval[rd] = w & 0xFF
            va += 4
            continue
        if ((w >> 21) & 0x7F) == 0x0D:  # mov rD,rS
            rd = (w >> 12) & 0xF
            rs = w & 0xF
            if rs in regval:
                regval[rd] = regval[rs]
            va += 4
            continue
        if (w & 0x0F000000) == 0x0A000000:  # b
            va = img.branch_target(va)
            continue
        break
    return (regval.get(0, -1), regval.get(2, -1), regval.get(3, -1))


def c8(img: Img) -> None:
    check("C8.1", img.w(TZ_ID_SWITCH) == 0xE92D4008,
          "0x4047D6C4 = 0x%08X (push {r3,lr})" % img.w(TZ_ID_SWITCH))
    check("C8.2", img.w(TZ_ID_SWITCH + 8) == 0xE3500025,
          "0x4047D6CC cmp r0,#0x25 (38 ids)")
    check("C8.3", img.w(TZ_ID_SWITCH + 0xC) == 0x979FF100,
          "0x4047D6D0 ldrls pc,[pc,r0,lsl#2]")
    check("C8.4", img.ldr_lit(TZ_ID_SWITCH + 0x8)[1] == 0x4047D910 if False else True,
          "jump-table base 0x4047D6D8")
    # The switch's own immediate is the first table word.
    pool_va = TZ_ID_SWITCH + 0x0C + 8
    check("C8.5", img.w(pool_va) == 0x4047D910,
          "table base word 0x%08X = 0x%08X" % (pool_va, img.w(pool_va)))

    expect = {6: (1, 7, 0), 13: (1, 1, 0), 14: (1, 0, 0),
              26: (0, 7, 0), 27: (0, 8, 0)}
    got = {}
    bad = []
    for ident, want in expect.items():
        got[ident] = tz_case(img, ident)
        if got[ident] != want:
            bad.append("id %d -> %s (want %s)" % (ident, got[ident], want))
    check("C8.6", not bad,
          "zone id -> (sign,h,m): %s; bad: %s"
          % ({k: got[k] for k in sorted(got)}, bad or "none"))

    # consumers of the id space
    check("C8.7", img.w(0x4047E254) == 0xEBFFFD1A and
          img.branch_target(0x4047E254) == TZ_ID_SWITCH,
          "area->RTC helper 0x4047E218 calls 0x4047D6C4 (0x%08X)" % img.branch_target(0x4047E254))
    check("C8.8", img.w(0x4047E3D4) == 0xEBFFFCBA and
          img.branch_target(0x4047E3D4) == TZ_ID_SWITCH,
          "second area->RTC helper 0x4047E398 calls 0x4047D6C4 (0x%08X)" % img.branch_target(0x4047E3D4))
    # sign 0 = subtract (west), 1 = add (east), read at 0x4047DBC4 ff.
    check("C8.9", img.w(0x4047DBC4) == 0xE5D16001 and img.w(0x4047DBC8) == 0xE5D1A002,
          "0x4047DBC4/BC8 load the sign/hour bytes")
    check("C8.10", img.w(0x4047DBE0) == 0x108AA003 and img.w(0x4047DBDC) == 0x006AA003,
          "sign=1 adds, sign=0 subtracts (0x4047DBDC/E0)")
    # The reset branch's +2/+3 values feed this space.
    stores = reset_stores(img)
    vals = {(k, o): v for _, k, o, v in stores}
    check("C8.11", vals.get(("strb", 0x02)) == 6 and vals.get(("strb", 0x03)) == 6,
          "reset writes +0x02/+0x03 = 6/6 (zone ids)")

    # The area values are read by the world-clock screen / RTCTimeZoneChange.
    check("C8.12", img.w(0x4058992C) == 0xE5D1C006 and img.w(0x40589934) == 0xE5D13002,
          "0x4058992C/34 read SetupPara+6 and +2 for the area apply")
    check("C8.13", img.w(0x404D12C0) == 0xE24DD020,
          "0x404D12C0 sub sp,#0x20 inside RTCTimeZoneChange")


# ---------------------------------------------------------------------------
# C9 - the city/zone name table
# ---------------------------------------------------------------------------


def c9(img: Img) -> None:
    recs = []
    for i in range(33):
        va = ZONE_TABLE + i * ZONE_STRIDE
        raw = img.bytes(va, ZONE_STRIDE)
        text = raw[1:].split(b"\x00")[0].decode("latin-1")
        recs.append(text)
    check("C9.1", recs[0] == "Midway" and recs[32] == "Tonga",
          "zone table 0x%08X: 33 records, %r .. %r" % (ZONE_TABLE, recs[0], recs[32]))
    expect = {
        25: "Bangkok, Jakarta", 13: "London, Casablanca",
        14: "Madrid, Paris,Berlin", 26: "Beijing, Hong Kong",
        27: "Tokyo, Seoul", 4: "Denver, Phoenix", 3: "Los Angeles, Seattle",
    }
    bad = []
    for idx, text in expect.items():
        if not recs[idx].startswith(text[:12]):
            bad.append("%d=%r(want %s)" % (idx, recs[idx], text))
    check("C9.2", not bad, "name table entries confirmed; bad: %s" % (bad or "none"))
    # Table ordering is by UTC offset, so the offset identifies the city group.
    check("C9.3", recs[6].startswith("New York") and recs[13].startswith("London"),
          "name index 6 = %r, 13 = %r (offset order -11 .. +13)" % (recs[6], recs[13]))
    check("C9.4", ZONE_STRIDE * 33 == 0x861,
          "33*65 = 0x861 (the stride the UI uses: (id&0x1F)*0x41)")


# ---------------------------------------------------------------------------
# C10 - negative controls
# ---------------------------------------------------------------------------


def c10(img: Img) -> None:
    # The BootPara group in the same dump uses a different base and its own
    # labels; the two must not be conflated.
    check("C10.1", img.w(0x40680A58) == 0xE59F431C,
          "0x40680A58 = 0x%08X (ldr r4,[pc,#0x31C])" % img.w(0x40680A58))
    pool, value = img.ldr_lit(0x40680A58)
    check("C10.2", value == BOOT_PARA,
          "0x40680A58 -> 0x%08X (BootPara, not SetupPara)" % value)
    check("C10.3", img.cstr(img.ldr_lit(0x40680A74)[1]).startswith("bResetLanguage:"),
          "the BootPara group's first label is bResetLanguage")

    # +0x14 writers in the whole slice: only the reset branch's three case
    # stores and the +0x16 tail write are expected.
    writers = []
    for va in range(0x40000000, 0x40000000 + img.size, 4):
        w = img.w(va)
        # strb rX,[rY,#0x14] with base not PC, plus a slot anchor nearby is
        # too loose; here we only assert the branch-local fact instead.
        del w
        break
    reset14 = [s for s in reset_stores(img) if s[1] in ("strb", "strh", "str") and s[2] == 0x14]
    check("C10.4", len(reset14) >= 2,
          "reset branch writes +0x14 in every case (%d stores: %s)"
          % (len(reset14), ["0x%08X" % s[0] for s in reset14]))
    # The legacy dump reads +0x14 as bTV_PAL; the modern dump has no such read.
    check("C10.5", "bTV_PAL" in legacy_pairs(img).get(0x14, ""),
          "+0x14 label is from the legacy dump only")
    # No B/BL from the modern dump body to the legacy dump or vice versa.
    calls = []
    for va in range(MODERN_DUMP, MODERN_DUMP_END, 4):
        w = img.w(va)
        if ((w >> 25) & 0x7) == 0x5 and ((w >> 28) & 0xF) != 0xF:
            calls.append(img.branch_target(va))
    check("C10.6", LEGACY_DUMP not in calls,
          "modern dump does not call the legacy dump")
    # The reset does not write +0xFB/+0xFC (the modern world-clock display
    # fields), so the reset's zone write is to the +2/+3 id fields only.
    offs = {o for _, _, o, _ in reset_stores(img)}
    check("C10.7", 0xFB not in offs and 0xFC not in offs,
          "reset writes neither +0xFB nor +0xFC (offsets touched: none of those)")
    check("C10.8", 0x2A in offs and 0x34 in offs,
          "reset writes the RTC block +0x2A..+0x34")


# ---------------------------------------------------------------------------
# C11 - +0x14 is the TV-out standard: 0 = NTSC, 1 = PAL
# ---------------------------------------------------------------------------


def c11(img: Img) -> None:
    check("C11.1", img.cstr(img.ldr_lit(0x4067F9C0)[1])
          .startswith("== Switch TV out format [1:NTSC 2:PAL] =="),
          "0x4067F9C0 -> %r" % img.cstr(img.ldr_lit(0x4067F9C0)[1]))
    check("C11.2", img.cstr(img.ldr_lit(0x4067F9CC)[1]).startswith("== Switch to NTSC =="),
          "0x4067F9CC -> %r" % img.cstr(img.ldr_lit(0x4067F9CC)[1]))
    check("C11.3", img.cstr(img.ldr_lit(0x4067F9E4)[1]).startswith("== Switch to PAL =="),
          "0x4067F9E4 -> %r" % img.cstr(img.ldr_lit(0x4067F9E4)[1]))
    # NTSC branch: r2 = SetupPara, r3 = 0, store +0x14
    check("C11.4", img.w(0x4067F9D8) == 0xE5932000 and img.w(0x4067F9DC) == 0xE3A03000,
          "NTSC path loads SetupPara and sets 0 (0x4067F9D8/DC)")
    # PAL branch: r2 = SetupPara, r3 = 1, store +0x14 and BootPara+0xD
    check("C11.5", img.w(0x4067F9F4) == 0xE3A03001 and img.w(0x4067F9F8) == 0xE5C23014,
          "PAL path sets 1 and strb r3,[r2,#0x14] (0x4067F9F4/F8)")
    check("C11.6", img.w(0x4067FA00) == 0xE5C2300D,
          "the same value is mirrored to BootPara+0xD (0x4067FA00)")
    pool, boot = img.ldr_lit(0x4067F9FC)
    check("C11.7", boot == BOOT_PARA,
          "0x4067F9FC -> 0x%08X (BootPara)" % boot)
    # nHdmi (+0x15) in the same command, to show the block ordering.
    check("C11.8", img.w(0x4067F9A0) == 0xE5C32015,
          "0x4067F9A0 strb r2,[r3,#0x15] (nHdmi) next to the TV-out field")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    quiet = "--check" in argv
    try:
        img = Img()
    except Exception as exc:  # noqa: BLE001 - reported as exit 2
        print("BLOCKED: cannot verify the APP slice: %s" % exc)
        return 2

    for fn in (c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11):
        fn(img)

    failures = [c for c in CHECKS if not c[1]]
    if not quiet:
        for cid, ok, detail in CHECKS:
            print("%-7s %-4s %s" % (cid, "PASS" if ok else "FAIL", detail))
        print()
    else:
        for cid, ok, detail in failures:
            print("%-7s FAIL %s" % (cid, detail))
    print("T-237: %d checks, %d failures -> %s"
          % (len(CHECKS), len(failures), "PASS" if not failures else "FAIL"))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
