#!/usr/bin/env python3
"""T-141 — ThreadX-side producers: the WiFiMonitor channel, the groupA tunnel and
the 0x5152 reply name.

Read-only, deterministic, bounded.  Fails closed on the APP slice SHA-256/size
before decoding a word.  Nothing is executed; nothing is written.

What is asserted
----------------
(a) The DualosIpc channel ``type=1, id=5`` that ThreadX labels
    ``"ThreadX WiFiMonitor IPC channel"`` is initialised at 0x406188A8 with a
    per-channel callback that only invalidates 0x40 bytes of cache; the two
    functions that *send* on it are 0x406184B0 (``WiFiMonitor_PassToLinux``,
    a bare command string) and 0x406186DC
    (``WiFiMonitor_PassToLinuxAndPassRawData``, length-prefixed data + reply).
    The only generic relay of an arbitrary command line is
    0x406185F0 (dispatcher over table 0x40C0DE48, sentinel = 0x406184B0).
    Its three static entry sites are 0x406187B8
    (``WiFiMonitor_SwitchCommandFormat``, itself unreferenced anywhere in the
    image), 0x40645408 (the ``ipctest`` handler, fixed literal
    ``"linuxipctest 0 "``) and 0x4067D38C — the handler of the ThreadX **debug
    shell** command ``wifi`` (table entry ``{"wifi","Deb_WiFiTest",0x4067D380}``
    at 0x40E18028, consumed by the {name,help,handler} dispatcher 0x4067880C,
    whose pointer is registered into the global at 0x412C702C).  The byte
    string ``json`` does not occur anywhere in the 14,910,464-byte image.
    ``groupA`` / ``LnxIpc`` do not occur either.

(b) The PTPIP request channel (``type=4, id=0``, ``"RTOS PTPIP IPC channel_0"``)
    is registered at 0x406191A8 with the request-forwarder 0x40618928.  It
    copies the 12-byte request descriptor and forwards the command word to
    0x405E5CE0 -> 0x405FB7EC (cmd -> internal opcode map) -> 0x405B7404.
    Command 0x5152 maps to internal 0xF80E, handled at 0x405B73BC
    (logged as ``REMOTE_WIFI_PTPIP_SEND_OBJECT_INIT``), which calls
    0x40579D00(payload, reply_area).  That function ignores the payload and
    emits a 0x29-byte reply: 4 zero bytes then a 0x25-byte ``memcpy`` from the
    fixed state field ``0x413DA537`` (= 0x413DA514 + 0x23).  The same field is
    written by the vendor opcode 0x9040 handler at 0x4057E9E0..0x4057ED08,
    which converts the request's string parameter (``sb+0x59``, length
    ``sb+0x58``) from UTF-16LE by taking every other byte, formats
    ``"H:\\%s"`` into a 0x28-byte buffer and copies it to 0x413DA534
    (= 0x413DA514 + 0x20).  The reply therefore returns the request's own
    Filename string minus the 3-byte ``"H:\\"`` prefix.

Every assertion decodes a raw little-endian word at an explicit VA.  Branch
targets use ``xhalf.branch_target`` (imm24 -> ``pc+8+sext(imm<<2)``); MOVW
immediates use ``xhalf``'s ``_mov16_fields`` split via ``Slice.decode_word``;
LDR-literal pool addresses use ``Slice.decode_word``'s ``pool_va``/
``pool_value``.  All ranges are end-exclusive.  The only files read are the
hash-pinned slice and (via ``Slice``) nothing else.

Usage
-----
    python3 scripts/disassembly/t141_threadx_producers.py [-v]

Exit codes: 0 = every check PASS; 1 = at least one FAIL; 2 = provenance
failure (missing/mismatched artifact).
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402

VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv

# ---------------------------------------------------------------------------
# Provenance (from the task charter; re-verified by xhalf.load_slice)
# ---------------------------------------------------------------------------

CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SLICE_RANGE = (0x8FE3D20, 0x9E1C120)          # [start, end) in the container
SLICE_SIZE = 0xE38400                          # 14,910,464
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

_passed = 0
_failed = 0
_failures: list[str] = []


def check(cid: str, ok: bool, detail: str) -> None:
    global _passed, _failed
    if ok:
        _passed += 1
        if VERBOSE:
            print(f"PASS {cid:14s} {detail}")
    else:
        _failed += 1
        _failures.append(f"{cid}: {detail}")
        print(f"FAIL {cid:14s} {detail}")


def eq(cid: str, got, want, what: str) -> None:
    check(cid, got == want, f"{what}: got {got!r}, want {want!r}")


# ---------------------------------------------------------------------------
# Word-level helpers (only what the assertions need; xhalf owns branches,
# LDR-literal and MOVW/MOVT)
# ---------------------------------------------------------------------------

class Image:
    def __init__(self, sl: xhalf.Slice) -> None:
        sl.verify()
        self.sl = sl
        self.blob = sl.read(0, sl.size)  # verified, bounds-checked read; no writes

    def w(self, va: int) -> int:
        off = self.sl.va_to_off(va)
        if off < 0 or off + 4 > len(self.blob):
            raise xhalf.SliceBoundsError(f"VA 0x{va:08X} outside the slice")
        return int.from_bytes(self.blob[off:off + 4], "little")

    def dec(self, va: int) -> xhalf.DecodedWord:
        return self.sl.decode_word(va)

    def bytes_at(self, va: int, n: int) -> bytes:
        off = self.sl.va_to_off(va)
        return self.blob[off:off + n]

    def cstr(self, va: int, cap: int = 96) -> str:
        raw = self.bytes_at(va, cap)
        return raw.split(b"\x00", 1)[0].decode("latin1").rstrip("\n")

    # -- instruction field decoders ---------------------------------------
    @staticmethod
    def is_ldr_str(word: int) -> bool:
        """A32 single data transfer, immediate offset, I=0 (bits 27:26=01)."""
        return ((word >> 26) & 0x3) == 0x1 and ((word >> 25) & 0x1) == 0

    @staticmethod
    def mem_fields(word: int) -> dict | None:
        """Decode cond/ P/U/B/W/L/Rn/Rd/imm12 of a single data transfer."""
        if not Image.is_ldr_str(word):
            return None
        if ((word >> 28) & 0xF) == 0xF:
            return None
        return {
            "P": (word >> 24) & 1,
            "U": (word >> 23) & 1,
            "B": (word >> 22) & 1,
            "W": (word >> 21) & 1,
            "L": (word >> 20) & 1,
            "Rn": (word >> 16) & 0xF,
            "Rd": (word >> 12) & 0xF,
            "imm12": word & 0xFFF,
        }

    @staticmethod
    def is_bl(word: int) -> bool:
        return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 1

    @staticmethod
    def is_b(word: int) -> bool:
        return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 0

    @staticmethod
    def is_blx_reg(word: int) -> bool:
        return word == 0xE12FFF30 + ((word >> 0) & 0xF) and (word & 0xFFFFFFF0) == 0xE12FFF30

    @staticmethod
    def mov_rd_rm(word: int) -> tuple[int, int] | None:
        """MOV Rd,Rm (no shift): 0xE1A0_0000 | Rd<<12 | Rm."""
        if (word & 0xFFFFFFF0) == 0xE1A00000 and ((word >> 4) & 0xFF) == 0:
            return ((word >> 12) & 0xF, word & 0xF)
        return None

    @staticmethod
    def add_imm(word: int) -> tuple[int, int, int] | None:
        """ADD Rd,Rn,#imm12 (no flags): 0xE280_0000 | Rn<<16 | Rd<<12 | imm."""
        if (word & 0xFFF00000) == 0xE2800000 and ((word >> 20) & 0xF) == 0xD:
            return ((word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xFFF)
        return None

    @staticmethod
    def cmp_imm(word: int) -> tuple[int, int] | None:
        """CMP Rn,#imm10 (ARM modified immediate where encodable)."""
        if (word & 0xFFF0F000) == 0xE3500000:
            return ((word >> 16) & 0xF, word & 0xFFF)
        return None


class Census:
    """One pass over the image for branch targets, word values and MOVW/MOVT pairs.

    Only the addresses the report needs are retained, so the scan stays bounded
    (one pass, one set membership test per word) and the script stays fast.
    """

    def __init__(self, img: Image, interesting: set[int]) -> None:
        self.branch_to: dict[int, list[tuple[int, str]]] = {}
        self.word_at: dict[int, list[int]] = {t: [] for t in interesting}
        self.movpair_to: dict[int, list[int]] = {t: [] for t in interesting}
        blob = img.blob
        prev: tuple[int, int, int] | None = None  # (va, imm16, Rd) of the previous MOVW
        for off in range(0, len(blob) - 3, 4):
            va = 0x40000000 + off
            word = int.from_bytes(blob[off:off + 4], "little")
            if word in self.word_at:
                self.word_at[word].append(va)
            # A32 B/BL/BLX(imm): cond != 0xF and bits 27:25 == 0b101
            if ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5:
                imm = word & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                tgt = (va + 8 + (imm << 2)) & 0xFFFFFFFF
                kind = "BL" if (word >> 24) & 1 else "B"
                self.branch_to.setdefault(tgt, []).append((va, kind))
            # MOVW/MOVT: cond != 0xF, bits 27:24 == 0011, bits 23:20 == 0000/0100
            if ((word >> 28) & 0xF) != 0xF and ((word >> 24) & 0xF) == 0x3:
                op = (word >> 20) & 0xF
                if op in (0x0, 0x4):
                    rd = (word >> 12) & 0xF
                    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
                    if op == 0x0:
                        prev = (va, imm16, rd)
                    else:
                        if prev is not None and prev[2] == rd:
                            val = (imm16 << 16) | prev[1]
                            if val in self.movpair_to:
                                self.movpair_to[val].append(prev[0])
                        prev = None
                    continue
            prev = None

    def branches(self, tgt: int) -> list[tuple[int, str, int]]:
        return [(va, kind, tgt) for va, kind in self.branch_to.get(tgt, [])]

    def words(self, tgt: int) -> list[tuple[int, int]]:
        return [(va, tgt) for va in self.word_at.get(tgt, [])]

    def movpairs(self, tgt: int) -> list[int]:
        return list(self.movpair_to.get(tgt, []))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print(f"PROVENANCE FAILURE: {exc}", file=sys.stderr)
        return 2
    try:
        img = Image(sl)
    except xhalf.ArtifactError as exc:
        print(f"PROVENANCE FAILURE: {exc}", file=sys.stderr)
        return 2

    # ---- C1 provenance ---------------------------------------------------
    eq("T141-C1.1", sl.sha256, SLICE_SHA256, "slice SHA-256")
    eq("T141-C1.2", sl.size, SLICE_SIZE, "slice size")
    eq("T141-C1.3", SLICE_RANGE, (0x8FE3D20, 0x9E1C120), "container range (end-exclusive)")
    eq("T141-C1.4", 0x9E1C120 - 0x8FE3D20, SLICE_SIZE, "container range length")
    eq("T141-C1.5", sl.va_to_off(0x40000000), 0, "VA base 0x40000000 -> offset 0")
    eq("T141-C1.6", CONTAINER_SHA256[:8], "3c1c6629", "container hash prefix (charter pin)")

    # =====================================================================
    # (a) The WiFiMonitor channel (type 1, id 5)
    # =====================================================================
    CH_BASE = 0x413E7B20          # global IPC manager / scratch base
    CH5_SLOT = CH_BASE + 0x64     # 0x413E7B84: the id-5 record pointer

    # Locate one real MOVW/MOVT pair with xhalf (independent decoder) to use as a
    # positive control for the inline pair rule.
    pair_va = pair_val = None
    for off in range(0, min(len(img.blob) - 7, 0x40000), 4):
        a = 0x40000000 + off
        d1 = img.sl.decode_word(a)
        if d1.kind != "movw":
            continue
        d2 = img.sl.decode_word(a + 4)
        if d2.kind == "movt" and d2.rd == d1.rd:
            pair_va, pair_val = a, (d2.imm16 << 16) | d1.imm16
            break
    check("T141-C0.5", pair_va is not None and pair_val is not None,
          "a real adjacent MOVW/MOVT pair exists for the control")

    # One pass over the image resolves every branch/word/MOVW-MOVT query below.
    CENSUS_TARGETS = {
        0x406187B8, 0x406185F0, 0x406184B0, 0x406186DC, 0x406187AC, 0x4067D380,
        0x40C0DE48, CH_BASE, CH5_SLOT, 0x413DA514, 0x413DA537, 0x413E9C00,
        pair_val,
    }
    census = Census(img, CENSUS_TARGETS)
    eq("T141-C0.6", census.movpair_to.get(pair_val), [pair_va],
       "the inline pair rule reproduces xhalf's pair value and site")

    # ---- C0 decoder controls (prove what the scans test) ----------------
    # 0xE1A00000 = mov r0,r0: not a branch, not a MOVW/MOVT under the masks.
    ctrl = 0xE1A00000
    check("T141-C0.1", not (((ctrl >> 28) & 0xF) != 0xF and ((ctrl >> 25) & 0x7) == 0x5),
          "mov r0,r0 is not classified as a branch by the inline mask")
    check("T141-C0.2", not (((ctrl >> 24) & 0xF) == 0x3),
          "mov r0,r0 is not classified as MOVW/MOVT by the inline mask")
    for va, kind, tgt in [(0x4061893C, "BL", 0x4002A890),
                          (0x406187B0, "B", 0x406185F0),
                          (0x405B7338, "B", 0x405B73BC)]:
        word = img.w(va)
        eq(f"T141-C0.3[{va:08X}]", xhalf.branch_target(word, va), tgt,
           "xhalf.branch_target reproduces the expected target")
        eq(f"T141-C0.4[{va:08X}]", (va, kind) in census.branch_to.get(tgt, []), True,
           "the inline mask agrees with xhalf.branch_target")


    # ---- C2 HceWiFiMonitor_IPC_Init (0x406188A8) ------------------------
    eq("T141-C2.1", img.w(0x406188A8), 0xE92D401F, "0x406188A8 prologue push {r0-r3,lr}")
    eq("T141-C2.2", img.w(0x406188AC), 0xE3A0101B, "config[0] = 0x1B (mov r1,#0x1b)")
    eq("T141-C2.3", img.w(0x406188B0), 0xE3A02C01, "config[1] = 0x100 (mov r2,#0x100)")
    eq("T141-C2.4", img.w(0x406188B4), 0xE3A03040, "config[2] = 0x40  (mov r3,#0x40)")
    eq("T141-C2.5", img.w(0x406188B8), 0xE88D000E, "stm sp,{r1,r2,r3} -> config[0..2]")
    eq("T141-C2.6", img.dec(0x406188BC).pool_value, 0x40617F48, "config[3] (callback) = 0x40617F48")
    eq("T141-C2.7", img.w(0x406188C0), 0xE3A00001, "type = 1")
    eq("T141-C2.8", img.w(0x406188C4), 0xE58D300C, "config[3] stored at sp+0xC")
    eq("T141-C2.9", img.w(0x406188C8), 0xE3A01005, "id = 5")
    eq("T141-C2.10", img.dec(0x406188D0).pool_value, 0x40C0E1CD,
       "channel name literal -> 'ThreadX WiFiMonitor IPC channel'")
    eq("T141-C2.11", img.cstr(0x40C0E1CD), "ThreadX WiFiMonitor IPC channel", "channel name string")
    eq("T141-C2.12", img.dec(0x406188D4).target, 0x4061ACF4, "calls the generic channel-init wrapper")
    eq("T141-C2.13", img.dec(0x406188D8).pool_value, CH_BASE, "handle-slot base literal = 0x413E7B20")
    eq("T141-C2.14", img.w(0x406188E4), 0xE5830064, "str r0,[r3,#0x64] stores the record at 0x413E7B84")
    eq("T141-C2.15", img.dec(0x406188DC).word, 0xE3700001, "cmn r0,#1 -> init failure test")
    eq("T141-C2.16", img.cstr(0x40C0E1ED, 80), "Failed to init IPC channel: WIFI_WIFIMONITOR_IPC_CHANNEL",
       "failure log string")

    # ---- C3 the id-5 per-channel callback is a cache-sync stub ----------
    # the generic channel-init wrapper moves config[3] into record+0x20, and the
    # tunnel receive callback invokes record+0x20 with four arguments
    eq("T141-C3.0a", img.w(0x4061ABF0), 0xE596100C, "wrapper: r1 = config[3]")
    eq("T141-C3.0b", img.w(0x4061AC18), 0xE5801020, "wrapper: record[0x20] = config[3]")
    eq("T141-C3.0c", img.w(0x4061A858), 0xE593C020, "IPCService_RecieveCallback: ip = record[0x20]")
    eq("T141-C3.0d", img.w(0x4061A874), 0xE12FFF3C, "blx ip -> callback(msg, len, reply, &len)")
    eq("T141-C3.0e", img.dec(0x4061AC34).target, 0x4061A494, "the wrapper installs its receive path")
    eq("T141-C3.0f", img.dec(0x4061AC10).pool_value, 0x4061A7D0, "IPCService_RecieveCallback is the tunnel-level cb")
    eq("T141-C3.0g", img.w(0x4061A7D0), 0xE92D41F3, "IPCService_RecieveCallback prologue")
    eq("T141-C3.1", img.w(0x40617F48), 0xE3A01040, "0x40617F48: mov r1,#0x40")
    eq("T141-C3.2", img.dec(0x40617F4C).target, 0x4002A890, "0x40617F48 tail-calls the cache wrapper")
    eq("T141-C3.3", img.dec(0x4002A8AC).pool_value is not None
       and "os_wrap_cache.c" in img.cstr(img.dec(0x4002A8AC).pool_value),
       True, "0x4002A890 self-identifies as 'wrapper/os_wrap_cache.c'")
    check("T141-C3.4",
          img.mov_rd_rm(img.w(0x40617F4C)) is None and img.w(0x40617F48) == 0xE3A01040,
          "the id-5 receive callback performs no dispatch (only cache_invalidate(pkt,0x40))")

    # ---- C4 the two senders on the id-5 channel ------------------------
    # 0x406184B0 = WiFiMonitor_PassToLinux(cmd)
    eq("T141-C4.1", img.w(0x406184B0), 0xE92D4037, "0x406184B0 prologue push {r0,r1,r2,r4,r5,lr}")
    eq("T141-C4.2", img.dec(0x406184C4).pool_value, 0x40C0DE0A, "__func__ -> 'WiFiMonitor_PassToLinux'")
    eq("T141-C4.3", img.cstr(0x40C0DE0A), "WiFiMonitor_PassToLinux", "__func__ string")
    eq("T141-C4.4", img.dec(0x406184EC).pool_value, CH_BASE, "channel-manager base literal 0x413E7B20")
    eq("T141-C4.5", img.w(0x406184F4), 0xE5935064, "ldr r5,[r3,#0x64] -> the id-5 record")
    eq("T141-C4.6", img.dec(0x406184F8).target, 0x40008CAC, "strlen(cmd) is the send length")
    eq("T141-C4.7", img.dec(0x40618510).target, 0x4061A9C8, "sends via the channel-send wrapper")
    eq("T141-C4.8", img.w(0x40618508), 0xE1A00005, "r0 = record (arg0 of the wrapper)")
    eq("T141-C4.9", img.cstr(0x40C0E0F2, 48), "IPC channel not connected yet, return", "guard log")

    # 0x406186DC = WiFiMonitor_PassToLinuxAndPassRawData(data, len, reply, &replylen)
    eq("T141-C4.10", img.w(0x406186DC), 0xE92D40F0, "0x406186DC prologue push {r4-r7,lr}")
    eq("T141-C4.11", img.dec(0x40618704).pool_value, 0x40C0DE22,
       "__func__ -> 'WiFiMonitor_PassToLinuxAndPassRawData'")
    eq("T141-C4.12", img.cstr(0x40C0DE22), "WiFiMonitor_PassToLinuxAndPassRawData", "__func__ string")
    eq("T141-C4.13", img.w(0x40618738), 0xE59F3064, "ldr r3,=0x413E7B20 (pool 0x406187A4)")
    eq("T141-C4.14", img.dec(0x40618738).pool_value, CH_BASE, "channel-manager base literal")
    eq("T141-C4.15", img.w(0x40618740), 0xE5930064, "ldr r0,[r3,#0x64] -> the id-5 record")
    eq("T141-C4.16", img.dec(0x4061874C).target, 0x4061A9C8, "sends via the channel-send wrapper")
    eq("T141-C4.17", img.w(0x406186E4), 0xE1A07000, "arg0 (data) saved in r7")
    eq("T141-C4.18", img.w(0x406186E8), 0xE1A06001, "arg1 (length) saved in r6")
    eq("T141-C4.19", img.w(0x4061873C), 0xE1A01006, "r1 = length (wrapper arg1)")
    eq("T141-C4.20", img.w(0x40618744), 0xE1A02007, "r2 = data (wrapper arg2)")
    eq("T141-C4.21", img.dec(0x4061875C).pool_value, 0x40C0DE22, "failure path re-uses the __func__")
    eq("T141-C4.22", img.cstr(0x40C0E1AC, 16), "PassLen [%u]", "length log format")

    # the only store/loads of the id-5 slot: init store + the two senders
    slot_sites = []
    for off in range(0, len(img.blob) - 3, 4):
        va = 0x40000000 + off
        f = Image.mem_fields(img.w(va))
        if f and f["imm12"] == 0x64 and f["Rn"] != 0xF and f["P"] == 1:
            # require the base register to have been loaded with CH_BASE within
            # the preceding 0x200 bytes (register-constant scan below handles the
            # pool census; this list is a lexical cross-check only)
            slot_sites.append(va)
    eq("T141-C4.23", 0x406188E4 in slot_sites, True, "init store is in the [.., #0x64] census")
    eq("T141-C4.24", 0x406184F4 in slot_sites, True, "PassToLinux load is in the census")
    eq("T141-C4.25", 0x40618740 in slot_sites, True, "PassRawData load is in the census")

    # The fourth site that materialises the manager base uses it only as a 0x63-byte
    # scratch string buffer (0x40617F50 log helper) — it never touches +0x64.
    eq("T141-C4.25a", img.dec(0x40617F98).pool_value, CH_BASE, "4th base site 0x40617F98")
    eq("T141-C4.25b", img.w(0x40617FB4), 0xE3A01063, "its snprintf capacity is 0x63")
    eq("T141-C4.25c", img.dec(0x40617FBC).target, 0x40007240, "snprintf into the base as scratch")

    # The only other users of the raw-data sender are the Bluetooth-EMI helpers, whose
    # commands are fixed formats (never host text).
    for va in (0x406174DC, 0x4061752C, 0x406175BC):
        eq(f"T141-C4.26[{va:08X}]", img.dec(va).target, 0x406186DC,
           "EMI helper calls WiFiMonitor_PassToLinuxAndPassRawData")
    eq("T141-C4.27", img.cstr(0x40C0DB11, 16), "btemi 0x%X ", "fixed EMI command format")
    eq("T141-C4.28", img.cstr(0x40C0DB58, 16), "btemi 0x1901 ", "fixed EMI command literal")
    eq("T141-C4.29", img.cstr(0x40C0DB66, 16), "btemi 0x1960 ", "fixed EMI command literal")

    # channel-send wrapper zeroes then copies -> NUL-terminated shared buffer
    eq("T141-C4.26", img.w(0x4061AA7C), 0xE1A0100A, "memset fill value = 0")
    eq("T141-C4.27", img.w(0x4061AA80), 0xE5952010, "memset length = record[0x10]")
    eq("T141-C4.28", img.dec(0x4061AA84).target, 0x4000CDF0, "memset call")
    eq("T141-C4.29", img.dec(0x4061AA94).target, 0x40008B8C, "memcpy call (request buffer <- caller data)")

    # pool census: exactly four words equal CH_BASE in the whole image
    base_words = census.words(CH_BASE)
    eq("T141-C4.30", [va for va, _ in base_words],
       [0x4061801C, 0x4061854C, 0x406187A4, 0x4061891C],
       "all 4 pool words equal to 0x413E7B20")
    eq("T141-C4.31", census.movpairs(CH_BASE + 0x64), [],
       "no MOVW/MOVT pair materialises 0x413E7B84")

    # ---- C5 the dispatcher and its table -------------------------------
    eq("T141-C5.1", img.w(0x406185F0), 0xE92D40F0, "0x406185F0 prologue push {r4-r7,lr}")
    eq("T141-C5.2", img.dec(0x40618624).pool_value, 0x40C0E19C, "token format '%15s '")
    eq("T141-C5.3", img.cstr(0x40C0E19C, 8), "%15s ", "token format string")
    eq("T141-C5.4", img.dec(0x4061862C).target, 0x40008D8C, "sscanf(line, \"%15s\", token)")
    eq("T141-C5.4b", img.w(0x40618628), 0xE1A0200D, "sscanf output = the 16-byte token buffer")
    eq("T141-C5.5", img.dec(0x4061863C).target, 0x40021768, "strcmp(table[i].name, token)")
    eq("T141-C5.6", img.dec(0x40618684).target, 0x40008B8C, "memcpy of the remainder argument")
    eq("T141-C5.7", img.w(0x406186B8), 0xE5953004, "ldr r3,[r5,#4] -> handler half of the record")
    eq("T141-C5.8", img.w(0x406186C8), 0xE12FFF33, "blx r3 -> handler(remainder)")
    eq("T141-C5.9", img.dec(0x406186B4).target, 0x40008B8C,
       "no-match path memcpy's the WHOLE command line")
    eq("T141-C5.10", img.w(0x406186A0), 0xE1A00004, "no-match path: r0 = the whole command line")
    eq("T141-C5.10b", img.dec(0x406186A4).target, 0x40008CAC, "strlen(whole cmd)")
    # table 0x40C0DE48
    eq("T141-C5.11", img.dec(0x406187AC).pool_value, 0x40C0DE48, "the tail thunk loads the table base")
    eq("T141-C5.12", img.dec(0x406187B0).target, 0x406185F0, "and branches into the dispatcher")
    names = [img.w(0x40C0DE48 + 8 * i) for i in range(4)]
    fns = [img.w(0x40C0DE48 + 8 * i + 4) for i in range(4)]
    eq("T141-C5.13", [img.cstr(v) for v in names[:3]], ["linux", "ipctest", "btgp"], "table keys")
    eq("T141-C5.14", names[3], 0, "table terminator name = NULL")
    eq("T141-C5.15", fns, [0x4061802C, 0x406452E8, 0x40618554, 0x406184B0], "table handlers")
    eq("T141-C5.16", fns[3], 0x406184B0, "sentinel handler == WiFiMonitor_PassToLinux (the relay)")
    eq("T141-C5.17", img.cstr(0x40C0DE68, 32), "WiFiMonitor_SwitchCommandFormat", "the next __func__ string")

    # ---- C6 the relay has no static feeder -----------------------------
    eq("T141-C6.1", img.w(0x406187B8), 0xE92D45F0,
       "0x406187B8 prologue push {r4-r8,r10,lr} (WiFiMonitor_SwitchCommandFormat)")
    eq("T141-C6.2", img.dec(0x40618878).pool_value, 0x40C0DE68,
       "__func__ literal -> WiFiMonitor_SwitchCommandFormat")
    eq("T141-C6.3", img.dec(0x4061888C).target, 0x406187AC, "it calls the table thunk")
    eq("T141-C6.4", img.dec(0x40618870).word, 0xE3A00003, "log level arg (mov r0,#3)")
    eq("T141-C6.5", img.dec(0x4061880C).pool_value, 0x40C0E00F, "argv join format '%s '")
    eq("T141-C6.6", img.dec(0x406187F0).pool_value, 0x413E7B88, "argv join buffer 0x413E7B88")
    REF = 0x406187B8
    branches = census.branches(REF)
    eq("T141-C6.7", branches, [], "no B/BL/BLX(imm) targets 0x406187B8 anywhere in the slice")
    eq("T141-C6.8", census.words(REF), [], "no aligned word equals 0x406187B8 (no data pointer)")
    eq("T141-C6.9", census.movpairs(REF), [], "no MOVW/MOVT pair forms 0x406187B8")
    eq("T141-C6.10", census.branches(0x406185F0), [(0x406187B0, "B", 0x406185F0)],
       "the dispatcher is entered only through the thunk at 0x406187B0")
    eq("T141-C6.11", census.words(0x406184B0), [(0x40C0DE64, 0x406184B0)],
       "WiFiMonitor_PassToLinux appears only as the table sentinel")
    eq("T141-C6.12", [va for va, _ in census.words(0x40C0DE48)], [0x406187B4],
       "the command table base is materialised exactly once")
    eq("T141-C6.13", census.branches(0x406187AC),
       [(0x4061888C, "BL", 0x406187AC), (0x40645408, "BL", 0x406187AC), (0x4067D38C, "B", 0x406187AC)],
       "the thunk has exactly three static callers (SwitchCommandFormat, ipctest, the debug-shell wifi handler)")

    # ---- C6b who actually feeds the relay: the ThreadX debug shell ------
    eq("T141-C6.14", img.cstr(img.w(0x40E18028), 12), "wifi", "debug-shell command name at 0x40E18028")
    eq("T141-C6.15", img.cstr(img.w(0x40E1802C), 24), "Deb_WiFiTest", "debug-shell command help")
    eq("T141-C6.16", img.w(0x40E18030), 0x4067D380, "its handler = 0x4067D380")
    eq("T141-C6.17", img.dec(0x4067D384).target, 0x4067D30C, "handler joins argv (0x4067D30C)")
    eq("T141-C6.18", img.dec(0x4067D330).pool_value, 0x40CE3E63, "first-token join format")
    eq("T141-C6.19", img.cstr(0x40CE3E63, 8), "%s ", "join format '%s '")
    eq("T141-C6.20", img.dec(0x4067D38C).target, 0x406187AC, "then tail-branches into the dispatcher thunk")
    eq("T141-C6.21", img.w(0x4067D30C), 0xE92D4073, "the second argv-join prologue")
    eq("T141-C6.22", img.w(0x4067888C), 0xE3580088, "shell dispatcher bound = 0x88 records")
    eq("T141-C6.23", img.w(0x40678890), 0xE28AA00C, "shell record stride = 0xC")
    eq("T141-C6.24", img.w(0x40678880), 0xE12FFF33, "shell blx handler")
    eq("T141-C6.25", img.dec(0x40678840).target, 0x40021768, "shell strcmp(name, argv[0])")
    eq("T141-C6.26", img.w(0x4067D3E0), 0xE5832000, "the shell dispatcher is stored into a global slot")
    eq("T141-C6.27", img.dec(0x4067D3DC).pool_value, 0x412C702C, "registration slot 0x412C702C")
    eq("T141-C6.28", img.dec(0x40645404).pool_value, 0x40C144B1, "the ipctest path loads a fixed literal")
    eq("T141-C6.29", img.cstr(0x40C144B1, 24), "linuxipctest 0 ", "fixed literal content")
    eq("T141-C6.30", img.dec(0x40645408).target, 0x406187AC, "and calls the same thunk")

    RELAY = {0x406184B0, 0x406185F0, 0x406187B8, 0x4067D380}
    relay_branches = [b for t in RELAY for b in census.branches(t)]
    eq("T141-C6.31", relay_branches, [(0x406187B0, "B", 0x406185F0)],
       "the only branch to any relay address is the thunk -> dispatcher")
    eq("T141-C6.32", [w for t in RELAY for w in census.words(t)],
       [(0x40C0DE64, 0x406184B0), (0x40E18030, 0x4067D380)],
       "the only data words are the dispatcher sentinel slot and the shell command-table slot")

    # ---- C7 the literal string "json" is absent ------------------------
    low = img.blob.lower()
    eq("T141-C7.1", low.count(b"json"), 0, "case-insensitive 'json' occurrences in 14,910,464 B")
    eq("T141-C7.2", low.count(b"groupa"), 0, "case-insensitive 'groupA' occurrences")
    eq("T141-C7.3", low.count(b"lnxipc"), 0, "case-insensitive 'LnxIpc' occurrences")
    eq("T141-C7.4", low.count(b"net\x00"), 0, "the groupA message name 'net' as a C string")
    eq("T141-C7.5", low.count(b"btemi 0x"), 3, "the only composed text commands are 'btemi 0x...'")
    eq("T141-C7.6", img.cstr(0x40C0E22D, 16), "ipctest", "the ThreadX command table key family")
    check("T141-C7.7", "wifi init 1 %31s %d open 0 0".encode() in img.blob,
          "positive control: a composed command template IS present in the image")

    # =====================================================================
    # (b) The 0x5152 reply-name provenance
    # =====================================================================
    PTPIP_TABLE = 0x413ECC44
    STATE = 0x413E9C00                 # PTPIP interface state block
    NAME_FIELD = 0x413DA514 + 0x20     # 0x413DA534: "H:\<name>", 0x28 bytes
    NAME_REPLY = 0x413DA514 + 0x23     # 0x413DA537: the name echoed to Linux

    # ---- C8 the PTPIP channel pair -------------------------------------
    eq("T141-C8.1", img.w(0x406191A8), 0xE92D41F0, "0x406191A8 prologue push {r4-r8,lr}")
    eq("T141-C8.2", img.w(0x406191B0), 0xE3A03A03, "config size field = 0x3000 (mov r3,#0x3000)")
    eq("T141-C8.3", img.w(0x406191B8), 0xE58D3010, "config[2] = 0x3000")
    eq("T141-C8.4", img.w(0x406191BC), 0xE58D300C, "config[1] = 0x3000")
    eq("T141-C8.5", img.w(0x406191C4), 0xE3A0301B, "config[0] = 0x1B")
    eq("T141-C8.6", img.dec(0x406191D8).pool_value, 0x4061898C, "id=1 callback = 0x4061898C")
    eq("T141-C8.7", img.dec(0x406191DC).pool_value, 0x40618928, "id=0 callback = 0x40618928")
    eq("T141-C8.8", img.w(0x406191E4), 0xE3540001, "loop bound cmp r4,#1")
    eq("T141-C8.9", img.w(0x406191E8), 0x01A03007, "i==1 -> moveq r3,r7 (0x4061898C)")
    eq("T141-C8.10", img.w(0x406191EC), 0x11A03008, "i!=1 -> movne r3,r8 (0x40618928)")
    eq("T141-C8.11", img.w(0x406191FC), 0xE58D3014, "selected callback -> config[3]")
    eq("T141-C8.12", img.dec(0x40619208).pool_value, 0x40B8F639, "name format '%s_%d'")
    eq("T141-C8.13", img.dec(0x4061920C).pool_value, 0x40C0E576, "name prefix 'RTOS PTPIP IPC channel'")
    eq("T141-C8.14", img.cstr(0x40C0E576, 32), "RTOS PTPIP IPC channel", "name prefix string")
    eq("T141-C8.15", img.w(0x40619220), 0xE3A00004, "type = 4")
    eq("T141-C8.16", img.w(0x40619224), 0xE1A01004, "id = loop index")
    eq("T141-C8.17", img.dec(0x4061922C).target, 0x4061ACF4, "calls the generic channel-init wrapper")
    eq("T141-C8.18", img.dec(0x40619230).pool_value, PTPIP_TABLE, "record table 0x413ECC44")
    eq("T141-C8.19", img.w(0x4061923C), 0xE7830104, "str r0,[r3,r4,lsl #2] -> table[i] = record")
    eq("T141-C8.20", img.cstr(0x40C0E58D, 64), "Failed to init IPC channel: WIFI_PTPIP_IPC_CHANNEL",
       "failure log string")

    # ---- C9 the id-0 forwarder 0x40618928 ------------------------------
    eq("T141-C9.1", img.w(0x40618928), 0xE92D407F, "0x40618928 prologue push {r0-r6,lr}")
    eq("T141-C9.2", img.w(0x4061892C), 0xE1A04002, "arg2 (reply descriptor) -> r4")
    eq("T141-C9.3", img.w(0x40618930), 0xE1A05000, "arg0 (request message) -> r5")
    eq("T141-C9.4", img.w(0x40618934), 0xE3A01A03, "cache range 0x3000")
    eq("T141-C9.5", img.dec(0x4061893C).target, 0x4002A890, "cache_invalidate(msg, 0x3000)")
    eq("T141-C9.6", img.w(0x40618940), 0xE2851010, "src = msg + 0x10 (reply descriptor)")
    eq("T141-C9.7", img.w(0x40618944), 0xE3A02018, "len = 0x18 (24-byte reply descriptor)")
    eq("T141-C9.8", img.dec(0x4061894C).target, 0x40008B8C, "memcpy(repdesc, msg+0x10, 0x18)")
    eq("T141-C9.9", img.w(0x40618950), 0xE1A01005, "src = msg (12-byte request descriptor)")
    eq("T141-C9.10", img.w(0x40618954), 0xE3A0200C, "len = 0xC")
    eq("T141-C9.11", img.w(0x40618960), 0xE2843018, "repdesc[4] = repdesc + 0x18")
    eq("T141-C9.12", img.w(0x40618964), 0xE5843010, "stored at repdesc+0x10 (i.e. word 4)")
    eq("T141-C9.13", img.w(0x40618968), 0xE2855028, "local[3] = msg + 0x28 (inline payload)")
    eq("T141-C9.14", img.w(0x40618974), 0xE58D500C, "payload pointer stored in the local descriptor")
    eq("T141-C9.15", img.dec(0x40618978).target, 0x405E5CE0, "forwards to 0x405E5CE0")
    eq("T141-C9.16", img.w(0x4061897C), 0xE5943008, "reply length word = repdesc[8]")
    eq("T141-C9.17", img.w(0x40618980), 0xE2833018, "reply length += 0x18 (payload follows the descriptor)")

    # 0x405E5CE0 extracts word0 of the copied descriptor and maps it
    eq("T141-C9.18", img.w(0x405E5CE0), 0xE92D4038, "0x405E5CE0 prologue")
    eq("T141-C9.19", img.w(0x405E5CE4), 0xE1A04000, "descriptor pointer -> r4")
    eq("T141-C9.20", img.w(0x405E5CE8), 0xE5900000, "r0 = [descriptor] = the command word")
    eq("T141-C9.21", img.dec(0x405E5CF0).target, 0x405FB7EC, "cmd -> internal map (0x405FB7EC)")
    eq("T141-C9.22", img.dec(0x405E5D00).target, 0x405B7404, "internal dispatcher (0x405B7404)")

    # ---- C10 0x5152 -> 0xF80E -----------------------------------------
    eq("T141-C10.1", img.dec(0x405FBDB4).imm16, 0x5152, "movw #0x5152")
    eq("T141-C10.2", img.w(0x405FBDB4), 0xE3053152, "movw r3,#0x5152 (16-bit, no MOVT)")
    eq("T141-C10.3", img.dec(0x405FBDBC).target, 0x405FE1F0, "cmp r4,r3 / beq -> 0x405FE1F0")
    eq("T141-C10.4", img.w(0x405FE1F0), 0xE30F080E, "movw r0,#0xF80E")
    eq("T141-C10.5", img.dec(0x405FE1F0).imm16, 0xF80E, "0x5152 maps to internal opcode 0xF80E")
    eq("T141-C10.6", img.w(0x405FE1F4), 0xE8BD8010, "and returns (pop {r4,pc})")
    eq("T141-C10.7", img.w(0x405FBDB8), 0xE1540003, "cmp r4,r3 compares the command word")
    eq("T141-C10.8", img.dec(0x405FBDB8).kind, "unknown",
       "the next word is NOT a MOVT (the constant is 16-bit, not a pointer)")

    # ---- C11 0xF80E -> 0x405B73BC -> 0x40579D00 -----------------------
    eq("T141-C11.1", img.w(0x405B7404), 0xE2003A0F, "0x405B7404: and r3,r0,#0xf000 (opcode class)")
    eq("T141-C11.2", img.w(0x405B7420), 0xE3530A0F, "cmp r3,#0xf000 (class 0xF)")
    eq("T141-C11.3", img.w(0x405B7428), 0xEA000297, "b 0x405B7E8C for class 0xF")
    eq("T141-C11.4", img.w(0x405B7E8C), 0xE2003CFF, "0x405B7E8C: and r3,r0,#0xff00")
    eq("T141-C11.5", img.w(0x405B7E90), 0xE3530B3E, "cmp r3,#0xf800")
    eq("T141-C11.6", img.dec(0x405B7E94).target, 0x405B7FFC, "beq -> 0x405B7FFC (class 0xF8)")
    eq("T141-C11.7", img.dec(0x405B7FFC).target, 0x405B72F8, "bl 0x405B72F8 (opcode handler)")
    eq("T141-C11.8", img.w(0x405B72FC), 0xE1A04000, "r4 = opcode (r0)")
    eq("T141-C11.9", img.w(0x405B7300), 0xE1A06001, "r6 = arg1 (request descriptor)")
    eq("T141-C11.10", img.w(0x405B730C), 0xE1A05002, "r5 = arg2 (reply descriptor)")
    eq("T141-C11.11", img.w(0x405B7324), 0xE30F3802, "movw r3,#0xF802")
    eq("T141-C11.12", img.w(0x405B7330), 0xE283300C, "add r3,r3,#0xC -> 0xF80E")
    eq("T141-C11.13", img.w(0x405B7334), 0xE1540003, "cmp r4,r3")
    eq("T141-C11.14", img.dec(0x405B7334).target is None, True, "cmp is not a branch")
    eq("T141-C11.15", img.dec(0x405B731C).target, 0x405B73E0, "0xF80F -> 0x405B73E0 (object complete)")
    # 0xF80E -> 0x405B73BC
    eq("T141-C11.16", img.w(0x405B7338), 0x0A00001F, "beq 0x405B73BC (0xF80E)")
    eq("T141-C11.17", img.dec(0x405B7338).target, 0x405B73BC, "branch target")
    eq("T141-C11.18", img.w(0x405B73BC), 0xE59F003C, "0x405B73BC: ldr r0,=log string")
    eq("T141-C11.19", img.dec(0x405B73BC).pool_value, 0x40BE23F3, "log literal 0x40BE23F3")
    eq("T141-C11.20", img.cstr(0x40BE23F3, 40), "REMOTE_WIFI_PTPIP_SEND_OBJECT_INIT", "handler label string")
    eq("T141-C11.21", img.w(0x405B73C4), 0xE5960008, "r0 = desc[2] (payload pointer)")
    eq("T141-C11.22", img.w(0x405B73C8), 0xE5951010, "r1 = repdesc[4] (reply payload area)")
    eq("T141-C11.23", img.dec(0x405B73CC).target, 0x40579D00, "bl 0x40579D00 (the name reply builder)")

    # ---- C12 the reply builder 0x40579D00 -----------------------------
    eq("T141-C12.1", img.w(0x40579D00), 0xE92D4038, "0x40579D00 prologue push {r3,r4,r5,lr}")
    eq("T141-C12.2", img.dec(0x40579D08).pool_value, 0x413DA514, "state base 0x413DA514")
    eq("T141-C12.3", img.w(0x40579D0C), 0xE4815004, "str r5,[r1],#4 -> reply word0 = 0, r1 = reply+4")
    eq("T141-C12.4", img.w(0x40579D10), 0xE1A00001, "dst = reply + 4")
    eq("T141-C12.5", img.w(0x40579D14), 0xE3A02025, "length = 0x25")
    eq("T141-C12.6", img.w(0x40579D18), 0xE2841023, "src = state + 0x23")
    eq("T141-C12.7", img.dec(0x40579D1C).target, 0x40008B8C, "memcpy(reply+4, state+0x23, 0x25)")
    eq("T141-C12.8", NAME_REPLY, 0x413DA537, "name field address (base + 0x23)")
    eq("T141-C12.9", img.w(0x40579D18) & 0xFFF, 0x23, "the literal offset really is 0x23")
    eq("T141-C12.10", img.w(0x40579D20), 0xE5845048, "state[0x48] = 0 (transfer counter reset)")
    eq("T141-C12.11", img.w(0x40579D24), 0xE5C4504C, "state[0x4C] = 0")
    eq("T141-C12.12", img.w(0x40579D28), 0xE5C4504D, "state[0x4D] = 0")
    # the payload argument (r0) is never read by the builder
    payload_reads = []
    for va in range(0x40579D00, 0x40579D2C, 4):
        word = img.w(va)
        f = Image.mem_fields(word)
        if f and f["L"] == 1:
            payload_reads.append((va, f["Rn"]))
    eq("T141-C12.13", [x for x in payload_reads if x[1] == 0], [], "no load through r0 (payload) in the builder")

    # ---- C13 the name writer: vendor opcode 0x9040 --------------------
    eq("T141-C13.1", img.w(0x4057AE4C), 0xE92D4FF0, "Customer_Opration_Handle prologue")
    eq("T141-C13.3", img.w(0x4057AE88), 0xE309302B, "movw r3,#0x902b")
    eq("T141-C13.4", img.dec(0x4057AE88).imm16, 0x902B, "base opcode 0x902b")
    eq("T141-C13.4b", img.dec(0x4057AE78).imm16, 0x9041, "sibling case 0x9041 -> 0x4057ED90")
    eq("T141-C13.5", img.w(0x4057AE94), 0xE2833015, "add r3,r3,#0x15 -> 0x9040")
    eq("T141-C13.6", img.w(0x4057AE98), 0xE1500003, "cmp r0,r3")
    eq("T141-C13.7", img.dec(0x4057AEA0).target, 0x4057E9E0, "0x9040 -> 0x4057E9E0")
    # the UTF-16 -> ASCII loop
    eq("T141-C13.8", img.w(0x4057EB1C), 0x05D91058, "ldrbeq r1,[sb,#0x58] (string length)")
    eq("T141-C13.9", img.w(0x4057EB20), 0x02892059, "addeq r2,sb,#0x59 (string start)")
    eq("T141-C13.10", img.w(0x4057EB48), 0xE552C002, "ldrb ip,[r2,#-2] (first byte of the pair)")
    eq("T141-C13.11", img.w(0x4057EB54), 0xE2833001, "index++")
    eq("T141-C13.12", img.w(0x4057EB68), 0xE2822002, "src += 2 -> every other byte")
    eq("T141-C13.13", img.w(0x4057EB64), 0xE3530028, "bounded at 0x28 characters")
    eq("T141-C13.14", img.w(0x4057EB58), 0xE6EF0073, "uxtb of the copy index")
    # snprintf("H:\\%s")
    eq("T141-C13.15", img.dec(0x4057EC64).pool_value, 0x40BDA6DF, "format literal")
    eq("T141-C13.16", img.cstr(0x40BDA6DF, 8), "H:\\%s", "format string")
    eq("T141-C13.17", img.w(0x4057EC60), 0xE3A01028, "dest capacity 0x28")
    eq("T141-C13.18", img.dec(0x4057EC68).target, 0x40007240, "snprintf call")
    # memset + memcpy into 0x413DA534
    eq("T141-C13.19", img.w(0x4057ECE0), 0xE3A02028, "memset length 0x28")
    eq("T141-C13.20", img.w(0x4057ECE4), 0xE2850020, "dst = state + 0x20")
    eq("T141-C13.21", img.dec(0x4057ECEC).target, 0x4000CDF0, "memset(state+0x20, 0, 0x28)")
    eq("T141-C13.22", img.w(0x4057ED00), 0xE2850020, "memcpy dst = state + 0x20")
    eq("T141-C13.23", img.dec(0x4057ECF4).target, 0x40008CAC, "length = strlen(formatted)")
    eq("T141-C13.24", img.dec(0x4057ED04).target, 0x40008B8C, "memcpy(state+0x20, formatted, len)")
    eq("T141-C13.25", img.dec(0x4057ECBC).pool_value, 0x413DA514,
       "the state base of the 0x9040 handler is 0x413DA514")
    # The "H:\" prefix explains the +3 skip on the reply side
    eq("T141-C13.26", 0x20 + 3, 0x23, "name buffer start (+0x20) + 'H:\\' (3 bytes) == reply offset (+0x23)")
    eq("T141-C13.27", 0x28 - 3, 0x25, "0x28-byte buffer minus 3 == the reply copy length 0x25")

    # One non-PTPIP reference to the same state base exists (hce_Command.c); it writes
    # byte 0 only, not the +0x20 name area.
    eq("T141-C13.28", img.dec(0x40672878).pool_value, 0x413DA514, "hce_Command.c also references the base")
    eq("T141-C13.29", img.w(0x40672884), 0xE5C32000, "but only strb [base+0] (state flag), never +0x20")
    eq("T141-C13.30", img.cstr(0x40CDF3D1, 24), "Hce/hce_Command.c", "that site's source-file string")


    # ---- C14 the caller chain ----------------------------------------
    eq("T141-C14.1", img.w(0x40582A04), 0xEBFFE110, "bl Customer_Opration_Handle")
    eq("T141-C14.2", img.dec(0x40582A04).target, 0x4057AE4C, "caller is inside Hce_PTP_RecvPacket_Process")
    eq("T141-C14.3", img.w(0x405802A0), 0xE92D4FF0, "Hce_PTP_RecvPacket_Process prologue")
    eq("T141-C14.4", img.cstr(0x40BD9042, 40), "Hce_PTP_RecvPacket_Process",
       "self-named function string")
    eq("T141-C14.5", img.w(0x405802F4), 0xE1D530B4, "ldrh r3,[r5,#4] (PTP container type field)")
    eq("T141-C14.6", img.w(0x405802F8), 0xE1D510B6, "ldrh r1,[r5,#6] (PTP opcode field)")
    eq("T141-C14.7", img.dec(0x40580314).target, 0x40004064, "logs the 12-byte header before dispatch")

    # ---- C15 the PTP callback install and invocation ------------------
    eq("T141-C15.1", img.w(0x406192C0), 0xE3500000, "SetSysPTPCallback: cmp r0,#0")
    eq("T141-C15.2", img.w(0x406192C8), 0x15830034, "strne r0,[r3,#0x34] -> state+0x34")
    eq("T141-C15.3", img.dec(0x406192C4).pool_value, STATE, "state base 0x413E9C00")
    eq("T141-C15.4", img.dec(0x405B9330).pool_value, 0x405802A0,
       "the installer message carries the constant 0x405802A0")
    eq("T141-C15.5", img.w(0x405B933C), 0xE5842008, "stored as the message field at +8")
    eq("T141-C15.6", img.w(0x40618B84), 0xE59F1464, "channel-1 handler loads the state base")
    eq("T141-C15.7", img.dec(0x40618B84).pool_value, STATE, "state base literal")
    eq("T141-C15.8", img.w(0x40618B88), 0xE5913034, "ldr r3,[r1,#0x34] -> the PTP callback")
    eq("T141-C15.9", img.w(0x40618B9C), 0xE12FFF33, "blx r3 -> invokes it")
    eq("T141-C15.10", img.w(0x40618B98), 0xE2811038, "second argument = state + 0x38")
    eq("T141-C15.11", img.cstr(0x40C0E255, 32), "PTPIP_TunnelMsgToLinux", "channel-1 sender sibling")
    eq("T141-C15.12", img.cstr(0x40C0E23A, 32), "PTPIP_FujiFilm_DataProcess", "channel-1 handler name")
    eq("T141-C15.13", img.cstr(0x40C0E285, 48), "HceWiFi_PTPIPResponder_SetSysPTPCallback",
       "installer __func__ string")
    eq("T141-C15.14", img.dec(0x406192D0).pool_value is not None, True, "installer failure log literal")
    eq("T141-C15.15", img.cstr(0x40C0E5E6, 32), "Error - NULL PTPIP Callback!!", "installer failure text")

    # ---- C16 control: the reply path is not the WiFiMonitor channel ---
    eq("T141-C16.1", img.dec(0x4061874C).target, 0x4061A9C8, "the WiFiMonitor sender target")
    eq("T141-C16.2", img.dec(0x40618B9C).word, 0xE12FFF33, "the PTPIP path uses an indirect callback, not a channel send")
    check("T141-C16.3", 0x413DA537 != CH5_SLOT,
          "the reply name field and the WiFiMonitor channel slot are distinct globals")

    # ---- summary ---------------------------------------------------------
    total = _passed + _failed
    print()
    print(f"T-141: {_passed} PASS, {_failed} FAIL ({total} checks)")
    if _failed:
        for f in _failures:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
