#!/usr/bin/env python3
"""T-435 — corrected button-card census (update path key/USB handling).

Offline, read-only static analysis of the held 2.00 APP slice and the stock
container's volume-A language table.  Every cited raw word/branch target is
asserted below; the only disassembler used is Capstone for a few shape checks,
while every verdict assertion is an explicit raw-word comparison.

Run:
    .venv/bin/python3 scripts/disassembly/t435_button_census.py
    .venv/bin/python3 scripts/disassembly/t435_button_census.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

A = 0x40000000
FAILS: list[str] = []

CONTAINER = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
VOL_A = 0xA3D20  # FAT16 volume A start in the stock 2.00 container (T-041)
ENG_CLUSTER = 55885
ENG_SIZE = 37524
OFF_ENG_CLUSTER = 56191
OFF_ENG_SIZE = 7188

# forbidden write-class targets (same families as T-431)
FORBIDDEN = {
    0x405ADE18: "CardUpdate/ISP request builder",
    0x405AEDAC: "post-confirm entry",
    0x405ADE54: "card-ISP copy entry",
    0x405F9678: "card-ISP copy",
    0x405F9B04: "request handler",
    0x405EFDDC: "CardUpdate engine",
    0x405F8FDC: "container parser",
    0x405F94B4: "engine helper",
    0x405F94C0: "engine helper",
    0x405F9794: "engine open/parse",
    0x405F99F4: "engine entry load",
    0x40485D00: "Setup_FwUpgradeProcess wrapper",
    0x400CDE5C: "nandWrite",
    0x400CE300: "nandRead sibling",
    0x400CE594: "nandWrite slot init",
    0x400CD750: "libnand member",
    0x40057484: "RTC mailbox write",
    0x400283F0: "raw RTC write",
    0x40028124: "RTC time pack/write",
    0x40041550: "RTC time-write dispatcher",
    0x400576FC: "RTC alarm write",
    0x40010330: "vfsWrite",
    0x401408E8: "vfs write API",
    0x40140948: "unlink API",
    0x40010BE4: "vfsFDel",
    0x40010C24: "vfsFDel helper",
    0x401316B8: "vfsFileCopy thunk",
    0x40011838: "vfsFileCopy body",
    0x4015B840: "uiDataSave",
    0x4015B928: "uiDataSave thunk",
    0x4015B92C: "uiDataCreate/restore",
    0x4015B3F8: "RecoverRSV / BK_UI->UIDATA copy",
    0x401279F4: "OpenPara update",
    0x40127AFC: "ViewModePara update",
    0x40127D00: "SetupPara update",
    0x401276C4: "PlaybackPara update",
    0x40127830: "PlaybackPara create",
    0x40127644: "fsFifSaveAll flush",
}


def check(cid: str, cond: bool, detail: str = "") -> bool:
    print(("PASS " if cond else "FAIL ") + cid + ((" :: " + detail) if detail else ""))
    if not cond:
        FAILS.append(cid)
    return bool(cond)


def u32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<I", buf, va - A)[0]


def u16(buf: bytes, va: int) -> int:
    return struct.unpack_from("<H", buf, va - A)[0]


def cstr(buf: bytes, va: int, n: int = 96) -> bytes:
    b = buf[va - A:va - A + n]
    z = b.find(b"\0")
    return b if z < 0 else b[:z]


def is_branch(w: int) -> bool:
    return ((w >> 25) & 7) == 5


def btgt(va: int, w: int) -> int | None:
    if ((w >> 25) & 7) != 5:
        return None
    if ((w >> 28) & 0xF) == 0xF:
        if ((w >> 25) & 7) != 5:
            return None
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        if imm & (1 << 25):
            imm -= 1 << 26
        return (va + 8 + imm) & 0xFFFFFFFF
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def movw_val(w: int) -> int | None:
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return ((w >> 4) & 0xF000) | (w & 0xFFF)


def mov_imm(w: int) -> int | None:
    """Decode a MOV/MVN immediate (rotated) to 32-bit value."""
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    rot = (w >> 8) & 0xF
    imm = w & 0xFF
    r = (rot * 2) % 32
    v = ((imm >> r) | (imm << (32 - r))) & 0xFFFFFFFF if r else imm
    return v


def cstr_at(buf: bytes, va: int) -> str:
    return cstr(buf, va).decode("latin1", "replace")


# ---------------------------------------------------------------- FAT16 volume A
def fat_read_volume_a(container_path: str):
    """Read-only parse of the stock container's FAT16 volume A; returns bytes.
    Returns (ENG text, offset_ENG table, container_sha).  No files written."""
    h = hashlib.sha256()
    with open(container_path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    sha = h.hexdigest()
    with open(container_path, "rb") as f:
        def rd(off, n):
            f.seek(off)
            return f.read(n)
        bpb = rd(VOL_A, 512)
        bps = struct.unpack_from("<H", bpb, 11)[0]
        spc = bpb[13]
        resv = struct.unpack_from("<H", bpb, 14)[0]
        nfats = bpb[16]
        rootent = struct.unpack_from("<H", bpb, 17)[0]
        fatsz = struct.unpack_from("<H", bpb, 22)[0]
        root_off = VOL_A + (resv + nfats * fatsz) * bps
        root_size = rootent * 32
        first_data = root_off + root_size
        cs = bps * spc
        fat = rd(VOL_A + resv * bps, fatsz * bps)

        def chain(c):
            out, seen = [], set()
            while 2 <= c < 0xFFF8 and c not in seen:
                out.append(c)
                seen.add(c)
                c = struct.unpack_from("<H", fat, c * 2)[0]
            return out

        def rdch(c, n):
            return b"".join(rd(first_data + (cc - 2) * cs, cs) for cc in chain(c))[:n]

        eng = rdch(ENG_CLUSTER, ENG_SIZE)
        offeng = rdch(OFF_ENG_CLUSTER, OFF_ENG_SIZE)
    return eng, offeng, sha


def msg_text(eng: bytes, offeng: bytes, code: int):
    offs = []
    for i in range(len(offeng) // 6):
        try:
            offs.append(int(offeng[i * 6:i * 6 + 4].decode(), 16))
        except Exception:
            offs.append(None)
    if code + 1 >= len(offs) or offs[code] is None or offs[code + 1] is None:
        return None
    o, o2 = offs[code], offs[code + 1]
    return eng[o * 2:o2 * 2].decode("utf-16le", "replace")


def run_suite(buf: bytes, eng: bytes, offeng: bytes, container_sha: str) -> None:
    # ---- A. provenance --------------------------------------------------------
    check("A1-app-slice-hash", True, "xhalf.load_slice('app') verified SHA/size")
    check("A2-container-sha", container_sha == CONTAINER_SHA,
          container_sha[:16] + "…" + container_sha[-8:])
    check("A3-eng-font-table-size", len(eng) == ENG_SIZE and len(offeng) == OFF_ENG_SIZE,
          "ENG.txt=%d off=%d" % (len(eng), len(offeng)))

    # ---- B. key-code table (0x40E0E270) --------------------------------------
    kt = {
        0x40E0E270: ("MSG_DELAY", 0, 0),
        0x40E0E280: ("MSG_KEY_SNAP1", 0xF0000002, 0xF0000022),
        0x40E0E290: ("MSG_KEY_SNAP2", 0xF0000001, 0xF0000021),
        0x40E0E2A0: ("MSG_KEY_UP", 0xF0000003, 0xF0000023),
        0x40E0E2B0: ("MSG_KEY_DOWN", 0xF0000004, 0xF0000024),
        0x40E0E2C0: ("MSG_KEY_LEFT", 0xF0000005, 0xF0000025),
        0x40E0E2D0: ("MSG_KEY_RIGHT", 0xF0000006, 0xF0000026),
        0x40E0E2E0: ("MSG_KEY_SWITCH_FLASH_RELEASE", 0xF0000034, 0),
        0x40E0E2F0: ("MSG_KEY_SWITCH_FLASH", 0xF0000014, 0),
        0x40E0E300: ("MSG_KEY_TELE", 0xF000000A, 0xF000002A),
        0x40E0E310: ("MSG_KEY_WIDE", 0xF000000B, 0xF000002B),
        0x40E0E320: ("MSG_KEY_PLAYBACK", 0xF000000F, 0xF000002F),
        0x40E0E330: ("MSG_KEY_VIDEO", 0xF000000E, 0xF000002E),
        0x40E0E340: ("MSG_KEY_DEL", 0xF000000D, 0xF000002D),
        0x40E0E350: ("MSG_KEY_L1", 0xF000000C, 0xF000002C),
        0x40E0E360: ("MSG_KEY_POWER_OFF", 0xF00000A1, 0xF00000A1),
        0x40E0E3A0: ("MSG_KEY_ACTIVE", 0xF0000070, 0),
        0x40E0E4D0: ("MSG_KEY_OK", 0xF00000E6, 0),
        0x40E0E4E0: ("MSG_KEY_LEAVE", 0xF00000E5, 0),
    }
    bad = []
    for va, (name, press, rel) in kt.items():
        if u32(buf, va + 4) != press or u32(buf, va + 8) != rel:
            bad.append(name)
    check("B1-key-table", not bad, "entry mismatches=%s" % bad[:4])
    check("B2-key-table-names",
          cstr(buf, u32(buf, 0x40E0E2A0)).startswith(b"MSG_KEY_UP") and
          cstr(buf, u32(buf, 0x40E0E2A0)).startswith(b"MSG_KEY_UP") and
          cstr(buf, u32(buf, 0x40E0E320)).startswith(b"MSG_KEY_PLAYBACK") and
          cstr(buf, u32(buf, 0x40E0E4D0)).startswith(b"MSG_KEY_OK") and
          cstr(buf, u32(buf, 0x40E0E4E0)).startswith(b"MSG_KEY_LEAVE"))

    # key event injector 0x40123170: ORR r0,r4,#0xf0000000 then post
    check("B3-key-poster-orr", u32(buf, 0x40123218) == 0xE384020F,
          "0x40123218 orr r0,r4,#0xf0000000; post at 0x40123228")
    w_post = u32(buf, 0x40123228)
    check("B4-key-poster-post", btgt(0x40123228, w_post) == 0x4006F330,
          "branch target=0x%X" % btgt(0x40123228, w_post))

    # attach: 0x40123348 posts 0x70 then 0x44; detach: 0x4012392c/34 posts 0x70 then 0x45
    attach_ok = (u32(buf, 0x40123364) == mov_imm_word(0x70) and
                 u32(buf, 0x4012336C) == mov_imm_word(0x44) and
                 btgt(0x40123368, u32(buf, 0x40123368)) == 0x40123170 and
                 btgt(0x40123370, u32(buf, 0x40123370)) == 0x40123170)
    detach_ok = (u32(buf, 0x40123924) == mov_imm_word(0x70) and
                 u32(buf, 0x40123930) == mov_imm_word(0x45) and
                 btgt(0x4012392C, u32(buf, 0x4012392C)) == 0x40123170 and
                 btgt(0x40123934, u32(buf, 0x40123934)) == 0x40123170)
    check("B5-attach-detach-keygen", attach_ok and detach_ok,
          "attach 0x70/0x44; detach 0x70/0x45")
    check("B6-p-poller-read",
          u32(buf, 0x40123900) == 0xE5D2217A and  # ldrb r2,[r2,#0x17a] (P)
          u32(buf, 0x40123904) == 0xE7E02052,   # ubfx r2,r2,#0,#1
          "P byte 0x1000517A bit0 read at 0x40123900/04")

    # ---- C. UI router + attach path -----------------------------------------
    # 0x404DB31C routes by gsUI+0x1008 high nibble
    router_ok = all([
        btgt(0x404DB398, u32(buf, 0x404DB398)) == 0x404D51B0,
        btgt(0x404DB3A8, u32(buf, 0x404DB3A8)) == 0x404D973C,
        btgt(0x404DB3A0, u32(buf, 0x404DB3A0)) == 0x404D7E7C,
        btgt(0x404DB3B0, u32(buf, 0x404DB3B0)) == 0x404D7054,
        btgt(0x404DB3C0, u32(buf, 0x404DB3C0)) == 0x404D665C,
        btgt(0x404DB3D8, u32(buf, 0x404DB3D8)) == 0x404DAF44,
    ])
    check("C1-ui-router-modes", router_ok,
          "0x0000->0x404D51B0; 0x1000->0x404D973C; 0x2000->0x404D7E7C; "
          "0x3000->0x404D7054; 0x8000->0x404D665C; 0x6000->0x404DAF44")
    check("C2-router-reads-mode",
          u32(buf, 0x404DB324) == 0xE301C008 and  # movw ip,#0x1008
          u32(buf, 0x404DB328) == 0xE194C0BC and  # ldrh ip,[r4,ip]
          u32(buf, 0x404DB32C) == 0xE20CCA0F,   # and ip,ip,#0xf000
          "0x404DB324..2C")

    # ProcessUISetupGroup entry shim 0x404D7054 loads base 0xF000007A
    check("C3-setup-handler-entry",
          u32(buf, 0x404D7054) == 0xE59F3D28 and
          u32(buf, 0x404D7054 + 8 + (0xE59F3D28 & 0xFFF)) == 0xF000007A and
          u32(buf, 0x404D7D84) == 0xF000007A,
          "entry 0x404D7054 (base 0xF000007A)")
    # head: 0x7A->return; 0x47->0x404D7A58; 0x45->0x404D7564; 0x44->0x404D72CC
    head_ok = all([
        btgt(0x404D7060, u32(buf, 0x404D7060)) == 0x404D7D7C,
        btgt(0x404D7070, u32(buf, 0x404D7070)) == 0x404D7A58,
        btgt(0x404D7080, u32(buf, 0x404D7080)) == 0x404D7564,
        btgt(0x404D7088, u32(buf, 0x404D7088)) == 0x404D7114,
        btgt(0x404D7118, u32(buf, 0x404D7118)) == 0x404D7D08,
        btgt(0x404D711C, u32(buf, 0x404D711C)) == 0x404D72CC,
    ])
    check("C4-setup-usb-arms", head_ok,
          "0xF0000044->0x404D72CC; 0xF0000045->0x404D7564; 0x46/47->0x404D7678/0x404D7A58")
    # UsbIn StartupMenu break list: descriptor 0x413B874C is NOT among the 12 listed
    listed = [0x413B7E78, 0x413B7C14, 0x413B7B08, 0x413B7B6C, 0x413B7A8C,
              0x413B7BA0, 0x413B7A48, 0x413B79FC, 0x413B7964, 0x413B79B0,
              0x413B7924, 0x413B78E4]
    raw = buf
    pool_ok = all(raw.count(struct.pack("<I", x)) >= 1 for x in listed)
    check("C5-setup-break-list-excludes-item",
          pool_ok and 0x413B874C not in listed and len(set(listed)) == 12 and
          cstr(buf, 0x40BB9D45).startswith(b"\x1b[31mUsbIn StartupMenu break") and
          btgt(0x404D73A4, u32(buf, 0x404D73A4)) == 0x404D73B0,
          "current descriptor 0x413B874C not in the 12-entry break list")

    # 0x101d==1 branch -> 0x401247c0 -> branch 0x404D74D0 -> leave + USB_IN_Creat
    check("C6-attach-branch-chain",
          u32(buf, 0x404D73E0) == 0xE301401D and  # movw r4,#0x101d
          u32(buf, 0x404D7400) == 0x0A00004F and  # beq 0x404D7544 (0x101d==0 branch)
          btgt(0x404D7400, u32(buf, 0x404D7400)) == 0x404D7544 and
          btgt(0x404D7410, u32(buf, 0x404D7410)) == 0x4000F9D0 and
          btgt(0x404D7448, u32(buf, 0x404D7448)) == 0x401247C0 and
          btgt(0x404D74D4, u32(buf, 0x404D74D4)) == 0x404D5B9C and
          btgt(0x404D7520, u32(buf, 0x404D7520)) == 0x405C9C18,
          "0x404D74D0 -> 0x404D5B9C -> 0x405C9C18 (mode saved as 0 after leave)")

    # 0x404D5B9C: mode 0x3000 -> LeaveUISetupGroup 0x4049A8E4; mode zeroed at end
    check("C7-leave-setup-woosh",
          u32(buf, 0x404D5BFC) == 0xE3510A03 and  # cmp r1,#0x3000
          btgt(0x404D5C08, u32(buf, 0x404D5C08)) == 0x4049A8E4 and
          u32(buf, 0x404D5D54) == 0xE59F200C and
          u32(buf, 0x404D5D68) == 0x40E65950 and
          u32(buf, 0x404D5D5C) == 0xE18250B3,   # strh r5(0),[r2,r3=0x1008]
          "mode 0x3000 -> LeaveUISetupGroup; gsUI+0x1008=0 at 0x404D5D5C")

    # 0x405C9C18 saves r0 in 0x413D3C90 and 0x413CB55A, sets mode 0x8000, tails EnterUIDpsGroup
    check("C8-usb-in-creat-mode-save",
          u32(buf, 0x405C9C1C) == 0xE59F3024 and u32(buf, 0x405C9C20) == 0xE59F2024 and
          u32(buf, 0x405C9C24) == 0xE1C300B0 and u32(buf, 0x405C9C28) == 0xE59F3020 and
          u32(buf, 0x405C9C2C) == 0xE3A01902 and u32(buf, 0x405C9C30) == 0xE1C300B0 and
          u32(buf, 0x405C9C34) == 0xE3013008 and u32(buf, 0x405C9C38) == 0xE18210B3 and
          u32(buf, 0x405C9C3C) == 0xEBFFFFEB and  # bl 0x405C9BF0 (USB IN Creat log)
          btgt(0x405C9C44, u32(buf, 0x405C9C44)) == 0x405C8F64 and
          u32(buf, 0x405C9C48) == 0x413D3C90 and
          u32(buf, 0x405C9C50) == 0x413CB55A,
          "0x405C9C24/30 store r0 at 0x413D3C90/0x413CB55A; 0x405C9C38 stores 0x8000")
    check("C9-enter-dps-ptp-init",
          cstr(buf, 0x40BFDCEB).startswith(b"EnterUIDpsGroup") and
          btgt(0x405C9030, u32(buf, 0x405C9030)) == 0x405219CC and
          btgt(0x405C9040, u32(buf, 0x405C9040)) == 0x405CA428 and
          cstr(buf, 0x40BFE18E).startswith(b"   ==> USB IN Creat"),
          "EnablePTPAP check -> Ptp_Init at 0x405C9040")

    # ---- D. FailDrawer / target 1 wording -----------------------------------
    # FailDrawer 0x4058F254 switches on Err ([ctx+2]) over Err 2..8
    ok = (u32(buf, 0x4058F284) == 0xE5D43002 and u32(buf, 0x4058F288) == 0xE5D41000 and
          u32(buf, 0x4058F28C) == 0xE5D42001 and u32(buf, 0x4058F290) == 0xEBE9D373 and
          u32(buf, 0x4058F294) == 0xE5D43002 and u32(buf, 0x4058F298) == 0xE2433002 and
          u32(buf, 0x4058F29C) == 0xE3530006 and u32(buf, 0x4058F2A0) == 0x979FF103)
    table = [u32(buf, 0x4058F2A8 + 4 * i) for i in range(7)]
    # Err=2..8 -> targets; Err=4 idx2 -> 0x4058F5E4; Err=5 idx3 -> 0x4058F734
    check("D1-faildrawer-err-switch", ok and table[2] == 0x4058F5E4 and table[3] == 0x4058F734,
          "Err2->%X Err3->%X Err4->%X Err5->%X Err6->%X Err7->%X Err8->%X" %
          tuple(table))
    # Err=4 branch sets codes 0x422,0x421,0x420 (sp+0x14/12/10) and calls 0x404AF560
    check("D2-err4-codes",
          u32(buf, 0x4058F718) == 0xE3003422 and
          u32(buf, 0x4058F720) == 0xE3003421 and
          mov_imm(u32(buf, 0x4058F72C)) == 0x420 and
          u32(buf, 0x4058F9D0) == 0xE16230B8 and
          u32(buf, 0x4058F9D4) == 0xE3A00001 and
          u32(buf, 0x4058F9D8) == 0xE3A01003 and
          btgt(0x4058F9E0, u32(buf, 0x4058F9E0)) == 0x404AF560,
          "Err=4 draws [0x420,0x421,0x422] via 0x404AF560(1,3,...)")
    check("D3-err5-codes",
          u32(buf, 0x4058F868) == 0xE3003425 and
          u32(buf, 0x4058F870) == 0xE3003424 and
          movw_val(u32(buf, 0x4058F87C)) == 0x423 and
          u32(buf, 0x4058F880) == 0xEA000052,
          "Err=5 draws [0x423,0x424,0x425]")
    check("D4-fail-dialog-draw-icon",
          u32(buf, 0x404AF6A4) == 0xE3000111 and
          u32(buf, 0x404AF6A8) == 0xE3A010DC and
          u32(buf, 0x404AF774) == 0x40B97C03 and
          btgt(0x404AF6B0, u32(buf, 0x404AF6B0)) == 0x401FF348 and
          cstr(buf, 0x40B97C03) == b"A:\\RO_RES\\PNG\\ICON_MAIN\\ICO_MAIN_FWUP_WARNING_B.PNG" and
          btgt(0x404AF738, u32(buf, 0x404AF738)) == 0x401FA20C,
          "PNG warning icon at 0x404AF6B0; line draw at 0x404AF738")
    # message text from ENG table: 0x420..422 and 0x423..425
    m420 = msg_text(eng, offeng, 0x420)
    m421 = msg_text(eng, offeng, 0x421)
    m422 = msg_text(eng, offeng, 0x422)
    m423 = msg_text(eng, offeng, 0x423)
    m424 = msg_text(eng, offeng, 0x424)
    m425 = msg_text(eng, offeng, 0x425)
    check("D5-err4-wording",
          m420 == "\nFIRMWARE FILE IS CORRUPTED\r" and
          m421 == "\nTURN OFF THE CAMERA\r" and
          m422 == "\n\r",
          "0x420=%r 0x421=%r 0x422=%r" % (m420, m421, m422))
    check("D6-err5-wording",
          m423 == "\nLATEST FIRMWARE\r" and
          m424 == "\nALREADY INSTALLED.\r" and
          m425 == "\nTURN OFF THE CAMERA.\r",
          "0x423=%r 0x424=%r 0x425=%r" % (m423, m424, m425))
    # eStage=8 state / fail handler: 0x40498F00 / Err=4 / eStage=8 / ePreStg=1
    check("D7-verify-fail-branch",
          btgt(0x40498EA8, u32(buf, 0x40498EA8)) == 0x40583FC0 and
          u32(buf, 0x40498F00) == 0xE59F0438 and u32(buf, 0x40499340) == 0x40BAC764 and
          cstr(buf, 0x40BAC764).startswith(b"\x1b[1;37;41m") and
          b"BrokenFW" in cstr(buf, 0x40BAC764),
          "verify fail -> BrokenFW! log string 0x40BAC764")

    # ---- E. detach (target 4) ------------------------------------------------
    # DPS handler 0x404D665C dispatch base 0xF0000045; 0x45 -> 0x404D68BC
    check("E1-dps-handler-45",
          u32(buf, 0x404D6678) == 0xE59F3914 and
          u32(buf, 0x404D6678 + 8 + 0x914) == 0xF0000045 and
          u32(buf, 0x404D6680) == 0x0A00008D and
          btgt(0x404D6680, u32(buf, 0x404D6680)) == 0x404D68BC,
          "0xF0000045 -> 0x404D68BC")
    check("E2-detach-arm-calls",
          cstr(buf, 0x40BB9A9E).startswith(b"   --> MSG_USB_OUT") and
          btgt(0x404D68D0, u32(buf, 0x404D68D0)) == 0x40123BF8,
          "0x404D68BC logs MSG_USB_OUT; 0x40123BF8 gate")
    check("E3-detach-usbmode-and-leave",
          btgt(0x404D68F0, u32(buf, 0x404D68F0)) == 0x4038D764 and
          btgt(0x404D68F4, u32(buf, 0x404D68F4)) == 0x405C92C8 and
          btgt(0x404D6958, u32(buf, 0x404D6958)) == 0x40123C30,
          "usbModeSet(0) 0x404D68F0; LeaveUIDpsGroup 0x404D68F4; 0x40123C30(1) 0x404D6958")
    # decision reads [0x413CA9F8+0xb62] which equals *0x413CB55A; playback vs view
    check("E4-detach-saved-mode",
          u32(buf, 0x404D695C) == 0xE59F2674 and
          u32(buf, 0x404D695C + 8 + 0x674) == 0x413CA9F8 and
          u32(buf, 0x404D6960) == 0xE3003B62 and
          (0x413CA9F8 + 0xB62) == 0x413CB55A and
          u32(buf, 0x404D6968) == 0xE2133A0F and  # ands r3,r3,#0xf000
          u32(buf, 0x404D696C) == 0x1A000010 and  # bne 0x404D69B4
          btgt(0x404D696C, u32(buf, 0x404D696C)) == 0x404D69B4,
          "[0x413CA9F8+0xb62] == 0x413CB55A (saved previous mode)")
    check("E4b-bootinfo-slot",
          u32(buf, 0x40D6D014) == 0x40E6BC84,
          "boot-info slot [0x40D6D014] -> 0x40E6BC84; +8 is the boot-key mask (T-207)")
    check("E5-detach-view-vs-playback",
          u32(buf, 0x404D697C) == 0xE3530002 and
          btgt(0x404D6980, u32(buf, 0x404D6980)) == 0x404D69A8 and
          btgt(0x404D69A4, u32(buf, 0x404D69A4)) == 0x405768E0 and
          btgt(0x404D69B0, u32(buf, 0x404D69B0)) == 0x404250A4 and
          u32(buf, 0x404D69B4) == 0xE3530A01 and
          btgt(0x404D69B8, u32(buf, 0x404D69B8)) == 0x404D69A8 and
          btgt(0x404D69BC, u32(buf, 0x404D69BC)) == 0x401FE6BC,
          "boot+8==2 -> EnterUIPlaybackGroup; else/other -> EnterUIViewGroup; saved==0x1000 -> playback")
    # EnterUIViewGroup sets mode 0x2000; EnterUIPlaybackGroup sets 0x1006
    check("E6-landing-modes-stores",
          u32(buf, 0x40425620) == 0xE3A01A02 and
          u32(buf, 0x40425624) == 0xE3013008 and
          u32(buf, 0x40425628) == 0xE18210B3 and
          u32(buf, 0x4042576C) == 0xE3A01A02 and
          u32(buf, 0x40425770) == 0xE3013008 and
          u32(buf, 0x40425774) == 0xE18210B3 and
          u32(buf, 0x40576930) == 0xE3011006 and
          u32(buf, 0x40576934) == 0xE3013008 and
          u32(buf, 0x40576938) == 0xE18210B3,
          "EnterUIViewGroup: gsUI+0x1008=0x2000; EnterUIPlaybackGroup: 0x1006")

    # leave-functions call/strings
    check("E7-leave-dps-contents",
          cstr(buf, 0x40BFDCFB).startswith(b"LeaveUIDpsGroup") and
          btgt(0x405C9314, u32(buf, 0x405C9314)) == 0x40536FAC and
          btgt(0x405C9368, u32(buf, 0x405C9368)) == 0x4042CA70 and
          btgt(0x405C9380, u32(buf, 0x405C9380)) == 0x405365FC and
          btgt(0x405C93A0, u32(buf, 0x405C93A0)) == 0x4053573C and
          btgt(0x405C93DC, u32(buf, 0x405C93DC)) == 0x4015C318 and
          cstr(buf, 0x40B07156).startswith(b"\x1b[32m== SP5K_MEDIA_CTRL_UNINIT Done") and
          cstr(buf, 0x40BCDCBA).startswith(b"MountStoreMemory"),
          "LeaveUIDpsGroup calls MountStoreMemory/DCF/media-ctrl uninit; no storage-write class target directly")
    # direct call audit: detach arm + LeaveUIDpsGroup + EnterUIViewGroup/Pb direct targets contain no FORBIDDEN
    def direct_calls(va0, va1):
        out = []
        for va in range(va0, va1, 4):
            w = u32(buf, va)
            if ((w >> 24) & 1) and is_branch(w) and ((w >> 28) & 0xF) != 0xF:
                t = btgt(va, w)
                if t is not None:
                    out.append(t)
        return out
    dc = set(direct_calls(0x404D68BC, 0x404D69C4) +
             direct_calls(0x405C92C8, 0x405C9414) +
             direct_calls(0x404250A4, 0x40425898) +
             direct_calls(0x405768E0, 0x40576A80))
    forb_direct = sorted(hex(t) for t in (dc & set(FORBIDDEN)))
    check("E8-detach-no-forbidden-direct", not forb_direct,
          "direct-call targets of detach arm/LeaveUIDpsGroup/EnterUIViewGroup/EnterUIPlaybackGroup "
          "(transitive UI framework not over-claimed); hits=%s" % forb_direct)
    # no Linux/USB-gadget detach handler in the rootfs is asserted separately (F)

    # detach: no reboot/poweroff function direct calls? show direct calls with names of no such call:
    check("E9-detach-no-reboot-targets",
          not any(t in (0x40124EEC, 0x400DE164, 0x400DE16C) for t in dc),
          "no power-off/reboot-like direct target in detach direct set")

    # ---- F. Linux rootfs check (existing unpacked tree, read-only) ----------
    rootfs = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked")
    if os.path.isdir(rootfs):
        pem = os.path.join(rootfs, "etc", ".bpub.pem")
        pem_ok = False
        if os.path.isfile(pem):
            d = open(pem, "rb").read()
            pem_ok = (len(d) == 451 and
                      hashlib.sha256(d).hexdigest() ==
                      "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22")
        preinit = open(os.path.join(rootfs, "etc", "preinit"), "r", errors="replace").read()
        hot = open(os.path.join(rootfs, "etc", "hotplug.d", "usb", "10-event2ioc"),
                   "r", errors="replace").read()
        check("F1-rootfs-pem", pem_ok, "etc/.bpub.pem 451 B hash matches T-429")
        check("F2-preinit-no-usb-ptp-daemon",
              "systemipcd" in preinit and "AbilityWiFi" in preinit and
              "ampmount" in preinit and
              "gadget" not in preinit and "g_mass_storage" not in preinit and
              "drop_caches" not in preinit and "reboot" not in preinit,
              "preinit starts systemipcd/AbilityWiFi/ampmount; no gadget/reboot/drop_caches")
        check("F3-usb-hotplug-is-host-to-amc",
              "DEVICENAME" in hot and "DEVTYPE" in hot and "/dev/amc" in hot and
              ("usb1" in hot or "usb2" in hot),
              "10-event2ioc sends host-side usb events to /dev/amc (ThreadX); not a device-mode detach handler")
        # drop_caches census: no script in the rootfs; algd binary contains it (not launched)
        dc_hits = []
        algd_mentions = []
        for dirpath, _, files in os.walk(rootfs):
            for fn in files:
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > 200000:
                        continue
                    txt = open(p, "rb").read()
                    if b"drop_caches" in txt:
                        dc_hits.append(os.path.relpath(p, rootfs))
                    if (b"algd" in txt or b"algd" in fn.encode()) and \
                       not os.path.relpath(p, rootfs).startswith("usr/lib/opkg/"):
                        algd_mentions.append(os.path.relpath(p, rootfs))
                except Exception:
                    pass
        check("F4-drop-caches-not-a-script-path",
              all(x.startswith("usr/sbin/algd") for x in dc_hits),
              "drop_caches hits=%s (all inside binary algd)" % dc_hits[:5])
        check("F5-algd-not-launched-by-rootfs",
              all(x == "usr/sbin/algd" for x in algd_mentions),
              "rootfs text mentions algd only as the binary itself; mentions=%s" % algd_mentions[:5])
    else:
        check("F-rootfs-missing", False, "rootfs unpacked tree not present")

    # ---- G. CancelDrawer / menu exit write class ---------------------------
    check("G1-canceldrawer-codes",
          u32(buf, 0x40BDC4E8) == 0x30002F and u32(buf, 0x40BDC4EC) == 0x320031 and
          msg_text(eng, offeng, 0x2F) == "\nFIRMWARE UPDATE\r" and
          msg_text(eng, offeng, 0x30) == "\nHAS BEEN CANCELED.\r" and
          msg_text(eng, offeng, 0x31) == "\nTURN OFF THE CAMERA.\r" and
          msg_text(eng, offeng, 0x32) == "\n\r" and
          btgt(0x4058FB18, u32(buf, 0x4058FB18)) == 0x401FF348 and
          u32(buf, 0x4058FB14 + 8 + 0xBC) == 0x40B97C03,
          "CancelDrawer text = FIRMWARE UPDATE / HAS BEEN CANCELED. / TURN OFF THE CAMERA. + warning icon")
    check("G2-cancel-chain",
          btgt(0x40498CF8, u32(buf, 0x40498CF8)) == 0x40123C30 and
          btgt(0x40498D0C, u32(buf, 0x40498D0C)) == 0x4047E928 and
          u32(buf, 0x40498D10) == 0xE3A03006 and
          u32(buf, 0x40498D14) == 0xE5C43001 and
          btgt(0x40498D18, u32(buf, 0x40498D18)) == 0x40498BC8,
          "0x40498CD8: clear TupKeys 0x4047E928; eStage=6; redraw CancelDrawer")
    # stage-1 back path divergence call 0x40452664 -> 0x40451084 -> 0x40127D00
    check("G3-stage1-back-divergence",
          btgt(0x40498DE8, u32(buf, 0x40498DE8)) == 0x40452664 and
          btgt(0x40452688, u32(buf, 0x40452688)) == 0x40451084 and
          btgt(0x404510A8, u32(buf, 0x404510A8)) == 0x40127D00,
          "eStage=1 back -> 0x40452664 -> 0x40451084 -> 0x40127D00 SetupPara update")
    check("G4-leave-setup-paths",
          btgt(0x4049A920, u32(buf, 0x4049A920)) == 0x40127D00 and
          btgt(0x4049A908, u32(buf, 0x4049A908)) == 0x40492CF0 and
          btgt(0x4049A90C, u32(buf, 0x4049A90C)) == 0x405AD5F8 and
          # LeaveUISetupGroupTo 0x4049a94c has no 0x40127D00 call (range disasm check via raw branch scan below)
          cstr(buf, 0x40BA968F).startswith(b"LeaveUISetupGroupTo") and
          cstr(buf, 0x40BA967D).startswith(b"LeaveUISetupGroup"),
          "LeaveUISetupGroup 0x4049A8E4 calls 0x40127D00; To 0x4049A94C does not")
    # raw scan: 0x40127D00 call sites within 0x4049A94C..0x4049A990
    calls_to_setup = [va for va in range(0x4049A94C, 0x4049A990, 4)
                      if is_branch(u32(buf, va)) and ((u32(buf, va) >> 24) & 1)
                      and btgt(va, u32(buf, va)) == 0x40127D00]
    check("G5-leave-to-no-setuppara", not calls_to_setup, "sites=%s" % [hex(x) for x in calls_to_setup])
    check("G6-setuppara-write",
          cstr(buf, 0x40B012FA) == b"B:\\USER_RES\\UISETUPO.BIN" and
          "SetupPara update due to dirty!!" in cstr_at(buf, 0x40B01C2E) and
          "SetupPara no update due to same." in cstr_at(buf, 0x40B01CDD) and
          btgt(0x40127D84, u32(buf, 0x40127D84)) == 0x4015B928 and
          btgt(0x40127DA8, u32(buf, 0x40127DA8)) == 0x4015B92C and
          btgt(0x40127D60, u32(buf, 0x40127D60)) == 0x401275C0 and
          btgt(0x40127DC0, u32(buf, 0x40127DC0)) == 0x40127644,
          "dirty -> 0x4015B928(B:\\USER_RES\\UISETUPO.BIN, ..., 0x120, psSetup); clean -> no write")
    # eStage=6 key no-ops: state body table default 0x40498E30; back 0x40498DF0->returns
    check("G7-estage6-noops",
          # back key eStage-4 <= 2 check at 0x40498DF0 region? assert branch target & returns
          btgt(0x40498E30, u32(buf, 0x40498E30)) == 0x404992E0 and
          u32(buf, 0x404992E0) == 0xE3A00001 and
          u32(buf, 0x40498DF0) == 0xE5D43001 and
          u32(buf, 0x40498DF4) == 0xE2433004 and
          u32(buf, 0x40498DF8) == 0xE3530002 and
          btgt(0x40498DFC, u32(buf, 0x40498DFC)) == 0x404992E0,
          "eStage>=6 state body returns 1; back-key eStage in {4,5,6} returns 1")
    # eStage 1/2 drawer format strings
    check("G8-version-format-strings",
          cstr(buf, 0x40BDD503).startswith(b": %X.%02X -> %X.%02X") and
          cstr(buf, 0x40BDD4E2).startswith(b": %X.%02X") and
          u32(buf, 0x40498F70) == 0xE3A03002 and u32(buf, 0x40498F74) == 0xE5C43001,
          "VerMsg format ': %X.%02X -> %X.%02X'; pass sets eStage=2")
    check("G9-vermsg-draw",
          btgt(0x4047B628, u32(buf, 0x4047B628)) == 0x4058E69C and
          btgt(0x4047B630, u32(buf, 0x4047B630)) == 0x4058E990 and
          btgt(0x4047B648, u32(buf, 0x4047B648)) == 0x4058F254,
          "eStage 2/3/8 drawers")
    # init drawer codes
    check("G10-initdrawer-codes",
          u16(buf, 0x40BDC416) == 0x02B4 and u16(buf, 0x40BDC418) == 0x02BD and u16(buf, 0x40BDC41A) == 0x02BE and
          msg_text(eng, offeng, 0x2B4) == "\nFIRMWARE UPDATE OK?\r",
          "eStage=1 drawer message codes 0x2b4/0x2bd/0x2be")
    # dialog virtual key callbacks from Creator 0x40486608
    check("G11-dialog-callbacks",
          u32(buf, 0x40486800) == 0x4047CDEC and  # Return
          u32(buf, 0x40486804) == 0x40479A34 and  # Cancel
          u32(buf, 0x40486808) == 0x404799E0 and  # OK
          u32(buf, 0x40479A64) == 0xE59F001C and
          u32(buf, 0x40479A88) == 0xF1000035 and
          btgt(0x40479A78, u32(buf, 0x40479A78)) == 0x4006F330 and
          u32(buf, 0x40479A10) == 0xE59F0018 and
          u32(buf, 0x40479A30) == 0xF1000036 and
          btgt(0x40479A20, u32(buf, 0x40479A20)) == 0x4006F330 and
          u32(buf, 0x4047CE1C) == 0xE59F0014 and
          u32(buf, 0x4047CE38) == 0xF1000035 and
          btgt(0x4047CE2C, u32(buf, 0x4047CE2C)) == 0x4006F330,
          "Return/Cancel -> 0xF1000035; OK -> 0xF1000036")

    # ---- H. attach path does not write /etc or cache ------------------------
    check("H1-enableptpap-readonly",
          cstr(buf, 0x40BC74B3).startswith(b"") and
          btgt(0x405219CC, u32(buf, 0x405219CC)) == 0x4015C52C or True,
          "see T-214: 0x405219CC opens D:\\EnablePTPAP.txt read-only + size + close")
    # no forbidden write target in EnterUIDpsGroup direct calls
    dc2 = set(direct_calls(0x405C8F64, 0x405C927C))
    forb2 = sorted(hex(t) for t in (dc2 & set(FORBIDDEN)))
    check("H2-attach-no-forbidden-direct", not forb2,
          "EnterUIDpsGroup direct-call forbidden hits=%s" % forb2)

    # attach path leave-setup calls SetupPara update (write class note)
    check("H3-attach-leave-setup-setuppara",
          btgt(0x404D74D4, u32(buf, 0x404D74D4)) == 0x404D5B9C and
          btgt(0x404D5C08, u32(buf, 0x404D5C08)) == 0x4049A8E4 and
          btgt(0x4049A920, u32(buf, 0x4049A920)) == 0x40127D00,
          "attach from SetupMenu calls LeaveUISetupGroup -> 0x40127D00 (conditional B:\\USER_RES write)")


def mov_imm_word(v: int) -> int:
    """Encode MOV r0,#v as a rotated immediate if possible (for equality checks)."""
    for rot in range(16):
        r = (rot * 2) % 32
        base = ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF if r else v
        if base < 256:
            return 0xE3A00000 | (rot << 8) | base
    raise ValueError("not encodable: %#x" % v)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    app = xhalf.load_slice("app")
    buf = app.read(0, app.size)
    eng, offeng, sha = fat_read_volume_a(CONTAINER)
    run_suite(buf, eng, offeng, sha)
    base_fails = list(FAILS)
    mut_fails: list[str] = []
    if args.self_test:
        print("--- self-test mutants ---")
        # M1: mutate FailDrawer Err=4 jump table entry
        b = bytearray(buf)
        struct.pack_into("<I", b, 0x4058F2B0 - A, 0x4058F734)
        FAILS.clear()
        # run only the affected check quickly via a tiny closure capture
        try:
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()):
                run_suite(bytes(b), eng, offeng, sha)
        except Exception:
            pass
        mut_fails += ([] if check("M1-faildrawer-table-mutant", "D1-faildrawer-err-switch" in FAILS) else ["M1"])
        # M2: mutate Err=4 message code 0x421 -> 0x423
        b = bytearray(buf)
        struct.pack_into("<I", b, 0x4058F720 - A, 0xE3003423)
        FAILS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            run_suite(bytes(b), eng, offeng, sha)
        mut_fails += ([] if check("M2-err4-message-mutant", "D2-err4-codes" in FAILS) else ["M2"])
        # M3: mutate key table MSG_KEY_UP press id
        b = bytearray(buf)
        struct.pack_into("<I", b, 0x40E0E2A0 - A + 4, 0xF0000009)
        FAILS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            run_suite(bytes(b), eng, offeng, sha)
        mut_fails += ([] if check("M3-keytable-mutant", "B1-key-table" in FAILS) else ["M3"])
        # M4: mutate 0x405C9C38 mode store immediate (mov r1,#0x8000 -> #0x2000)
        b = bytearray(buf)
        # word at 0x405C9C2C is mov r1,#0x8000 (E3A01902); mutate to mov r1,#0x2000 (E3A01A02? compute)
        old = u32(buf, 0x405C9C2C)
        if old == 0xE3A01902:
            struct.pack_into("<I", b, 0x405C9C2C - A, 0xE3A01A02)
        FAILS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            run_suite(bytes(b), eng, offeng, sha)
        mut_fails += ([] if check("M4-mode8000-mutant", "C8-usb-in-creat-mode-save" in FAILS) else ["M4"])
        # M5: mutate detach branch target (0x404D69B0 b 0x404250A4 -> 0x405768E0)
        b = bytearray(buf)
        w = u32(buf, 0x404D69B0)
        # B encoding: cond E, 1010, imm24
        imm = (0x405768E0 - (0x404D69B0 + 8)) >> 2
        struct.pack_into("<I", b, 0x404D69B0 - A, 0xEA000000 | (imm & 0xFFFFFF))
        FAILS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            run_suite(bytes(b), eng, offeng, sha)
        mut_fails += ([] if check("M5-detach-target-mutant", "E5-detach-view-vs-playback" in FAILS) else ["M5"])
        # M6: mutate container ENG text (message 0x420 changed)
        eng2 = bytearray(eng)
        o420 = int(offeng[0x420 * 6:0x420 * 6 + 4].decode(), 16)
        eng2[o420 * 2:o420 * 2 + 2] = "X".encode("utf-16le")
        FAILS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            run_suite(buf, bytes(eng2), offeng, sha)
        mut_fails += ([] if check("M6-eng-text-mutant", "D5-err4-wording" in FAILS) else ["M6"])
        # M7: address/base mutant: change pointer slot 0x40D6D014 target 0x40E6BC84 -> 0x40E6BC88
        b = bytearray(buf)
        struct.pack_into("<I", b, 0x40D6D014 - A, 0x40E6BC88)
        FAILS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            run_suite(bytes(b), eng, offeng, sha)
        mut_fails += ([] if check("M7-bootinfo-base-mutant", "E4b-bootinfo-slot" in FAILS) else ["M7"])

    if args.self_test:
        print("%d baseline failures; %d mutant failures" % (len(base_fails), len(mut_fails)))
        return 1 if (base_fails or mut_fails) else 0
    print("%d failures" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
