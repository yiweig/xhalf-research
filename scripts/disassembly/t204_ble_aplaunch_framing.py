#!/usr/bin/env python3
"""T-204 — the BLE -> AP-launch command lane: framing and auth (read-only).

Answers, with word-exact assertions, three questions about the fw 2.00 held
images:

  1. How does a host-facing command reach the ThreadX internal dispatcher
     ``0x405B7404`` and become opcode ``0xE60F``
     (``BTInterface_SetFromAPP_FunctionLaunchRequest``)?
  2. What is the exact wire framing of that command (the DualosIpc message and
     the Linux-side producer), and which GATT characteristic carries it?
  3. What does the BLE auth machinery actually check, and does it gate (2)?

Two artifacts are used, both hash-pinned and fail-closed:

  * the APP (ThreadX) slice, via the shared ``xhalf`` registry — mandatory;
  * ``usr/sbin/AbilityWiFi`` from the 2.00 SquashFS rootfs (Linux side) —
    OPTIONAL.  It is not committed; the file is read only when ``--abilitywifi``
    names it (or when the T-146/T-202 extraction still exists in the temp
    directory).  Absent, the Linux-side sections print SKIP and the exit code
    is still 0 for the APP-side result.

Nothing here proves runtime behaviour: no claim that a retail camera brings
the AP up, that the GATT link is unauthenticated, or that BSA delivers the
write.  Those are labelled PROVISIONAL in the report.

Usage
-----
    python3 scripts/disassembly/t204_ble_aplaunch_framing.py [-v]
    python3 scripts/disassembly/t204_ble_aplaunch_framing.py \
        --abilitywifi /path/to/rootfs/usr/sbin/AbilityWiFi

Exit codes: 0 all executed assertions pass; 1 an assertion failed;
2 an artifact/hash/provenance failure.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402  (shared, hash-pinned slice access)

# --------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------

AW_RELPATH = "usr/sbin/AbilityWiFi"
AW_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
AW_SIZE = 1_718_936
AW_VA_BASE = 0x00010000  # first PT_LOAD: file offset 0 -> vaddr 0x10000 (T-146)

TMP_CANDIDATES = (
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode"
    "/t202-rootfs/rootfs/usr/sbin/AbilityWiFi",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode"
    "/pcproc-t146/rootfs/usr/sbin/AbilityWiFi",
)


class Checks:
    """Tiny PASS/FAIL/SKIP accumulator (no third-party test framework)."""

    def __init__(self, verbose: bool) -> None:
        self.verbose = verbose
        self.passed = 0
        self.failed: list[str] = []
        self.skipped: list[str] = []

    def check(self, claim: str, ok: bool, detail: str = "") -> bool:
        if ok:
            self.passed += 1
            if self.verbose:
                print("PASS %-10s %s" % (claim, detail))
        else:
            self.failed.append(claim)
            print("FAIL %-10s %s" % (claim, detail))
        return ok

    def skip(self, claim: str, why: str) -> None:
        self.skipped.append(claim)
        print("SKIP %-10s %s" % (claim, why))


def u32(sl, va: int) -> int:
    return struct.unpack("<I", sl.read(va - sl.va_base, 4))[0]


def ldr_target(sl, va: int):
    """Pool target of an A32 LDR-literal at ``va`` (None when not one)."""
    d = sl.decode_word(va)
    return d.pool_va if d.kind == "ldr_literal" else None


def pool_word(sl, va: int) -> int:
    return u32(sl, ldr_target(sl, va))


def btarget(sl, va: int):
    d = sl.decode_word(va)
    return d.target if d.kind in ("b", "bl", "blx_imm") else None


def branch_census(sl, targets: dict[int, str]):
    """All B/BL/BLX(imm) sites per target VA (whole image, lexical)."""
    hits: dict[int, list[tuple[int, str]]] = {t: [] for t in targets}
    blob = sl.read(0, sl.size)
    n = len(blob) // 4
    for i in range(n):
        off = i * 4
        word = struct.unpack_from("<I", blob, off)[0]
        # cheap pre-filter: only A32 B/BL/BLX(imm) encodings
        if ((word >> 25) & 0x7) != 0x5:
            continue
        va = sl.va_base + off
        try:
            tgt = xhalf.branch_target(word, va)
        except xhalf.DecodeError:
            continue
        if tgt in hits:
            kind = "blx" if ((word >> 28) & 0xF) == 0xF else (
                "bl" if (word >> 24) & 1 else "b"
            )
            hits[tgt].append((va, kind))
    return hits


# --------------------------------------------------------------------------
# Section A — the ThreadX (APP slice) side
# --------------------------------------------------------------------------


def section_app(c: Checks, sl) -> None:
    # -- C1: the descriptor forwarder -------------------------------------
    c.check("C1.1", u32(sl, 0x405E5CE0) == 0xE92D4038,
            "0x405E5CE0 push {r3,r4,r5,lr}")
    c.check("C1.2", u32(sl, 0x405E5CE8) == 0xE5900000,
            "0x405E5CE8 ldr r0,[r0] (word 0 of the 12-byte descriptor = cmd)")
    c.check("C1.3", btarget(sl, 0x405E5CF0) == 0x405FB7EC,
            "0x405E5CF0 bl -> 0x405FB7EC (HceWiFi_TransferHceWifiMsg2RemoteDeviceMsg)")
    c.check("C1.4", btarget(sl, 0x405E5D00) == 0x405B7404,
            "0x405E5D00 b -> 0x405B7404 (internal opcode dispatcher)")

    # -- C2: the mapper maps 0x01004131 -> 0xE60F -------------------------
    c.check("C2.1", pool_word(sl, 0x405FD20C) == 0x01004132,
            "mapper pool 0x405FD20C -> 0x01004132 (upper bound of the block)")
    c.check("C2.2", pool_word(sl, 0x405FD24C) == 0x0100412F,
            "mapper pool 0x405FD24C -> 0x0100412F (block base)")
    c.check("C2.3", (0x0100412F + 2) == 0x01004131,
            "0x0100412F + 2 == 0x01004131 (third compare in the cascade)")
    c.check("C2.4", u32(sl, 0x405FE5B8) == 0xE30E060F,
            "return slot 0x405FE5B8 = movw r0,#0xE60F")
    c.check("C2.5", btarget(sl, 0x405FD274) == 0x405FE5B8,
            "0x405FD274 b -> 0x405FE5B8 (the 0x01004131 arm)")
    c.check("C2.6", btarget(sl, 0x405FD270) == 0x405FE7D8,
            "0x405FD270 bne -> 0x405FE7D8 (unmapped id -> default)")
    # default returns 0, so an already-internal 0xE60F can never be dispatched
    c.check("C2.7", u32(sl, 0x405FE7E8) == 0xE3A00000 and u32(sl, 0x405FE7EC) == 0xE8BD8010,
            "mapper default: mov r0,#0 ; pop {r4,pc} (unmapped -> opcode 0)")

    # -- C3: the dispatcher compare and the 0xE60F handler ----------------
    c.check("C3.1", u32(sl, 0x405B78AC) == 0xE30E360F,
            "0x405B78AC movw r3,#0xE60F")
    c.check("C3.2", btarget(sl, 0x405B78B8) == 0x405B7CC0,
            "0x405B78B8 b -> 0x405B7CC0 (0xE60F handler)")
    c.check("C3.3", u32(sl, 0x405B7CC0) == 0xE5970008,
            "0x405B7CC0 ldr r0,[r7,#8] (descriptor word 2 = msg+0x28)")
    c.check("C3.4", btarget(sl, 0x405B7CC4) == 0x404CE7B4,
            "0x405B7CC4 bl -> 0x404CE7B4 (SetFromAPP_FunctionLaunchRequest)")

    # -- C4: the value test and the message post --------------------------
    c.check("C4.1", u32(sl, 0x404CE7BC) == 0xE1D410B0,
            "0x404CE7BC ldrh r1,[r4] (payload halfword; r4 = msg+0x28)")
    c.check("C4.2", u32(sl, 0x404CE7CC) == 0xE3510003 and
                   u32(sl, 0x404CE7D0) == 0x13510005 and
                   u32(sl, 0x404CE7E0) == 0xE35100FF,
            "cmp r1,#3 / cmpne r1,#5 / cmp r1,#0xFF")
    c.check("C4.3", pool_word(sl, 0x404CE7EC) == 0xFC000090,
            "0x404CE7EC ldr r0,=0xFC000090 (MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP)")
    c.check("C4.4", btarget(sl, 0x404CE7F4) == 0x4006F330,
            "0x404CE7F4 bl -> 0x4006F330 (event post)")
    # scoped negative: no auth-flag reference inside the handler body
    body = sl.read(0x404CE7B4 - sl.va_base, 0x404CE804 - 0x404CE7B4)
    words = set(struct.unpack("<%dI" % (len(body) // 4), body[: len(body) // 4 * 4]))
    c.check("C4.5", not (words & {0x413CA5C8, 0x413CB569, 0x413CB56C}),
            "no literal constant {0x413CA5C8,0x413CB569,0x413CB56C} in the handler")
    calls = [btarget(sl, va) for va in range(0x404CE7B4, 0x404CE804, 4)
             if sl.decode_word(va).kind == "bl"]
    c.check("C4.6", calls == [0x40004064, 0x4006F330],
            "handler's only BL targets are the logger and the event post: %s"
            % [hex(t) for t in calls if t])

    # -- C5: who can call the forwarder ----------------------------------
    tgt = {0x405E5CE0: "forwarder", 0x405FB7EC: "mapper"}
    hits = branch_census(sl, tgt)
    fwd = sorted(hits[0x405E5CE0])
    c.check("C5.1", [va for va, _ in fwd] ==
            [0x405FA700, 0x405FB530, 0x405FB5AC, 0x40618978, 0x40619310],
            "forwarder has exactly 5 branch sources: %s"
            % [hex(va) for va, _ in fwd])
    c.check("C5.2", [va for va, _ in sorted(hits[0x405FB7EC])] ==
            [0x405E5CCC, 0x405E5CF0],
            "mapper is only called from 0x405E5CCC/0x405E5CF0 (the forwarder)")
    c.check("C5.3", dict(fwd)[0x405FB530] == "b",
            "0x405FB530 is a TAIL BRANCH inside HceWiFi_PTPIP_WiFiCore "
            "(a fifth producer the 'four callers' list misses)")

    # -- C6: the two DualosIpc channel callbacks -------------------------
    for name, base in (("WiFiMain", 0x405FA6B0), ("BluetoothMain", 0x405FB55C)):
        c.check("C6.%s.1" % name, u32(sl, base + 0x18) == 0xE2851010,
                "0x%X add r1,r5,#0x10 (source = msg+0x10)" % (base + 0x18))
        c.check("C6.%s.2" % name, u32(sl, base + 0x1C) == 0xE3A02018,
                "0x%X mov r2,#0x18 (24-byte reply descriptor)" % (base + 0x1C))
        c.check("C6.%s.3" % name, u32(sl, base + 0x2C) == 0xE3A0200C,
                "0x%X mov r2,#0xC (12-byte request descriptor)" % (base + 0x2C))
        c.check("C6.%s.4" % name, u32(sl, base + 0x40) == 0xE2855028,
                "0x%X add r5,r5,#0x28 (inline payload)" % (base + 0x40))
        c.check("C6.%s.5" % name, u32(sl, base + 0x4C) == 0xE58D500C,
                "0x%X str r5,[sp,#0xC] (descriptor word 2 := msg+0x28)"
                % (base + 0x4C))
    # channel identity: init functions register (type=1, id) and the callback
    c.check("C6.1", u32(sl, 0x405FA73C) == 0xE1A0300D and
                    u32(sl, 0x405FA738) == 0xE1A01000 and
                    u32(sl, 0x405FA730) == 0xE3A00001,
            "WiFiMain init: type=1, id=1 (r0=1, r1=r0) into 0x4061ACF4")
    c.check("C6.2", u32(sl, 0x405FB5E4) == 0xE3A01003,
            "BluetoothMain init: r1=3 (type=1, id=3)")
    c.check("C6.3", pool_word(sl, 0x405FA72C) == 0x405FA6B0,
            "WiFiMain config[3] (receive callback) = 0x405FA6B0")
    c.check("C6.4", pool_word(sl, 0x405FB5D8) == 0x405FB55C,
            "BluetoothMain config[3] = 0x405FB55C")

    # -- C7: the queue-fed fifth producer --------------------------------
    c.check("C7.1", u32(sl, 0x405FB520) == 0xE1A00005 and
                    u32(sl, 0x405FB524) == 0xE1A01004,
            "HceWiFi_PTPIP_WiFiCore tail: r0=msg, r1=reply then b forwarder")
    c.check("C7.2", btarget(sl, 0x405FB530) == 0x405E5CE0,
            "0x405FB530 b -> 0x405E5CE0")
    c.check("C7.3", btarget(sl, 0x405B6D9C) == 0x405FB430,
            "WiFiMsgQueue_ThreadEntry class 0x5000 -> 0x405FB430")

    # -- C8: the auth opcodes -------------------------------------------
    c.check("C8.1", u32(sl, 0x405FE480) == 0xE30E0419,
            "slot 0x405FE480 = movw r0,#0xE419 (for cmd 0x01003151)")
    c.check("C8.2", u32(sl, 0x405FE488) == 0xE30E041A,
            "slot 0x405FE488 = movw r0,#0xE41A (for cmd 0x01003152)")
    c.check("C8.3", pool_word(sl, 0x405FD030) == 0x01003151 and
                    btarget(sl, 0x405FD038) == 0x405FE480,
            "mapper: 0x01003151 -> 0xE419")
    c.check("C8.4", pool_word(sl, 0x405FD138) == 0x01003152 and
                    btarget(sl, 0x405FD144) == 0x405FE488,
            "mapper: 0x01003152 -> 0xE41A")
    c.check("C8.5", u32(sl, 0x405FE5D8) == 0xE30E0614,
            "slot 0x405FE5D8 = movw r0,#0xE614 (for cmd 0x01004134)")
    c.check("C8.6", btarget(sl, 0x405FD294) == 0x405FE5D8,
            "mapper: 0x01004134 -> 0xE614")
    c.check("C8.7", u32(sl, 0x405B78E0) == 0xE30E3614 and
                    btarget(sl, 0x405B78E8) == 0x405B7CE4,
            "dispatcher: 0xE614 -> 0x405B7CE4")
    c.check("C8.8", btarget(sl, 0x405B7CE8) == 0x404CECCC,
            "0xE614 handler = 0x404CECCC (SetFromAPP_DeviceIDNumber)")
    c.check("C8.9", u32(sl, 0x404CED04) == 0xE1530006 and
                    u32(sl, 0x404CED08) == 0x03A05001,
            "0x404CED04 cmp r3,r6 ; moveq r5,#1 (echo compare)")
    c.check("C8.10", pool_word(sl, 0x404CECDC) == 0x413CA050 and
                     u32(sl, 0x404CECE4) == 0xE5936578,
            "stored value read as [0x413CA050+0x578] (0x413CA5C8)")
    c.check("C8.11", pool_word(sl, 0x404CED14) == 0xFC000013,
            "mismatch posts MSG 0xFC000013")
    # the seed-reply builder: writes the same u32 back, little-endian
    c.check("C8.12", pool_word(sl, 0x404CD8CC) == 0x413CA050 and
                     u32(sl, 0x404CD8D0) == 0xE5931578,
            "0x404CD8C8 writes [0x413CA5C8] into the reply")
    c.check("C8.13", u32(sl, 0x404CD8D4) == 0xE7E73451 and
                     u32(sl, 0x404CD8E8) == 0xE5C01000,
            "byte0 = value & 0xFF ; bytes 1..3 = ubfx (LE u32)")
    c.check("C8.14", u32(sl, 0x405B7B80) == 0xE3A03004 and
                     btarget(sl, 0x405B7B94) == 0x404CD8C8,
            "0xE419/0xE41A share the 4-byte reply builder (0x405B7B80 -> 0x404CD8C8)")
    # the app's SET_AUTHENTICATION_ID command is a log-only arm
    c.check("C8.15", pool_word(sl, 0x405FD1B0) == 0x01004101 and
                     btarget(sl, 0x405FD1B8) == 0x405FE560 and
                     u32(sl, 0x405FE560) == 0xE30E0621,
            "cmd 0x01004101 -> 0xE621 (slot 0x405FE560)")
    c.check("C8.16", pool_word(sl, 0x405B7C28) == 0x40BE2587,
            "the 0xE621 arm loads the REMOTE_BLUETOOTH_BLE_SET_AUTHENTICATION_ID "
            "string and tail-calls the logger (no state change)")

    # -- C9: the GATT table is not in this image -------------------------
    uuids = (
        "cc74bd26-4abb-4911-ae72-9cd93109a772",
        "117c4142-edd4-4c77-8696-dd18eebb770a",
        "91f1de68-dff6-466e-8b65-ff13b0f16fb8",
        "4e941240-d01d-46b9-a5ea-67636806830b",
        "4c0020fe-f3b6-40de-acc9-77d129067b14",
        "6514eb81-4e8f-458d-aa2a-e691336cdfac",
        "e872b11f-d526-4ae1-9bb4-89a99d48fa59",
        "3b46ec2b-48ba-41fd-b1b8-ed860b60d22b",
        "600655e6-3637-42f1-8fb2-44efc5c63b13",
        "f557d96b-8284-4667-8793-b971c1deca2a",
    )
    blob = sl.read(0, sl.size)
    present = [u for u in uuids
               if blob.count(bytes.fromhex(u.replace("-", ""))) or
               blob.count(ble_uuid_bytes(u))]
    c.check("C9.1", present == [],
            "no GATT UUID (BE or LE) occurs in the APP slice; the table is Linux-side")


# --------------------------------------------------------------------------
# Section L — the Linux producer (AbilityWiFi), optional
# --------------------------------------------------------------------------


def ble_uuid_bytes(uuid: str) -> bytes:
    f = uuid.split("-")
    return (bytes.fromhex(f[0])[::-1] + bytes.fromhex(f[1])[::-1] +
            bytes.fromhex(f[2])[::-1] + bytes.fromhex(f[3])[::-1] +
            bytes.fromhex(f[4]))


def section_followup(c: Checks, sl) -> None:
    """T-204 follow-up (2026-11-23 live result): what the launch tail resolves.

    The 2026-11-23 12:43 live write was ATT-accepted but the AP never came up
    and the camera showed an error page.  These checks pin the consumer-side
    tail that can produce that outcome (see report section 11).
    """

    # -- E1: the case body rewrites gsUI.uwMode to 0x6000, then creates ----
    c.check("E1.1", u32(sl, 0x404DD780) == 0xE3A03A06 and
                    u32(sl, 0x404DD784) == 0xE18630B5,
            "0x404DD780 mov r3,#0x6000 ; strh r3,[r6,r5] (gsUI.uwMode := 0x6000)")
    c.check("E1.2", u32(sl, 0x404DD79C) == 0xE1A00004 and
                    btarget(sl, 0x404DD7A0) == 0x40583C74,
            "0x404DD79C mov r0,r4 ; bl 0x40583C74 (thread arg = the request)")

    # -- E2: the AP thread resolves the argument --------------------------
    c.check("E2.1", u32(sl, 0x40583EB8) == 0xE6EF0074 and
                    btarget(sl, 0x40583EBC) == 0x40583B40,
            "thread entry: uxtb r0,r4 ; bl 0x40583B40 (TurnOn WifiAp(mode))")
    c.check("E2.2", btarget(sl, 0x40583B9C) == 0x404C9CC8,
            "TurnOn WifiAp: 0x404C9CC8(mode) is the success test")
    c.check("E2.3", u32(sl, 0x40583BA0) == 0xE3500001 and
                    u32(sl, 0x40583BA4) == 0x159F0064 and
                    u32(sl, 0x40583BA8) == 0x1A000010,
            "0x40583BA0 cmp r0,#1 ; ldrne ; bne 0x40583BF0 (failure tail)")
    c.check("E2.4", pool_word(sl, 0x40583BA4) == 0x40BDB9B6,
            "failure tail logs 'TurnOn WifiAp FAILED !!' (0x40BDB9B6)")

    # -- E3: the resolver (AP-enable burst + synchronous AP-state test) ---
    c.check("E3.1", u32(sl, 0x404C9CD4) == 0xE5D3300E,
            "0x404C9CD4 ldrb r3,[r3,#0xE] (0x413CA05E, the 'already enabled' flag)")
    c.check("E3.2", u32(sl, 0x404C9D44) == 0xE5D3100A and
                    u32(sl, 0x404C9D4C) == 0xE3510001 and
                    u32(sl, 0x404C9D50) == 0x01A00001,
            "returns 1 only when the AP-state byte [0x413CA05A] == 1")
    c.check("E3.3", u32(sl, 0x404C9CE4) == 0xE30F0106 and
                    btarget(sl, 0x404C9CE8) == 0x405B860C and
                    u32(sl, 0x404C9D30) == 0xE30F0105,
            "resolver posts HCE 0xF106 .. 0xF105 (HCE_RemoteDevice_SendMsg)")

    # -- E4: 3/5 are AP modes for PTP-IP function modes 6 / 0x13 ----------
    c.check("E4.1", u32(sl, 0x40583BB0) == 0xE3500003 and
                    u32(sl, 0x40583BB4) == 0x03A00006 and
                    u32(sl, 0x40583BC0) == 0xE3500005 and
                    u32(sl, 0x40583BC4) == 0x03A00013,
            "mode 3 -> func 6 ; mode 5 -> func 0x13")
    c.check("E4.2", btarget(sl, 0x40583BCC) == 0x40577960 and
                    pool_word(sl, 0x40577968) == 0x40BD8D87,
            "0x40577960 = PTPIPInterface_SetFuncMode")
    c.check("E4.3", u32(sl, 0x40583BD0) == 0xE3A00000 and
                    btarget(sl, 0x40583BD4) == 0x405779F0,
            "0x405779F0 = PTPIPInterface_SetCameraState (called with 0)")

    # -- E5: the thread reports success/failure to the UI -----------------
    c.check("E5.1", pool_word(sl, 0x40583EE0) == 0xFC000101,
            "thread posts MSG 0xFC000101 (arg 0 = ok, 1 = failed)")
    c.check("E5.2", u32(sl, 0x404DD7DC) == 0xE3540000 and
                    btarget(sl, 0x404DD7E0) == 0x404DD7F0,
            "case 0xFC000101: arg != 0 takes the failure branch")
    c.check("E5.3", btarget(sl, 0x404DD7F4) == 0x404CD764 and
                    pool_word(sl, 0x404DD7F8) == 0xFC000104,
            "failure: SetErrorDetails(3) then post MSG 0xFC000104")
    c.check("E5.4", pool_word(sl, 0x404DDB88) == 0x40BBB45C,
            "MSG 0xFC000104 case logs MSG_UI_WIFI_APCMD_DEVICE_LOST")
    c.check("E5.5", btarget(sl, 0x404DDBB8) == 0x404C9D98 and
                     u32(sl, 0x404DDBC0) == 0x059F0B20 and
                     u32(sl, 0x404DDBC8) == 0x0302242D and
                     btarget(sl, 0x404DDBCC) == 0x404DE0E0 and
                     u32(sl, 0x404DE6E8) == 0x40BBB10B,
            "give-up with AP state 0 logs 'WIFI AP already OFF !!' (0x40BBB10B)")

    # -- E6: the deferred-launch flag writer (answers T-155's open item) --
    c.check("E6.1", u32(sl, 0x404DD388) == 0xE3A00001 and
                    u32(sl, 0x404DD38C) == 0xE5C30B71 and
                    u32(sl, 0x404DD390) == 0xE5834B74,
            "deferral tail: [flag] := 1 ; [request] := r4")
    c.check("E6.2", (0x413CA9F8 + 0xB71) == 0x413CB569 and
                    (0x413CA9F8 + 0xB74) == 0x413CB56C,
            "0x413CA9F8+0xB71 = 0x413CB569 (T-155's flag) and +0xB74 = 0x413CB56C")

    # -- E7: the PTP-IP function resolver names 3/5 -----------------------
    c.check("E7.1", u32(sl, 0x4057FDF8) == 0xE3530013 and
                    u32(sl, 0x4057FE00) == 0xE3530014,
            "PTP property resolver: func 0x13 vs 0x14")
    c.check("E7.2", pool_word(sl, 0x4057FDEC) == 0x40BDA9D0,
            "logs '-- IS_LAUNCH_AP_IMAGE_VIEW=%d IS_LAUNCH_AP_FW_UPDATE=%d'")
    c.check("E7.3", u32(sl, 0x4057FE80) == 0xE5C43006 and
                    u32(sl, 0x4057FE84) == 0xE3A03020 and
                    u32(sl, 0x4057FE88) == 0xE5C43007,
            "mismatch answers response bytes 0x05/0x20 (PTP 0x2005 Access Denied)")

    # -- E8: nothing on the consumer path reads pairing/auth state --------
    path = {
        "case 0xFC000090": (0x404DD1A8, 0x404DD7A8),
        "case 0xFC000101": (0x404DD7B8, 0x404DD804),
        "thread creator": (0x40583C74, 0x40583CD0),
        "AP thread entry": (0x40583E9C, 0x40583EFC),
        "TurnOn WifiAp": (0x40583B40, 0x40583C00),
        "resolver": (0x404C9CC8, 0x404C9D68),
        "installer": (0x404CA3E8, 0x404CA468),
    }
    watch = {0x413CA5C8: "auth seed", 0x413E7C08: "PTPIP init flag",
             0x413CB569: "pending-launch flag", 0x413CB56C: "pending request"}
    auth_reads = []
    auth_calls = []
    for name, (a, b) in path.items():
        for va in range(a, b, 4):
            d = sl.decode_word(va)
            if d.kind == "ldr_literal" and d.pool_value in watch:
                auth_reads.append((name, hex(va), watch[d.pool_value]))
            if d.kind in ("bl", "b", "blx_imm") and d.target == 0x404CC0A0:
                auth_calls.append((name, hex(va)))
    c.check("E8.1", auth_reads == [],
            "no auth/pairing-state literal on the launch consumer path: %s" % auth_reads)
    c.check("E8.2", auth_calls == [],
            "no PairingKeyStatus_Get call on the path: %s" % auth_calls)


def section_linux(c: Checks, path: str | None, explicit: bool = False) -> bool:
    if path is None:
        for cand in TMP_CANDIDATES:
            if os.path.isfile(cand):
                path = cand
                break
    if path is None:
        for claim in ("L1", "L2", "L3", "L4", "L5", "L6"):
            c.skip(claim, "AbilityWiFi not supplied (--abilitywifi PATH); sha256 %s" % AW_SHA256)
        return True
    try:
        aw = xhalf.Slice(path, expected_sha256=AW_SHA256, expected_size=AW_SIZE,
                         va_base=AW_VA_BASE, name="AbilityWiFi").verify()
    except xhalf.ArtifactError as exc:
        if explicit:
            print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
            return False
        for claim in ("L1", "L2", "L3", "L4", "L5", "L6"):
            c.skip(claim, "AbilityWiFi at %s failed verification: %s" % (path, exc))
        return True

    c.check("L1", True, "AbilityWiFi %s verified (sha256 %s)" % (path, aw.sha256))

    blob = aw.read(0, aw.size)

    def uuid_at(file_off: int) -> str:
        b = blob[file_off:file_off + 16][::-1]
        h = b.hex()
        return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])

    # -- L2: the GATT service/characteristic table ---------------------
    services = {
        0x19E1D4: "cc74bd26-4abb-4911-ae72-9cd93109a772",
        0x19E1E8: "117c4142-edd4-4c77-8696-dd18eebb770a",
        0x19E1F8: "91f1de68-dff6-466e-8b65-ff13b0f16fb8",
        0x19E208: "4e941240-d01d-46b9-a5ea-67636806830b",
        0x19E218: "4c0020fe-f3b6-40de-acc9-77d129067b14",
        0x19E228: "6514eb81-4e8f-458d-aa2a-e691336cdfac",
        0x19E238: "e872b11f-d526-4ae1-9bb4-89a99d48fa59",
        0x19E248: "3b46ec2b-48ba-41fd-b1b8-ed860b60d22b",
    }
    ok = all(uuid_at(off) == want for off, want in services.items())
    c.check("L2.1", ok, "all 8 live-GATT service UUIDs at 0x19E1D4..0x19E248")
    chars = {
        0x19E2F8: "85b9163e-62d1-49ff-a6f5-054b4630d4a1",
        0x19E318: "8b5ecf55-fc6b-40d0-b4c1-76f64e5453c7",
        0x19E328: "ab835737-5382-4a62-8ba2-4030101d5a0a",
        0x19E338: "f557d96b-8284-4667-8793-b971c1deca2a",
        0x19E348: "bf6dc9cf-3606-4ec9-a4c8-d77576e93ea4",
        0x19E358: "e809256a-915c-4967-92e8-53b7d4cad213",
        0x19E368: "aab609c4-94dd-4d89-bc60-665d5090b828",
        0x19E378: "c95d91ae-b247-4d6d-8661-7dd5d6a0f85b",
        0x19E3E8: "600655e6-3637-42f1-8fb2-44efc5c63b13",
        0x19E3F8: "b1307521-7ac5-4199-aaee-9d094781ce69",
        0x19E408: "c52edbce-1fe2-4ecc-9483-907e6592be9e",
        0x19E418: "0f36ec14-29e5-411a-a1b6-64ee8383f090",
    }
    ok = all(uuid_at(off) == want for off, want in chars.items())
    c.check("L2.2", ok, "12 characteristic UUIDs, live short labels = first 8 hex")
    # their first-8 labels match the lead's live dump
    labels = ["ab835737", "f557d96b", "bf6dc9cf", "e809256a", "aab609c4",
              "c95d91ae", "600655e6", "b1307521", "c52edbce", "0f36ec14"]
    found = [lbl for lbl in labels if blob.find(bytes.fromhex(lbl)[::-1]) >= 0]
    c.check("L2.3", len(found) == 10,
            "all 10 live-dump short labels present in LE byte order")

    # -- L3: the write core dispatches char 0x55E6 + len==2 to the wrapper
    d = aw.decode_word(0x6798C)
    c.check("L3.1", d.kind == "movw" and d.imm16 == 0x55E6,
            "0x6798C movw r2,#0x55E6 (char id of 600655e6)")
    d = aw.decode_word(0x67998)
    c.check("L3.2", d.kind == "movw" and d.imm16 == 0x7521,
            "0x67998 movw r2,#0x7521 (char id of b1307521)")
    c.check("L3.6", u32(aw, 0x678E4) == 0xE92D4800 and
                    u32(aw, 0x161A2C) == 0x0000EB81 and
                    u32(aw, 0x161A30) == 0x000678E4,
            "0x678E4 is a function entry and is the handler for service "
            "0xEB81 (6514eb81) in the {u16, handler} table at 0x161A0C")
    c.check("L3.7", u32(aw, 0x161A14) == 0x0000DE68 and
                    u32(aw, 0x161A18) == 0x00066C24,
            "91f1de68 (0xDE68) -> handler 0x66C24 in the same table")
    c.check("L3.3", u32(aw, 0x679A8) == 0xE51B3070 and
                    u32(aw, 0x679AC) == 0xE5933000 and
                    u32(aw, 0x679B0) == 0xE3530002,
            "0x679A8..: load write length, cmp r3,#2")
    c.check("L3.4", btarget(aw, 0x679F0) == 0x34588,
            "0x679F0 bl -> 0x34588 (the 0x01004131 wrapper)")
    # between the length test and the call: one guard branch (len != 2) and the copy
    inner = [(va, sl_kind(aw, va), btarget(aw, va))
             for va in range(0x679B4, 0x679F0, 4)
             if sl_kind(aw, va) in ("b", "bl", "blx_imm")]
    c.check("L3.5", inner == [(0x679B4, "b", 0x67A08), (0x679E0, "bl", 0x15C3C)],
            "between char-id/len test and 0x34588: only the len!=2 guard and "
            "the 2-byte memcpy: %s" % [(hex(v), k, hex(t)) for v, k, t in inner])

    # -- L4: the wrapper and its wire header ----------------------------
    d = aw.decode_word(0x345CC)
    c.check("L4.1", d.kind == "movw" and d.pair_value == 0x01004131,
            "0x345CC/0x345D0 movw+movt = 0x01004131")
    c.check("L4.2", u32(aw, 0x345D8) == 0xE3A03002 and
                    u32(aw, 0x345DC) == 0xE50B3010,
            "len = 2 stored into header word 1")
    c.check("L4.3", u32(aw, 0x345E0) == 0xE51B3008 and
                    u32(aw, 0x345E4) == 0xE50B300C,
            "header word 2 := argument (payload pointer)")
    c.check("L4.4", btarget(aw, 0x34624) == 0x5CE50,
            "0x34624 bl -> 0x5CE50 (NetworkLinux_IPCWiFiTunnelToThreadX)")

    # -- L5: the tunnel's byte layout -----------------------------------
    c.check("L5.1", btarget(aw, 0x5CFAC) == 0x15C3C and
                    u32(aw, 0x5CFA8) == 0xE3A0200C,
            "memcpy(buf, hdr, 0x0C)")
    c.check("L5.2", u32(aw, 0x5CFB4) == 0xE2833010 and
                    u32(aw, 0x5CFC0) == 0xE3A02018,
            "memcpy(buf+0x10, replydesc, 0x18)")
    c.check("L5.3", u32(aw, 0x5CFE8) == 0xE51B300C and
                    u32(aw, 0x5CFEC) == 0xE2831028 and
                    u32(aw, 0x5D00C) == 0xEBFEE30A,
            "memcpy(buf+0x28, header[2], header[1]) when len and ptr are set")
    c.check("L5.4", u32(aw, 0x5D018) == 0xE2833028,
            "send length = header[1] + 0x28")

    # -- L6: the auth characteristic (f557d96b) --------------------------
    d = aw.decode_word(0x66618)
    c.check("L6.1", d.kind == "movw" and d.imm16 == 0xD96B,
            "0x66618 movw r3,#0xD96B (read/seed char id)")
    c.check("L6.2", btarget(aw, 0x66638) == 0x32260,
            "read handler -> 0x32260 (wrapper)")
    d = aw.decode_word(0x322A4)
    c.check("L6.3", d.kind == "movw" and d.pair_value == 0x01003151,
            "0x322A4 movw+movt = 0x01003151 (seed read)")
    c.check("L6.4", u32(aw, 0x322B0) == 0xE3A03000 and u32(aw, 0x322CC) == 0xE3A03004,
            "seed read: len=0, reply length=4")
    c.check("L6.5", u32(aw, 0x66AF4) == 0xE3530004,
            "0x66AF4 cmp r3,#4 (the seed write must be 4 bytes)")
    c.check("L6.6", btarget(aw, 0x66B34) == 0x342B8,
            "0x66B34 bl -> 0x342B8 (the 0x01004134 wrapper)")
    d = aw.decode_word(0x342FC)
    c.check("L6.7", d.kind == "movw" and d.pair_value == 0x01004134,
            "0x342FC movw+movt = 0x01004134 (auth/device-id write)")
    c.check("L6.8", u32(aw, 0x34308) == 0xE3A03004,
            "0x34308 len = 4 for the auth write")
    return True


def sl_kind(sl, va: int) -> str:
    return sl.decode_word(va).kind


# --------------------------------------------------------------------------


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--abilitywifi", default=None,
                    help="path to the extracted usr/sbin/AbilityWiFi (optional)")
    args = ap.parse_args(argv)

    c = Checks(args.verbose)
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2
    print("APP slice %s (%d B) verified, sha256 %s"
          % (os.path.basename(sl.path), sl.size, sl.sha256))
    section_app(c, sl)
    section_followup(c, sl)
    if not section_linux(c, args.abilitywifi, args.abilitywifi is not None):
        return 2

    print("\n%d PASS, %d FAIL, %d SKIP"
          % (c.passed, len(c.failed), len(c.skipped)))
    if c.failed:
        print("failed claims: %s" % ", ".join(c.failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
