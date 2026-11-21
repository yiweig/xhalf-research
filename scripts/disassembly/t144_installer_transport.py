#!/usr/bin/env python3
"""T-144 — the installer message that carries 0x405802A0 into [0x413E9C34].

Read-only, deterministic, bounded.  Fails closed on the APP slice SHA-256/size
before decoding a word.  Nothing is executed; nothing is written.

Question
--------
The validated T-141/T-142 chain ends with one PROVISIONAL link:

    forwarded PTP container -> 0x4061898C -> ldr r3,[state+0x34]; blx r3
    and [state+0x34] is said to be 0x405802A0, put there by a message written
    at 0x405B9330 (``str r2,[r4,#8]``).

This script decodes that installer end to end:

    0x404CA3E8 (PTP/IP service bring-up, on the WiFi-AP start path)
      -> HCE_RemoteDevice_SendMsg(0xF802)          [writer 0x405B860C]
      -> HceWiFi_TransferHceRemote2WiFiDeviceMsg   [0xF802 -> 0x5001, 0x405FE800]
      -> HceWiFiMsgQueue send router               [0x5001 & 0x0F00F000 = 0x5000
                                                    -> urgent queue, 0x405E5BF0]
      -> WiFiMsgQueue_ThreadEntry                  [0x5000 class -> 0x405FB430]
      -> HceWiFi_PTPIP_WiFiCore message 0x5001     [payload msg[8] = 0x405802A0]
      -> HceWiFi_PTPIPResponder_SetSysPTPCallback  [0x406192C0]
      -> str r0,[0x413E9C00,#0x34]  ==  0x413E9C34

It also records the second in-image installer on the same slot: the debug-shell
``linux`` handler 0x4061802C sends 0x5001 with payload 0x40617F50.  Both writes
are gated by the first-writer flag at 0x413E7C08 (set by HceWiFi_PTPIP_Init,
cleared by HceWiFi_PTPIP_DeInit).  Neither pointer is host-supplied.

What is asserted
----------------
Every assertion decodes a raw little-endian word at an explicit VA.  Branch
targets use ``xhalf.branch_target``; LDR-literal pool/value use
``Slice.decode_word``; MOVW immediates use ``Slice.decode_word``'s ``imm16``;
single-data-transfer fields are decoded here with an explicit mask.  Decoder
controls (branch, LDR-literal, MOVW, STR) run first.  All ranges are
end-exclusive.

Scoped negatives in this script
-------------------------------
* whole-slice scan of every 4-byte-aligned B/BL/BLX(imm) word: the only
  instruction that puts 0xF802 in r0 is 0x404CA44C;
* no derived-32-bit literal or literal-pool word equals 0x0000F802;
* exactly three branch sites reach the queue router 0x405E5BF0, and the only
  producers of a 0x5001 message on it are 0x404CA450 (payload 0x405802A0)
  and 0x40618268 (payload 0x40617F50);
* the live setter 0x406192C0 has exactly one direct branch caller (0x405FB4D4);
  an unreferenced duplicate body at 0x40619514 is recorded as a blind spot;
* the whole-slice scan cannot see computed targets, register ``blx``,
  runtime-registered pointers, other instruction modes or earlier boot stages.

Usage
-----
    python3 scripts/disassembly/t144_installer_transport.py [-v]

Exit codes: 0 = every check PASS; 1 = at least one FAIL; 2 = provenance
failure (missing/mismatched artifact).
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402

VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv

# ---------------------------------------------------------------------------
# Provenance (charter pins; re-verified by xhalf.load_slice)
# ---------------------------------------------------------------------------

CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SLICE_RANGE = (0x8FE3D20, 0x9E1C120)          # [start, end) in the container
SLICE_SIZE = 0xE38400                          # 14,910,464
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA_BASE = 0x40000000

_passed = 0
_failed = 0
_failures: list[str] = []


def check(cid: str, ok: bool, detail: str) -> None:
    global _passed, _failed
    if ok:
        _passed += 1
        if VERBOSE:
            print(f"PASS {cid:16s} {detail}")
    else:
        _failed += 1
        _failures.append(f"{cid}: {detail}")
        print(f"FAIL {cid:16s} {detail}")


def eq(cid: str, got, want, what: str) -> None:
    check(cid, got == want, f"{what}: got {got!r}, want {want!r}")


# ---------------------------------------------------------------------------
# Image helpers
# ---------------------------------------------------------------------------

class Image:
    def __init__(self, sl: xhalf.Slice) -> None:
        sl.verify()
        self.sl = sl
        self.blob = sl.read(0, sl.size)

    def w(self, va: int) -> int:
        off = self.sl.va_to_off(va)
        return int.from_bytes(self.blob[off:off + 4], "little")

    def dec(self, va: int) -> xhalf.DecodedWord:
        return self.sl.decode_word(va)

    def cstr(self, va: int, cap: int = 160) -> str:
        off = self.sl.va_to_off(va)
        raw = self.blob[off:off + cap].split(b"\x00", 1)[0]
        return raw.decode("latin1")

    @staticmethod
    def dt_fields(word: int):
        """A32 single data transfer (immediate), bits 27:26 == 01, I == 0.

        Returns (P,U,B,W,L,Rn,Rd,imm12) or None.
        """
        if ((word >> 28) & 0xF) == 0xF:
            return None
        if ((word >> 26) & 0x3) != 0x1:
            return None
        if (word >> 25) & 0x1:            # I=1 -> register offset
            return None
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        w = (word >> 21) & 1
        l = (word >> 20) & 1
        rn = (word >> 16) & 0xF
        rd = (word >> 12) & 0xF
        imm = word & 0xFFF
        return p, u, b, w, l, rn, rd, imm

    def is_str_offset(self, va: int, rn: int, imm: int) -> bool:
        f = self.dt_fields(self.w(va))
        if f is None:
            return False
        p, u, b, w, l, rn_, rd, im = f
        return (not l) and (not b) and p == 1 and u == 1 and w == 0 and rn_ == rn and im == imm


class Census:
    """One aligned pass: branch-target index plus MOVW #0xF802 sites."""

    def __init__(self, img: Image) -> None:
        self.branches: dict[int, list[tuple[int, str]]] = {}
        self.movw_f802: list[tuple[int, int]] = []
        blob = img.blob
        n = len(blob)
        for off in range(0, n - 3, 4):
            word = int.from_bytes(blob[off:off + 4], "little")
            va = VA_BASE + off
            if ((word >> 28) & 0xF) == 0xF:
                if ((word >> 25) & 0x7) == 0x5:
                    try:
                        t = xhalf.branch_target(word, va)
                    except xhalf.DecodeError:
                        continue
                    self.branches.setdefault(t, []).append((va, "BLX"))
            elif ((word >> 25) & 0x7) == 0x5:
                try:
                    t = xhalf.branch_target(word, va)
                except xhalf.DecodeError:
                    continue
                kind = "BL" if ((word >> 24) & 1) else "B"
                self.branches.setdefault(t, []).append((va, kind))
            if ((word >> 28) & 0xF) != 0xF and ((word >> 24) & 0xF) == 0x3 and ((word >> 20) & 0xF) == 0x0:
                imm = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
                if imm == 0xF802:
                    self.movw_f802.append((va, (word >> 12) & 0xF))

    def sites(self, target: int) -> list[tuple[int, str]]:
        return self.branches.get(target, [])

    def sites_only(self, target: int) -> list[int]:
        return [va for va, _ in self.branches.get(target, [])]


def pool_word_sites(img: Image, value: int) -> list[int]:
    needle = struct.pack("<I", value)
    out = []
    blob = img.blob
    for off in range(0, len(blob) - 3, 4):
        if blob[off:off + 4] == needle:
            out.append(VA_BASE + off)
    return out


def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print(f"T-144 PROVENANCE FAILURE: {exc}")
        return 2

    img = Image(sl)
    eq("T144-C1.1", sl.size, SLICE_SIZE, "verified slice size")
    eq("T144-C1.2", sl.sha256, SLICE_SHA256, "verified slice SHA-256")
    eq("T144-C1.3", SLICE_RANGE[1] - SLICE_RANGE[0], SLICE_SIZE, "charter range length")

    census = Census(img)

    # ---- decoder controls ------------------------------------------------
    d = img.dec(0x405B916C)
    eq("T144-C0.1", (d.kind, d.target), ("b", 0x405B9318), "branch control (beq 0x405B9318)")
    d = img.dec(0x405B9330)
    eq("T144-C0.2", (d.kind, d.pool_va, d.pool_value),
       ("ldr_literal", 0x405B93DC, 0x405802A0), "LDR-literal control")
    d = img.dec(0x404CA44C)
    eq("T144-C0.3", (d.kind, d.rd, d.imm16), ("movw", 0, 0xF802), "MOVW control")
    eq("T144-C0.4", img.dt_fields(0xE5842008)[5:8], (4, 2, 8),
       "single-data-transfer control (str r2,[r4,#8])")
    eq("T144-C0.5", img.dt_fields(0xE1A00000), None, "MOV r0,r0 is rejected as a data transfer")
    eq("T144-C0.6", census.sites_only(0x405B9318), [0x405B916C], "branch census control")

    # =====================================================================
    # (a) the writer: PTP/IP bring-up -> HCE_RemoteDevice_SendMsg(0xF802)
    # =====================================================================
    eq("T144-C2.1", img.w(0x404CA3E8), 0xE3500005, "0x404CA3E8 entry (cmp r0,#5)")
    eq("T144-C2.2", img.dec(0x404CA44C).imm16, 0xF802, "movw r0,#0xF802")
    eq("T144-C2.3", img.dec(0x404CA44C).rd, 0, "movw writes r0")
    eq("T144-C2.4", img.dec(0x404CA450).kind, "bl", "call is a BL")
    eq("T144-C2.5", img.dec(0x404CA450).target, 0x405B860C, "BL target is the writer")

    eq("T144-C3.1", img.w(0x405B860C), 0xE92D41F0, "writer prologue push {r4-r8,lr}")
    check("T144-C3.2", "Remote_Send" in img.cstr(img.dec(0x405B8618).pool_value),
          "writer entry log names Remote_Send")
    eq("T144-C3.3", img.cstr(img.dec(0x405B93A4).pool_value), "HCE_RemoteDevice_SendMsg",
       "writer __func__")
    check("T144-C3.4", "HceMsg:0x%X RemoteMsg:0x%X" in img.cstr(img.dec(0x405B93B4).pool_value),
          "writer logs HceMsg -> RemoteMsg mapping")

    # the 0xF802 case in the writer's switch
    eq("T144-C4.1", img.dec(0x405B9164).imm16, 0xF802, "switch compares msg id with 0xF802")
    eq("T144-C4.2", img.dec(0x405B916C).target, 0x405B9318, "0xF802 -> case body")
    eq("T144-C4.3", img.dec(0x405B9330).pool_va, 0x405B93DC, "case LDR-literal pool slot")
    eq("T144-C4.4", img.dec(0x405B9330).pool_value, 0x405802A0,
       "case constant = Hce_PTP_RecvPacket_Process")
    eq("T144-C4.5", img.w(0x405B9334), 0xE3A03004, "mov r3,#4")
    eq("T144-C4.6", img.w(0x405B9338), 0xE5843004, "str r3,[r4,#4] (message length)")
    eq("T144-C4.7", img.w(0x405B933C), 0xE5842008, "str r2,[r4,#8] (the callback constant)")

    # the writer's three tails: map, store mapped id, route
    eq("T144-C5.1", img.dec(0x405B93A0).target, 0x405FE800, "map HCE id -> WiFi-device id")
    eq("T144-C5.2", img.w(0x405B93AC), 0xE5840000, "str r0,[r4] stores the mapped id")
    eq("T144-C5.3", img.dec(0x405B93C8).target, 0x405E5BF0, "tail branch to the queue router")
    eq("T144-C5.4", img.w(0x405B939C), 0xE1A00005, "tail uses r5 (the original HCE id) as mapper input")

    # =====================================================================
    # (a2) the mapper: 0xF802 -> 0x5001
    # =====================================================================
    eq("T144-C6.1", img.cstr(img.dec(0x405FE818).pool_value),
       "HceWiFi_TransferHceRemote2WiFiDeviceMsg", "mapper __func__")
    eq("T144-C6.2", img.dec(0x406000D4).imm16, 0xF803, "F8 group upper bound 0xF803")
    eq("T144-C6.3", img.dec(0x406000DC).target, 0x40600D90, "0xF803 -> return 0x5010 stub")
    eq("T144-C6.4", img.dec(0x406000E0).target, 0x40600104, "upper-bound guard branches away")
    eq("T144-C6.5", img.dec(0x406000E4).imm16, 0xF801, "F8 group lower bound 0xF801")
    eq("T144-C6.6", img.dec(0x406000EC).target, 0x40600D80, "0xF801 -> return 0x5000 stub")
    eq("T144-C6.7", img.dec(0x406000F0).target, 0x40600D88, "r4 > 0xF801 (i.e. 0xF802) -> 0x5001 stub")
    eq("T144-C6.8", img.w(0x40600D80), 0xE3A00A05, "stub 0x40600D80 = mov r0,#0x5000")
    eq("T144-C6.9", img.w(0x40600D88), 0xE3050001, "stub 0x40600D88 = movw r0,#0x5001")
    eq("T144-C6.10", img.w(0x40600D90), 0xE3050010, "stub 0x40600D90 = movw r0,#0x5010")

    to_5001 = [(va, kind) for va, kind in census.sites(0x40600D88) if 0x405FE800 <= va < 0x406013D0]
    eq("T144-C7.1", to_5001, [(0x406000F0, "B")], "only branch to the 0x5001 stub in the mapper")
    eq("T144-C7.2", (img.dec(0x406000E4).imm16, img.dec(0x406000EC).target, img.dec(0x406000F0).target),
       (0xF801, 0x40600D80, 0x40600D88),
       "guard: compare 0xF801, equal -> 0x5000, above -> 0x5001")
    check("T144-C7.3", 0xF802 > 0xF801 and 0xF802 != 0xF803 and not (0xF802 > 0xF803),
          "0xF802 is the unique value satisfying both guards")

    # =====================================================================
    # (b) the transport: in-image HceWiFiMsgQueue
    # =====================================================================
    eq("T144-C8.1", img.w(0x405E5BF0), 0xE92D4007, "router prologue")
    eq("T144-C8.2", img.w(0x405E5C0C), 0xE0023003, "router masks the msg id")
    eq("T144-C8.3", img.dec(0x405E5C04).pool_value, 0x0F00F000, "router mask")
    eq("T144-C8.4", 0x5001 & 0x0F00F000, 0x5000, "key for the mapped id")
    normal_consts = {
        0x01006000, 0x01002000, 0x01000000, 0x01003000, 0x01009000,
        0x01007000, 0x0100D000, 0x0100E000, 0x0100A000,
    }
    eq("T144-C8.5", img.dec(0x405E5C10).pool_value, 0x01006000, "normal class 0x01006000")
    eq("T144-C8.6", img.dec(0x405E5C40).pool_value, 0x01003000, "normal class 0x01003000")
    eq("T144-C8.7", img.dec(0x405E5C48).pool_value, 0x01009000, "normal class 0x01009000")
    eq("T144-C8.8", img.dec(0x405E5C6C).pool_value, 0x0100D000, "normal class 0x0100D000")
    eq("T144-C8.9", img.w(0x405E5C30), 0xE3530401, "inline normal class 0x01000000")
    check("T144-C8.10", 0x5000 not in normal_consts, "key 0x5000 is not a normal-queue class")
    eq("T144-C8.11", img.dec(0x405E5C8C).target, 0x405E5C9C, "non-normal path -> urgent send")
    eq("T144-C8.12", img.dec(0x405E5CA0).target, 0x405B6EA8,
       "urgent send = HceWiFiMsgQueue_SendUrgentMessage")
    eq("T144-C8.13", img.dec(0x405E5C94).target, 0x405B6F5C,
       "normal send = HceWiFiMsgQueue_SendNormalMessage")
    eq("T144-C8.14", img.cstr(img.dec(0x405B6F80).pool_value).rstrip("\n"),
       "Do WiFi message queue initialization first", "normal sender init guard")
    eq("T144-C8.15", img.cstr(img.dec(0x405B6ECC).pool_value).rstrip("\n"),
       "Do WiFi message queue initialization first", "urgent sender init guard")

    # queue identity / control block / thread
    eq("T144-C9.1", img.dec(0x405B7078).pool_value, 0x413E2338, "queue control block (RAM)")
    eq("T144-C9.2", img.w(0x405B7074), 0xE92D40F0, "queue init prologue")
    eq("T144-C9.3", img.cstr(img.dec(0x405B7090).pool_value), "HceWiFiMsgQueue_Init", "queue init __func__")
    eq("T144-C9.4", img.cstr(img.dec(0x405B71AC).pool_value), "Ability WiFi Normal Queue Semaphore",
       "normal queue semaphore name")
    eq("T144-C9.5", img.cstr(img.dec(0x405B710C).pool_value), "Ability WiFi Queue Process Semaphore",
       "queue process semaphore name")
    eq("T144-C9.6", img.cstr(img.dec(0x405B7178).pool_value), "Ability WiFi Urgent Queue Semaphore",
       "urgent queue semaphore name")
    eq("T144-C9.7", img.w(0x405B72EC), 0x405B6B9C, "consumer thread entry (data word)")
    eq("T144-C9.8", img.cstr(img.w(0x405B72F0)), "Ability WiFi Message Queue Thread",
       "consumer thread name (data word)")
    eq("T144-C9.9", img.w(0x405B6B9C), 0xE92D45F0, "consumer thread prologue")

    # the enqueue/dequeue primitives are in-memory only
    eq("T144-C10.1", img.dec(0x405B6E68).target, 0x40008B8C, "enqueue copies 8 bytes (memcpy)")
    eq("T144-C10.2", img.w(0x405B6E9C), 0xE5D30048, "queue-initialized getter reads [ctrl+0x48]")
    dequeue_bls = [va for va, kind in census.sites(0x40008B8C) if 0x405B6958 <= va < 0x405B69CC]
    eq("T144-C10.3", dequeue_bls, [], "dequeue 0x405B6958 has no BL (pure ring buffer)")

    # queue creation is part of Linux power-on (boot), before AP start
    eq("T144-C11.1", img.dec(0x40582DA4).target, 0x405B7074, "PowerOn Linux -> HceWiFiMsgQueue_Init")
    eq("T144-C11.2", img.dec(0x40582DE8).target, 0x40582D68, "NetLib_Linux_PowerOn_Thrd -> PowerOn Linux")
    eq("T144-C11.3", img.cstr(img.dec(0x40582D8C).pool_value).rstrip("\n"), "PowerOn Linux", "PowerOn Linux log")
    eq("T144-C11.4", img.cstr(img.dec(0x40582DD8).pool_value), "NetLib_Linux_PowerOn_Thrd",
       "Linux power-on thread __func__")

    # consumer dispatch: 0x5000 class -> HceWiFi_PTPIP_WiFiCore
    eq("T144-C12.1", img.dec(0x405B6C74).pool_value, 0x0F00F000, "consumer dispatch mask")
    eq("T144-C12.2", 0x5001 & 0x0F00F000, 0x5000, "consumer key for 0x5001")
    eq("T144-C12.3", img.w(0x405B6CB8), 0xE3530A05, "cmp r3,#0x5000")
    eq("T144-C12.4", img.dec(0x405B6CC0).target, 0x405B6D98, "0x5000 -> dispatch block")
    eq("T144-C12.5", img.dec(0x405B6D9C).target, 0x405FB430,
       "dispatch block calls HceWiFi_PTPIP_WiFiCore")

    # =====================================================================
    # receiver 0x405FB430 and setter 0x406192C0
    # =====================================================================
    eq("T144-C13.1", img.w(0x405FB430), 0xE92D4070, "receiver prologue")
    eq("T144-C13.2", img.cstr(img.dec(0x405FB444).pool_value), "HceWiFi_PTPIP_WiFiCore",
       "receiver __func__")
    eq("T144-C13.3", img.w(0x405FB44C), 0xE5945000, "ldr r5,[r4] (message pointer)")
    eq("T144-C13.4", img.w(0x405FB450), 0xE3052001, "movw r2,#0x5001 (service id)")
    eq("T144-C13.5", img.dec(0x405FB460).target, 0x405FB4B4, "0x5001 -> set-callback case")
    eq("T144-C13.6", img.dec(0x405FB4B4).target, 0x406192B0, "case checks the initialized flag")
    eq("T144-C13.7", img.w(0x405FB4D0), 0xE5950008, "ldr r0,[r5,#8] (payload = callback)")
    eq("T144-C13.8", img.dec(0x405FB4D4).target, 0x406192C0, "case calls SetSysPTPCallback")

    eq("T144-C14.1", img.w(0x406192C0), 0xE3500000, "setter: cmp r0,#0")
    eq("T144-C14.2", img.w(0x406192C4), 0x159F3018, "setter: ldrne r3,[pc,#0x18]")
    eq("T144-C14.3", img.dec(0x406192C4).pool_va, 0x406192E4, "setter pool slot")
    eq("T144-C14.4", img.dec(0x406192C4).pool_value, 0x413E9C00, "setter state base")
    eq("T144-C14.5", img.w(0x406192C8), 0x15830034, "setter: strne r0,[r3,#0x34]")
    eq("T144-C14.6", 0x413E9C00 + 0x34, 0x413E9C34, "the slot is state+0x34")

    # invocation in the raw-packet handler
    eq("T144-C15.1", img.dec(0x40618B84).pool_value, 0x413E9C00, "invocation state base")
    eq("T144-C15.2", img.w(0x40618B88), 0xE5913034, "ldr r3,[r1,#0x34]")
    eq("T144-C15.3", img.w(0x40618B9C), 0xE12FFF33, "blx r3")

    # =====================================================================
    # (c) placement: WiFi-AP start -> PTP/IP bring-up -> 0xF802
    # =====================================================================
    eq("T144-C16.1", img.dec(0x40583B94).target, 0x404CA3E8, "TurnOn WifiAp -> PTP/IP bring-up")
    eq("T144-C16.2", img.w(0x40583B40), 0xE92D4038, "TurnOn WifiAp prologue")
    eq("T144-C16.3", img.cstr(img.dec(0x40583B80).pool_value).rstrip("\n"), "TurnOn WifiAp", "TurnOn WifiAp log")
    eq("T144-C16.4", img.cstr(img.dec(0x40583BE0).pool_value).rstrip("\n"), "TurnOn WifiAp [0x%04x] SUCCESS",
       "TurnOn WifiAp success log")
    eq("T144-C16.5", census.sites_only(0x40583B40), [0x40583EBC, 0x40671F34],
       "callers of TurnOn WifiAp")
    eq("T144-C16.6", img.dec(0x40583EBC).target, 0x40583B40, "WiFi-AP thread calls TurnOn WifiAp")
    eq("T144-C16.7", img.w(0x40583E9C), 0xE92D4010, "NetLib_WifiAp_TurnOn_Thrd prologue")
    eq("T144-C16.8", img.cstr(img.dec(0x40583EAC).pool_value), "NetLib_WifiAp_TurnOn_Thrd",
       "WiFi-AP thread __func__")
    eq("T144-C16.9", img.dec(0x40583CB8).pool_value, 0x40583E9C, "thread entry literal")
    eq("T144-C16.10", img.dec(0x40583CBC).target, 0x40041138, "thread creation call")
    eq("T144-C16.11", img.dec(0x40671F34).target, 0x40583B40, "debug command path calls TurnOn WifiAp")
    eq("T144-C16.12", img.cstr(img.dec(0x40671E4C).pool_value).rstrip("\n"),
       "*******command:Deb_NetTest %d %d %d %d %d %d *******",
       "second caller is a debug command handler")

    # PTP/IP bring-up evidence inside 0x404CA3E8
    eq("T144-C17.1", img.dec(0x404CA3F8).target, 0x404721AC, "PTP/IP bring-up creates a ramdisk")
    eq("T144-C17.3", img.dec(0x404CA43C).target, 0x40578C38, "PTPIPInterface_ObjectHandleListInit")
    eq("T144-C17.4", img.dec(0x404CA440).target, 0x4057916C, "PTPIPInterface_LogFileListInit")
    eq("T144-C17.5", img.cstr(img.dec(0x40578C78).pool_value), "PTPIPInterface_ObjectHandleListInit",
       "object-list helper __func__")
    eq("T144-C17.6", img.cstr(img.dec(0x405791B8).pool_value), "PTPIPInterface_LogFileListInit",
       "log-list helper __func__")

    # =====================================================================
    # (d) boot-internal vs host-influenced: producer census + second installer
    # =====================================================================
    eq("T144-C18.1", census.movw_f802,
       [(0x404CA44C, 0), (0x405B7324, 3), (0x405B9164, 3), (0x405FE190, 0), (0x40DDB368, 8)],
       "every MOVW #0xF802 in the slice (0x40DDB368 is a data-region coincidence)")
    eq("T144-C18.2", [site for site, rd in census.movw_f802 if rd == 0],
       [0x404CA44C, 0x405FE190],
       "MOVW #0xF802 into r0 (second is an unreferenced return stub)")
    eq("T144-C18.3", img.w(0x405FE190), 0xE30F0802, "0x405FE190 is movw r0,#0xF802")
    eq("T144-C18.4", pool_word_sites(img, 0x0000F802), [], "no pool word 0xF802")
    writer_calls = census.sites_only(0x405B860C)
    check("T144-C18.5", 0x404CA450 in writer_calls and len(writer_calls) >= 40,
          f"0x404CA450 calls the writer; {len(writer_calls)} writer call sites")
    near = []
    for site in writer_calls:
        for back in range(4, 4 * 9, 4):
            w = img.w(site - back)
            if ((w >> 28) & 0xF) != 0xF and ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) == 0:
                imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                if imm == 0xF802 and ((w >> 12) & 0xF) == 0:
                    near.append(site)
                    break
    eq("T144-C18.6", near, [0x404CA450], "only 0x404CA450 sets r0=0xF802 near a writer call")

    router_calls = census.sites(0x405E5BF0)
    eq("T144-C19.1", router_calls, [(0x405B93C8, "B"), (0x40618298, "BL"), (0x406182F4, "BL")],
       "every branch into the queue router")
    eq("T144-C19.2", img.w(0x40618268), 0xE3053001, "second installer: movw r3,#0x5001")
    eq("T144-C19.3", img.dec(0x40618278).pool_value, 0x40617F50, "second installer payload")
    eq("T144-C19.4", img.dec(0x40618298).target, 0x405E5BF0, "second installer uses the same router")
    eq("T144-C19.5", img.w(0x40617F50), 0xE92D4073, "second payload is an in-image function")
    eq("T144-C19.6", img.cstr(img.dec(0x40617F64).pool_value), "\nOpCode=0x%X,ID=0x%X)\n",
       "second payload parses a PTP header")

    # first-writer-wins flag 0x413E7C08 (read by the receiver, set by Init,
    # cleared by DeInit)
    eq("T144-C20.1", img.dec(0x406192B0).pool_value, 0x413E7C08, "receiver flag getter")
    eq("T144-C20.2", img.dec(0x4061948C).pool_value, 0x413E7C08, "HceWiFi_PTPIP_Init flag")
    eq("T144-C20.3", img.w(0x40619494), 0xE5C32000, "Init sets the flag byte")
    eq("T144-C20.4", img.dec(0x4061937C).pool_value, 0x413E7C08, "HceWiFi_PTPIP_DeInit flag")
    eq("T144-C20.5", img.w(0x40619384), 0xE5C23000, "DeInit clears the flag byte")
    eq("T144-C20.6", img.cstr(img.dec(0x405FB4C8).pool_value),
       "PTPIP has already been initailized\n", "already-initialized log")

    # live setter has one direct caller; an unreferenced duplicate is recorded
    eq("T144-C21.1", census.sites(0x406192C0), [(0x405FB4D4, "BL")],
       "only direct caller of the live setter")
    eq("T144-C21.2", img.w(0x40619514), 0xE3500000, "duplicate setter body exists")
    eq("T144-C21.3", img.w(0x4061951C), 0x15830034, "duplicate setter writes the same slot")
    eq("T144-C21.4", census.sites_only(0x40619514), [], "no direct branch caller of the duplicate")
    eq("T144-C21.5", pool_word_sites(img, 0x40619514), [], "no literal pointer to the duplicate")

    # the host-facing DualosIpc send wrapper is not on the 0xF802 path
    eq("T144-C22.1", img.dec(0x406190CC).target, 0x4061A9C8,
       "PTPIP_TunnelMsgToLinux (0x40619024) uses the DualosIpc send wrapper")
    install_dualo = [va for va in census.sites_only(0x4061A9C8) if 0x405FB430 <= va < 0x405FB53C]
    eq("T144-C22.2", install_dualo, [], "no DualosIpc send inside the 0xF802 install path")
    check("T144-C22.3", 0x405FA5D4 in census.sites_only(0x4061A9C8),
          "a different queue service handler (0x405FA5D4) tunnels to Linux via DualosIpc")

    # =====================================================================
    # summary
    # =====================================================================
    total = _passed + _failed
    print()
    print(f"T-144: {_passed} PASS, {_failed} FAIL ({total} checks)")
    if _failed:
        for f in _failures:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
