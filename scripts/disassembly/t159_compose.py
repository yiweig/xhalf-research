#!/usr/bin/env python3
"""T-159 — composition trace: does any APP shell entry reach a primitive?

Traces the composition-relevant rows found by ``t159_census.py`` and grades each
link.  Three baskets:

  (a) execution primitive  — state-6 boot body 0x401E1F40, stub executor
      0x401EB1EC, static boot stub 0x401ED070, ``blx`` at 0x401EB398;
  (b) personality/state    — ``sp5kUsbModeSet`` 0x4038D6D0, USBTARGET index
      setter 0x401B9FCC, ``sp5kUsbStart`` 0x4038D764, state machine 0x401E1280;
  (c) updater / boot file  — the UPD monitor ``boot <file>`` command (Finding
      #45, UPD slice out of scope) and any APP reboot-to-updater entry.

The only claim this script makes about runtime is that it makes *none*: every
grade is a static observation with an explicit blind spot.  The address mapping
VA = 0x40000000 + slice_offset is inherited (PROVISIONAL).

Exit codes: 0 all assertions passed; 1 assertion failure; 2 artifact/hash error.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))
import xhalf  # noqa: E402

BASE = 0x40000000
FAILS: list[str] = []
CHECKS = 0
LINKS: list[tuple[str, str, str]] = []   # (id, link text, grade)


def check(cond: bool, label: str, detail: str = "") -> bool:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label + ((" :: " + detail) if detail else ""))
    return bool(cond)


def eq(actual, expected, label: str) -> bool:
    return check(actual == expected, label, "got %r expected %r" % (actual, expected))


def link(lid: str, text: str, grade: str) -> None:
    LINKS.append((lid, text, grade))


def is_branch_word(w: int) -> bool:
    return (w >> 28) != 0xF and ((w >> 25) & 0x7) == 0x5


def branch_target(w: int, va: int) -> int:
    if (w >> 28) == 0xF and ((w >> 25) & 0x7) == 0x5:
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    elif is_branch_word(w):
        imm26 = (w & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch")
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


class App:
    def __init__(self) -> None:
        try:
            self.s = xhalf.load_slice("app")
        except xhalf.ArtifactError as exc:
            print("FATAL (fail-closed): %s" % exc, file=sys.stderr)
            raise SystemExit(2)
        self.b = self.s.read(0, self.s.size)

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.b, va - BASE)[0]

    def cstr(self, va: int, limit: int = 80) -> str:
        off = va - BASE
        if off < 0 or off >= len(self.b):
            return ""
        end = off
        while end < len(self.b) and end - off < limit and self.b[end] != 0:
            end += 1
        raw = self.b[off:end]
        return raw.decode("ascii") if raw and all(0x20 <= c <= 0x7E for c in raw) else ""

    def all_bl_to(self, target: int) -> list[int]:
        out = []
        for i in range(0, len(self.b) & ~3, 4):
            w = struct.unpack_from("<I", self.b, i)[0]
            if is_branch_word(w) and branch_target(w, BASE + i) == target:
                out.append(BASE + i)
        return out


def main() -> int:
    app = App()
    eq(app.s.size, 14_910_464, "provenance: slice size")
    eq(app.s.sha256, xhalf.APP_SHA256, "provenance: slice sha256")

    # ==================================================================
    # L0/L1 — host EUC lane to the dispatcher (T-143 chain, re-asserted)
    # ==================================================================
    eq(app.u32(0x40645940), 0xE2840004, "L0 EUC handler: add r0,r4,#4")
    eq(app.u32(0x40645970), 0xEBEEA855, "L0 EUC handler: bl 0x401EFACC")
    eq(branch_target(app.u32(0x40645970), 0x40645970), 0x401EFACC, "L0 BL target")
    eq(app.u32(0x401EFAFC), 0xE35C0000, "L1 parser: cmp ip,#0 on the enable word")
    eq(app.u32(0x401EFB08), 0xEBFFFFBC, "L1 parser: bl 0x401EFA00 (table walk + default)")
    eq(app.u32(0x40296810), 0xE59F31E0, "L1 executor: ldr r3,[pc,#0x1e0]")
    eq(app.u32(0x40296818), 0xE5933000, "L1 executor: ldr r3,[r3] = [0x412C702C]")
    eq(app.u32(0x40296824), 0xE12FFF33, "L1 executor: blx r3")
    eq(app.u32(0x40679640), 0x40E17AC0, "L1 handler-base literal")
    eq(app.u32(0x4067963C), 0x40E17AC4, "L1 slot literal")

    link("L0", "EUC FromPcProc No 0x20/0xFF: pSR+4 -> bl FUN_401EFACC", "DIRECT (static)")
    link("L0h", "host USB/UVC request -> PcProc shared request (No=0x20)", "UNKNOWN (Linux side; T-143)")
    link("L1", "FUN_401EFACC -> appBkCmd -> executor -> [0x412C702C] -> 0x4067880C",
         "DIRECT / INDIRECT-RESOLVED")

    # ==================================================================
    # L2 — dispatcher row 111 = sys
    # ==================================================================
    row = 0x40E17AC4 + 12 * 111
    eq(app.u32(row), 0x40CE2ADC, "L2 sys name pointer")
    eq(app.cstr(0x40CE2ADC), "sys", "L2 sys name")
    eq(app.u32(row + 4), 0x40CE55C2, "L2 sys help pointer")
    eq(app.cstr(0x40CE55C2), "Deb_System", "L2 sys help")
    eq(app.u32(row + 8), 0x40673548, "L2 sys handler 0x40673548")
    eq(app.u32(0x4067883C), 0xE59A1000, "L2 dispatcher: ldr r1,[sl] (name)")
    eq(app.u32(0x40678880), 0xE12FFF33, "L2 dispatcher: blx handler")
    link("L2", "command line argv[0]=='sys' -> blx 0x40673548", "DIRECT")

    # ==================================================================
    # L3 — sys argv[1] -> jump table -> case 4
    # ==================================================================
    eq(app.u32(0x40673560), 0xE5943004, "L3 sys: ldr r3,[r4,#4] (first converted int)")
    eq(app.u32(0x40673564), 0xE3530026, "L3 sys: cmp r3,#0x26")
    eq(app.u32(0x40673568), 0x979FF103, "L3 sys: ldrls pc,[pc,r3,lsl#2]")
    tbl = 0x40673570
    eq(app.u32(tbl + 4 * 4), 0x40673780, "L3 sys case 4 -> 0x40673780")
    link("L3", "argv[1]==4 -> case block 0x40673780 (index from the converted-int array)",
         "DIRECT (arithmetic)")

    # ==================================================================
    # L4/L5/L6 — case 4: mode 4, USB start, USBTARGET index
    # ==================================================================
    eq(app.u32(0x40673780), 0xE59F25A8, "L4 case4: ldr r2,=USB-state base")
    eq(app.u32(0x40673D30), 0x40E65950, "L4 USB-state base literal")
    eq(app.u32(0x40673784), 0xE3013008, "L4 case4: movw r3,#0x1008")
    eq(app.u32(0x4067378C), 0xE18200B3, "L4 case4: strh r0(=0),[base+0x1008]")
    eq(app.u32(0x40673790), 0xEBF467F3, "L4 case4: bl 0x4038D764 (usb stop/start)")
    eq(app.u32(0x40673794), 0xE59F15CC, "L4 case4: ldr r1,=USBTEST.TXT")
    eq(app.u32(0x40673D68), 0x40CDFCCD, "L4 USBTEST.TXT pointer")
    eq(app.u32(0x4067379C), 0xEBEBA4BC, "L4 case4: bl 0x4015CA94 (resource load)")
    eq(app.u32(0x406737A0), 0xE3A00004, "L4 case4: mov r0,#4")
    eq(app.u32(0x406737A4), 0xEBF467C9, "L4 case4: bl 0x4038D6D0")
    eq(branch_target(app.u32(0x406737A4), 0x406737A4), 0x4038D6D0, "L4 BL -> usb_mode_setter")
    eq(app.u32(0x406737A8), 0xE3A00001, "L4 case4: mov r0,#1")
    eq(app.u32(0x406737AC), 0xEBF467EC, "L4 case4: bl 0x4038D764")
    link("L4", "sys case 4 -> sp5kUsbModeSet(4) + sp5kUsbStart(1) + USBTEST.TXT probe",
         "DIRECT")

    # usb_mode_setter internals
    eq(app.u32(0x4038D6DC), 0xE59F1070, "L5 setter: ldr r1,=map")
    eq(app.u32(0x4038D6E0), 0xE1A0000D, "L5 setter: mov r0,sp")
    eq(app.u32(0x4038D6E4), 0xEBF1ED28, "L5 setter: bl memcpy")
    eq(app.u32(0x4038D754), 0x40B74837, "L5 map literal 0x40B74837")
    mapbytes = bytes(app.b[0xB74837:0xB74837 + 7])
    eq(mapbytes, bytes([0xFF, 0x03, 0x01, 0x02, 0x00, 0x01, 0x04]), "L5 map bytes")
    eq(mapbytes[4], 0x00, "L5 map[4]==0")
    eq(app.u32(0x4038D724), 0xE0823004, "L5 setter: add r3,r2,r4 (sp+8+mode)")
    eq(app.u32(0x4038D728), 0xE5530008, "L5 setter: ldrb r0,[r3,#-8] = map[mode]")
    eq(app.u32(0x4038D738), 0xEBF8B223, "L5 setter: bl 0x401B9FCC")
    eq(branch_target(app.u32(0x4038D738), 0x4038D738), 0x401B9FCC, "L5 BL -> index setter")
    link("L5", "sp5kUsbModeSet(4) -> map[4]=0 -> USBTARGET index setter(0, flag=1)",
         "DIRECT")

    eq(app.u32(0x401B9FF4), 0xE59F301C, "L6 index setter: ldr r3,=USBTARGET record")
    eq(app.u32(0x401BA018), 0x40FC7B78, "L6 USBTARGET record literal")
    eq(app.u32(0x401B9FFC), 0xE5C34014, "L6 index setter: strb r4,[r3,#0x14]")
    link("L6", "index setter stores 0 to [0x40FC7B78+0x14] (USBTARGET current target)",
         "DIRECT")

    # ==================================================================
    # L7 — (b): mode 4 selects the slot-0 state machine (T-081)
    # ==================================================================
    # The personality map value is the loader slot index; T-081 proved slot 0 is
    # the only registration of the state machine and that mode 4 -> 0.
    eq(app.u32(0x401E1280), 0xE92D4FF0, "L7 state-machine entry word")
    eq(app.u32(0x401E1F40), 0xE59F20BC, "L7 state-6 entry word (T-051)")
    eq(app.u32(0x401E1FA8), 0xE5941020, "L7 state-6: ldr r1,[r4,#0x20] (staging base)")
    eq(app.u32(0x401E1FAC), 0xE3A02901, "L7 state-6: mov r2,#0x4000 (copy length)")
    eq(app.u32(0x401EB398), 0xE12FFF36, "L7 stub executor: blx r6 (host-influenced)")
    eq(app.u32(0x401EB344), 0xE59F30B8, "L7 stub executor: icache-invalidate call")
    eq(app.u32(0x401EB404), 0x400029D8, "L7 icache helper literal")
    eq(app.u32(0x401EB3F8), 0x401ED070, "L7 static stub literal")
    link("L7", "mode-4 personality -> USBTARGET slot 0 -> state machine 0x401E1280 "
               "(vendor 0x4F1..0x4F7 -> state 6 -> copy 0x3F000000 -> stub -> blx)",
         "INDIRECT-RESOLVED (T-081 validated)")

    # ==================================================================
    # L8 — negatives: no handler reaches (a) or (c) directly
    # ==================================================================
    # Every direct BL site to the state-6 body / stub executor / static stub in
    # the whole image; none of them lies inside a shell handler body.
    handlers = {}
    for i in range(136):
        r = 0x40E17AC4 + 12 * i
        handlers[app.u32(r + 8)] = app.cstr(app.u32(r))
    forbidden = {0x401E1F40: "state6", 0x401EB1EC: "stub_executor", 0x401ED070: "static_stub"}
    offenders = []
    for tgt, name in forbidden.items():
        for site in app.all_bl_to(tgt):
            offenders.append((name, site))
    eq(offenders, [], "L8 no direct B/BL/BLX(imm) anywhere targets the state-6/stub family")

    # Literal-pool references to the same family: exactly the two internal
    # indirect edges T-051/T-081 documented, and nothing in a shell handler.
    def litref_sites(value):
        return [h["va"] for h in app.s.literal_refs(value)]

    eq(litref_sites(0x401E1F40), [], "L8 no literal reference to the state-6 body")
    eq(litref_sites(0x401EB1EC), [0x401E1FD8], "L8 stub executor literal only in state 6")
    eq(litref_sites(0x401ED070), [0x401EB310], "L8 static stub literal only in the stub executor")
    eq(litref_sites(0x401E1280), [0x401E2108], "L8 state machine literal only in the idx-0 wrapper")
    eq(app.all_bl_to(0x401B9FCC), [0x4038D738],
       "L8 USBTARGET index setter is called only from sp5kUsbModeSet")

    # No handler name/help contains a boot-file/updater verb (census C9).
    tokens = " ".join(handlers.values()).lower()
    for bad in ("updater", "firmware", "upgrade", "recovery", "boot"):
        check(bad not in tokens, "L8 no shell row name contains %r" % bad)

    # The only 'boot <file>'-shaped verb in this image is the UPD monitor's
    # (Finding #45); the APP rows 'boottype' live inside the clbt dispatcher.
    check(b"boottype" in app.b, "L8 clbt 'boottype' sub-command exists (parameter, not a boot command)")
    eq(app.b.lower().count(b"usbeth"), 0, "L8 'usbeth' absent from the slice")
    eq(app.b.lower().count(b"json"), 0, "L8 'json' absent from the slice")
    link("L8", "no APP shell entry -> state-6 / stub executor / static stub (a); "
               "no APP shell entry -> UPD monitor or boot-file command (c)",
         "FAIL (scoped: direct B/BL/BLX(imm) + literal-pool refs; computed/registered targets unseen)")
    link("L8i", "state-6 -> stub executor is literal `blx ip` at 0x401E1FD8, so a direct-branch "
                "scan alone would NOT see it (why the negative is scoped)", "OBSERVED")

    # ==================================================================
    # L9 — (b) second route: clbt / DPC personality + persistent cold data
    # ==================================================================
    eq(app.u32(0x40522BA8), 0xE92D41F0, "L9 clbt prologue")
    eq(app.u32(0x40523518), 0xEBF9A86C, "L9 clbt: bl 0x4038D6D0 (mode 1)")
    eq(app.u32(0x40523650), 0xE3A00004, "L9 clbt case: mov r0,#4")
    eq(app.u32(0x40523654), 0xEBF9A81D, "L9 clbt: bl 0x4038D6D0 (mode 4)")
    eq(app.u32(0x4051D7E4), 0xEBF9BFB9, "L9 DPC: bl 0x4038D6D0 (mode 3)")
    eq(app.u32(0x4051D7F8), 0xEBF9BFD9, "L9 DPC: bl 0x4038D764 (usb start)")
    link("L9", "clbt/DPC also call sp5kUsbModeSet (modes 1/2/3/4)", "DIRECT")

    # persistent cold-data writes
    eq(app.u32(0x40673E28), 0x40E4DF02, "L9 CalibData base")
    eq(app.u32(0x40673CDC), 0xE1C516BA, "L9 sys 37: strh [CalibData+0x6A]")
    eq(app.u32(0x40673CF8), 0xEBEAC853, "L9 sys 37: bl 0x40125E4C")
    eq(app.u32(0x4052309C), 0xE1C436BA, "L9 clbt usbmode: strh [CalibData+0x6A]")
    eq(app.u32(0x40523010), 0xE1C436B8, "L9 clbt boottype: strh [CalibData+0x68]")
    eq(app.u32(0x4051D524), 0xE1C536BA, "L9 DPC: strh [CalibData+0x6A]")
    eq(app.u32(0x40125288), 0xE1D306BA, "L9 cold_flag_getter reads [CalibData+0x6A]")
    eq(app.u32(0x405174A8), 0xEBF03775, "L9 power-on path calls cold_flag_getter")
    eq(app.u32(0x405174B8), 0xE301301D, "L9 power-on path: movw r3,#0x101D")
    eq(app.u32(0x405174C0), 0xE7C20003, "L9 power-on path: strb -> [0x40E65950+0x101D]")
    eq(app.u32(0x40517B1C), 0xE92D4070, "L9 boot consumer prologue")
    eq(app.u32(0x405181C0), 0xE7D23003, "L9 boot consumer reads [state+0x101D]")
    eq(app.u32(0x405181D4), 0xE3A00004, "L9 boot consumer: mov r0,#4")
    eq(app.u32(0x405181D8), 0xEBF9D53C, "L9 boot consumer: bl 0x4038D6D0")
    eq(app.u32(0x405181E0), 0xEBF9D55F, "L9 boot consumer: bl 0x4038D764")
    link("L9p", "sys 37 / clbt usbmode|boottype / DPC persist CalibData+0x6A/+0x68 to "
                "A:/RO_RES/COLDDATA.BIN (0x40125E4C)", "DIRECT (store + write)")
    link("L9b", "power-on path 0x405174A8/+0x101D and 0x405181D8 select mode 4 from that flag",
         "DIRECT data flow; PROVISIONAL execution (function 0x40517B1C has no direct BL caller)")

    # ==================================================================
    # L10 — clbt reboot modes
    # ==================================================================
    eq(app.u32(0x405237D4), 0xE2463001, "L10 reboot: sub r3,r6,#1")
    eq(app.u32(0x405237DC), 0x979FF103, "L10 reboot: ldrls pc,[pc,r3,lsl#2]")
    for k, addr in enumerate((0x405237F4, 0x405237FC, 0x40523804, 0x4052380C)):
        eq(app.u32(0x405237E4 + 4 * k), addr, "L10 reboot string case %d" % (k + 1))
    eq(app.u32(0x40523888), 0xEBFFFA2C, "L10 reboot: bl 0x40522140 (store mode)")
    eq(app.u32(0x40522148), 0xE582029C, "L10 store: str r0,[base+0x29c]")
    eq(app.u32(0x40522150), 0xEAF0DD44, "L10 store: b 0x40159668 (reboot tail)")
    link("L10", "clbt reboot 1..4 -> '1st power on' / 'View' / 'Playback' / 'Clbt' -> "
                "0x40522140 -> reboot tail 0x40159668", "DIRECT")
    check(not any("updater" in app.cstr(a).lower()
                  for a in (0x40BC9230, 0x40BC9249, 0x40BC925A, 0x40BC926F)),
          "L10 none of the reboot targets names the updater")

    # ==================================================================
    # L11 — (c) candidate: kdeb case 2 names SP5K_SYS_HALT_GOTO_CMDLINE
    # ==================================================================
    eq(app.u32(0x40676710), 0xE92D401F, "L11 kdeb prologue")
    eq(app.u32(0x40676720), 0x979FF103, "L11 kdeb: cmp #6 ; ldrls pc,[pc,r3,lsl#2]")
    eq(app.u32(0x40676728 + 4 * 2), 0x40676888, "L11 kdeb case 2 -> 0x40676888")
    eq(app.u32(0x40676888), 0xE59F3080, "L11 case2: ldr r3,=intent string")
    eq(app.u32(0x40676910), 0x40CE1397, "L11 intent string pointer")
    eq(app.cstr(0x40CE1397, 200),
       "sp5kSystemCfgSet(SP5K_SYS_HALT_OPERAT_CFG, SP5K_SYS_HALT_GOTO_CMDLINE, (UINT32)4000000, 0);",
       "L11 logged intent text")
    eq(app.u32(0x406768B8), 0xE3A00011, "L11 case2: mov r0,#0x11 (cfg id)")
    eq(app.u32(0x406768BC), 0xEBE915A3, "L11 case2: bl 0x400BBF50 (system cfg set)")
    eq(branch_target(app.u32(0x406768BC), 0x406768BC), 0x400BBF50, "L11 BL target")
    eq(app.u32(0x40676920), 0x003D0900, "L11 value 4,000,000")
    eq(app.u32(0x400BBF50), 0xE92D000F, "L11 cfg dispatcher prologue")
    eq(app.u32(0x400BBFEC), 0xE3530011, "L11 cfg dispatcher: cmp cfg,#0x11")
    eq(app.u32(0x400BBFF0), 0x0A000085, "L11 cfg 0x11 -> 0x400BC20C")
    eq(app.u32(0x400BC20C), 0xE3A00019, "L11 cfg-0x11 block entry")
    eq(app.u32(0x400BC230), 0xEBFD4102, "L11 cfg-0x11: bl chip-revision read")
    eq(app.u32(0x400BC23C), 0xE3550005, "L11 cfg-0x11: cmp sel,#5")
    eq(app.u32(0x400BC240), 0x1A000082, "L11 cfg-0x11: bne wrong-sel (sel=1 does not match)")
    link("L11", "kdeb 2 logs HALT_OPERAT_CFG/HALT_GOTO_CMDLINE and calls system cfg "
                "(0x11,1,4000000,0); the consumer and the sel=1 branch are NOT resolved",
         "INCONCLUSIVE (data-driven cfg dispatcher; chip-revision branch at 0x4000C640)")

    # ==================================================================
    # Output
    # ==================================================================
    print("# T-159 composition trace (APP slice sha256 %s)" % app.s.sha256)
    print("# links:")
    for lid, text, grade in LINKS:
        print("#   %-4s %-78s %s" % (lid, text, grade))
    print("")
    if FAILS:
        print("FAIL %d / %d checks" % (len(FAILS), CHECKS))
        for f in FAILS:
            print("  - " + f)
        return 1
    print("PASS %d checks, 0 failures" % CHECKS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
