#!/usr/bin/env python3
"""T-025: bounded, read-only validation of selected T-024 camera entry/name/edge claims.

Independent checks from the main-app bytes only:
  K1 sysAppInit name->next-BL binding: cdspBootInit -> 0x400D3ECC; modeswInit -> 0x400D3A5C.
  K2 snapshot-exposure candidate 0x400D8538 (self string + BL 0x400DAC38);
     IMX283 string reference in 0x400D83A0 (not proof of fitted sensor).
  K3 jpgEncode 0x4016D110 self-log; JPG_BK task/queue init 0x4016CF34,
     edge 0x4016B6B8 -> 0x4016CF34, call 0x4016CF74 -> 0x4002A310("JPG_BK",1,4),
     table pointer 0x40D73350 and candidate table word 0x4016D110 (presence only).
  K4 request 0x4016B0C4 -> BL 0x4016B1DC -> writer 0x40169F14;
     writer self-log snapYuv2ExifJpgWrite at 0x4016A20C -> pool 0x4016AF78.
  K5 store-fin 0x40169AC8 -> BL 0x40169B8C -> store-init 0x4016947C;
     ICAT0001.JPG string load at 0x40169784 -> pool 0x40169AA8.
  K6 capture candidate 0x4015F728 -> string captureTrigSensorSnap at 0x4015FD74;
     no direct BL callers (candidate boundary only).

This script asserts only instruction/pool/string/branch facts and a bounded direct-BL
caller census. It does NOT prove runtime behaviour, sensor fit, encoder semantics,
task-dispatch semantics, or a complete request->encode->file chain.

Read-only: opens B 'rb', writes nothing, executes/emulates nothing.
Run:  python3 tests/t025-camera-map-audit.py
Exit: 0 = all assertions true; 1 = at least one false.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

B_PATH = Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
B_SIZE = 14_910_464
B_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
ORIG = 0x8FE3D20

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


def w(buf: bytes, f: int) -> int:
    return struct.unpack_from("<I", buf, f)[0]


def va(f: int) -> int:
    return BASE + f


def orig(f: int) -> int:
    return ORIG + f


def ldr_lit(x: int, at: int):
    """LDR Rt,[pc,#+/-imm12] -> (rt, literal_va)."""
    if (x >> 28) != 0xE or ((x >> 25) & 7) != 0b010:
        return None
    if not (((x >> 24) & 1) and ((x >> 20) & 1)):
        return None
    if ((x >> 22) & 1) or ((x >> 21) & 1) or ((x >> 16) & 0xF) != 0xF:
        return None
    imm = x & 0xFFF
    return (x >> 12) & 0xF, at + 8 + (imm if ((x >> 23) & 1) else -imm)


def bl_target(x: int, at: int):
    """BL target (any cond except 1111); returns (target, link)."""
    if (x >> 28) == 0xF or ((x >> 25) & 7) != 0b101:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return at + 8 + (imm << 2), bool((x >> 24) & 1)


def lit_value(buf: bytes, ldr_f: int):
    lit = ldr_lit(w(buf, ldr_f), va(ldr_f))
    if lit is None:
        return None
    return lit[0], lit[1], w(buf, lit[1] - BASE)


def string(buf: bytes, ptr: int, n: int = 48) -> bytes:
    f = ptr - BASE
    return buf[f : f + n].split(b"\x00", 1)[0]


def callers(buf: bytes, target: int):
    hits = []
    for f in range(0, len(buf) - 3, 4):
        bt = bl_target(w(buf, f), va(f))
        if bt and bt[0] == target:
            hits.append((va(f), bt[1]))
    return hits


def main() -> int:
    B = B_PATH.read_bytes()
    h = hashlib.sha256(B).hexdigest()
    print("T-025 camera-map audit (read-only, no execution)")
    print(f"input={B_PATH} size={len(B)} sha256={h}")
    check("input size", len(B) == B_SIZE, str(len(B)))
    check("input sha256", h == B_SHA, h)

    # ------------------------------------------------------------ K1
    print("\n== K1 sysAppInit bindings ==")
    for log_f, ldr_f, name_ptr, next_f, target in (
        (0x36C0, 0x36B8, 0x40ADA797, 0x36C4, 0x400D3ECC),
        (0x3688, 0x367C, 0x40ADA784, 0x368C, 0x400D3A5C),
    ):
        rt, slot, val = lit_value(B, ldr_f)
        logt = bl_target(w(B, log_f), va(log_f))[0]
        bt = bl_target(w(B, next_f), va(next_f))
        print(
            f"  log 0x{va(log_f):08X} -> 0x{logt:08X}; name slot 0x{slot:08X} "
            f"= 0x{val:08X} {string(B,val)!r}; next BL 0x{va(next_f):08X} -> 0x{bt[0]:08X}"
        )
        check(f"K1 log call 0x{va(log_f):08X} -> 0x4000459C", logt == 0x4000459C, f"0x{logt:08X}")
        check(f"K1 name 0x{val:08X} is 0x{name_ptr:08X}", val == name_ptr, f"0x{val:08X}")
        check(f"K1 next BL 0x{va(next_f):08X} -> 0x{target:08X}", bt and bt[0] == target and bt[1], f"0x{bt[0]:08X}")
    check("K1 modesw entry 0x400D3A5C push {r3,r4,r5,lr}", w(B, 0xD3A5C) == 0xE92D4038, "")
    check("K1 cdsp entry 0x400D3ECC push {r4-r7,lr}", w(B, 0xD3ECC) == 0xE92D40F0, "")
    check(
        "K1 cdsp entry is BL target (0x400036C4)",
        callers(B, 0x400D3ECC) == [(0x400036C4, True)],
        str(callers(B, 0x400D3ECC)),
    )

    # ------------------------------------------------------------ K2
    print("\n== K2 sensor/exposure candidates ==")
    rt, slot, val = lit_value(B, 0xD8584)
    bt = bl_target(w(B, 0xD8594), va(0xD8594))
    print(f"  0x400D8538 string slot 0x{slot:08X} -> 0x{val:08X} {string(B,val)!r}; BL -> 0x{bt[0]:08X}")
    check("K2 0x400D8538 entry push {r0-r2,r4-r8,sl,lr}", w(B, 0xD8538) == 0xE92D45F7, "")
    check("K2 self string __sensorDoFuncSnapExpBegin", val == 0x40AF3003 and string(B, val) == b"__sensorDoFuncSnapExpBegin", repr(string(B, val)))
    check("K2 BL 0x400D8594 -> 0x400DAC38", bt and bt[0] == 0x400DAC38 and bt[1], f"0x{bt[0]:08X}")
    check("K2 no direct BL caller of 0x400D8538", callers(B, 0x400D8538) == [], str(callers(B, 0x400D8538)))

    rt, slot, val = lit_value(B, 0xD8420)
    print(f"  0x400D83A0 IMX283 string slot 0x{slot:08X} -> 0x{val:08X} {string(B,val)!r}")
    check("K2 0x400D83A0 entry push {r0,r1,r4,lr}", w(B, 0xD83A0) == 0xE92D4013, "")
    check("K2 IMX283 string reference in 0x400D83A0", val == 0x40AF2F83 and string(B, val) == b"sonyimx283_SensorRegCtrl", repr(string(B, val)))
    check("K2 no direct BL caller of 0x400D83A0", callers(B, 0xD83A0) == [], str(callers(B, 0xD83A0)))

    # ------------------------------------------------------------ K3
    print("\n== K3 JPEG task/encoder names ==")
    rt, slot, val = lit_value(B, 0x16D12C)
    rt2, slot2, val2 = lit_value(B, 0x16D14C)
    print(f"  jpgEncode trace slot 0x{slot:08X}->0x{val:08X} {string(B,val)!r}; name slot 0x{slot2:08X}->0x{val2:08X} {string(B,val2)!r}")
    check("K3 0x4016D110 entry push {r4-r8,sb,sl,fp,lr}", w(B, 0x16D110) == 0xE92D4FF0, "")
    check("K3 jpgEncode self string", val2 == 0x40B09DE0 and string(B, val2) == b"jpgEncode", repr(string(B, val2)))
    check("K3 JPEG trace string", val == 0x40B09F7D and string(B, val) == b"#S#JPEG#N#encode%d s", repr(string(B, val)))
    check("K3 no direct BL caller of 0x4016D110", callers(B, 0x4016D110) == [], str(callers(B, 0x4016D110)))

    bt = bl_target(w(B, 0x16B6B8), va(0x16B6B8))
    check("K3 call 0x4016B6B8 -> 0x4016CF34", bt and bt[0] == 0x4016CF34 and bt[1], f"0x{bt[0]:08X}")
    bt = bl_target(w(B, 0x16CF74), va(0x16CF74))
    rt3, slot3, val3 = lit_value(B, 0x16CF6C)
    print(f"  JPG init: BL 0x4016CF74 -> 0x{bt[0]:08X}; arg r0 slot 0x{slot3:08X}->0x{val3:08X} {string(B,val3)!r}")
    check("K3 0x4016CF34 entry push {r4,lr}", w(B, 0x16CF34) == 0xE92D4010, "")
    check("K3 task call -> 0x4002A310", bt and bt[0] == 0x4002A310 and bt[1], f"0x{bt[0]:08X}")
    check("K3 JPG_BK argument", val3 == 0x40B09F51 and string(B, val3) == b"JPG_BK", repr(string(B, val3)))
    check("K3 r1=1,r2=4", w(B, 0x16CF70) == 0xE3A01001 and w(B, 0x16CF68) == 0xE3A02004, "")
    rt4, slot4, val4 = lit_value(B, 0x16CFA0)
    print(f"  table pointer slot 0x{slot4:08X}->0x{val4:08X}; str 0x4016CFA4=0x{w(B,0x16CFA4):08X}")
    check("K3 table pointer 0x40D73350", val4 == 0x40D73350 and w(B, 0x16CFA4) == 0xE58430D4, f"0x{val4:08X}")
    print("  table words 0xD73350..: " + " ".join(f"{w(B,0xD73350+4*i):08X}" for i in range(12)))
    check("K3 table first record (0x300,0x380,0x4016CC70)", w(B, 0xD73350) == 0x300 and w(B, 0xD73354) == 0x380 and w(B, 0xD73358) == 0x4016CC70, "")
    check("K3 table candidate word 0x4016D110 at 0x40D733A8 (presence only)", w(B, 0xD733A8) == 0x4016D110, "")
    check("K3 table word 0x4016CADC at 0x40D73398", w(B, 0xD73398) == 0x4016CADC, "")

    # ------------------------------------------------------------ K4
    print("\n== K4 snapshot request -> writer ==")
    bt = bl_target(w(B, 0x16B1DC), va(0x16B1DC))
    rt, slot, val = lit_value(B, 0x16A20C)
    print(f"  0x4016B0C4 init/request; BL 0x4016B1DC -> 0x{bt[0]:08X}; writer string 0x{val:08X} {string(B,val)!r}")
    check("K4 request 0x4016B0C4 entry push", w(B, 0x16B0C4) == 0xE92D45F0, "")
    check("K4 0x4016B1DC -> 0x40169F14", bt and bt[0] == 0x40169F14 and bt[1], f"0x{bt[0]:08X}")
    check("K4 writer 0x40169F14 entry push", w(B, 0x169F14) == 0xE92D4FF0, "")
    check("K4 writer self string snapYuv2ExifJpgWrite", val == 0x40B096EB and string(B, val) == b"snapYuv2ExifJpgWrite", repr(string(B, val)))
    check("K4 writer log call 0x4016A214 -> 0x40004064", bl_target(w(B, 0x16A214), va(0x16A214))[0] == 0x40004064, "")
    req_callers = callers(B, 0x4016B0C4)
    print("  direct callers of 0x4016B0C4: " + ", ".join(f"0x{a:08X}" for a, _ in req_callers))
    check(
        "K4 request has 3 direct BL sites",
        [a for a, _ in req_callers] == [0x4015D230, 0x4030A100, 0x4053E9E4],
        str(req_callers),
    )
    wr_callers = callers(B, 0x40169F14)
    print("  direct callers of 0x40169F14: " + ", ".join(f"0x{a:08X}" for a, _ in wr_callers))
    check(
        "K4 writer has BL sites 0x4016B1DC and 0x402AEAB8",
        [a for a, _ in wr_callers] == [0x4016B1DC, 0x402AEAB8],
        str(wr_callers),
    )
    check("K4 0x402AE8AC is a function entry (push)", w(B, 0x2AE8AC) == 0xE92D41F0, "")

    # ------------------------------------------------------------ K5
    print("\n== K5 store layer ==")
    bt = bl_target(w(B, 0x169B8C), va(0x169B8C))
    rt, slot, val = lit_value(B, 0x169784)
    print(f"  store fin BL 0x40169B8C -> 0x{bt[0]:08X}; name slot 0x{slot:08X}->0x{val:08X} {string(B,val)!r}")
    check("K5 store-final 0x40169AC8 entry push", w(B, 0x169AC8) == 0xE92D4073, "")
    check("K5 0x40169B8C -> 0x4016947C", bt and bt[0] == 0x4016947C and bt[1], f"0x{bt[0]:08X}")
    check("K5 store-init 0x4016947C entry push", w(B, 0x16947C) == 0xE92D41F0, "")
    check("K5 ICAT0001.JPG name load", val == 0x40B09A7C and string(B, val) == b"ICAT0001.JPG", repr(string(B, val)))
    check("K5 store-final has no direct BL caller", callers(B, 0x169AC8) == [], str(callers(B, 0x169AC8)))

    # ------------------------------------------------------------ K6
    print("\n== K6 capture candidate ==")
    rt, slot, val = lit_value(B, 0x15FD74)
    print(f"  0x4015F728 string slot 0x{slot:08X}->0x{val:08X} {string(B,val)!r}")
    check("K6 0x4015F728 entry push", w(B, 0x15F728) == 0xE92D4FF0, "")
    check("K6 captureTrigSensorSnap string", val == 0x40B072BE and string(B, val) == b"captureTrigSensorSnap", repr(string(B, val)))
    check("K6 no direct BL caller of 0x4015F728", callers(B, 0x4015F728) == [], str(callers(B, 0x4015F728)))

    # ------------------------------------------------------------ summary
    failed = [(n, d) for n, ok, d in CHECKS if not ok]
    print("\n== assertion summary ==")
    print(f"  {len(CHECKS) - len(failed)}/{len(CHECKS)} assertions passed")
    for n, d in failed:
        print(f"  FAIL: {n} ({d})")
    if failed:
        print("\nRESULT: FAIL")
        return 1
    print("\nRESULT: PASS (all scripted assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
