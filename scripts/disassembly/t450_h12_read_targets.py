#!/usr/bin/env python3
"""T-450 — H12 resolver round read-target spec (re-derive the chains).

Static, read-only, offline.  Verifies the 2.00 APP slice through
``xhalf.load_slice('app')`` (size + SHA-256 fail-closed -> exit 2), the held L1 map
through its SHA-256, and re-reads every instruction word, literal-pool word, branch
target and static pointer initialiser cited in
``research/disassembly/T-450-h12-read-targets.md``.  It also exercises the
validated read-instrument refusal set (``t367_read_driver`` helpers) against the
target chains.

Nothing is written; nothing is executed on the camera.  All ranges are
``[start, end)``; VAs use the repository's PROVISIONAL mapping
``VA = 0x40000000 + slice_offset``.

Usage:
    .venv/bin/python3 -u scripts/disassembly/t450_h12_read_targets.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
sys.path.insert(0, HERE)

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
import t367_read_driver as drv  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
L1MAP = os.path.join(REPO, "research", "captures", "l1-map-complete.json")
L1MAP_SHA = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
PAYLOAD = os.path.join(REPO, "build", "payloads", "t367_read_code.bin")
PAYLOAD_SHA = "f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849"

# Target addresses (T-344 route (i) names + the L2-arm value/state context).
OSD_BASE = 0x40D7BCE0
OSD_LAYER = 0x40D7BCF4          # +0x14 byte; word at this VA = 0x00000014 static
VIEW_SLOT = 0x413B5B94          # current-view node pointer (BSS)
VIEW_SLOT_BASE = 0x413B5B8C     # slot is [base+8]
PB_BASE = 0x40E0F514
PB_SLOT = 0x40E0F51C            # [base+8] = functional PB-info pointer
PB_DUMP_SLOT = 0x40E0F520       # dump's separate slot (not the functional one)
P24_SLOT = 0x40D65424           # *(0x40D65424) = review/playback state object
P24_OBJ_STATIC = 0x40E65D88
P_SLOT_PSVIEW = 0x40D65418


class Checks:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def ok(self, cond, label, detail=""):
        self.passed += 1
        if cond:
            print("PASS  %s" % label)
        else:
            self.failed += 1
            print("FAIL  %s %s" % (label, detail))
        return bool(cond)

    def eq(self, got, want, label):
        return self.ok(got == want, label, "(got 0x%08X want 0x%08X)" % (got, want))

    def summary(self):
        print("\nT-450: %d PASS, %d FAIL" % (self.passed, self.failed))
        return 0 if self.failed == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    ck = Checks()
    try:
        sl = xhalf.load_slice("app")
    except Exception as e:
        print("BLOCKED: APP slice verification failed: %s" % e)
        return 2
    if sl.size != 14_910_464 or sl.sha256 != APP_SHA:
        print("BLOCKED: APP slice size/SHA mismatch")
        return 2
    ck.ok(True, "APP slice verified: 14,910,464 B, SHA-256 80350bd2...")
    data = sl.read(0, sl.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def u32(va):
        return struct.unpack_from("<I", data, va - 0x40000000)[0]

    def u16(va):
        return struct.unpack_from("<H", data, va - 0x40000000)[0]

    def branch(va):
        return xhalf.branch_target(u32(va), va)

    def bl_targets(a, b):
        out = []
        for ins in md.disasm(data[a - 0x40000000:b - 0x40000000], a):
            if ins.mnemonic in ("bl", "blx") and ins.op_str.startswith("#"):
                out.append(int(ins.op_str[1:], 16))
        return out

    # --- L1 map hash and descriptors --------------------------------------
    if not os.path.isfile(L1MAP):
        print("BLOCKED: L1 map missing")
        return 2
    map_sha = hashlib.sha256(open(L1MAP, "rb").read()).hexdigest()
    if map_sha != L1MAP_SHA:
        print("BLOCKED: L1 map SHA-256 mismatch: %s" % map_sha)
        return 2
    l1 = json.load(open(L1MAP))
    ck.ok(True, "held L1 map SHA-256 matches pinned a3a49196...")
    for va, want in ((VIEW_SLOT, 0x41315406), (OSD_LAYER, 0x40D15406),
                     (PB_SLOT, 0x40E15406), (P24_SLOT, 0x40D15406),
                     (PB_BASE, 0x40E15406), (P24_OBJ_STATIC, 0x40E15406)):
        sec = (va >> 20) & 0xFFF
        ck.eq(int(l1.get(hex(sec), 0)), want,
              "L1 descriptor for 0x%08X (section 0x%X) == 0x%08X" % (va, sec, want))

    # --- T1: OSD context / active layer -----------------------------------
    ck.eq(u32(0x401FF9D4), 0xE59F3004, "FUN_401FF9D4 ldr r3,[pc,#4]")
    ck.eq(u32(0x401FF9E0), OSD_BASE, "FUN_401FF9D4 pool -> 0x40D7BCE0")
    ck.eq(u32(0x401FF9D8), 0xE5C30014, "FUN_401FF9D4 strb r0,[r3,#0x14] (layer setter)")
    ck.eq(u32(0x401FF9DC), 0xE12FFF1E, "FUN_401FF9D4 bx lr")
    ck.eq(u32(0x401FF9E4), 0xE59F3004, "FUN_401FF9E4 ldr r3,[pc,#4] (layer getter)")
    ck.eq(u32(0x401FF9E8), 0xE5D30014, "FUN_401FF9E4 ldrb r0,[r3,#0x14]")
    ck.ok(u32(OSD_BASE) == 0x000000FF and u32(OSD_BASE + 4) == 0x00180003
          and u32(OSD_BASE + 8) == 0xFFFF0018 and u32(OSD_BASE + 0xC) == 0x3F800000
          and u32(OSD_BASE + 0x10) == 0x3F800000,
          "OSD context static words 0x40D7BCE0..0x40D7BCF3 match T-363")
    ck.eq(u32(OSD_LAYER), 0x00000014, "OSD layer word static value 0x00000014 (+0x14 byte=0x14)")
    ck.eq(u32(OSD_LAYER + 4), 0x00000013, "OSD adjacent static word 0x40D7BCF8 = 0x13")
    # Layer setters in the drawers:
    ck.eq(u32(0x402294D4), 0xE92D4070, "FSIM drawer 0x402294D4 push {r4-r6,lr}")
    ck.eq(u32(0x40229508), 0xE3A00014, "FSIM drawer mov r0,#0x14")
    ck.ok(branch(0x4022950C) == 0x401FF9D4, "FSIM drawer BL layer-setter @0x4022950C")
    ck.eq(u32(0x40229914), 0xE3A00014, "FT1 drawer mov r0,#0x14")
    ck.ok(branch(0x40229918) == 0x401FF9D4, "FT1 drawer BL layer-setter @0x40229918")
    ck.eq(u32(0x40229958), 0xE3A00013, "FT1 drawer mov r0,#0x13")
    ck.ok(branch(0x4022995C) == 0x401FF9D4, "FT1 drawer BL layer-setter @0x4022995C")
    ck.eq(u32(0x4043B5DC), 0xE3A00014, "ViewOsdSubDrawFilmSimulatio mov r0,#0x14")
    ck.ok(branch(0x4043B5E0) == 0x401FF9D4, "ViewOsdSubDrawFilmSimulatio BL layer-setter @0x4043B5E0")
    ck.eq(u32(0x4043B620), 0xE3A00013, "ViewOsdSubDrawFilmSimulatio mov r0,#0x13")
    ck.ok(branch(0x4043B624) == 0x401FF9D4, "ViewOsdSubDrawFilmSimulatio BL layer-setter @0x4043B624")

    # --- T2/T3: current view descriptor slot, node fields, draw callback --
    ck.eq(u32(0x404E3BF4), 0xE59F3078, "FUN_404E3BAC ldr r3,[pc,#0x78]")
    ck.eq(u32(0x404E3C74), VIEW_SLOT, "FUN_404E3BAC pool -> 0x413B5B94")
    ck.eq(u32(0x404E3BF8), 0xE5932000, "FUN_404E3BAC ldr r2,[r3] (node = *slot)")
    ck.eq(u32(0x404E3BFC), 0xE5923020, "FUN_404E3BAC ldr r3,[r2,#0x20] (draw callback)")
    ck.eq(u32(0x404E3C00), 0xE1D200B8, "FUN_404E3BAC ldrh r0,[r2,#8] (id/arg)")
    ck.eq(u32(0x404E3C04), 0xE5922028, "FUN_404E3BAC ldr r2,[r2,#0x28] (argument)")
    ck.eq(u32(0x404E3C08), 0xE12FFF33, "FUN_404E3BAC blx r3 (dispatch [node+0x20])")
    ck.eq(u32(0x40451438), 0xE59F30BC, "FUN_40451438 ldr r3,[pc,#0xbc]")
    ck.eq(u32(0x404514FC), VIEW_SLOT_BASE, "FUN_40451438 pool -> 0x413B5B8C")
    ck.eq(u32(0x40451440), 0xE5830008, "FUN_40451438 str r0,[r3,#8] (push *0x413B5B94)")
    ck.eq(u32(0x402088D0), 0xE5923000, "advance pattern ldr r3,[r2]")
    ck.eq(u32(0x402088D4), 0xE5933014, "advance pattern ldr r3,[r3,#0x14]")
    ck.eq(u32(0x402088D8), 0xE5823000, "advance pattern str r3,[r2] (slot=next)")
    ck.eq(u32(0x40469B68), 0xE3A04000, "clear site mov r4,#0")
    ck.eq(u32(0x40469B70), 0xE5834000, "clear site str r4,[r3] (slot=0)")
    ck.eq(u32(0x4020F354), 0xE5835000, "second semantic clear str r5,[r3] (r5=0)")
    # Known view-node field stores (T-376/T-378/T-397 positive control).
    ck.eq(u32(0x4020E7CC), 0xE58425D8, "node1 +0x1C store @0x4020E7CC")
    ck.eq(u32(0x4020E7D8), 0xE58425DC, "node1 +0x20 store @0x4020E7D8")
    ck.eq(u32(0x4020F168), 0x4022AAFC, "node1 +0x20 literal -> 0x4022AAFC (FilmFilterSubLcdDrawer)")
    ck.eq(u32(0x4020E7E4), 0xE58425E0, "node1 +0x24 store @0x4020E7E4")
    ck.eq(u32(0x40211FA0), 0xE5843C5C, "node2 +0x1C store @0x40211FA0")
    ck.eq(u32(0x40211FAC), 0xE5843C60, "node2 +0x20 store @0x40211FAC")
    ck.eq(u32(0x40212160), 0x40208CB0, "node2 +0x20 literal -> 0x40208CB0 (ViewMenuFilmSimuFilterDrawer)")
    ck.eq(u32(0x40211FB8), 0xE5843C64, "node2 +0x24 store @0x40211FB8")
    # SetupMenu item descriptor field roles (T-431).
    ck.eq(u32(0x4048AD2C), 0xE5842F40, "SetupMenuBasicInit +0x1C store @0x4048AD2C")
    ck.eq(u32(0x4048B098), 0x4048680C, "+0x1C literal -> 0x4048680C (Creator)")
    ck.eq(u32(0x4048AD38), 0xE5842F44, "SetupMenuBasicInit +0x20 store @0x4048AD38")
    ck.eq(u32(0x4048B09C), 0x4047B580, "+0x20 literal -> 0x4047B580 (Drawer)")
    ck.eq(u32(0x4048AD44), 0xE5842F48, "SetupMenuBasicInit +0x24 store @0x4048AD44")
    ck.eq(u32(0x4048B0A0), 0x40498A3C, "+0x24 literal -> 0x40498A3C (Handler)")
    # Five generic [node+0x20] callbacks (T-376/T-397).
    for va, want in ((0x405BE3AC, 0x405A7E98), (0x405BE3B8, 0x4059F178),
                     (0x405BE3BC, 0x4059F110), (0x405BE3C0, 0x405A5454),
                     (0x405BE3C4, 0x405A5878)):
        ck.eq(u32(va), want, "FUN_405BE2DC callback pool 0x%08X -> 0x%08X" % (va, want))

    # --- L2 arm direct draw + negative registration facts -----------------
    ck.eq(u32(0x4041ABFC), 0x0A000732, "L2 dispatch beq @0x4041ABFC")
    ck.ok(branch(0x4041ABFC) == 0x4041C8CC, "L2 beq target == 0x4041C8CC")
    ck.ok(branch(0x4041C984) == 0x404470BC, "L2 arm BL 0x404470BC @0x4041C984")
    ck.eq(u32(0x4041C98C), 0xE5C5009D, "L2 arm strb r0,[r5,#0x9D] @0x4041C98C")
    ck.eq(u32(0x4041C9A4), 0xE3530000, "L2 arm cmp r3,#0 @0x4041C9A4")
    ck.ok(branch(0x4041C9A8) == 0x4041F86C, "L2 arm beq arm-end 0x4041F86C @0x4041C9A8")
    ck.eq(u32(0x4041CD74), 0xE28D1F53, "L2 arm add r1,sp,#0x14C @0x4041CD74")
    ck.eq(u32(0x4041CD78), 0xE3A00001, "L2 arm mov r0,#1 @0x4041CD78")
    ck.ok(branch(0x4041CD7C) == 0x405621D4, "L2 arm BL 0x405621D4 @0x4041CD7C")
    ck.ok(u32(0x40447338) == 0xE3A00001 and u32(0x40447340) == 0xE8BD8030,
          "FUN_404470BC success return: mov r0,#1; pop {r4,r5,pc}")
    # L2 arm: no view-slot store, no SnapOneHold_Create, no dispatcher call.
    arm = data[0x4041C8CC - 0x40000000:0x4041D08C - 0x40000000]
    ck.ok(struct.pack("<I", VIEW_SLOT) not in arm
          and struct.pack("<I", VIEW_SLOT_BASE) not in arm,
          "L2 arm contains no literal 0x413B5B94/0x413B5B8C")
    arm_calls = set(bl_targets(0x4041C8CC, 0x4041D08C))
    ck.ok(0x404A04F8 not in arm_calls and 0x404E3BAC not in arm_calls,
          "L2 arm calls neither SnapOneHold_Create nor FUN_404E3BAC")
    # SNAP2 arm entry / notification facts.
    ck.eq(u32(0x4041F97C), 0xE350021F, "SNAP2 dispatch cmp r0,#0xF0000001 @0x4041F97C")
    ck.ok(branch(0x4041F984) == 0x40420460, "SNAP2 b 0x40420460 @0x4041F984")
    ck.ok(branch(0x40420460) == 0x4000CC48, "SNAP2 arm BL 0x4000CC48 @0x40420460")
    ck.ok(branch(0x404204CC) == 0x4044520C, "SNAP2 arm BL 0x4044520C (DrawPreviewInfo) @0x404204CC")
    ck.ok(data.find(b"UIMode_ViewSnapOneHold") >= 0, "string UIMode_ViewSnapOneHold present")
    ck.ok(data.find(b"MSG_KEY_L2 ") >= 0, "string MSG_KEY_L2 present")

    # --- PB-info value source (converter / still parser) ------------------
    ck.eq(u32(PB_BASE), 0x40E65F1C, "[0x40E0F514] static = 0x40E65F1C")
    ck.eq(u32(PB_BASE + 4), 0x00000001, "[0x40E0F518] static = 1")
    ck.eq(u32(PB_SLOT), 0x413DA2D4, "[0x40E0F51C] functional PB slot static = 0x413DA2D4")
    ck.eq(u32(PB_DUMP_SLOT), 0x40E65F1C, "[0x40E0F520] dump slot static = 0x40E65F1C")
    ck.eq(u32(0x40561F64), 0xE5D031A0, "converter gate ldrb r3,[r0,#0x1A0] @0x40561F64")
    ck.eq(u32(0x40561F68), 0xE3530029, "converter cmp r3,#0x29 @0x40561F68")
    ck.eq(u32(0x40561F6C), 0x112FFF1E, "converter bxne lr @0x40561F6C")
    ck.eq(u32(0x40561F70), 0xE59F3250, "converter ldr r3,[pc,#0x250] @0x40561F70")
    ck.eq(u32(0x405621C8), PB_BASE, "converter pool -> 0x40E0F514")
    ck.eq(u32(0x40561F74), 0xE5932008, "converter ldr r2,[r3,#8] -> [0x40E0F51C]")
    ck.eq(u32(0x40561F78), 0xE5D23048, "converter ldrb [pb+0x48] advanced flag")
    ck.eq(u32(0x40561F8C), 0xE1D230B6, "converter ldrh [pb+6] family word")
    ck.eq(u32(0x40561FF0), 0xE1D235BE, "converter ldrh [pb+0x5E] tag-0x1401 bitfield")
    ck.eq(u32(0x4056221C), 0xE5D611A0, "PB_DrawFilmSimuFilter ldrb r1,[r6,#0x1A0]")
    ck.ok(branch(0x4056226C) == 0x402294D4, "PB_DrawFilmSimuFilter tails FSIM drawer @0x4056226C")

    # --- P24 state object (L2 result vs SnapOneHold fields) ---------------
    ck.eq(u32(P24_SLOT), P24_OBJ_STATIC, "[0x40D65424] static pointer = 0x40E65D88")
    ck.eq(u32(P_SLOT_PSVIEW), 0x40E65930, "[0x40D65418] psViewEffect static pointer")
    ck.ok(P24_OBJ_STATIC > 0x40E38400 and VIEW_SLOT > 0x40E38400
          and PB_SLOT < 0x40E38400,
          "P24 object and view slot are BSS (> image end); PB slot initialiser is image data")
    ck.eq(u32(0x40447BD8), 0xE5C3409D, "FUN_40447BC4 clears P24+0x9D @0x40447BD8")
    ck.eq(u32(0x404A0590), 0xE5C3009A, "SnapOneHold_Create P24+0x9A=0 @0x404A0590")
    ck.eq(u32(0x404A0594), 0xE5C3409B, "SnapOneHold_Create P24+0x9B=1 @0x404A0594")
    ck.eq(u32(0x404A0570), 0xE5C34062, "SnapOneHold_Create P24+0x62=1 @0x404A0570")
    ck.eq(u32(0x404A0574), 0xE5C34059, "SnapOneHold_Create P24+0x59=1 @0x404A0574")
    ck.eq(u32(0x404A0578), 0xE5C30063, "SnapOneHold_Create P24+0x63=0 @0x404A0578")
    ck.eq(u32(0x404A057C), 0xE5C30065, "SnapOneHold_Create P24+0x65=0 @0x404A057C")
    ck.eq(u32(0x404A0580), 0xE5C3005D, "SnapOneHold_Create P24+0x5D=0 @0x404A0580")
    ck.eq(u32(0x404A0584), 0xE5C30061, "SnapOneHold_Create P24+0x61=0 @0x404A0584")

    # --- Refusal set (validated read-instrument layer; T-380/T-446) -------
    ck.ok(drv.SESSION_APPROVED is False, "t367_read_driver present and SESSION_APPROVED False")
    if os.path.isfile(PAYLOAD):
        psha = hashlib.sha256(open(PAYLOAD, "rb").read()).hexdigest()
        ck.ok(len(open(PAYLOAD, "rb").read()) == 344 and psha == PAYLOAD_SHA,
              "validated read payload present: 344 B, SHA f0f7174b...")
    else:
        print("NOTE  build/payloads/t367_read_code.bin absent; record pin f0f7174b... (344 B)")

    def refuses(fn, *a):
        try:
            fn(*a)
        except drv.TableConstructionRefused as e:
            return "REFUSED" in str(e)
        except Exception:
            return False
        return False

    ck.ok(refuses(drv.desc_for, 0), "refusal: desc_for(NULL) raises TableConstructionRefused")
    ck.ok(refuses(drv.desc_for, 0x20000000), "refusal: desc_for(unmapped section) raises")
    ck.eq(drv.desc_for(VIEW_SLOT), 0x41315406, "static target 0x413B5B94 passes desc_for")
    ck.eq(drv.desc_for(OSD_LAYER), 0x40D15406, "static target 0x40D7BCF4 passes desc_for")
    ck.eq(drv.desc_for(PB_BASE), 0x40E15406, "static target 0x40E0F514 passes desc_for")
    ck.eq(drv.desc_for(P24_SLOT), 0x40D15406, "static target 0x40D65424 passes desc_for")

    def dependent_block(ptr, off, length):
        """The T-380 dependent-entry rules applied to an arbitrary (ptr+off,len)."""
        if not isinstance(ptr, int) or isinstance(ptr, bool) or ptr < 0 or ptr > 0xFFFFFFFF:
            raise drv.TableConstructionRefused("REFUSED dependent: not a 32-bit VA")
        if ptr == 0:
            raise drv.TableConstructionRefused("REFUSED dependent: NULL pointer")
        if ptr % 4 != 0:
            raise drv.TableConstructionRefused("REFUSED dependent: misaligned pointer")
        drv.desc_for(ptr)
        va = ptr + off
        if va > 0xFFFFFFFF or va + length > 0x100000000:
            raise drv.TableConstructionRefused("REFUSED dependent: past 32-bit space")
        if (va >> 20) != ((va + length - 1) >> 20):
            raise drv.TableConstructionRefused("REFUSED dependent: crosses 1-MB section")
        drv.desc_for(va)
        return va, length, drv.desc_for(va)

    ck.ok(dependent_block(0x412C3D8C, 0x00, 0x2C) == (0x412C3D8C, 0x2C, 0x41215406),
          "valid node block 0x412C3D8C +0x2C passes dependent rules")
    ck.ok(dependent_block(P24_OBJ_STATIC, 0x00, 0xA0) == (0x40E65D88, 0xA0, 0x40E15406),
          "valid P24 block 0x40E65D88 +0xA0 passes dependent rules")
    ck.ok(dependent_block(0x413DA2D4, 0x00, 0x60) == (0x413DA2D4, 0x60, 0x41315406),
          "valid PB block 0x413DA2D4 +0x60 passes dependent rules")
    ck.ok(refuses(dependent_block, 0, 0, 0x2C),
          "refusal: P_node = 0 (the T-367 live USB value) -> no node read")
    ck.ok(refuses(dependent_block, 0x413B5B95, 0, 0x2C),
          "refusal: P_node misaligned (0x413B5B95)")
    ck.ok(refuses(dependent_block, 0x20000000, 0, 0x2C),
          "refusal: P_node unmapped section -> no node read")
    ck.ok(refuses(dependent_block, 0x413FFFD8, 0, 0x2C),
          "refusal: node block crosses 1-MB section boundary")
    ck.ok(refuses(drv.make_table, [(PB_SLOT, 4, drv.desc_for(PB_SLOT)), (PB_SLOT, 4, drv.desc_for(PB_SLOT)),
                                   (PB_SLOT, 4, drv.desc_for(PB_SLOT)), (PB_SLOT, 4, drv.desc_for(PB_SLOT))]),
          "refusal: >3 entries in one round")
    ck.ok(refuses(drv.make_table, [(PB_SLOT, 353, drv.desc_for(PB_SLOT))]),
          "refusal: entry length >352 B")

    return ck.summary()


if __name__ == "__main__":
    sys.exit(main())
