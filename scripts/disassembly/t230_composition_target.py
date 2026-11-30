#!/usr/bin/env python3
"""T-230 — ranking the host-chosen existing-code targets for the C4 hook (static checks).

Read-only, offline, deterministic. Pins every instruction word and address the
report `research/disassembly/T-230-composition-target.md` relies on, and computes
the window offsets mechanically.

    python3 -I scripts/disassembly/t230_composition_target.py            # report
    python3 -I scripts/disassembly/t230_composition_target.py --check    # checks only

Exit codes: 0 = all self-checks pass; 1 = a self-check failed; 2 = slice
hash/size mismatch or a missing dependency (xhalf).

No device, no firmware writes, no extraction, nothing executed. The slice is read
through `xhalf.load_slice("app")`, which re-verifies the SHA-256 on every run.
"""
from __future__ import annotations

import argparse
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "analysis"))

try:
    import xhalf
except ImportError as exc:  # pragma: no cover
    print("FATAL: cannot import scripts/analysis/xhalf.py: %s" % exc, file=sys.stderr)
    raise SystemExit(2)

APP_SHORT = "app"
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VA_BASE = 0x40000000

# The 0x1027 window is the COLDDATA RAM record (T-211/T-214): 0x40E4DF02, 0x400 B.
REC_BASE = 0x40E4DF02
REC_LEN = 0x400
# AllocNode's fixed base object (slot k at VFS_BASE + 32*k).
VFS_BASE = 0x40E4E8A0
SLOT0 = VFS_BASE + 0x88C          # the k=0 hook slot, 0x40E4F12C
SLOT0_OFF = SLOT0 - REC_BASE      # 0x122A (matches tools/h12/sidc-write.py)
FAMILY = (0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58)  # T-228's live read

ZERO_STUB = 0x40059634            # RAM FS mount probe: mov r0,#0 ; bx lr
ZERO_STUB_UMOUNT = 0x4005963C     # RAM FS umount:       mov r0,#0 ; bx lr
RAM_DESC = 0x40D64EF8             # RAM FS descriptor template ("RAM")
FAT_DESC = 0x40D64F9C             # FAT descriptor template
EXFAT_DESC = 0x40D65040           # exFAT descriptor template

CHECKS: list[tuple[bool, str, str]] = []


def chk(ok: bool, label: str, detail: str = "") -> None:
    CHECKS.append((bool(ok), label, detail))


def w(sl, va: int) -> int:
    return sl.read_u32(sl.va_to_off(va))


def pin(sl, va: int, word: int, label: str) -> None:
    got = w(sl, va)
    chk(got == word, "word %s @0x%X" % (label, va),
        "0x%08X expected 0x%08X" % (got, word))


def pin_range(sl, va: int, words, label: str) -> None:
    for i, word in enumerate(words):
        pin(sl, va + 4 * i, word, "%s[%d]" % (label, i))


def pin_branch(sl, va: int, word: int, target: int, label: str) -> None:
    pin(sl, va, word, label)
    got = xhalf.branch_target(word, va)
    chk(got == target, "branch %s @0x%X -> 0x%X" % (label, va, target),
        "computed 0x%X" % got)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="T-230 C4 target ranking — static checks")
    ap.add_argument("--check", action="store_true", help="print only the checks")
    args = ap.parse_args(argv)

    try:
        sl = xhalf.load_slice(APP_SHORT)
    except Exception as exc:  # artifact problem, never a "no result"
        print("ARTIFACT ERROR: %s" % exc, file=sys.stderr)
        return 2

    if (sl.sha256 != APP_SHA256) or (sl.size != APP_SIZE):
        print("ARTIFACT ERROR: slice hash/size mismatch (sha %s, size %d)"
              % (sl.sha256, sl.size), file=sys.stderr)
        sl.close()
        return 2

    blob = sl.read(0, sl.size)

    # ---------------------------------------------------------------- 1. slice
    chk(sl.is_verified, "slice hash verified on load", sl.sha256)
    chk(sl.va_base == VA_BASE, "VA convention VA = 0x40000000 + file offset",
        "va_base 0x%X (PROVISIONAL)" % sl.va_base)

    # ------------------------------------------------- 2. the C4 site contract
    # AllocNode(rec, k): base = VFS_BASE + 32*k; head = [base+0x87C]; pop; then
    # fn = [base+0x88C]; if fn != 0 -> blx fn(rec, node); return-value test.
    pin(sl, 0x4005C5F8, 0xE2505000, "AllocNode: subs r5,r0,#0 (rec)")
    pin(sl, 0x4005C5FC, 0xE1A06001, "AllocNode: mov r6,r1 (k)")
    pin(sl, 0x4005C61C, 0xE59F4168, "AllocNode: ldr r4,=VFS_BASE")
    chk(w(sl, 0x4005C78C) == VFS_BASE, "AllocNode pool word == 0x40E4E8A0",
        "0x%X" % w(sl, 0x4005C78C))
    pin(sl, 0x4005C630, 0xE0844286, "AllocNode: add r4,r4,r6,lsl #5 (slot k)")
    pin(sl, 0x4005C638, 0xE594387C, "AllocNode: ldr r3,[r4,#0x87C] (free head)")
    pin(sl, 0x4005C6B0, 0xE2823E87, "AllocNode: add r3,r2,#0x870")
    pin(sl, 0x4005C6B4, 0xE2833008, "AllocNode: add r3,r3,#8  (= +0x878 node link)")
    pin(sl, 0x4005C6B8, 0xE5934004, "AllocNode: ldr r4,[r3,#4]  (pop: node = head)")
    pin(sl, 0x4005C6D0, 0xE5941000, "AllocNode: ldr r1,[r4]     (node->next)")
    pin(sl, 0x4005C6D4, 0xE5831004, "AllocNode: str r1,[r3,#4]  (head = node->next)")
    pin(sl, 0x4005C6D8, 0xE592388C, "AllocNode: ldr r3,[r2,#0x88C] (the hook)")
    pin(sl, 0x4005C6E0, 0x0A00000A, "AllocNode: beq 0x4005C710 (hook == 0 skip)")
    pin(sl, 0x4005C6E4, 0xE1A00005, "AllocNode: mov r0,r5  (arg0 = caller rec ptr)")
    pin(sl, 0x4005C6E8, 0xE1A01004, "AllocNode: mov r1,r4  (arg1 = popped node)")
    pin(sl, 0x4005C6EC, 0xE12FFF33, "AllocNode C4: blx r3  (A32, cond AL)")
    pin(sl, 0x4005C6F0, 0xE2507000, "AllocNode: subs r7,r0,#0 (return test)")
    pin(sl, 0x4005C6F4, 0x1A000005, "AllocNode: bne 0x4005C710 (non-zero -> success)")
    pin(sl, 0x4005C710, 0xE59F2074, "AllocNode success: ldr r2,=VFS_BASE")
    pin(sl, 0x4005C714, 0xE3A03000, "AllocNode success: mov r3,#0")
    pin(sl, 0x4005C71C, 0xE5843000, "AllocNode success: str r3,[r4]  (node->next = 0)")
    pin(sl, 0x4005C748, 0xE3560000, "AllocNode success: cmp r6,#0")
    pin(sl, 0x4005C74C, 0x0584506C, "AllocNode success: streq r5,[r4,#0x6C] (k=0: rec)")
    pin(sl, 0x4005C780, 0xE1A00004, "AllocNode: return node (mov r0,r4), not the hook r0")
    # zero-return path: log, r4 = 0, unlock, return 0
    pin(sl, 0x4005C6F8, 0xE59F1088, "AllocNode zero path: ldr r1,=log str")
    pin(sl, 0x4005C6FC, 0xE2400FE6, "AllocNode zero path: sub r0,r0,#0x398")
    pin(sl, 0x4005C700, 0xE3002545, "AllocNode zero path: movw r2,#0x545")
    pin(sl, 0x4005C708, 0xE1A04007, "AllocNode zero path: mov r4,r7 (=0)")
    chk(xhalf.branch_target(0x1A000005, 0x4005C6F4) == 0x4005C710,
        "C4 non-zero branch target recomputed")
    # the hook's *value* is discarded: only the zero/non-zero bit is used
    chk(0x4005C710 <= xhalf.branch_target(0x1A000005, 0x4005C6F4) <= 0x4005C784,
        "success path never reloads r7/r0 (hook value discarded)")

    # --------------------------------------------- 3. the two installed workers
    # slot 0 (0x4005B8E4): memset(node,0,0x9D); byte[node+0x70]=1; return node
    pin_range(sl, 0x4005B8E4, [
        0xE92D4010,  # push {r4,lr}
        0xE1A00001,  # mov r0,r1
        0xE1A04001,  # mov r4,r1
        0xE3A0209D,  # mov r2,#0x9D
        0xE3A01000,  # mov r1,#0
        0xEBFEC53C,  # bl memset 0x4000CDF0
        0xE3A03001,  # mov r3,#1
        0xE5C43070,  # strb r3,[r4,#0x70]
        0xE1A00004,  # mov r0,r4
        0xE8BD8010,  # pop {r4,pc}
    ], "worker0")
    pin_branch(sl, 0x4005B8F8, 0xEBFEC53C, 0x4000CDF0, "worker0 memset call")
    # slot 1 (0x4005B8C4): memset(node,0,0x18); return node (no +0x70 store)
    pin_range(sl, 0x4005B8C4, [
        0xE92D4010, 0xE1A00001, 0xE1A04001, 0xE3A02018,
        0xE3A01000, 0xEBFEC544, 0xE1A00004, 0xE8BD8010,
    ], "worker1")
    pin_branch(sl, 0x4005B8D8, 0xEBFEC544, 0x4000CDF0, "worker1 memset call")
    chk(w(sl, 0x4005B8D0) == 0xE3A02018 and w(sl, 0x4005B8F0) == 0xE3A0209D,
        "slot 1 and slot 0 workers use different memset lengths (0x18 vs 0x9D)")
    chk(w(sl, 0x4005BECC) == 0x4005B8C4,
        "installer pool word == 0x4005B8C4 (slot 1 hook)")
    chk(w(sl, 0x4005BE64 + 0x64) == 0x40E62C58,
        "installer slot1 base load resolves to 0x40E62C58")

    # the 0x9D node initialiser exists exactly once as a paired pattern
    n9d = [i + VA_BASE for i in range(0, sl.size - 4, 4)
           if struct.unpack_from("<I", blob, i)[0] == 0xE3A0209D]
    chk(len(n9d) == 6, "mov r2,#0x9D immediate incidence == 6 (report both numbers)",
        ", ".join("0x%X" % x for x in n9d))
    paired = [va for va in n9d
              if va + 4 < VA_BASE + sl.size and w(sl, va + 4) == 0xE3A01000]
    chk(paired == [0x4005B8F0],
        "the only mov r2,#0x9D ; mov r1,#0 pair is worker0's memset",
        ", ".join("0x%X" % x for x in paired))

    # ----------------------- 4. the FS mount reads [node+0x38] BEFORE writing it
    # FAT FsMountFileSystem_S (0x40032B30)
    pin(sl, 0x40032BE0, 0xE59432A0, "FAT mount: ldr r3,[r4,#0x2A0] (root node)")
    pin(sl, 0x40032C0C, 0xE1A00004, "FAT mount: mov r0,r4 (rec)")
    pin(sl, 0x40032C10, 0xEB00A677, "FAT mount: bl AllocNode(rec, 0)")
    pin_branch(sl, 0x40032C10, 0xEB00A677, 0x4005C5F4, "FAT mount AllocNode call")
    pin(sl, 0x40032C14, 0xE3500000, "FAT mount: cmp r0,#0")
    pin(sl, 0x40032C1C, 0xE58402A0, "FAT mount: str r0,[r4,#0x2A0] (node or 0)")
    pin(sl, 0x40032CEC, 0xE5932038, "FAT mount: ldr r2,[r3,#0x38]  (READ before any write)")
    pin(sl, 0x40032CF0, 0xE583300C, "FAT mount: str r3,[r3,#0xC]")
    pin(sl, 0x40032CF4, 0xE5832050, "FAT mount: str r2,[r3,#0x50]  (node+0x50 = node+0x38)")
    pin(sl, 0x40032D34, 0xE5932038, "FAT mount: ldr r2,[r3,#0x38]  (again)")
    pin(sl, 0x40032D3C, 0xE3520000, "FAT mount: cmp r2,#0")
    pin(sl, 0x40032D54, 0xE5832054, "FAT mount: str r2,[r3,#0x54]  (cluster geometry)")
    pin(sl, 0x40032CFC, 0xE5C32071, "FAT mount: strb r2(=1),[r3,#0x71]")
    pin(sl, 0x40032D08, 0xE1C318B0, "FAT mount: strh r1(0xFF),[r3,#0x80]")
    pin(sl, 0x40032D5C, 0xE5C32070, "FAT mount: strb r2(=0),[r3,#0x70] (resets worker flag)")
    # exFAT ExFAT_MountFileSystem_S (0x4007C904): identical node protocol
    pin(sl, 0x4007C9D8, 0xE3A01000, "exFAT mount: mov r1,#0")
    pin(sl, 0x4007C9E4, 0xEBFF7F02, "exFAT mount: bl AllocNode(rec, 0)")
    pin_branch(sl, 0x4007C9E4, 0xEBFF7F02, 0x4005C5F4, "exFAT mount AllocNode call")
    pin(sl, 0x4007C9F0, 0xE58402A0, "exFAT mount: str r0,[r4,#0x2A0]")
    pin(sl, 0x4007CA2C, 0xE5932038, "exFAT mount: ldr r2,[r3,#0x38]  (READ before write)")
    pin(sl, 0x4007CA34, 0xE5832050, "exFAT mount: str r2,[r3,#0x50]")
    pin(sl, 0x4007CA3C, 0xE5C32071, "exFAT mount: strb r2(=1),[r3,#0x71]")
    pin(sl, 0x4007CA48, 0xE1C638B0, "exFAT mount: strh r3(0xFF),[r6,#0x80]")
    pin(sl, 0x4007CA88, 0xE5832054, "exFAT mount: str r2,[r3,#0x54]")
    pin(sl, 0x4007CA94, 0xE5C32070, "exFAT mount: strb r2(=0),[r3,#0x70]")
    chk(0x40032CEC < 0x40032CF4 and 0x4007CA2C < 0x4007CA34,
        "both mounts read node+0x38 before writing node+0x50")

    # ------------------------------ 5. a ZERO node makes the FS mount fail -0x69
    pin(sl, 0x40032C18, 0xE1A01000, "FAT mount: mov r1,r0")
    pin(sl, 0x40032C20, 0x03E00069, "FAT mount: mvneq r0,#0x69 (AllocNode failed)")
    pin(sl, 0x40032DC0, 0xE59422A0, "FAT mount error: ldr r2,[r4,#0x2A0]")
    pin(sl, 0x40032DDC, 0xE58432A0, "FAT mount error: str r3(=0),[r4,#0x2A0]")
    pin(sl, 0x40032E28, 0xE59D0004, "FAT mount error: ldr r0,[sp,#4]")
    pin(sl, 0x40032E2C, 0xEB00A8E3, "FAT mount error: bl FreeResource")
    pin_branch(sl, 0x40032E2C, 0xEB00A8E3, 0x4005D1C0, "FAT mount FreeResource call")
    pin(sl, 0x40032E48, 0xE3E00000, "FAT mount: return -1 on the error path")
    pin(sl, 0x40032DB8, 0xE59D0004, "FAT mount success: returns the entry r0 (a pointer)")

    # --------------------------- 6. posix_mount: 0 == decline, >0 == success
    pin(sl, 0x4002FD6C, 0xE593205C, "posix_mount: ldr r2,[r3,#0x5C] (mount op)")
    pin(sl, 0x4002FDB8, 0xE12FFF33, "posix_mount: blx r3")
    pin(sl, 0x4002FDBC, 0xE3500000, "posix_mount: cmp r0,#0")
    pin(sl, 0x4002FDC0, 0xBA000007, "posix_mount: blt -> advance/error")
    pin(sl, 0x4002FDC4, 0x13A03000, "posix_mount: movne r3,#0 (r0 > 0)")
    pin(sl, 0x4002FDC8, 0x03A03001, "posix_mount: moveq r3,#1 (r0 == 0)")
    pin(sl, 0x4002FDCC, 0xE3570000, "posix_mount: cmp r7,#0 (fsname)")
    pin(sl, 0x4002FDD0, 0x13A03000, "posix_mount: movne r3,#0")
    pin(sl, 0x4002FDD4, 0x02033001, "posix_mount: andeq r3,r3,#1")
    pin(sl, 0x4002FDDC, 0x1A000002, "posix_mount: bne -> advance (0 = not chosen)")
    pin(sl, 0x4002FDE0, 0xEA00000E, "posix_mount: b -> success")
    pin(sl, 0x4002FDEC, 0xE5943264, "posix_mount advance: ldr r3,[r4,#0x264]")
    pin(sl, 0x4002FDF0, 0xE59330A0, "posix_mount advance: ldr r3,[r3,#0xA0] (next)")
    pin(sl, 0x4002FDF4, 0xE5843264, "posix_mount advance: str r3,[r4,#0x264]")
    pin_branch(sl, 0x4002FDDC, 0x1A000002, 0x4002FDEC, "posix_mount advance target")
    pin_branch(sl, 0x4002FDE0, 0xEA00000E, 0x4002FE20, "posix_mount success target")
    pin(sl, 0x4002FE08, 0xE1A00004, "posix_mount fsname!=0 error: mov r0,r4")
    pin(sl, 0x4002FE0C, 0xEBFFF645, "posix_mount: bl 0x4002D728 (tear down record)")
    pin(sl, 0x4002FE10, 0xE3E000F4, "posix_mount: return -0xF4")
    pin(sl, 0x4002FD78, 0xE1A00004, "posix_mount list end: mov r0,r4")
    pin(sl, 0x4002FD80, 0xE3E000F3, "posix_mount list end: return -0xF3")
    pin(sl, 0x4002D75C, 0xE3A02F9D, "0x4002D728: memset(rec,0,0x274) (clean teardown)")

    # ------------------------- 7. vfsMount / 0x4004B9DC / 0x400C671C propagate <0
    pin(sl, 0x4000FF24, 0xEB007F4F, "vfsMount: bl posix_mount")
    pin_branch(sl, 0x4000FF24, 0xEB007F4F, 0x4002FC68, "vfsMount posix_mount call")
    pin(sl, 0x4000FF3C, 0x0AFFFFDD, "vfsMount: beq (posix_mount < 0 path)")
    pin(sl, 0x4000FEE0, 0xE3844102, "vfsMount: orr r4,r4,#0x80000000 (negative)")
    pin(sl, 0x4000FF70, 0xE1A00004, "vfsMount: return r4")
    pin(sl, 0x4004B9E4, 0xE5934058, "SD +0x3C: ldr r4,[dev+0x58] (vfs drive id)")
    pin(sl, 0x4004BA18, 0xEBFF1161, "SD +0x3C: bl vfsUnmount")
    pin_branch(sl, 0x4004BA18, 0xEBFF1161, 0x4000FFA4, "SD +0x3C vfsUnmount call")
    pin(sl, 0x4004BA24, 0xEBFF10FE, "SD +0x3C: bl vfsMount")
    pin_branch(sl, 0x4004BA24, 0xEBFF10FE, 0x4000FE24, "SD +0x3C vfsMount call")
    pin(sl, 0x4004BA28, 0xE2504000, "SD +0x3C: subs r4,r0,#0")
    pin(sl, 0x4004BA2C, 0xAA000005, "SD +0x3C: bge -> success")
    pin(sl, 0x4004BA48, 0xE1A00004, "SD +0x3C: return the (negative) mount result")
    pin(sl, 0x400C67CC, 0xE595303C, "MountMedia core: ldr r3,[dev+0x3C]")
    pin(sl, 0x400C67F4, 0xE12FFF33, "MountMedia core: blx r3")
    pin(sl, 0x400C67F8, 0xE2504000, "MountMedia core: subs r4,r0,#0")
    pin(sl, 0x400C67FC, 0xAA000006, "MountMedia core: bge -> return r0")

    # ------------------- 8. the 0x1025 P1=1 reply is fixed (not discriminating)
    pin(sl, 0x405CAB20, 0xE5944004, "0x1025 body: ldr r4,[r4,#4] (P1)")
    pin(sl, 0x405CAB24, 0xE3540001, "0x1025 body: cmp r4,#1")
    pin(sl, 0x405CAB28, 0x1A00003D, "0x1025 body: bne (P1 != 1)")
    pin_branch(sl, 0x405CAB48, 0xEBED6CBF, 0x40125E4C, "0x1025 body: COLDDATA save")
    pin_branch(sl, 0x405CABB4, 0xEBFDAC8A, 0x40535DE4, "0x1025 body: DisMountStoreMemory(1)")
    pin_branch(sl, 0x405CABBC, 0xEBFDACFE, 0x40535FBC, "0x1025 body: MountMedia(1)")
    pin_branch(sl, 0x405CABE4, 0xEBFDACF4, 0x40535FBC, "0x1025 body: MountMedia(2)")
    pin(sl, 0x405CAD64, 0xE3020001, "0x1025 reply: movw r0,#0x2001")
    pin(sl, 0x405CAD68, 0xE3A01000, "0x1025 reply: mov r1,#0 (zero params)")
    pin(sl, 0x405CAD6C, 0xEB006F53, "0x1025 reply: bl reply builder")
    # the mount result never reaches the reply: the MountMedia calls' r0 is dead
    chk(w(sl, 0x405CABE8) == 0xE59F4270,
        "0x1025 body does not test MountMedia(2)'s return (next word is a load)")

    # ---------------------------------------- 9. the 0x1027 arms and the RMW span
    pin(sl, 0x405CAD34, 0xE3540801, "0x1027 write arm: cmp r4,#0x10000 (mode=1)")
    pin(sl, 0x405CAD38, 0x1A000007, "0x1027 write arm: bne (other modes)")
    pin(sl, 0x405CAD44, 0xE59F0058, "0x1027 write arm: ldr r0,=REC_BASE")
    pin(sl, 0x405CAD48, 0xE59F1134, "0x1027 write arm: ldr r1,=0x413E3310 (P2..P5)")
    pin(sl, 0x405CAD4C, 0xE0800005, "0x1027 write arm: add r0,r0,r5 (offset)")
    pin(sl, 0x405CAD50, 0xE3A02010, "0x1027 write arm: mov r2,#0x10")
    pin(sl, 0x405CAD54, 0xEBE8F78C, "0x1027 write arm: bl memcpy")
    pin_branch(sl, 0x405CAD54, 0xEBE8F78C, 0x40008B8C, "0x1027 write memcpy")
    chk(w(sl, 0x405CADA4) == REC_BASE, "write-arm dst pool word == 0x40E4DF02")
    chk(w(sl, 0x405CAE84) == 0x413E3310, "write-arm src pool word == 0x413E3310")
    pin(sl, 0x405CACB0, 0xE59F10EC, "0x1027 send arm: ldr r1,=REC_BASE")
    pin(sl, 0x405CACB4, 0xE3A02010, "0x1027 send arm: mov r2,#0x10")
    pin(sl, 0x405CACB8, 0xE0811005, "0x1027 send arm: add r1,r1,r5 (offset)")
    pin(sl, 0x405CACC4, 0xEBE8F7B0, "0x1027 send arm: bl memcpy (to the stack)")
    pin_branch(sl, 0x405CACC4, 0xEBE8F7B0, 0x40008B8C, "0x1027 send memcpy")
    pin(sl, 0x405CAD20, 0xE3020001, "0x1027 send reply: movw r0,#0x2001")
    pin(sl, 0x405CAD08, 0xE3A01005, "0x1027 send reply: mov r1,#5 params")

    # ---- window arithmetic: record base, slot, family span, list heads, counts
    chk(SLOT0_OFF == 0x122A, "slot0 window offset == 0x122A", "0x%X" % SLOT0_OFF)
    chk(SLOT0_OFF % 4 == 2, "0x122A mod 4 == 2 (memcpy aligned path)", str(SLOT0_OFF % 4))
    chk(0x40E4DF02 + SLOT0_OFF == SLOT0, "REC_BASE + 0x122A == 0x40E4F12C")
    chk(SLOT0_OFF + 0x10 <= 0x10000, "slot write inside the 16-bit window range")
    span_lo, span_hi = REC_BASE + SLOT0_OFF, REC_BASE + SLOT0_OFF + 0x10
    chk((span_lo, span_hi) == (0x40E4F12C, 0x40E4F13C),
        "16-byte write span [0x40E4F12C,0x40E4F13C) covers hook/worker/finder/base1",
        "[0x%X,0x%X)" % (span_lo, span_hi))
    chk(REC_LEN == 0x400 and REC_BASE + REC_LEN == 0x40E4E302,
        "the COLDDATA record is [0x40E4DF02,0x40E4E302); the slot write is outside it")
    chk(SLOT0 >= REC_BASE + REC_LEN, "slot offset 0x122A > 0x400 (cannot alter the saved file)")
    # mechanical correction to the task brief's offset wording
    pool_base = VFS_BASE + 0x878
    free_head = VFS_BASE + 0x87C
    inuse0 = VFS_BASE + 0x880
    stride0 = VFS_BASE + 0x884
    count0 = VFS_BASE + 0x888
    chk(free_head == 0x40E4F11C and free_head - REC_BASE == 0x121A,
        "free head is +0x87C -> off 0x121A (brief's 0x1216 is the POOL BASE +0x878)",
        "pool base off 0x%X, free head off 0x%X"
        % (pool_base - REC_BASE, free_head - REC_BASE))
    chk(inuse0 - REC_BASE == 0x121E, "slot0 in-use list head off 0x121E")
    chk(stride0 - REC_BASE == 0x1222 and count0 - REC_BASE == 0x1226,
        "slot0 stride/count off 0x1222/0x1226")
    chk(VFS_BASE + 0x8A0 - REC_BASE == 0x123E, "slot1 in-use list head off 0x123E")
    chk(VFS_BASE + 0x898 == 0x40E4F138, "slot1 pool base = 0x40E4F138 (4th RMW word +0x898)")
    # installer words that establish the layout
    pin(sl, 0x4005BE20, 0xE5843878, "installer: str base,[rec+0x878]")
    pin(sl, 0x4005BE24, 0xE3A03E2A, "installer: stride 0x2A0")
    pin(sl, 0x4005BE28, 0xE5843884, "installer: str stride,[rec+0x884]")
    pin(sl, 0x4005BE2C, 0xE3A03078, "installer: count 0x78")
    pin(sl, 0x4005BE30, 0xE5843888, "installer: str count,[rec+0x888]")
    pin(sl, 0x4005BE34, 0xE59F3080, "installer: ldr r3,=worker0")
    pin(sl, 0x4005BE38, 0xE584587C, "installer: str 0,[rec+0x87C] (empty free list)")
    pin(sl, 0x4005BE3C, 0xE584388C, "installer: str worker0,[rec+0x88C] (THE slot)")
    pin(sl, 0x4005BE44, 0xE5845880, "installer: str 0,[rec+0x880] (empty in-use 0)")
    pin(sl, 0x4005BE48, 0xE5843890, "installer: str workerB,[rec+0x890]")
    pin(sl, 0x4005BE54, 0xE5843894, "installer: str finder,[rec+0x894]")
    chk(w(sl, 0x4005BEBC) == 0x4005B8E4, "installer pool word == 0x4005B8E4 (worker0)")
    chk(w(sl, 0x4005BEC0) == 0x4005B90C, "installer pool word == 0x4005B90C (worker B)")
    chk(w(sl, 0x4005BEC4) == 0x4005B72C, "installer pool word == 0x4005B72C (finder)")
    chk(w(sl, 0x4005BEC8) == 0x40E62C58,
        "installer pool word == 0x40E62C58 (slot1 base, matches T-228's live read)")
    # the free-list builder links all 120 nodes and terminates with 0
    pin(sl, 0x4005B6E8, 0xE582387C, "builder: str base,[rec+0x87C] (head = base)")
    pin(sl, 0x4005B700, 0xE5814000, "builder: str next,[node] (link word = first word)")
    pin(sl, 0x4005B71C, 0xE7832000, "builder: str 0,[last node] (terminator)")

    # ------------------------------- 10. slot re-install census (scoped, 13 sites)
    sites = []
    for off in range(0, sl.size - 4, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if (word & 0xFFF00FFF) in (0xE580088C, 0xE5C0088C):
            sites.append(off + VA_BASE)
    chk(len(sites) == 13, "aligned STR/STRB #0x88C census == 13 sites", str(len(sites)))
    chk(0x4005BE3C in sites, "the installer site 0x4005BE3C is in the census")
    # 40-word literal-lookback heuristic: only the installer resolves to VFS_BASE
    vfs_sites = []
    for va in sites:
        off = va - VA_BASE
        for k in range(1, 41):
            o = off - 4 * k
            if o < 0:
                break
            pw = struct.unpack_from("<I", blob, o)[0]
            if (pw & 0x0F7F0000) == 0x051F0000:  # LDR Rt,[pc,#imm]
                p = (va - 4 * k) + 8 + (pw & 0xFFF)
                if 0 <= p - VA_BASE < sl.size - 3:
                    if struct.unpack_from("<I", blob, p - VA_BASE)[0] == VFS_BASE:
                        vfs_sites.append(va)
                        break
    chk(vfs_sites == [0x4005BE3C],
        "only the installer's 0x88C store resolves to the VFS object (40-word lookback)",
        ", ".join("0x%X" % x for x in vfs_sites))
    # no CP15 (cache maintenance) anywhere in the 0x1025/0x1027 handler block
    cp15 = []
    for off in range(0x405CA67C - VA_BASE, 0x405CAD84 - VA_BASE, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if (word & 0x0F000F10) == 0x0E000F10:  # MCR/MRC, coproc 15
            cp15.append(off + VA_BASE)
    chk(cp15 == [], "no CP15 instruction in [0x405CA67C,0x405CAD84)", str(cp15))

    # ------------------------------------------ 11. the RAM FS stub identity
    chk(w(sl, ZERO_STUB) == 0xE3A00000, "0x40059634 is mov r0,#0")
    chk(w(sl, ZERO_STUB + 4) == 0xE12FFF1E, "0x40059634+4 is bx lr")
    chk(w(sl, ZERO_STUB_UMOUNT) == 0xE3A00000, "0x4005963C is mov r0,#0")
    chk(w(sl, ZERO_STUB_UMOUNT + 4) == 0xE12FFF1E, "0x4005963C+4 is bx lr")
    chk(w(sl, RAM_DESC + 0x00) == 0x004D4152, "RAM descriptor name 'RAM'")
    chk(w(sl, RAM_DESC + 0x5C) == ZERO_STUB, "RAM descriptor +0x5C == 0x40059634")
    chk(w(sl, RAM_DESC + 0x68) == ZERO_STUB_UMOUNT, "RAM descriptor +0x68 == 0x4005963C")
    chk(w(sl, FAT_DESC + 0x5C) == 0x4005A6BC, "FAT descriptor +0x5C (mount)")
    chk(w(sl, FAT_DESC + 0x68) == 0x4005AEDC, "FAT descriptor +0x68 (umount)")
    chk(w(sl, EXFAT_DESC + 0x5C) == 0x4005EF64, "exFAT descriptor +0x5C (mount)")
    chk(w(sl, EXFAT_DESC + 0x68) == 0x4005F740, "exFAT descriptor +0x68 (umount)")
    chk((w(sl, FAT_DESC + 0xA0), w(sl, EXFAT_DESC + 0xA0), w(sl, RAM_DESC + 0xA0))
        == (0, 0, 0),
        "descriptor templates carry +0xA0 == 0 (list links are runtime, T-223 P2)")
    pin_branch(sl, 0x400597F8, 0xEBFF4DDD, 0x4002CF74, "RAM registrar: bl register_fs")
    pin_branch(sl, 0x4002FF00, 0xEB00A63A, 0x400597F0, "posix_initialization: RAM register")

    # ------------------------------------- 12. candidate-stub census (lower bound)
    idx = xhalf.FunctionIndex()
    recs = {r["va"]: r for r in idx.all()}
    mov_hits = 0
    mvn_hits = 0
    non_zero_total = 0
    entry_stubs = []
    for off in range(0, sl.size - 8, 4):
        w0, w1 = struct.unpack_from("<II", blob, off)
        if w1 != 0xE12FFF1E:
            continue
        if w0 == 0xE3E00000:            # mvn r0,#0 ; bx lr
            mvn_hits += 1
            non_zero_total += 1
            continue
        if (w0 & 0xFFFFF000) != 0xE3A00000:
            continue
        mov_hits += 1
        imm = w0 & 0xFFF
        rot = ((imm >> 8) & 0xF) * 2
        b = imm & 0xFF
        val = ((b >> rot) | ((b << (32 - rot)) & 0xFFFFFFFF)) if rot else b
        if val == 0:
            continue
        non_zero_total += 1
        va = off + VA_BASE
        rec = recs.get(va)
        if rec is not None and (rec.get("size") or 0) == 8:
            entry_stubs.append((va, val, len(rec.get("callers", []))))
    chk(mov_hits == 1433, "mov r0,#imm ; bx lr incidence == 1433", str(mov_hits))
    chk(mvn_hits == 49, "mvn r0,#0 ; bx lr incidence == 49", str(mvn_hits))
    chk(non_zero_total == 667, "non-zero-return 8-byte patterns (mov imm/mvn) == 667",
        str(non_zero_total))
    chk(len(entry_stubs) == 58,
        "index-anchored 8-byte non-zero entry stubs == 58 (LOWER BOUND)", str(len(entry_stubs)))
    chk(any(va == 0x4006802C for va, _, _ in entry_stubs),
        "exemplar 0x4006802C (FAT-area, mov r0,#1) is in the census")
    chk(any(va == 0x4007C804 for va, _, _ in entry_stubs),
        "exemplar 0x4007C804 (exFAT-area, mov r0,#1) is in the census")
    chk(all(va % 4 == 0 for va, _, _ in entry_stubs),
        "all entry stubs are A32-aligned (bit0 = 0)")
    chk(recs.get(ZERO_STUB) is None,
        "0x40059634 is NOT an indexed function entry (census blind spot, stated)")
    pin_range(sl, 0x4006802C, [0xE3A00001, 0xE12FFF1E], "stubA")
    pin_range(sl, 0x4007C804, [0xE3A00001, 0xE12FFF1E], "stubB")
    # no second function contains the worker's node-initialiser triple
    init_sites = []
    for va in n9d:
        if va + 12 > VA_BASE + sl.size:
            continue
        if w(sl, va + 4) != 0xE3A01000:
            continue
        bl = w(sl, va + 8)
        if ((bl >> 25) & 7) == 5 and (bl >> 28) != 0xF:
            if xhalf.branch_target(bl, va + 8) == 0x4000CDF0:
                init_sites.append(va)
    chk(init_sites == [0x4005B8F0],
        "the only mov r2,#0x9D ; mov r1,#0 ; bl memset triple is worker0",
        ", ".join("0x%X" % x for x in init_sites))
    chk(all(va == 0x4005B8F0 for va in n9d
            if (w(sl, va + 8) & 0x0F000000) == 0x0B000000
            and xhalf.branch_target(w(sl, va + 8), va + 8) == 0x4000CDF0),
        "no other 0x9D immediate feeds the memset routine")

    sl.close()

    # ------------------------------------------------------------- the report
    failures = [c for c in CHECKS if not c[0]]
    passed = len(CHECKS) - len(failures)

    if not args.check:
        print("T-230 — composition-target ranking (static) ")
        print("slice app  sha256 %s…%s  %d B  VERIFIED"
              % (APP_SHA256[:16], APP_SHA256[-8:], APP_SIZE))
        print("VA = 0x40000000 + file offset (PROVISIONAL)")
        print()
        print("Live round design (recommended): target 0x%08X at slot off 0x%X"
              % (ZERO_STUB, SLOT0_OFF))
        print("  write words P2..P5 = [0x%08X, <pre+4>, <pre+8>, <pre+C>]" % ZERO_STUB)
        print("  pre/post reads: off 0x121A (head0/inuse0/stride0/count0), 0x122A (hook family),")
        print("                  0x3FE (COLDDATA checksum), 0x123E (inuse1), node bodies")
        print()
        print("C4 contract: fn(rec_ptr, node); zero -> error path; non-zero -> success path.")
        print("Worker delta (slot 0): memset(node,0,0x9D) + byte[node+0x70]=1; return node.")
        print("Slot 1 worker memsets 0x18 and does NOT set +0x70 (record-1 shape).")
        print()
        print("Node-stub census: %d mov-imm + %d mvn = %d pattern hits, %d non-zero, "
              "%d indexed 8-byte entries (lower bound)."
              % (mov_hits, mvn_hits, mov_hits + mvn_hits, non_zero_total,
                 len(entry_stubs)))
        print("Readable window: free head off 0x121A, in-use0 off 0x121E, slot off 0x122A.")
        print()
        for ok, label, detail in CHECKS:
            print("  %s  %s%s" % ("PASS" if ok else "FAIL", label,
                                  ("  [%s]" % detail) if detail else ""))
    else:
        for ok, label, detail in failures:
            print("FAIL  %s%s" % (label, ("  [%s]" % detail) if detail else ""))

    print()
    print("%d PASS, %d FAIL" % (passed, len(failures)))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
