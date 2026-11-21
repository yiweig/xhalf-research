#!/usr/bin/env python3
"""T-130: does /dev/ipc_send ioctl(0x8201) route "ampfs" to a remote core?

Falsifiable claim set (see research/disassembly/T-130-zimage-ipc-driver-routing.md):

  T130-C1  The decompressed Image is the 2.00 Linux kernel, Thumb-2, linked at
           the provisional base 0x90008000; the ipc driver and its MMIO/SGI
           transport are statically present.
  T130-C2  /dev/ipc_send's file_operations -> unlocked_ioctl dispatcher is at
           file 0x179f8; cmd 0x8201 dispatches to file 0x17a9c.
  T130-C3  The 0x8201 path copies a fixed 0x70 bytes user->kernel, 0x70 bytes
           kernel->user, and 0x70 bytes into/out of the transport; it does not
           take a byte count from userspace.
  T130-C4  The 0x8200 inquiry path and the 0x8201 send path both leave the Linux
           core through MMIO 0xF1002000 (+ SGI 14 via GICD_SGIR) and receive
           through MMIO 0xF1000000/0xF1001000 (SGI 12/13).  This is a remote-core
           AMP mailbox, not a local callback.
  T130-C5  The 31-name shared registry at file 0x3358f0 has "ampfs" at index 5;
           the outgoing inquiry does NOT consult it (no call to procInquiry /
           strcmp), it asks the peer.  The local registry serves the reverse
           direction via the "inquiry" kthread.
  T130-C6  /dev/ipc_send is created by device_create() under class "ipc-class"
           (major 100 minor 0); the driver supplies no mode or devnode callback.
           The node therefore gets the kernel devtmpfs default (0600 root:root)
           unless userspace policy overrides it (outside the Image).

Run:  python3 scripts/disassembly/t130_ipc_routing.py
Exit: 0 if all checks pass, 1 on any assertion failure, 2 on input mismatch.
"""

from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t130_zimage_common as c

# ---------------------------------------------------------------------------
# Known file offsets (independent of the provisional VA base)
# ---------------------------------------------------------------------------
DISPATCH = 0x179F8              # sub.w r1,r1,#0x8200; cmp r1,#6; tbh
TBH = 0x17A0A
H_INQUIRY = 0x17A1C             # cmd 0x8200
H_SEND = 0x17A9C                # cmd 0x8201
FOPS_LIT = 0x18020
FOPS = 0x335970
REGISTER_CHRDEV_CALL = 0x17E5C
DEVICE_CREATE_CALL = 0x17E7A
CLASS_CREATE_CALL = 0x17E38
INIT_CALL = 0x317A68            # ampIpcInit(names,31)
NAMES = 0x3358F0
AMPFS_HELPER = 0x181B0
MSG_SEND = 0x16EB8
QUEUE_REQ = 0x16C18
WORKER = 0x16E48
INQUIRY = 0x175AC
CTRL_SEND = 0x16FB8
TX0 = 0x166F4                   # MMIO 0xF1002000 + SGI14
TX1 = 0x1676C                   # MMIO 0xF1003000 + SGI15
SGI_TRIGGER = 0xB614            # GICD_SGIR writer
RX_INIT = 0x167E8
RX_A = 0x1644C                  # 0xF1000000 / SGI12
RX_B = 0x164FC                  # 0xF1001000 / SGI13
PROC_INQUIRY = 0x1746C


def main():
    z, b = c.load_verified()
    k = c.Checks()

    # =====================================================================
    # C1 - provenance, kernel identity, link-base consistency
    # =====================================================================
    print("[C1] provenance / kernel identity")
    k.eq(c.u32(b, 0x24) if False else int.from_bytes(z[0x24:0x28], "little"),
         c.ZIMAGE_MAGIC, "zImage magic")
    k.eq(int.from_bytes(z[0x2C:0x30], "little"), c.ZIMAGE_END, "zImage end field")
    k.eq(len(b), c.IMAGE_SIZE, "decompressed Image size")
    k.ok(b[:8] == b"\x01\x90\x8f\xe2\x19\xff\x2f\xe1",
         "kernel Image begins add r9,pc,#1 / bx r9 (Thumb-2 kernel)")
    ver = c.cstr_at_off(b, b.find(b"Linux version "), 160)
    k.ok(ver is not None and ver.startswith(b"Linux version 3.18.11"),
         "kernel version string 3.18.11", repr(ver))
    k.ok(b.find(b"Linux version 3.18.11") >= 0, "kernel version string present")

    # The provisional base is accepted only if the driver's own pointer words
    # translate to in-image offsets.  These assertions are the base test.
    fops_ptr = c.u32(b, FOPS_LIT)
    k.eq(fops_ptr, c.fva(FOPS), "literal at 0x18020 is fops VA 0x9033d970")
    k.eq(c.foff(fops_ptr), FOPS, "fops VA translates to file 0x335970")
    k.eq(c.u32(b, FOPS + 0x28), c.fva(DISPATCH) | 1,
         "fops+0x28 = ioctl dispatcher VA|1")
    k.eq(c.u32(b, FOPS + 0x34), c.fva(0x17620) | 1, "fops+0x34 = open stub")
    k.eq(c.u32(b, FOPS + 0x3C), c.fva(0x17624) | 1, "fops+0x3c = release stub")

    # =====================================================================
    # C2 - ioctl dispatch: 0x8201 -> file 0x17a9c
    # =====================================================================
    print("[C2] ioctl dispatcher")
    k.eq(c.u32(b, DISPATCH), 0x4102F5A1,
         "0x179f8 = sub.w r1,r1,#0x8200 (a1 f5 02 41)")
    k.eq(c.u32(b, DISPATCH + 0x04), 0x41F0E92D,
         "0x179fc = push.w {r4-r8,lr}")
    k.eq(c.u16(b, DISPATCH + 0x0C), 0x2906, "0x17a04 = cmp r1,#6")
    k.eq(c.u32(b, TBH), 0xF011E8DF, "0x17a0a = tbh [pc,r1,lsl#1]")
    targets = c.thumb_tbh_targets(b, TBH, 7)
    k.eq(targets, [0x17A1C, 0x17A9C, 0x17BB2, 0x17CB0, 0x17D5C, 0x17DFE, 0x17DF6],
         "TBH table entries 0..6")
    k.eq(targets[0], H_INQUIRY, "cmd 0x8200 -> 0x17a1c")
    k.eq(targets[1], H_SEND, "cmd 0x8201 -> 0x17a9c")
    k.eq(c.u16(b, H_SEND + 0x72), 0x2270,
         "0x8201 handler 0x17b0e movs r2,#0x70 (request copy)")

    # =====================================================================
    # C3 - fixed 0x70-byte copies; no user byte count
    # =====================================================================
    print("[C3] length semantics on the 0x8201 path")
    # 0x8201 handler: get_user 5 words; copy_from_user 0x70; ampIpcMsgSend;
    # copy_to_user 0x70.  Targets decoded from the actual BL words.
    k.eq(c.thumb_bl_target(b, 0x17AAC), 0x110384, "get_user word0 helper")
    k.eq(c.thumb_bl_target(b, 0x17ACC), 0x110384, "get_user word1 helper")
    k.eq(c.thumb_bl_target(b, 0x17AE8), 0x110384, "get_user word2 helper")
    k.eq(c.thumb_bl_target(b, 0x17B2E), 0x110384, "get_user word4 helper")
    k.eq(c.thumb_bl_target(b, 0x17B58), 0x110384, "get_user word3 helper")
    k.eq(c.u16(b, 0x17B0E), 0x2270, "copy_from_user size = 0x70")
    k.eq(c.thumb_bl_target(b, 0x17B10), 0x10EF9C, "copy_from_user target")
    k.eq(c.thumb_bl_target(b, 0x17B46), MSG_SEND, "ampIpcMsgSend call")
    k.eq(c.u16(b, 0x17B8A), 0x2270, "copy_to_user size = 0x70")
    k.eq(c.thumb_bl_target(b, 0x17B8C), 0x10F440, "copy_to_user target")

    # ampIpcMsgSend copies 0x70 request bytes (via queue_req) and 0x70 reply.
    k.eq(c.u16(b, QUEUE_REQ + 0x2A), 0x2270, "queue_req copies 0x70 request bytes")
    k.eq(c.thumb_bl_target(b, 0x16C5A), 0x110C20, "queue_req memcpy")
    k.eq(c.u16(b, MSG_SEND + 0xA2), 0x2270, "ampIpcMsgSend copies 0x70 reply bytes")
    k.eq(c.thumb_bl_target(b, 0x16F5E), 0x110C20, "reply memcpy")

    # TX writes exactly 0x70 bytes to the mailbox.
    k.eq(c.u16(b, TX0 + 0x50), 0x2270, "TX 0x1e6f4 payload copy = 0x70")
    k.eq(c.thumb_bl_target(b, 0x16746), 0x110C20, "TX memcpy")

    # =====================================================================
    # C4 - remote-core mailbox: MMIO 0xF1002000 + SGI 14
    # =====================================================================
    print("[C4] transport leaves the Linux core")
    # 0x8200 inquiry -> ampIpcInquiryReq -> control send -> TX
    k.eq(c.thumb_bl_target(b, 0x17A7E), INQUIRY, "0x8200 calls ampIpcInquiryReq")
    k.eq(c.u16(b, INQUIRY + 0x24), 0x2170, "inquiry memsets 0x70")
    k.eq(c.thumb_bl_target(b, 0x175E4), 0x110C20, "inquiry name memcpy")
    k.eq(c.u32(b, 0x175EE), 0x737AF44F, "mov.w r3,#0x3e8 (1000 timeout)")
    k.eq(c.thumb_bl_target(b, 0x175F2), CTRL_SEND, "inquiry -> control send")
    k.eq(c.u32(b, 0x1701A), 0x72FFF64F, "control send movw r2,#0xffff")
    k.eq(c.u32(b, 0x17022), 0x2C1CF820, "strh r2,[r0,#-0x1c] (0xFFFF id)")
    k.eq(c.thumb_bl_target(b, 0x1704E), TX0, "control send -> MMIO TX")

    # TX0 literal pool and MMIO stores.
    k.eq(c.u32(b, 0x1675C), 0xF1002000, "TX0 base 0xF1002000")
    k.eq(c.u32(b, 0x16760), 0x4950432D, "TX0 magic 0x4950432d")
    k.eq(c.u32(b, 0x16764), 0xF1002010, "TX0 payload register 0xF1002010")
    k.eq(c.u16(b, TX0 + 0x4A), 0x811A, "TX0 strh channel id [r3,#8]")
    k.eq(c.thumb_bl_target(b, 0x16752), SGI_TRIGGER, "TX0 raises SGI")
    k.eq(c.u16(b, 0x1674E), 0x210E, "TX0 movs r1,#0xe (SGI 14)")
    k.eq(c.u16(b, 0x1674E - 2), 0x2000, "TX0 movs r0,#0 (target CPU0)")

    # SGI trigger function: GICD_SGIR at 0xF0401F00.
    k.eq(c.u32(b, SGI_TRIGGER), 0x3380F44F, "mov.w r3,#0x10000")
    k.eq(c.u32(b, 0xB628), 0xF0401000, "GIC distributor base 0xF0401000")
    k.eq(c.u32(b, 0xB620), 0x1F00F8C2, "str.w r1,[r2,#0xf00] (GICD_SGIR)")

    # 0x8201 path queues and the worker calls the same TX0.
    k.eq(c.thumb_bl_target(b, 0x16EE2), QUEUE_REQ, "ampIpcMsgSend queues request")
    k.eq(c.thumb_bl_target(b, 0x16E4C), 0x16D34, "worker pop request")
    k.eq(c.thumb_bl_target(b, 0x16E52), 0x16CDC, "worker calls 0x1ecdc")
    k.eq(c.thumb_bl_target(b, 0x16E5C), 0x16DFC, "worker calls 0x1edfc")
    k.eq(c.thumb_bl_target(b, 0x16E62), TX0, "worker -> MMIO TX0")

    # Worker creation in ampIpcInit (0x1f4ea).
    k.eq(c.u32(b, 0x17594), c.fva(WORKER) | 1, "ampIpcInit kthread fn = worker")
    k.eq(c.u32(b, 0x17598), c.fva(0x2AF726), "ampIpcInit worker thread name ptr")
    k.eq(c.thumb_bl_target(b, 0x17526), 0x29944, "ampIpcInit thread-create call")
    k.eq(c.thumb_bl_target(b, 0x17570), RX_INIT, "ampIpcInit -> RX/SGI init")

    # RX init: two MMIO RX blocks, SGI 12/13 handlers, magic.
    k.eq(c.u32(b, 0x1682C), 0xF1001000, "RX block B base 0xF1001000")
    k.eq(c.u32(b, 0x16830), 0xF1002000, "TX block zeroed 0xF1002000")
    k.eq(c.u32(b, 0x16834), c.fva(0x164FD), "vector 13 handler 0x9001e4fd")
    k.eq(c.u32(b, 0x16838), c.fva(0x1644D), "vector 12 handler 0x9001e44d")
    k.eq(c.u32(b, 0x1683C), 0x4950432D, "RX magic 0x4950432d")
    k.eq(c.u16(b, 0x16824), 0x6053, "magic -> 0xF1000004")
    k.eq(c.u16(b, 0x16826), 0x606B, "magic -> 0xF1001004")
    k.eq(c.thumb_bl_target(b, 0x16810), 0xB668, "register SGI handler #1")
    k.eq(c.thumb_bl_target(b, 0x1681A), 0xB668, "register SGI handler #2")
    k.eq(c.u16(b, 0x16806), 0x200D, "SGI number 13")
    k.eq(c.u16(b, 0x16816), 0x200C, "SGI number 12")

    # RX handler A (0xF1000000) / B (0xF1001000).
    k.eq(c.u32(b, 0x164F4), 0xF1000010, "RX A payload register")
    k.eq(c.u32(b, 0x1657C), 0xF1001000, "RX B base")
    k.eq(c.u32(b, 0x1658C), 0xF1001010, "RX B payload register")
    k.eq(c.u16(b, RX_A + 0x1C), 0x8913, "RX A ldrh channel id [r2,#8]")
    k.eq(c.u16(b, RX_B + 0x08), 0x891B, "RX B ldrh channel id [r3,#8]")

    # =====================================================================
    # C5 - shared 31-name registry; outgoing path does not use it
    # =====================================================================
    print("[C5] name registry and resolution")
    names = []
    for i in range(31):
        w = c.u32(b, NAMES + 4 * i)
        k.ok(c.BASE <= w < c.BASE + len(b), f"name[{i}] is a VA", hex(w))
        s = c.cstr_at_va(b, w)
        names.append(s)
    k.eq(names[0], b"inquiry", "registry[0] = inquiry")
    k.eq(names[1], b"demo1", "registry[1] = demo1")
    k.eq(names[5], b"ampfs", "registry[5] = ampfs")
    k.eq(names[30], b"end", "registry[30] = end")
    k.eq(names[17], b"ampgpio", "registry[17] = ampgpio")

    # Boot caller: ampIpcInit(names,31)
    k.eq(c.thumb_bl_target(b, INIT_CALL), 0x174EA, "call ampIpcInit")
    k.eq(c.u32(b, 0x317A80), c.fva(NAMES), "argument = registry pointer")
    k.eq(c.u16(b, 0x317A66), 0x211F, "argument count = 31")

    # Local registry builder: 0x20-byte name entries and 12-byte descriptors.
    k.eq(c.u16(b, 0x16A36), 0x6918, "ldr r0,[r3,#0x10]")
    k.eq(c.u32(b, 0x16A38), 0x1044EB00, "add.w r0,r0,r4,lsl#5")
    k.eq(c.u16(b, 0x16A90), 0x60C4, "str r4,[r0,#0xc] count")

    # procInquiry (0x1f46c) is the local/reverse-direction resolver.
    k.eq(c.u16(b, 0x1723E), 0x6931, "procInquiry ldr r1,[r6,#0x10]")
    k.eq(c.u32(b, 0x17242), 0x1145EB01, "procInquiry add r1,r1,r5,lsl#5")
    k.eq(c.thumb_bl_target(b, 0x1749C), 0x1165EA, "procInquiry strcmp")
    k.eq(c.u32(b, 0x164D8), 0x3002FB00, "RX A indexes 12-byte table by handle (mla)")

    # The outgoing 0x8200/0x8201 handlers must NOT call procInquiry.
    bl_targets = set()
    for off in (0x17A22, 0x17A36, 0x17A64, 0x17A70, 0x17A7E, 0x17A8A,
                0x17AAC, 0x17ACC, 0x17AE8, 0x17B10, 0x17B1A, 0x17B2E,
                0x17B46, 0x17B58, 0x17B80, 0x17B8C):
        bl_targets.add(c.thumb_bl_target(b, off))
    k.ok(PROC_INQUIRY not in bl_targets,
         "outgoing handlers do not call procInquiry/local table")
    k.ok(0x201B0 not in bl_targets,
         "outgoing handlers do not call the kernel ampfs helper")

    # Kernel-side ampfs client proves the same name is resolved remotely.
    k.eq(c.u32(b, 0x181D8), c.fva(0x2AF7D2), "ampfs helper literal points at 'ampfs'")
    k.eq(c.cstr_at_va(b, c.u32(b, 0x181D8)), b"ampfs", "literal string ampfs")
    k.eq(c.thumb_bl_target(b, 0x181BC), INQUIRY, "ampfs helper -> ampIpcInquiryReq")
    k.eq(c.thumb_bl_target(b, 0x18236), AMPFS_HELPER, "kernel ampfs client -> helper")
    k.eq(c.thumb_bl_target(b, 0x1824E), MSG_SEND, "kernel ampfs client -> ampIpcMsgSend")
    k.eq(c.thumb_bl_target(b, 0x18364), AMPFS_HELPER, "kernel ampfs client #2 -> helper")
    k.eq(c.thumb_bl_target(b, 0x1837C), MSG_SEND, "kernel ampfs client #2 -> send")
    k.eq(c.u16(b, 0x18220), 0x230B, "kernel ampfs client op 11 (read)")

    # =====================================================================
    # C6 - device node creation / permissions
    # =====================================================================
    print("[C6] /dev/ipc_send creation")
    k.eq(c.cstr_at_off(b, 0x2AF890), b"ipc_send", "ipc_send string")
    k.eq(c.cstr_at_off(b, 0x2AF91A), b"ipc-class", "ipc-class string")
    k.eq(c.thumb_bl_target(b, CLASS_CREATE_CALL), 0x13430C, "call at 0x17e38 (class_create shape)")
    k.eq(c.u16(b, 0x17E4E), 0x2064, "register_chrdev major 0x64")
    k.eq(c.u32(b, 0x17E54), 0x7280F44F, "register_chrdev count 0x100")
    k.eq(c.thumb_bl_target(b, REGISTER_CHRDEV_CALL), 0x843B8, "call at 0x17e5c (register_chrdev shape)")
    k.eq(c.u32(b, 0x17E74), 0x62C8F04F, "device_create MKDEV(100,0)")
    k.eq(c.thumb_bl_target(b, DEVICE_CREATE_CALL), 0x1325E2, "call at 0x17e7a (device_create shape)")
    k.ok(b.find(b"devtmpfs") >= 0, "kernel contains devtmpfs")
    k.ok(b.find(b"devnode") < 0, "no 'devnode' symbol string in Image")
    k.ok(b.find(b"uevent_helper") >= 0, "uevent_helper path present")

    k.note("VA base 0x90008000 is PROVISIONAL-strong; every check above is "
           "also stated as a file offset.")
    k.note("C6 mode: the driver supplies no mode/devnode; the 0600 root:root "
           "default is a kernel devtmpfs policy inference, not a driver constant.")
    return k.summary("T-130 ipc routing")


if __name__ == "__main__":
    raise SystemExit(main())
