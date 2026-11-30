#!/usr/bin/env python3
"""sidc-write.py — the Phase-4 write-arm tool for the X half (X-HF1).

OWNER-GATED: this tool sends the 0x1027 WRITE arm (16 host bytes into the RAM
window at 0x40E4DF02+offset) and/or the 0x1025 trigger (the F81 chain). It is
for use ONLY under an explicit owner approval recorded on Linear (Phase 4).

The approved round (T-229, 2026-11-30) is --idempotent: write the VFS slot's
OWN CURRENT VALUE back (zero state change by construction), verify the read-back,
run the 0x1025 trigger (the chain executes calling the same function every mount
calls), and re-read. No other mode constructs any packet.

Packet contracts (validated): T-214 §2 + T-215 (V3/V4) for the write arm; T-223
+ T-224 for the trigger chain; the slot's live value from T-228 (0x4005B8E4 + family).

Usage (repo .venv with pyusb):
  .venv/bin/python tools/h12/sidc-write.py --dry-run   # print the exact packets, send nothing
  .venv/bin/python tools/h12/sidc-write.py --idempotent # the approved T-229 round
"""
from __future__ import annotations

import argparse
import struct
import sys
import time

VID, PID = 0x04CB, 0x030A
REC_BASE = 0x40E4DF02
OP_RDWR = 0x1027          # P1 = (mode<<16)|offset : mode 0 = Send (read), 1 = Write
OP_TRIGGER = 0x1025        # P1=1: the COLDDATA save + the mount chain (the F81 trigger)
VFS_SLOT_OFFSET = 0x122A  # the k=0 VFS hook slot (T-216/T-223)
SLOT_CURRENT = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]  # T-228's live read

def log(msg): print(f"[{time.strftime('%H:%M:%S')}] {msg}")

class PtpUsb:
    def __init__(self):
        import usb.core, usb.util
        self.usb_util = usb.util
        dev = usb.core.find(idVendor=VID, idProduct=PID)
        if dev is None:
            raise RuntimeError("camera not found (04cb:030a)")
        self.dev = dev
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
        dev.set_configuration()
        intf = dev.get_active_configuration()[(0, 0)]
        def ep(direction):
            for e in intf:
                if (e.bEndpointAddress >> 7) == direction and (e.bmAttributes & 3) == 2:
                    return e
            raise RuntimeError("bulk endpoint not found")
        self.ep_out, self.ep_in = ep(0), ep(1)
        self.tid = 0

    def cmd(self, code, params):
        self.tid += 1
        payload = struct.pack("<HHI", 1, code, self.tid) + b"".join(struct.pack("<I", p) for p in params)
        self.ep_out.write(struct.pack("<I", 4 + len(payload)) + payload)
        return self.tid

    def read_reply(self, timeout=10000):
        raw = self.ep_in.read(512, timeout).tobytes()
        ln, typ, code, tid = struct.unpack("<IH HI", raw[:12])
        nparams = (ln - 12) // 4
        params = struct.unpack(f"<{nparams}I", raw[12:12 + 4 * nparams])
        return code, tid, params

    def open_session(self):
        self.cmd(0x1002, [1])
        code, tid, _ = self.read_reply()
        if code == 0x201E:  # SessionAlreadyOpen — a prior session was never closed
            log("session already open (a prior round left it open) — sending CloseSession and retrying")
            self.cmd(0x1014, [])
            code2, tid2, _ = self.read_reply()
            log(f"CloseSession -> {code2:#06x}")
            self.cmd(0x1002, [1])
            code, tid, _ = self.read_reply()
        if code != 0x2001:
            raise RuntimeError(f"OpenSession failed: {code:#06x}")
        log(f"OpenSession OK (tid {tid})")

    def read16(self, offset):
        self.cmd(OP_RDWR, [offset & 0xFFFF])       # hi16 = 0: the Send arm
        code, tid, params = self.read_reply()
        return code, params

    def write16(self, offset, words):
        assert len(words) == 4
        self.cmd(OP_RDWR, [0x10000 | (offset & 0xFFFF)] + list(words))  # hi16 = 1: the Write arm
        code, tid, params = self.read_reply()
        return code, params

    def trigger(self):
        self.cmd(OP_TRIGGER, [1])                   # P1=1: the save + the mount chain
        code, tid, params = self.read_reply(timeout=20000)
        return code, params

    def close_session(self):
        try:
            self.cmd(0x1014, [])
            code, tid, _ = self.read_reply()
            log(f"CloseSession -> {code:#06x}")
        except Exception as e:
            log(f"CloseSession best-effort failed (ignored): {e}")

    def close(self):
        try: self.usb_util.dispose_resources(self.dev)
        except Exception: pass

def hexrow(b): return "  ".join(f"{x:02x}" for x in b)

def words_to_bytes(words): return b"".join(struct.pack("<I", w) for w in words)

def main() -> int:
    ap = argparse.ArgumentParser(description="OWNER-GATED Phase-4 write-arm tool")
    ap.add_argument("--dry-run", action="store_true", help="print the exact packets, send nothing")
    ap.add_argument("--idempotent", action="store_true",
                    help="the approved T-229 round: pre-read, write the slot's own value, verify, trigger, post-read")
    args = ap.parse_args()
    if not (args.dry_run or args.idempotent):
        ap.error("refusing to run: pass --dry-run or --idempotent (this tool is owner-gated)")

    pkts = {
        "pre-read (Send arm)":  ("0x1027", [VFS_SLOT_OFFSET]),
        "write (Write arm)":    ("0x1027", [0x10000 | VFS_SLOT_OFFSET] + SLOT_CURRENT),
        "verify (Send arm)":   ("0x1027", [VFS_SLOT_OFFSET]),
        "trigger":             ("0x1025", [1]),
        "post-read (Send arm)": ("0x1027", [VFS_SLOT_OFFSET]),
    }
    if args.dry_run:
        for name, (op, params) in pkts.items():
            print(f"{name:24s} op {op}  params: " + " ".join(f"{p:#010x}" for p in params))
        print("dry run complete — nothing sent")
        return 0

    p = PtpUsb()
    try:
        p.open_session()

        code, params = p.read16(VFS_SLOT_OFFSET)
        if code != 0x2001 or len(params) != 5:
            log(f"FAIL: pre-read unexpected (code {code:#06x}, {len(params)} params) — the gate may not be armed")
            return 3
        pre = words_to_bytes(params[1:5])
        log(f"pre-read  @ +{VFS_SLOT_OFFSET:#06x}: {hexrow(pre)}")
        if pre != words_to_bytes(SLOT_CURRENT):
            log(f"NOTE: the slot's current value differs from T-228's read — ABORTING (idempotence requires the recorded value)")
            return 4

        log("sending the WRITE arm (the slot's own current value) ...")
        code, params = p.write16(VFS_SLOT_OFFSET, SLOT_CURRENT)
        log(f"write reply: code {code:#06x}, {len(params)} params")
        if code != 0x2001:
            log("FAIL: the write arm was refused — recording and stopping")
            return 5

        code, params = p.read16(VFS_SLOT_OFFSET)
        post = words_to_bytes(params[1:5]) if code == 0x2001 and len(params) == 5 else b""
        log(f"verify    @ +{VFS_SLOT_OFFSET:#06x}: {hexrow(post)}")
        if post != words_to_bytes(SLOT_CURRENT):
            log("FAIL: the read-back differs from what was written — recording and stopping")
            return 6
        log("VERIFY PASS: the write landed byte-identically (zero state change)")

        log("sending the TRIGGER (0x1025 P1=1 — the F81 chain) ...")
        code, params = p.trigger()
        log(f"trigger reply: code {code:#06x}, {len(params)} params, values {params}")

        try:
            code, params = p.read16(VFS_SLOT_OFFSET)
            post2 = words_to_bytes(params[1:5]) if code == 0x2001 and len(params) == 5 else b""
            log(f"post-read @ +{VFS_SLOT_OFFSET:#06x}: {hexrow(post2)}")
            log("post-trigger slot unchanged" if post2 == words_to_bytes(SLOT_CURRENT) else "post-trigger slot CHANGED — recording")
        except Exception as e:
            log(f"post-read failed (the session may have been disturbed by the remount): {e}")

        log("ROUND COMPLETE — stopping per the approved scope (no further writes)")
        p.close_session()
        return 0
    finally:
        p.close()

if __name__ == "__main__":
    sys.exit(main())
