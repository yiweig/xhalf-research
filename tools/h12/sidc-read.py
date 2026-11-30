#!/usr/bin/env python3
"""sidc-read.py — the read-only EnablePTPAP probe for the X half (X-HF1).

Implements the validated T-214/T-215 read route (Finding F79's Send arm): with a
non-empty D:\\EnablePTPAP.txt present on the mounted SD at USB attach, the camera
registers USB-SIDC vendor ops 0x1021..0x1027; op 0x1027 with P1 = (hi16=0 | offset)
returns 16 bytes of RAM at 0x40E4DF02+offset in 5 response params {0, dw0..dw3} —
"no file access, no save and no store" (T-214 §1.3, validated T-215 V3).

THIS TOOL IS READ-ONLY BY CONSTRUCTION: every 0x1027 command is sent with the
hi16 mode bits CLEAR (the Send arm); the Write arm (hi16=1) and every other
EnablePTPAP op (0x1021-0x1026, incl. the 0x1025 save) are never constructed.

Usage (repo .venv with pyusb):
  .venv/bin/python tools/h12/sidc-read.py --record          # the whole 0x400 B COLDDATA record
  .venv/bin/python tools/h12/sidc-read.py --slots          # the named window slots (F80/F81)
  .venv/bin/python tools/h12/sidc-read.py --offset 0x4F2    # any 16 B in the window
  add --save FILE to also write the raw bytes to a local file (never committed)
"""
from __future__ import annotations

import argparse
import struct
import sys
import time

VID, PID = 0x04CB, 0x030A          # FUJIFILM X-HF1, "USB PTP"
REC_BASE = 0x40E4DF02               # the RAM record/window base (T-214)
OP_READ = 0x1027                    # Send arm: hi16(P1)=0, low16 = offset
SLOTS = {                           # the F80/F81 named slots (window offsets)
    "sd_mmc_callback_0x40E4E3F4": 0x4F2,
    "vfs_hook_k0_0x40E4F12C": 0x122A,
}

def log(msg): print(f"[{time.strftime('%H:%M:%S')}] {msg}")

class PtpUsb:
    """Minimal PTP-over-USB bulk session (the standard still-image transport)."""

    def __init__(self):
        import usb.core
        import usb.util
        self.usb_core, self.usb_util = usb.core, usb.util
        dev = usb.core.find(idVendor=VID, idProduct=PID)
        if dev is None:
            raise RuntimeError("camera not found (04cb:030a) — is it plugged in, in USB-PTP mode?")
        self.dev = dev
        if self.dev.is_kernel_driver_active(0):
            self.dev.detach_kernel_driver(0)
        self.dev.set_configuration()
        cfg = self.dev.get_active_configuration()
        intf = cfg[(0, 0)]
        def ep(direction, ep_type):
            for e in intf:
                if e.bEndpointAddress >> 7 == direction and (e.bmAttributes & 3) == ep_type:
                    return e
            raise RuntimeError("endpoint not found")
        self.ep_out = ep(0, 2)  # bulk OUT
        self.ep_in = ep(1, 2)   # bulk IN
        self.tid = 0

    def _cmd_container(self, code, params):
        self.tid += 1
        payload = struct.pack("<HHI", 1, code, self.tid) + b"".join(struct.pack("<I", p) for p in params)
        pkt = struct.pack("<I", 4 + len(payload)) + payload
        self.ep_out.write(pkt)
        return self.tid

    def _read_container(self, timeout=8000):
        raw = self.ep_in.read(512, timeout).tobytes()
        (ln, typ, code, tid) = struct.unpack("<IH HI", raw[:12])
        nparams = (ln - 12) // 4
        params = struct.unpack(f"<{nparams}I", raw[12:12 + 4 * nparams])
        return typ, code, tid, params

    def open_session(self):
        self._cmd_container(0x1002, [1])
        typ, code, tid, _ = self._read_container()
        if code != 0x2001:
            raise RuntimeError(f"OpenSession failed: {code:#06x}")
        log(f"OpenSession OK (tid {tid})")

    def read16(self, offset):
        """0x1027 Send arm: P1 = offset (hi16 ZERO — read-only, enforced)."""
        if not 0 <= offset <= 0xFFFF:
            raise ValueError("offset out of uxth range")
        p1 = offset & 0xFFFF           # hi16 = 0: the Send arm, BY CONSTRUCTION
        assert (p1 & 0xFFFF0000) == 0
        self._cmd_container(OP_READ, [p1])
        typ, code, tid, params = self._read_container()
        return code, tid, params

    def close_session(self):
        try:
            self._cmd_container(0x1014, [])
            typ, code, tid, _ = self._read_container()
            log(f"CloseSession -> {code:#06x}")
        except Exception as e:
            log(f"CloseSession best-effort failed (ignored): {e}")

    def close(self):
        try:
            self.usb_util.dispose_resources(self.dev)
        except Exception:
            pass

def hexrow(off, data):
    return "  ".join(f"{b:02x}" for b in data)

def main() -> int:
    ap = argparse.ArgumentParser(description="read-only EnablePTPAP probe (op 0x1027 Send arm)")
    ap.add_argument("--record", action="store_true", help="read the whole 0x400 B COLDDATA record")
    ap.add_argument("--slots", action="store_true", help="read the named F80/F81 window slots")
    ap.add_argument("--offset", type=lambda x: int(x, 0), help="read 16 B at this window offset")
    ap.add_argument("--save", help="optional: write the --record bytes to this local file")
    args = ap.parse_args()
    if not (args.record or args.slots or args.offset is not None):
        ap.error("nothing to do: pass --record and/or --slots, or --offset")

    p = PtpUsb()
    try:
        p.open_session()
        reads: list[tuple[int, bytes]] = []
        offsets = []
        if args.record:
            rec_offsets = list(range(0, 0x400, 0x10))
            log(f"reading the COLDDATA record: {len(rec_offsets)} x 16 B ...")
            offsets += rec_offsets
        if args.slots:
            slot_offsets = [SLOTS[k] for k in sorted(SLOTS, key=lambda k: SLOTS[k])]
            log(f"reading named slots: {slot_offsets}")
            offsets += slot_offsets
        if args.offset is not None:
            log(f"reading offset {args.offset:#x}")
            offsets += [args.offset]
        for off in offsets:
            code, tid, params = p.read16(off)
            if code != 0x2001 or len(params) != 5:
                log(f"  offset {off:#06x}: op NOT answered as expected (code {code:#06x}, {len(params)} params) — "
                    "if this is the FIRST read, the EnablePTPAP gate is probably not armed "
                    "(the file must be non-empty, at the SD root, present at USB attach).")
                return 3
            data = b"".join(struct.pack("<I", v) for v in params[1:5])
            reads.append((off, data))
            print(f"  {REC_BASE + off:#010x} (+{off:#06x}): {hexrow(off, data)}")
        if args.record and args.save:
            blob = b"".join(d for _, d in reads)
            with open(args.save, "wb") as f:
                f.write(blob)
            log(f"record ({len(blob)} B) saved to {args.save}")
        log("read complete — no write ops were constructed at any point")
        p.close_session()
        return 0
    finally:
        p.close()

if __name__ == "__main__":
    sys.exit(main())
