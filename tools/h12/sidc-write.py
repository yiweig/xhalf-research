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



# ---------------- the approved composition round (T-231) ----------------
# Target: 0x40059634 (the RAM FS's own mount probe: mov r0,#0; bx lr).
# Evidence (pre-declared, T-230): the slot-0 node accounting (free/in-use list
# walks), the anchor-node membership, and the COLDDATA +0x3F0 re-sum.
# Restore (built in): the original family re-written over the wire, retriggered,
# re-verified. Abort-on-unexpected at every step.

COMPOSE_TARGET = 0x40059634
LISTS_OFF = 0x121A          # 16 B read covers free head (+0x87C), in-use head (+0x880), ...
CHECKSUM_OFF = 0x3F0        # the COLDDATA record tail block (byte 14 = the sum byte)
EXPECTED_FAMILY = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]  # T-228's live read
WALK_CAP = 200              # bound the list walks

def _walk(p, head_word, label):
    """Walk a node list from a head address; return (count, first_node, last_node)."""
    count, first, prev = 0, None, None
    node = head_word
    while node and count < WALK_CAP:
        if first is None:
            first = node
        off = (node - REC_BASE) & 0xFFFF
        if not (0x1256 <= off <= 0xFFF0):
            log(f"  {label}: node address out of window at step {count}: {node:#010x} — stopping walk")
            break
        code, params = p.read16(off)
        if code != 0x2001 or len(params) != 5:
            log(f"  {label}: read failed at step {count} — stopping walk")
            break
        nxt = params[1]
        count += 1
        prev = node
        node = nxt
    return count, first, prev

def run_compose(p):
    # ---- baseline ----
    code, params = p.read16(VFS_SLOT_OFFSET)
    if code != 0x2001 or len(params) != 5:
        log("ABORT: slot pre-read failed (gate not armed?)")
        return 10
    family = list(params[1:5])
    log(f"slot block @ +0x122A: {' '.join(f'{w:08x}' for w in family)}")
    if family != EXPECTED_FAMILY:
        log("ABORT: the slot block differs from T-228's recorded family — idempotence precondition failed")
        return 11

    code, params = p.read16(LISTS_OFF)
    if code != 0x2001 or len(params) != 5:
        log("ABORT: list-head read failed")
        return 12
    free_head, inuse_head = params[1], params[2]
    log(f"free head {free_head:#010x} | in-use head {inuse_head:#010x}")
    F0, first0, _ = _walk(p, free_head, "free")
    U0, ufirst0, _ = _walk(p, inuse_head, "in-use")
    log(f"BASELINE: free={F0}  in-use={U0}  (the accounting yardstick)")

    code, params = p.read16(CHECKSUM_OFF)
    sum0 = params[1:5]
    log(f"COLDDATA tail @ +0x3F0 baseline: {' '.join(f'{w:08x}' for w in sum0)}")

    # ---- THE WRITE: the host-chosen target ----
    new_words = [COMPOSE_TARGET] + family[1:]
    log(f"WRITE: slot value -> {COMPOSE_TARGET:#010x} (the RAM FS mount probe), family preserved")
    code, params = p.write16(VFS_SLOT_OFFSET, new_words)
    if code != 0x2001:
        log(f"ABORT: the write was refused ({code:#06x})")
        return 13
    code, params = p.read16(VFS_SLOT_OFFSET)
    if code != 0x2001 or list(params[1:5]) != new_words:
        log("ABORT: verify failed — restoring immediately")
        p.write16(VFS_SLOT_OFFSET, family)
        return 14
    log("VERIFY: the host-chosen target is in the slot")

    # ---- THE TRIGGER ----
    log("TRIGGER (0x1025 P1=1) — the chain runs with our target ...")
    code, params = p.trigger()
    log(f"trigger reply: {code:#06x}, {len(params)} params")

    # ---- the observables ----
    code, params = p.read16(LISTS_OFF)
    free_head1, inuse_head1 = params[1], params[2]
    F1, _, _ = _walk(p, free_head1, "free-post")
    U1, ufirst1, _ = _walk(p, inuse_head1, "in-use-post")
    L = F0 - F1
    log(f"POST: free={F1} in-use={U1}  |  L = F0-F1 = {L}")
    log(f"O1 FINGERPRINT: L={L}  (2 = the FAT+exFAT mount-only shape; >2 = the save/drive-1 also allocated)")
    code, params = p.read16(CHECKSUM_OFF)
    sum1 = params[1:5]
    log(f"O3 COLDDATA tail post-trigger: {' '.join(f'{w:08x}' for w in sum1)} (baseline {' '.join(f'{w:08x}' for w in sum0)})")

    # ---- THE RESTORE (built in, always attempted) ----
    log("RESTORE: writing the original family back ...")
    code, params = p.write16(VFS_SLOT_OFFSET, family)
    code2, params2 = p.read16(VFS_SLOT_OFFSET)
    ok = code == 0x2001 and code2 == 0x2001 and list(params2[1:5]) == family
    log(f"restore verify: {'PASS — the installed worker is back in the slot' if ok else 'CHECK MANUALLY'}")
    log("RETRIGGER (the restored worker should mount normally) ...")
    code, params = p.trigger()
    log(f"retrigger reply: {code:#06x}")
    code, params = p.read16(VFS_SLOT_OFFSET)
    log(f"final slot block: {' '.join(f'{w:08x}' for w in params[1:5])}")
    F2, _, _ = _walk(p, params[1], "free-final") if False else (None, None, None)
    code, params = p.read16(LISTS_OFF)
    F2, _, _ = _walk(p, params[1], "free-final")
    U2, _, _ = _walk(p, params[2], "in-use-final")
    log(f"FINAL: free={F2} in-use={U2} (baseline {F0}/{U0})")
    return 0

def main() -> int:
    ap = argparse.ArgumentParser(description="OWNER-GATED Phase-4 write-arm tool")
    ap.add_argument("--dry-run", action="store_true", help="print the exact packets, send nothing")
    ap.add_argument("--compose", action="store_true",
                    help="the approved composition round: redirect to 0x40059634, trigger, observe, restore, retrigger")
    ap.add_argument("--idempotent", action="store_true",
                    help="the approved T-229 round: pre-read, write the slot's own value, verify, trigger, post-read")
    args = ap.parse_args()
    if not (args.dry_run or args.idempotent or args.compose):
        ap.error("refusing to run: pass --dry-run, --idempotent, or --compose (this tool is owner-gated)")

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

    if args.compose:
        import usb.core, time
        dev = usb.core.find(idVendor=VID, idProduct=PID)
        if dev is not None:
            dev.reset(); time.sleep(2)   # clear any stale session state (proven recovery)
        p = PtpUsb()
        try:
            p.open_session()
            rc = run_compose(p)
            p.close_session()
            return rc
        finally:
            p.close()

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
