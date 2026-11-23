#!/usr/bin/env python3
"""
euc-send.py — the host-side EUC sender for the Fujifilm X half (X-HF1).

Sends a shell command string to the camera's debug shell over the
validated USB "EUC" vendor lane.

Validated contract (do not change these constants without re-validating):
  - class OUT SET_CUR: bmRequestType 0x21, bRequest 1, wValue high byte
    0x1C, wIndex 0x0503 (entity 5, interface 3)
    [T-148 / T-149 / T-150, validated through the T-164-era and T-203 suites].
  - data stage: data[0] = 3 (the EUC marker); data[1] = the service byte
    (0x20 passes pSR+4 to the shell dispatcher); data[4:] = the
    NUL-terminated command string.

The command executes at the camera's debug shell. Its printed output goes
to the camera's UART console — over USB this is a "blind" execution lane:
you will not see the command's text output unless the UART console is also
attached. Use commands whose effect is observable over USB (mode changes)
or whose result you can read back with a later command.

Requires: python3, `pip install pyusb` (plus a libusb backend, e.g.
`brew install libusb` on macOS / `apt install libusb-1.0-0` on Linux).

Reference reports:
  research/disassembly/T-148-usbuvc-request-constructor.md
  research/disassembly/T-150-setup-cache-writer.md
Runbook: research/runbooks/h12-first-hardware-session.md
"""

import argparse
import sys

# --- the validated request parameters --------------------------------------
BM_REQUEST_TYPE = 0x21      # Dir=OUT, Type=Class, Recipient=Interface
B_REQUEST       = 0x01      # SET_CUR
W_VALUE         = 0x1C00    # wValue high byte = 0x1C (low byte 0)
W_INDEX         = 0x0503    # wIndex high = 5 (entity), low = 3 (interface)
EUC_MARKER      = 0x03      # data[0] — required
EUC_SERVICE     = 0x20      # data[1] — the service byte that routes the
                            # string to the shell dispatcher (0xFF also
                            # validated)
MAX_PAYLOAD     = 64        # keep the string short; the lane is a control
                            # transfer, not a bulk pipe


def build_payload(cmd: str) -> bytes:
    raw = cmd.encode("ascii", "strict")
    if len(raw) + 5 > MAX_PAYLOAD:
        raise SystemExit(f"error: command too long ({len(raw)} bytes; "
                         f"keep it under {MAX_PAYLOAD - 5})")
    data = bytearray([EUC_MARKER, EUC_SERVICE, 0x00, 0x00])
    data += raw + b"\x00"
    return bytes(data)


def checksum(b10: int, b11: int, b12: int, b13: int) -> int:
    """The RTC config record's b5 checksum: (b0+b1+b2+b3) & 0xFF.

    RTC[0x15] must equal this after any change to RTC[0x10..0x13]
    [T-157: 'checksum = (b0+b1+b2+b3) & 0xFF compared with buffer byte 5'
    (0x40041CDC/0x40041CE4); T-189; validated T-175/T-203].
    """
    return (b10 + b11 + b12 + b13) & 0xFF


def find_device(vid=None, pid=None):
    import usb.core
    if vid and pid:
        dev = usb.core.find(idVendor=vid, idProduct=pid)
        if dev is None:
            raise SystemExit(f"error: no USB device {vid:04x}:{pid:04x}")
        return dev
    devices = list(usb.core.find(find_all=True))
    if not devices:
        raise SystemExit("error: no USB devices visible (libusb backend?)")
    print("No --vid/--pid given. USB devices:")
    for i, d in enumerate(devices):
        try:
            prod = d.product or ""
            mfr = d.manufacturer or ""
        except Exception:
            prod = mfr = ""
        print(f"  [{i}] {d.idVendor:04x}:{d.idProduct:04x}  {mfr} {prod}")
    print("\nPlug the camera in (or note its VID:PID from the capture), "
          "then re-run with:  --vid 0xNNNN --pid 0xNNNN")
    sys.exit(2)


def send_command(dev, cmd: str, dry: bool):
    payload = build_payload(cmd)
    print(f"EUC request : bmRequestType=0x{BM_REQUEST_TYPE:02x} "
          f"bRequest=0x{B_REQUEST:02x} wValue=0x{W_VALUE:04x} "
          f"wIndex=0x{W_INDEX:04x} wLength={len(payload)}")
    print(f"payload     : {payload.hex(' ')}")
    print(f"command     : {cmd!r}")
    if dry:
        print("dry run: not sending.")
        return
    try:
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except Exception:
            pass
        dev.set_configuration()
    except Exception as e:
        print(f"note: set_configuration skipped ({e})")
    try:
        nbytes = dev.ctrl_transfer(BM_REQUEST_TYPE, B_REQUEST,
                                   W_VALUE, W_INDEX, payload, timeout=5000)
    except Exception as e:
        # pyusb auto-claims the wIndex interface for class requests (core.py:
        # 'we need to claim the recipient interface'). If that interface does
        # not exist in the device's CURRENT configuration (e.g. the PTP
        # personality has only interface 0), skip the claim and drive the
        # backend directly so the CAMERA itself gets to answer the request.
        print(f"note: managed claim failed ({e}); trying the claim-free path")
        from usb import _interop
        ctx = dev._ctx
        ctx.managed_open()
        buff = _interop.as_array(payload)
        nbytes = ctx.backend.ctrl_transfer(ctx.handle, BM_REQUEST_TYPE,
                                           B_REQUEST, W_VALUE, W_INDEX,
                                           buff, 5000)
    print(f"sent ({nbytes} bytes). The command now executes at the camera's "
          f"shell; its output goes to the camera's UART console.")


def main():
    ap = argparse.ArgumentParser(
        description="Send a shell command to the X half via the EUC lane.")
    ap.add_argument("--vid", type=lambda x: int(x, 0), default=None,
                    help="the camera's USB vendor id (from the enumeration)")
    ap.add_argument("--pid", type=lambda x: int(x, 0), default=None,
                    help="the camera's USB product id")
    ap.add_argument("--cmd", default=None,
                    help='the shell command string, e.g. --cmd "sys 4"')
    ap.add_argument("--sum", nargs=4, type=lambda x: int(x, 0), metavar="B",
                    help="compute the RTC[0x15] checksum from: "
                         "RTC[0x10] RTC[0x11] RTC[0x12] RTC[0x13]")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the request without sending")
    args = ap.parse_args()

    if args.sum:
        b10, b11, b12, b13 = args.sum
        print(f"RTC[0x15] = ({b10:#x} + {b11:#x} + {b12:#x} + {b13:#x}) "
              f"& 0xFF = {checksum(b10, b11, b12, b13):#04x}")
        return
    if not args.cmd:
        ap.error('give --cmd "..." or --sum B10 B11 B12 B13')

    if args.dry_run:
        # a dry run prints the request and exits; no device needed.
        payload = build_payload(args.cmd)
        print(f"EUC request : bmRequestType=0x{BM_REQUEST_TYPE:02x} "
              f"bRequest=0x{B_REQUEST:02x} wValue=0x{W_VALUE:04x} "
              f"wIndex=0x{W_INDEX:04x} wLength={len(payload)}")
        print(f"payload     : {payload.hex(' ')}")
        print(f"command     : {args.cmd!r}")
        print("dry run: not sending.")
        return

    dev = find_device(args.vid, args.pid)
    send_command(dev, args.cmd, args.dry_run)


if __name__ == "__main__":
    main()
