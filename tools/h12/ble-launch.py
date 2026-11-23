#!/usr/bin/env python3
"""ble-launch.py — the host-driven WiFi-AP launch for the X half (X-HF1).

Implements T-204 §9 (research/disassembly/T-204-ble-aplaunch-framing.md, commits
72891cd / fe7b0c9): a 2-byte GATT write of `03 00` (or `05 00`) to characteristic
600655e6-3637-42f1-8fb2-44efc5c63b13 in service 6514eb81-4e8f-458d-aa2a-e691336cdfac
delivers command 0x01004131 over the DualosIpc WiFiMain channel and posts
MSG_UI_WIFI_BLE_LAUNCH_WIFI_AP (0xFC000090) — the reversible mode change that
brings the camera's soft-AP up. The phone app performs the same write on every
normal connect; no auth gates the lane (f557d96b is a 4-byte echo, not a challenge).

Session scope: a reversible mode change under the approved live-session runbook
(research/runbooks/h12-first-hardware-session.md). No firmware writes, no
system-file writes, no flashing.

Usage (repo .venv: uv venv .venv && uv pip install bleak):
  .venv/bin/python tools/h12/ble-launch.py [--value 03|05] [--echo-first] [--op req|cmd]
                                          [--watch 30]

Defaults: --value 03, primary sequence per T-204 §9 (read f557d96b, then Write
Request 03 00 to 600655e6), watch for indications on ab835737 afterwards.
--echo-first additionally writes the read-back 4 bytes to f557d96b (the §9
fallback "try the echo first"). --op cmd sends an ATT Write Command instead of a
Write Request (the other §9 fallback).
"""
from __future__ import annotations

import argparse
import asyncio
import sys

CAM_NAME = "X-HF1"
SVC_LAUNCH = "6514eb81-4e8f-458d-aa2a-e691336cdfac"
CHR_LAUNCH = "600655e6-3637-42f1-8fb2-44efc5c63b13"  # the 0x01004131 write core (id 0x55E6, len==2)
CHR_ECHO = "f557d96b-8284-4667-8793-b971c1deca2a"     # 4-byte DeviceIDNumber echo (cmd 0x01004134)
CHR_INDICATE = "ab835737-5382-4a62-8ba2-4030101d5a0a"  # same service, write+indicate response lane


def ts() -> str:
    import datetime
    return datetime.datetime.now().strftime("%H:%M:%S")


async def run(args: argparse.Namespace) -> int:
    from bleak import BleakClient, BleakScanner

    print(f"[{ts()}] scanning for the camera's BLE advertisement ('{CAM_NAME}') ...")
    dev = await BleakScanner.find_device_by_filter(
        lambda d, ad: (d.name or "") == CAM_NAME, timeout=20.0
    )
    if dev is None:
        print(f"[{ts()}] FAIL: no '{CAM_NAME}' advertisement seen. Is the phone's BLE link "
              "released? (The camera accepts one connection at a time.)")
        return 2
    print(f"[{ts()}] found {dev.name} at rssi {dev.rssi if hasattr(dev, 'rssi') else '?'} — connecting")

    indications: list[bytes] = []
    async with BleakClient(dev.address, timeout=15.0) as client:
        print(f"[{ts()}] CONNECTED (mtu={client.mtu_size})")

        # 0. observe the service's response lane before any write
        try:
            await client.start_notify(CHR_INDICATE, lambda _c, data: (
                indications.append(bytes(data)),
                print(f"[{ts()}] *** INDICATION on ab835737: {bytes(data).hex()}")))
            print(f"[{ts()}] subscribed to indications on {CHR_INDICATE[:8]}")
        except Exception as e:  # noqa: BLE001 - observation only
            print(f"[{ts()}] (no indication subscription: {e})")

        # 1. read the echo value (the report's primary sequence starts here)
        echo_val = await client.read_gatt_char(CHR_ECHO)
        print(f"[{ts()}] read {CHR_ECHO[:8]} = {bytes(echo_val).hex()}")

        # 1b. optional: write the echo back (the 'auth mirror', a no-op accept)
        if args.echo_first:
            await client.write_gatt_char(CHR_ECHO, bytes(echo_val), response=True)
            print(f"[{ts()}] echoed {bytes(echo_val).hex()} back to {CHR_ECHO[:8]} "
                  "(bConnectWithPairKey path)")

        # 2. the launch write: exactly 2 bytes, little-endian halfword
        payload = bytes([int(args.value, 16), 0x00])
        op = "Write Request" if args.op == "req" else "Write Command"
        print(f"[{ts()}] sending {op} {payload.hex()} -> {CHR_LAUNCH[:8]} ...")
        await client.write_gatt_char(CHR_LAUNCH, payload, response=(args.op == "req"))
        print(f"[{ts()}] write returned without error ({op}).")

        if args.double:
            await asyncio.sleep(3.0)
            print(f"[{ts()}] second write (the §11 bApStarted catch) ...")
            await client.write_gatt_char(CHR_LAUNCH, payload, response=(args.op == "req"))
            print(f"[{ts()}] second write returned without error.")

        # 3. watch the response lane while the camera processes the launch
        for i in range(args.watch):
            await asyncio.sleep(1.0)
            if i % 5 == 4:
                print(f"[{ts()}] ... {i + 1}s elapsed, {len(indications)} indication(s)")

    print(f"[{ts()}] disconnected cleanly. Now check the air: swift /tmp/apcheck.swift")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--value", default="03", choices=["03", "05"],
                   help="launch payload halfword (T-204: 3 or 5)")
    p.add_argument("--echo-first", action="store_true",
                   help="also write the read-back echo value to f557d96b first")
    p.add_argument("--op", default="req", choices=["req", "cmd"],
                   help="ATT operation: req = Write Request, cmd = Write Command")
    p.add_argument("--double", action="store_true",
                   help="T-204 §11 refined variant: write, wait ~3s, write again "
                        "(the second write catches the bApStarted early return)")
    p.add_argument("--watch", type=int, default=30,
                   help="seconds to watch indications after the write")
    args = p.parse_args()
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
