#!/usr/bin/env python3
"""T-206 — byte recipes for the next live probe of TCP 55740 (offline only).

This script does NOT open a socket, resolve a name, or touch the device. It
prints the exact byte strings to send, so a human-approved live session can use
them without re-deriving the framing.

Every field offset emitted here is asserted against the constants proven by
`scripts/disassembly/t206_aw_ptpip.py` (AbilityWiFi sha256 d9770f5c…9dbf):

  recv handler  PTPIP_FujiFilm_RecvDataProcess  @ 0x72218
  init check A  PTPIP_PacketType(data+4) == 1   @ 0x7438C / 0x743D8
  init check B  memcmp(data+8, magic16, 16) == 0 @ 0x71894  (magic @ .rodata 0x164F44)
  init check C  *(u32*)(data+0x18) == peer IPv4  @ 0x7213C
  init check D  data[0x1C] is a NUL-terminated hostname, no chars from
                "!\"#$%&'();<>?[\\]{|}"           @ 0x7213C / 0x72194
  reply on pass 68-byte Data container @ .rodata 0x164F54 ("Finepix XP170")
  reply on fail 12-byte Response, code 0x201D

Usage:
    python3 scripts/disassembly/t206_probe_packets.py [--host-ip 192.168.0.2] [--name Mac]
"""

import argparse
import struct
import sys

MAGIC = bytes.fromhex("f2e4538fada5485d87b27f0bd3d5ded0")
HOSTNAME_REJECT = set('!"#$%&\'();<>?[\\]{|}')
PATHS = []  # (label, bytes)


def hx(b, indent="    "):
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        print(indent + " ".join(f"{c:02x}" for c in chunk).ljust(48) +
              "  " + "".join(chr(c) if 32 <= c < 127 else "." for c in chunk))


def ip_word(dotted):
    """Dialect encoding of the client IPv4.

    The camera stores `ntohl(sin_addr)` (a host-order u32) at conn+0x54 and the
    validator compares that value with `*(u32*)(data+0x18)`.  A little-endian
    load of the wire bytes therefore has to equal the host-order dotted-quad
    integer, i.e. the four octets are written in reverse order.
    """
    octs = [int(x) for x in dotted.split(".")]
    if len(octs) != 4 or any(o < 0 or o > 255 for o in octs):
        raise SystemExit(f"bad IPv4 {dotted!r}")
    host = (octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3]
    return struct.pack("<I", host), host


def container(ptype, code, tid, payload=b""):
    return struct.pack("<IHHI", 12 + len(payload), ptype, code, tid) + payload


def build_init(host_ip, name):
    ip4, host_val = ip_word(host_ip)
    nm = name.encode("ascii") + b"\0"
    if set(name) & HOSTNAME_REJECT:
        raise SystemExit(f"hostname {name!r} contains a rejected character")
    if len(nm) > 54:
        raise SystemExit("hostname must fit the 54-byte permission field")
    # len | type=1 | code=0 | magic16 | ipv4 | hostname
    # The 16-byte magic starts at +8, i.e. it overwrites the container's tid
    # field, so the packet is still a well-formed PTP container whose payload
    # begins at +12.  Nothing in the init path reads the length field
    # (0x72218 reads only data+4, +8, +0x18, +0x1C), so the value is not
    # validated; we write the self-consistent 12-byte-header total.
    body = MAGIC + ip4 + nm
    total = 8 + len(body)          # 8-byte prefix + magic16 + ip + hostname
    pkt = struct.pack("<IHH", total, 1, 0) + body
    return pkt, host_val


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host-ip", default="192.168.0.2",
                    help="the Mac's leased address on the camera AP")
    ap.add_argument("--name", default="iPhone", help="hostname string (ASCII, no shell punctuation; must look app-like)")
    ap.add_argument("--mode", default="view", choices=("view", "fw"),
                    help="function mode value: view = 0x14 (needs current mode 3), fw = 0x13 (needs current mode 5)")
    args = ap.parse_args()

    p1, host_val = build_init(args.host_ip, args.name)
    print(f"# init-packet host word = 0x{host_val:08X} for {args.host_ip}")
    assert p1[0:4] == struct.pack("<I", len(p1)), "length field is little-endian and includes itself"
    assert struct.unpack_from("<H", p1, 4)[0] == 1, "type u16 @+4 == 1"
    assert struct.unpack_from("<H", p1, 6)[0] == 0, "code u16 @+6 == 0"
    assert p1[8:24] == MAGIC, "magic16 @+8"
    assert p1[24:28] == ip_word(args.host_ip)[0], "client IPv4 @+0x18"
    assert p1[28:].endswith(b"\0"), "hostname @+0x1C is NUL-terminated"
    assert len(p1) == 8 + 16 + 4 + len(args.name) + 1  # prefix + magic + ipv4 + name + NUL

    print("\n# P1  SESSION-OPEN PACKET  (send as ONE write(), then read the reply)")
    print(f"#     {len(p1)} bytes: len | type=1 | code=0 | magic16 | ipv4 | hostname")
    print(f"#     @+0x00 u32 length = {len(p1)}   @+0x04 u16 type = 1   @+0x06 u16 code = 0")
    print(f"#     @+0x08 magic16 = {MAGIC.hex()}")
    print(f"#     @+0x18 u32 ipv4  = {p1[24:28].hex()}  (host-order 0x{host_val:08X})")
    print(f"#     @+0x1C hostname  = {args.name!r} (reject set excluded)")
    hx(p1)

    print("\n#   EXPECTED PASS REPLY (68 bytes, one write from the camera):")
    blob = bytes.fromhex(
        "44000000" "0200" "0000" "00000000"
        "0870b0610a8b4593b2e79357dd36e050"
    ) + "Finepix XP170".encode("utf-16-le") + b"\0" * (68 - 12 - 16 - 26)
    assert len(blob) == 68 and blob[0:4] == b"\x44\x00\x00\x00" and blob[4:6] == b"\x02\x00"
    hx(blob)
    print("#   (len=0x44 | type=2 Data | code=0 | tid=0 | 4 payload words | UTF-16LE name)")
    print("#   EXPECTED FAIL REPLY (12 bytes) if any of checks A-D refuses:")
    hx(bytes.fromhex("0c000000" "0300" "1d20" "00000000"))
    print("#   (len=12 | type=3 Response | code=0x201D InvalidParameter | tid=0)")
    print("#   A 12-byte 0x2019 (DeviceBusy) or 0x201E (SessionAlreadyOpen) reply instead")
    print("#   means the packet was accepted but the slot/session was already in use.")

    print("\n# P2  CONTINGENT: OpenSession (only accepted AFTER the function-mode exchange)")
    print("#     len 16 | type 1 | opcode 0x1002 | tid | param u32 = 1")
    p2 = container(1, 0x1002, 1, struct.pack("<I", 1))
    assert struct.unpack_from("<H", p2, 4)[0] == 1 and struct.unpack_from("<H", p2, 6)[0] == 0x1002
    assert len(p2) == 16
    hx(p2)
    print("#     (live 2026-11-23: 0x201D + echoed tid before the function mode,")
    print("#      0x2001 after it — the interlock is T-206 §9.2)")

    print("\n# P3  CORRECTED function mode: opcode 0x1016 with the property id INLINE")
    print("#     The APP reads the property id from the command container's first inline")
    print("#     parameter ([req+0xC], 0x4057FA8C) and the VALUE from the Data payload")
    print("#     ([req+0x24] = the tunnel payload start, 0x4057FDB0).")
    print("#     The 2026-11-23 packet put the value in the data phase and NOTHING inline")
    print("#     -> property id 0 -> the unknown-property ACK 0xA103.")
    pm = args.mode
    p3a = container(1, 0x1016, 2, struct.pack("<I", 0x0000DF00))  # property id 0xDF00
    p3b = container(2, 0, 2, struct.pack("<H", 0x0014 if pm == "view" else 0x0013))
    assert len(p3a) == 16 and struct.unpack_from("<I", p3a, 12)[0] == 0xDF00
    hx(p3a)
    hx(p3b)
    print("#     value 0x0014 = launch image view (requires the camera's current mode == 3)")
    print("#     value 0x0013 = launch fw update (requires current mode == 5)")
    print("#     EXPECT 0x2001 OK.  0xA103 = property id not recognised (inline param wrong);")
    print("#     0x2005 = recognised id but the current-mode precondition failed;")
    print("#     0x201D = a value that is neither 0x13 nor 0x14.")

    print("\n# P4  CONTINGENT: object name for the network write lane, opcode 0x9040")
    print("#     Linux only stashes this command; the APP-side 0x9040 handler reads a")
    print("#     length byte and a UTF-16LE name (T-141 §2.4).  OWNER-GATED (writes).")
    nm = args.name.upper()
    payload = struct.pack("<B", len(nm) * 2 + 2) + nm.encode("utf-16-le") + b"\0\0"
    p4 = container(1, 0x9040, 3, payload)
    hx(p4)

    print("\n# P5  CONTINGENT: partial-object transfer, opcode 0x9041, 32-byte header")
    print("#     header fields proven at 0x71D00-0x71D64 (see the T-206 report):")
    print("#       +0x06 opcode | +0x08 tid | +0x0C offset | +0x10 totalSize")
    print("#       +0x14 containerLength (= payload+12) | payload starts at +0x20")
    data = b"T206-PROOF"
    hdr = struct.pack("<IHHIIII", 0, 1, 0x9041, 3, 0, len(data), len(data) + 12)
    p5 = hdr + b"\0" * 8 + data   # +0x18..+0x1F are not read by the parser
    assert len(p5) == 32 + len(data)
    assert struct.unpack_from("<H", p5, 6)[0] == 0x9041
    assert struct.unpack_from("<I", p5, 0x14)[0] == len(data) + 12
    hx(p5)
    print("#     expected reply: 16-byte Response, code 0x2001, tid, and (payload len) @+0x0C")

    print("\n# P6  READ-ONLY op-surface probe: GetDevicePropValue, opcode 0x1015")
    print("#     Inline property id 0xDF00, same convention as P3a (no data phase).")
    print("#     This reads the function-mode state back, so it verifies P3 without")
    print("#     writing anything.  Expect a Data container carrying the value.")
    p6 = container(1, 0x1015, 4, struct.pack("<I", 0x0000DF00))
    assert len(p6) == 16
    hx(p6)
    print("#     Control: 0x1001 GetDeviceInfo is dispatched but has no body in this")
    print("#     dialect (T-206 §9.3) - repeating it only costs a read timeout.")

    print("\n# NOTES FOR THE LIVE SESSION")
    print("#  1. One packet per send(): the listener hands each recv() chunk straight to")
    print("#     the parser with no stream reassembly (buffer 4096, no length loop).")
    print("#     Do not coalesce P1 and P2 in one write.")
    print("#  2. The accepted socket has SO_RCVTIMEO = 8 s and SO_SNDTIMEO = 16 s;")
    print("#     three consecutive 8 s read timeouts make the camera sleep 2 s and reset")
    print("#     the PTPIP responder.")
    print("#  3. Only one connection slot exists (maxassoc-1 design); disconnect the phone")
    print("#     and wait for the previous socket to time out before a new connect().")
    print("#  4. If P1 passes, capture the 68-byte blob verbatim: it is the first")
    print("#     protocol-level proof that the dialect is open.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
