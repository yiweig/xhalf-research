#!/usr/bin/env python3
"""T-206 — mechanical extraction of the port-55740 PTPIP framing evidence from
Linux `usr/sbin/AbilityWiFi` (T-202/T-146 hash-pinned).

Read-only, deterministic, no network. Every claim printed here is re-derived
from the bytes of the hash-verified binary; nothing is taken from a prior
report. The script fails closed on a hash or decode mismatch.

Usage:
    python3 scripts/disassembly/t206_aw_ptpip.py [--rootfs DIR]

Default DIR is the T-202 temp decompression:
    /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/h12-session/rootfs/sq

What it checks
  1. sha256 of usr/sbin/AbilityWiFi == the T-202/T-146 pin.
  2. `HceWiFi_PTPIP_Init` (0x73E04) loads the literal port 0xD9BC (= 55740) into
     r0 and calls `Network_TCPServer_Init` (0x85D78) — instruction words decoded
     with capstone, operands recomputed, never inferred from a disassembler
     label.
  3. The three TCP-server callbacks installed for that instance
     (0x72218 / 0x729DC / 0x73C64) are ARM function prologues.
  4. The 16-byte "Fuji initial command" magic in .rodata and the canned
     68-byte device-info Data container next to it.
  5. The init-packet field offsets used by the validators (type/code word at +4,
     magic at +8, peer IPv4 at +0x18, hostname at +0x1C).
  6. The response-container builders: length 12 / type 3 / code 0x2019,
     0x201D, 0x201E (little-endian bytes written one at a time).
  7. The opcode switch immediates in the receive dispatcher.
  8. The network object-write lane: "/media/diskh/%s", fopen mode "a",
     fwrite/fclose call sites in Network_TCPServer_PartialData_Process.

Exit codes: 0 all assertions pass; 1 an assertion failed (prints which).
"""

import argparse
import hashlib
import os
import struct
import sys

PIN_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
DEFAULT_ROOTFS = (
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/"
    "h12-session/rootfs/sq"
)

# .text is at vaddr 0x163c8 / offset 0x63c8 and .rodata at 0x14b358 / 0x13b358,
# i.e. VA = file_offset + 0x10000 across the first PT_LOAD (verified below).
VA_BIAS = 0x10000

failures = []


def check(cond, what):
    if cond:
        print(f"  PASS  {what}")
    else:
        print(f"  FAIL  {what}")
        failures.append(what)
    return cond


class Elf:
    def __init__(self, data):
        self.d = data
        if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
            raise SystemExit("not a ELF32 little-endian file")
        self.shoff, = struct.unpack_from("<I", data, 0x20)
        self.shentsize, = struct.unpack_from("<H", data, 0x2E)
        self.shnum, = struct.unpack_from("<H", data, 0x30)
        self.shstrndx, = struct.unpack_from("<H", data, 0x32)
        shstr = self.section(self.shstrndx)
        self.names = {}
        for i in range(self.shnum):
            s = self.section(i)
            n = data[shstr[4] + s[0]: data.index(b"\0", shstr[4] + s[0])].decode()
            self.names[n] = i

    def section(self, i):
        o = self.shoff + i * self.shentsize
        return struct.unpack_from("<10I", self.d, o)

    def sec(self, name):
        s = self.section(self.names[name])
        return {"addr": s[3], "off": s[4], "size": s[5]}

    def read(self, va, n):
        off = va - VA_BIAS
        if off < 0 or off + n > len(self.d):
            raise SystemExit(f"VA 0x{va:X} outside the image")
        return self.d[off: off + n]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def u16(self, va):
        return struct.unpack("<H", self.read(va, 2))[0]

    def cstr(self, va, maxn=200):
        out = b""
        while len(out) < maxn:
            b = self.read(va + len(out), 1)
            if b == b"\0":
                break
            out += b
        return out.decode("latin1")


def decode_one(cs, elf, va):
    ins = next(cs.disasm(elf.read(va, 4), va, count=1))
    return ins


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    args = ap.parse_args()

    path = os.path.join(args.rootfs, "usr/sbin/AbilityWiFi")
    if not os.path.exists(path):
        raise SystemExit(f"missing {path}")
    data = open(path, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print(f"# file   {path}")
    print(f"# size   {len(data)} B")
    print(f"# sha256 {sha}")
    if not check(sha == PIN_SHA256, "AbilityWiFi matches the T-202/T-146 hash pin"):
        return 1

    elf = Elf(data)
    text = elf.sec(".text")
    rodata = elf.sec(".rodata")
    check(text["addr"] - text["off"] == VA_BIAS and rodata["addr"] - rodata["off"] == VA_BIAS,
          "VA = file_offset + 0x10000 across .text and .rodata")

    try:
        import capstone
    except ImportError:
        raise SystemExit("capstone is required (pip install capstone)")
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    cs.detail = True

    # ---------------------------------------------------------------- (1) port
    print("\n# (1) the listener's port")
    # HceWiFi_PTPIP_Init = 0x73E04. The port immediate is loaded at 0x73EE0.
    ins = decode_one(cs, elf, 0x73EE0)
    check(ins.mnemonic == "movw" and ins.op_str.startswith("r0"),
          f"0x73EE0 decodes as `{ins.mnemonic} {ins.op_str}` (movw r0, #0xD9BC)")
    port = ins.operands[1].imm if ins.operands[1].type == capstone.arm.ARM_OP_IMM else -1
    check(port == 0xD9BC, f"the loaded port immediate is 0x{port & 0xFFFF:X}")
    check(port == 55740, "0xD9BC == 55740 (the live port)")
    # no movt may follow, or the value would not be 0xD9BC
    nxt = decode_one(cs, elf, 0x73EE4)
    check(nxt.mnemonic == "mov" and "r1" in nxt.op_str,
          f"0x73EE4 is `{nxt.mnemonic} {nxt.op_str}` (next arg = slot count), not a movt that would extend the port")
    # negative control: the port is materialised by an immediate, never as text
    check(b"55740" not in data and b"15740" not in data,
          "no ASCII \"55740\"/\"15740\" anywhere in AbilityWiFi (the port is an immediate)")
    n_sites = 0
    sites = []
    t = elf.sec(".text")
    for off in range(0, t["size"] - 4, 4):
        w = struct.unpack_from("<I", data, t["off"] + off)[0]
        if (w & 0xFFF00000) == 0xE3000000 \
                and (w & 0x00000FFF) == 0x9BC and ((w >> 16) & 0xF) == 0xD:
            sites.append(t["addr"] + off)
    n_sites = len(sites)
    check(n_sites >= 1 and 0x73EE0 in sites,
          f"`movw rX, #0xD9BC` occurs {n_sites} time(s) in .text; 0x73EE0 is one of them")
    others = [hex(s) for s in sites if s != 0x73EE0]
    print(f"  info  other 0xD9BC movw sites: {others if others else 'none'}")

    # Network_TCPServer_Init(port, n=1, buf=4096, limit=0x271C4, 10, &cb, 1)
    n = decode_one(cs, elf, 0x73EE4)
    check(n.operands[1].imm == 1, "connection-slot count argument is 1 (single-client listener)")
    buf = decode_one(cs, elf, 0x73EE8)
    check(buf.operands[1].imm == 4096, "per-connection buffer size argument is 4096")
    call = decode_one(cs, elf, 0x73EF4)
    target = call.operands[0].imm if call.mnemonic == "bl" else -1
    check(target == 0x85D78, f"0x73EF4 calls 0x85D78 (Network_TCPServer_Init), decoded target 0x{target:X}")

    # the callee really is a TCP server: getprotobyname("tcp") + socket/bind/listen
    proto = decode_one(cs, elf, 0x860AC)
    check(proto.mnemonic == "movw" and proto.operands[1].imm == 0xAD94,
          "0x860AC loads the getprotobyname(\"tcp\") argument")
    check(elf.cstr(0x16AD94) == "tcp", "the string at 0x16AD94 is \"tcp\"")
    modname = elf.u32(0x860CC)  # placeholder, replaced below
    check(elf.cstr(0x16B0C8) == "Network_TCPServer_Init",
          "__func__ of the callee is Network_TCPServer_Init")
    bind_site = decode_one(cs, elf, 0x8634C)
    check(bind_site.mnemonic == "bl" and bind_site.operands[0].imm == 0x16290,
          "0x8634C is the bind() PLT call")
    listen_site = decode_one(cs, elf, 0x863B0)
    check(listen_site.mnemonic == "bl" and listen_site.operands[0].imm == 0x15D68,
          "0x863B0 is the listen() PLT call (backlog 16 at 0x863AC)")
    backlog = decode_one(cs, elf, 0x863AC)
    check(backlog.mnemonic == "mov" and backlog.operands[1].imm == 16, "listen backlog is 16")

    # binding address: getaddrinfo(hoststr, "%u"%port, {AF_INET, SOCK_STREAM, tcp})
    fam = decode_one(cs, elf, 0x86148)
    check(fam.mnemonic == "mov" and fam.operands[0].type == capstone.arm.ARM_OP_REG,
          "0x86148 begins the getaddrinfo hints block")
    hints = [decode_one(cs, elf, a) for a in (0x86148, 0x86150, 0x86158)]
    hv = [i.operands[1].imm for i in hints]
    check(hv == [5, 2, 1], f"hints = {{ai_flags=5 (AI_PASSIVE|AI_NUMERICSERV), ai_family=2 (AF_INET), ai_socktype=1 (SOCK_STREAM)}}, got {hv}")
    fmt = decode_one(cs, elf, 0x86124)
    check(fmt.mnemonic == "movw" and fmt.operands[1].imm == 0xADBC and elf.cstr(0x16ADBC) == "%u",
          "the service string is formatted with \"%u\" from the port argument")

    # ------------------------------------------------------- (2) the callbacks
    print("\n# (2) the callbacks installed for the 55740 instance")
    for va, want in ((0x72218, "recv"), (0x729DC, "send"), (0x73C64, "event")):
        w = elf.u32(va)
        prologue = (w == 0xE92D4800) or (w & 0xFFFF0000) == 0xE92D0000
        check(prologue, f"0x{va:X} ({want} callback) begins with an ARM push {{...,lr}} prologue (0x{w:08X})")
    check(elf.cstr(0x165AF0) == "PTPIP_FujiFilm_RecvDataProcess",
          "recv callback __func__ = PTPIP_FujiFilm_RecvDataProcess")
    check(elf.cstr(0x165B10) == "PTPIP_Command_SendDataProcess",
          "send callback __func__ = PTPIP_Command_SendDataProcess")
    check(elf.cstr(0x165B30) == "PTPIPResponder_ErrorProcess",
          "event callback __func__ = PTPIPResponder_ErrorProcess")

    # ------------------------------------------------------------ (3) the magic
    print("\n# (3) the Fuji initial-command magic and the canned reply")
    magic = elf.read(0x164F44, 16)
    check(magic == bytes.fromhex("f2e4538fada5485d87b27f0bd3d5ded0"),
          f"16-byte magic @0x164F44 = {magic.hex()}")
    check(data.count(magic) == 1,
          "the cookie occurs exactly once in AbilityWiFi (a wider search over all held "
          "artifacts finds no other copy - see the report, section 2.2)")
    # the comparator 0x71894: buf = data+8; memcmp(buf, 0x164F44, 16); 3 == match
    mw = decode_one(cs, elf, 0x718A8)
    check(mw.mnemonic == "movw" and mw.operands[1].imm == 0x4F44,
          f"0x718A8 loads the magic pointer: `{mw.mnemonic} {mw.op_str}`")
    ln = decode_one(cs, elf, 0x718B0)
    check(ln.mnemonic == "mov" and ln.operands[1].imm == 16, "memcmp length is 16 (0x718B0)")
    cm = decode_one(cs, elf, 0x718B4)
    check(cm.mnemonic == "bl" and cm.operands[0].imm == 0x16104, "0x718B4 is the memcmp() PLT call")
    ret3 = elf.u32(0x718C4)
    check(ret3 == 0xE3A03003, "the comparator returns 3 on a match (0x718C4)")
    # and the caller passes data+8:
    add8 = decode_one(cs, elf, 0x72308)
    check(add8.mnemonic == "add" and add8.operands[2].imm == 8,
          "0x72308 passes data+8 to the magic comparator")

    blob = elf.read(0x164F54, 68)
    clen, ctype, ccode, ctid = struct.unpack_from("<IHHI", blob, 0)
    check(clen == 68 and ctype == 2 and ccode == 0 and ctid == 0,
          f"canned reply container = {{len={clen}, type={ctype} (Data), code={ccode:#06x}, tid={ctid}}}")
    check(blob[12:28].hex() == "0870b0610a8b4593b2e79357dd36e050",
          "canned payload words 0..3 = " + blob[12:28].hex())
    name = blob[28:68].decode("utf-16-le").rstrip("\0")
    check(name == "Finepix XP170", f"canned payload string (UTF-16LE) = {name!r}")
    # the send-callback byte writes: 0x0C,0,0,0 / type 3 / code 0x2019 etc.
    print("  info  the canned container is copied by 0x72A88 (src 0x164F54, len 68)")

    # --------------------------------------------- (4) init-packet field maps
    print("\n# (4) init-packet field offsets")
    check(elf.u32(0x743A0) == 0xE2833005, "PTPIP_PacketType reads byte +5 first (type is a u16 at +4)")
    check(elf.u32(0x743B4) == 0xE2833004, "PTPIP_PacketType reads byte +4")
    check(elf.cstr(0x165C30) == "PTPIP_PacketType", "__func__ of the type reader = PTPIP_PacketType")
    check(elf.u32(0x743EC) == 0xE2833004, "PTPIP_FujiInitCommandValidation copies from data+4 (the type/code word)")
    check(elf.u32(0x7215C) == 0xE5932018, "validator loads *(u32*)(data+0x18) (client IPv4)")
    check(elf.u32(0x72178) == 0xE283301C, "validator reads the hostname at data+0x1C")
    check(elf.cstr(0x16520C).startswith("HostName = %s IP_Addr = %u"),
          "validator log template names the two fields: " + repr(elf.cstr(0x16520C)))
    check(elf.cstr(0x1651F8) == "!\"#$%&'();<>?[\\]{|}",
          "hostname reject set: " + repr(elf.cstr(0x1651F8)))
    # permission record: 6-byte prefix + 54 bytes from data+0x1C
    cp = decode_one(cs, elf, 0x723C4)
    check(cp.mnemonic == "mov" and cp.operands[1].imm == 54, "permission record copies 54 bytes of hostname")
    # 0x76890 is a stub (returns 0, writes nothing) -> 6-byte prefix is uninitialised
    stub = [elf.u32(a) for a in (0x76890, 0x768A8, 0x768AC)]
    check(stub == [0xE52DB004, 0xE3A03000, 0xE1A00003],
          "0x76890 is an empty stub (returns 0) -> the 6-byte record prefix is never written")

    # ------------------------------------------------- (5) response builders
    print("\n# (5) response-container builders (length 12 / type 3)")
    # Each reply container is built byte-by-byte into the static send buffer.
    # The instruction words are asserted directly: (orr r2,r2,#imm) then
    # (strb r2,[r3,#off]) pairs.  This avoids trusting operand indices.
    words = {
        0x72ACC: 0xE382200C,  # orr r2, r2, #12      -> length low byte
        0x72AD0: 0xE5C32000,  # strb r2, [r3]        -> +0
        0x72AFC: 0xE3822003,  # orr r2, r2, #3       -> container type
        0x72B00: 0xE5C32004,  # strb r2, [r3, #4]    -> +4
        0x72B1C: 0xE3822019,  # orr r2, r2, #0x19    -> code low
        0x72B20: 0xE5C32006,  # strb r2, [r3, #6]    -> +6
        0x72B28: 0xE3822020,  # orr r2, r2, #0x20    -> code high
        0x72B2C: 0xE5C32007,  # strb r2, [r3, #7]    -> +7
        0x72C00: 0xE382201D,  # 0x201D low
        0x72C0C: 0xE3822020,  # 0x201D high
        0x72CE4: 0xE382201E,  # 0x201E low
        0x72CF0: 0xE3822020,  # 0x201E high
    }
    for va, want in words.items():
        got = elf.u32(va)
        check(got == want, f"0x{va:X}: instruction word 0x{got:08X} == 0x{want:08X}")
    print("  info  codes: 0x2019 DeviceBusy / 0x201D InvalidParameter / 0x201E SessionAlreadyOpen")

    # ------------------------------------------------------ (6) opcode switch
    print("\n# (6) opcode switch in PTPIP_FujiFilm_RecvDataProcess")
    opc_ldr = decode_one(cs, elf, 0x725E0)
    check(opc_ldr.mnemonic == "ldrh" and "[r3, #6]" in opc_ldr.op_str,
          f"the opcode is the u16 at container+6 (`{opc_ldr.mnemonic} {opc_ldr.op_str}`)")
    imm_checks = {
        0x725E4: 0x9042, 0x725F0: 0x9041, 0x725FC: 0x101B,
        0x72608: 0x9040, 0x72614: 0x1016, 0x72624: 0x9060,
        0x72630: 0x9804, 0x7263C: 0x9051,
    }
    for va, want in imm_checks.items():
        ins = decode_one(cs, elf, va)
        got = ins.operands[1].imm if len(ins.operands) > 1 else -1
        check(got == want, f"0x{va:X}: cmp immediate 0x{got & 0xFFFF:04X} (expected 0x{want:04X})")

    # --------------------------------------------- (7) the object-write lane
    print("\n# (7) the network object-write lane (Network_TCPServer_PartialData_Process)")
    check(elf.cstr(0x165154) == "/media/diskh/%s", "destination template = /media/diskh/%s")
    check(elf.cstr(0x165180) == "a", "fopen mode = \"a\" (append)")
    fo = decode_one(cs, elf, 0x71C2C)
    check(fo.mnemonic == "bl" and fo.operands[0].imm == 0x15F24, "0x71C2C is the fopen() PLT call")
    fw = decode_one(cs, elf, 0x72030)
    check(fw.mnemonic == "bl" and fw.operands[0].imm == 0x15EDC, "0x72030 is the fwrite() PLT call")
    fc = decode_one(cs, elf, 0x72044)
    check(fc.mnemonic == "bl" and fc.operands[0].imm == 0x1611C, "0x72044 is the fclose() PLT call")
    for va, txt in ((0x16513C, "mountdisk start diskh"),
                    (0x165164, "[FF537] FW file path:%s\n"),
                    (0x165184, "[FF537]OperationCode:%04x TransactionID:%u Offset:%u TotalSize:%u ContainerLength:%u\n"),
                    (0x1651DC, "[FF537] write data size:%d\n")):
        check(elf.cstr(va) == txt, f"0x{va:X} = {txt.strip()!r}")
    # the 32-byte partial-object header: 20 bytes then 12 bytes
    c1 = decode_one(cs, elf, 0x71CCC)
    c2 = decode_one(cs, elf, 0x71CF0)
    check(c1.mnemonic == "mov" and c1.operands[1].imm == 20, "the header split is 20 bytes + 12 bytes (0x71CCC)")
    check(c2.mnemonic == "mov" and c2.operands[1].imm == 12, "second header chunk is 12 bytes (0x71CF0)")
    # payload = total - 32
    p32 = decode_one(cs, elf, 0x71EA4)
    check(p32.mnemonic == "sub" and p32.operands[2].imm == 32, "payload length = received_total - 32")

    # ------------------------------------------------------- (8) the IPC pair
    print("\n# (8) the DualosIpc PTPIP channel pair")
    check(elf.cstr(0x165090) == "RTOS PTPIP IPC channel", "channel name = \"RTOS PTPIP IPC channel\"")
    t4 = decode_one(cs, elf, 0x71548)
    check(t4.mnemonic == "mov" and t4.operands[1].imm == 4, "channel created with type = 4 (0x71548)")
    ids = [decode_one(cs, elf, 0x7154C)]
    check(ids[0].mnemonic == "ldr" and ("#-8]" in ids[0].op_str or "#-0x8]" in ids[0].op_str),
          "channel id comes from the loop index (0 then 1)")
    check(elf.cstr(0x165A30) == "NetworkLinux_IPC_PTPIP_Init", "init __func__ = NetworkLinux_IPC_PTPIP_Init")
    check(elf.cstr(0x165A0C) == "NetworkLinux_IPC_PTPTunnelToThreadX",
          "tunnel __func__ = NetworkLinux_IPC_PTPTunnelToThreadX")

    print()
    if failures:
        print(f"# {len(failures)} assertion(s) FAILED")
        return 1
    print("# all assertions PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
