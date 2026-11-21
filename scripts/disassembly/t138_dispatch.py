#!/usr/bin/env python3
"""T-138: is the `0x1C6D71` gate settable through a *reachable* dispatch of
the table-registered function `0x52E30`?

Scope: `AbilityWiFi` (squashfs-side Linux ELF) from the approved 2.00 SquashFS
slice.  Read-only; no device, no network, no emulation, no APP/UPD bytes.

Every assertion below is made against raw little-endian instruction words with
explicit masks (BLARE-style A32 bit-field decoders implemented here).  Capstone
was used interactively for disassembly display only; it is not imported.

Design constraints
------------------
* Fail closed on the SquashFS slice SHA-256 *and* the extracted `AbilityWiFi`
  SHA-256 (and its expected size) before any analysis.
* Bounded: only .text/.rodata/.data/.bss metadata plus the cited functions.
* Claim IDs match `research/disassembly/T-138-second-write-edge-dispatch.md`.

Run:
    python3 scripts/disassembly/t138_dispatch.py
Exit code 0 iff every check passes.

The extracted rootfs lives outside the repo:
    /private/var/folders/.../T/opencode/abilitywifi-t138/rootfs
Override with T138_ROOTFS=/path/to/rootfs (the binary hash is still enforced).
"""
import bisect
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

SLICE_PATH = os.path.join(
    REPO, "firmware", "extracted", "2.00",
    "squashfs_0x86C3D20-0x8FD2820.bin")
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344

DEFAULT_ROOTFS = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
                  "T/opencode/abilitywifi-t138/rootfs")
ROOTFS = os.environ.get("T138_ROOTFS", DEFAULT_ROOTFS)
BINARY_PATH = os.path.join(ROOTFS, "usr", "sbin", "AbilityWiFi")
BINARY_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BINARY_SIZE = 1718936

# ---------------------------------------------------------------- utilities


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


CHECKS = []


def check(cid, name, cond, detail=""):
    ok = bool(cond)
    CHECKS.append((cid, name, ok, detail))
    print("%s  %-6s %s%s" % ("PASS" if ok else "FAIL", cid, name,
                             "" if ok else "  <<< " + str(detail)))
    return ok


# ---------------------------------------------------------------- ELF reader


class Elf:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 1:
            raise SystemExit("FATAL: not ELF32 LSB")
        self.e_type, self.e_machine = struct.unpack_from("<HH", d, 0x10)
        self.entry = struct.unpack_from("<I", d, 0x18)[0]
        shoff = struct.unpack_from("<I", d, 0x20)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
        self.sections = []
        for i in range(shnum):
            o = shoff + i * shentsize
            (name, typ, flags, addr, off, size, link, info,
             align, entsize) = struct.unpack_from("<IIIIIIIIII", d, o)
            self.sections.append(dict(idx=i, name_off=name, type=typ,
                                      flags=flags, addr=addr, off=off,
                                      size=size, link=link, info=info,
                                      entsize=entsize))
        shstr = self.sections[shstrndx]
        for s in self.sections:
            s["name"] = self._cstr(shstr["off"] + s["name_off"])
        self.by = {s["name"]: s for s in self.sections}

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode("latin-1")

    def sec(self, name):
        return self.by[name]

    def va_to_off(self, va):
        for s in self.sections:
            if (s["type"] != 8 and s["off"]
                    and s["addr"] <= va < s["addr"] + s["size"]):
                return s["off"] + (va - s["addr"])
        return None

    def read(self, va, n):
        o = self.va_to_off(va)
        if o is None:
            raise KeyError(hex(va))
        return self.data[o:o + n]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def cstr_at(self, va, maxlen=256):
        o = self.va_to_off(va)
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + maxlen)
        if end < 0:
            return None
        return self.data[o:end].decode("latin-1")


def build_plt(e):
    """name -> PLT stub VA (PLT0 = 20 B, entries = 12 B)."""
    ds = e.sec(".dynsym")
    strtab = e.sections[ds["link"]]
    syms = []
    for j in range(ds["size"] // 16):
        n, _val, _sz, inf, _oth, shndx = struct.unpack_from(
            "<IIIBBH", e.data, ds["off"] + j * 16)
        end = e.data.index(b"\0", strtab["off"] + n)
        syms.append(e.data[strtab["off"] + n:end].decode("latin-1"))
    rel = e.sec(".rel.plt")
    base = e.sec(".plt")["addr"] + 20
    name2stub = {}
    for j in range(rel["size"] // 8):
        info = struct.unpack_from("<I", e.data, rel["off"] + j * 8 + 4)[0]
        name2stub[syms[info >> 8]] = base + 12 * j
    return name2stub


# ------------------------------------------------------- A32 raw decoders
# (cond = 0xE for the unconditional forms used here)

def is_bl(w):
    return (w >> 28) == 0xE and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1


def is_b(w):
    return (w >> 28) == 0xE and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 0


def branch_target(w, pc):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return (pc + 8 + (imm << 2)) & 0xFFFFFFFF


def is_movw(w):
    return ((w >> 20) & 0xFF) == 0x30 and (w >> 28) != 0xF


def is_movt(w):
    return ((w >> 20) & 0xFF) == 0x34 and (w >> 28) != 0xF


def movw_imm(w):
    return ((w >> 4) & 0xF000) | (w & 0xFFF)


def is_ldr_lit(w):
    if (w >> 28) == 0xF:
        return False
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0:
        return False
    if ((w >> 24) & 1) != 1 or ((w >> 20) & 1) != 1:  # P=1, L=1
        return False
    return True


def ldr_lit_target(w, pc):
    base = (pc + 8) & ~3
    imm = w & 0xFFF
    return base + imm if (w >> 23) & 1 else base - imm


def is_blx_reg(w):
    return (w & 0x0FFFFFF0) == 0x012FFF30


def decode_ldrstr(w):
    """Decode single-register LDR/STR (immediate or register offset)."""
    if (w >> 28) == 0xF or ((w >> 26) & 3) != 1:
        return None
    return dict(I=(w >> 25) & 1, P=(w >> 24) & 1, U=(w >> 23) & 1,
                B=(w >> 22) & 1, W=(w >> 21) & 1, L=(w >> 20) & 1,
                Rn=(w >> 16) & 0xF, Rd=(w >> 12) & 0xF, imm=w & 0xFFF)


# ---------------------------------------------------------------- analysis


def verify_inputs():
    if not os.path.exists(SLICE_PATH):
        raise SystemExit("FATAL: missing SquashFS slice %s" % SLICE_PATH)
    sh = sha256_file(SLICE_PATH)
    if sh != SLICE_SHA256:
        raise SystemExit("FATAL: slice SHA-256 %s != %s" % (sh, SLICE_SHA256))
    sz = os.path.getsize(SLICE_PATH)
    if sz != SLICE_SIZE:
        raise SystemExit("FATAL: slice size %d != %d" % (sz, SLICE_SIZE))
    if not os.path.exists(BINARY_PATH):
        raise SystemExit("FATAL: missing %s\n"
                         "Re-extract with:\n"
                         "  unsquashfs -no-xattrs -no-progress -d %s %s\n"
                         % (BINARY_PATH, ROOTFS, SLICE_PATH))
    bh = sha256_file(BINARY_PATH)
    if bh != BINARY_SHA256:
        raise SystemExit("FATAL: AbilityWiFi SHA-256 %s != %s"
                         % (bh, BINARY_SHA256))
    bsz = os.path.getsize(BINARY_PATH)
    if bsz != BINARY_SIZE:
        raise SystemExit("FATAL: AbilityWiFi size %d != %d" % (bsz, BINARY_SIZE))
    return sh, bh


def main():
    print("T-138 dispatch / gate analysis")
    print("slice : %s" % SLICE_PATH)
    print("binary: %s" % BINARY_PATH)
    sh, bh = verify_inputs()
    print("slice sha256  = %s" % sh)
    print("binary sha256 = %s" % bh)
    print()

    e = Elf(BINARY_PATH)
    name2stub = build_plt(e)
    stub2name = {v: k for k, v in name2stub.items()}

    text = e.sec(".text")
    text_lo = text["addr"]
    text_hi = text["addr"] + text["size"]
    words = [struct.unpack_from("<I", e.data, text["off"] + 4 * k)[0]
             for k in range(text["size"] // 4)]

    def W(va):
        return e.u32(va)

    def S(va, n=80):
        return e.cstr_at(va, n)

    # ------------------------------------------------------------ C0: identity
    check("C0.1", "ELF is ET_EXEC / EM_ARM / LSB",
          e.e_type == 2 and e.e_machine == 40, (e.e_type, e.e_machine))
    check("C0.2", "address model: .text and .rodata file_offset = VA-0x10000",
          text["addr"] - text["off"] == 0x10000
          and e.sec(".rodata")["addr"] - e.sec(".rodata")["off"] == 0x10000,
          (text["addr"] - text["off"],
           e.sec(".rodata")["addr"] - e.sec(".rodata")["off"]))
    bss = e.sec(".bss")
    check("C0.3", "0x1C6D71 lies in .bss (no file backing: runtime-initialised)",
          bss["addr"] <= 0x1C6D71 < bss["addr"] + bss["size"]
          and e.va_to_off(0x1C6D71) is None,
          hex(bss["addr"]))

    # ------------------------------------------------- C1: table layout / key
    TABLE_BASE = 0x14FA30
    check("C1.1", "table base 0x14FA30 materialised by the dispatcher",
          [0x21CC4, 0x21D14, 0x21D4C] == sorted(
              va for va, val in movwide_pairs(words, text_lo)
              if val == TABLE_BASE),
          "movw/movt sites")
    entries = []
    for i in range(64):
        nombre = W(TABLE_BASE + 8 * i)
        fn = W(TABLE_BASE + 8 * i + 4)
        if nombre == 0:
            break
        entries.append((TABLE_BASE + 8 * i, nombre, fn))
    check("C1.2", "table is a {char *name; fn} array, names ascending in .rodata",
          len(entries) == 21
          and all(0x14B358 <= nm < 0x19C6BF for _, nm, _ in entries)
          and all(nm < entries[k + 1][1] for k, (_, nm, _) in enumerate(entries[:-1]))
          and all(0x163C8 <= fn < 0x14B344 for _, _, fn in entries),
          len(entries))
    check("C1.3", "NULL-name terminator at 0x14FAD8",
          W(TABLE_BASE + 8 * len(entries)) == 0
          and TABLE_BASE + 8 * len(entries) == 0x14FAD8,
          hex(TABLE_BASE + 8 * len(entries)))
    slot = [x for x in entries if x[2] == 0x52E30]
    check("C1.4", "0x52E30 is registered exactly once, as slot 0x14FA90 "
          "(fn word 0x14FA94)",
          len(slot) == 1 and slot[0][0] == 0x14FA90
          and W(0x14FA94) == 0x52E30, slot)
    key_va = slot[0][1]
    check("C1.5", "slot key is the C string \"json\" at 0x14F9E8",
          key_va == 0x14F9E8 and S(key_va) == "json", (hex(key_va), S(key_va)))
    check("C1.6", "0x52E30 appears nowhere else in any data section",
          [hex(va) for va, val in data_words(e) if val == 0x52E30]
          == ["0x14fa94"],
          [hex(va) for va, val in data_words(e) if val == 0x52E30])
    check("C1.8", "no data-section word points at the table base (no self-pointer)",
          [hex(a) for a, x in data_words(e) if x == TABLE_BASE] == [])
    # Control: the reverse (fn,name) pairing would have read "btinit".
    check("C1.7", "control: reverse pairing would mislabel 0x52E30 as \"btinit\"",
          S(W(0x14FA98)) == "btinit")

    # -------------------------------------------------------- C2: dispatcher
    check("C2.1", "0x21C5C is the scalar-scan dispatcher (prologue)",
          W(0x21C5C) == 0xE92D4800)
    check("C2.2", "dispatcher materialises 0x14FA30 three times",
          W(0x21CC4) == 0xE30F3A30 and W(0x21CC8) == 0xE3403014
          and W(0x21D14) == 0xE30F3A30 and W(0x21D18) == 0xE3403014
          and W(0x21D4C) == 0xE30F3A30 and W(0x21D50) == 0xE3403014)
    check("C2.3", "name load uses stride 8: ldr r2,[r3,r2,lsl #3]",
          W(0x21CD0) == 0xE7932182 and W(0x21D58) == 0xE7933182)
    check("C2.4", "name compared with strcmp (PLT 0x163B0)",
          is_bl(W(0x21CE0)) and branch_target(W(0x21CE0), 0x21CE0) == 0x163B0
          and stub2name.get(0x163B0) == "strcmp")
    check("C2.5", "fn is at slot+4 and called with blx r3",
          W(0x21D20) == 0xE3A02004 and W(0x21D2C) == 0xE0833002
          and W(0x21D30) == 0xE5933000 and W(0x21D38) == 0xE12FFF33)
    check("C2.6", "the dispatched argument is the token remainder, not the raw line",
          W(0x21CF8) == 0xEBFFD167
          and branch_target(W(0x21CF8), 0x21CF8) == 0x1629C  # strlen
          and W(0x21D04) == 0xE2833001 and W(0x21D0C) == 0xE0823003
          and stub2name.get(0x1629C) == "strlen")
    check("C2.7", "first token is parsed with sscanf(\"%15s\")",
          W(0x21CB0) == 0xE30F1AE0 and W(0x21CB4) == 0xE3401014
          and S(0x14FAE0) == "%15s"
          and is_bl(W(0x21CBC))
          and branch_target(W(0x21CBC), 0x21CBC) == 0x16284
          and stub2name.get(0x16284) == "sscanf")
    check("C2.8", "dispatcher has exactly two direct-BL callers",
          call_sites(words, text_lo, 0x21C5C) == [0x5D4E0, 0x70B44],
          call_sites(words, text_lo, 0x21C5C))
    check("C2.9", "unknown command falls through to 0x21C30 logging tag",
          branch_target(W(0x21D68), 0x21D68) == 0x21C30
          and S(0x14F978) == "[WiFiMonitor_Main] [%s]\n")

    # -------------------------------------------- C3: setter & arg provenance
    check("C3.1", "0x52E30 parses four hex fields with sscanf(\"%x %x %x %x\")",
          W(0x52E74) == 0xE3081E80 and W(0x52E78) == 0xE3401015
          and S(0x158E80) == "%x %x %x %x" and W(0x52E7C) == 0xEBFF0D00
          and branch_target(W(0x52E7C), 0x52E7C) == 0x16284)
    check("C3.2", "argument byte comes from sscanf slot [fp,#-0x14]",
          W(0x52E58) == 0xE24B2010 and W(0x52E5C) == 0xE24B3014
          and W(0x52E60) == 0xE24B1018 and W(0x52E64) == 0xE58D1000
          and W(0x52E68) == 0xE24B101C and W(0x52E6C) == 0xE58D1004
          and W(0x52E40) == 0xE3A03000 and W(0x52E44) == 0xE50B3014)
    stores = [va for va in range(0x52E30, 0x53228, 4)
              if (W(va) & 0xFFFF0FFF) in (0xE50B0014, 0xE54B0014)]
    check("C3.3", "only store to [fp,#-0x14] in the function is the zero-init",
          stores == [0x52E44], [hex(x) for x in stores])
    check("C3.4", "case 0x100 selects the debug-flag branch",
          W(0x52EE0) == 0xE3530C01 and W(0x52EE4) == 0x0A000096
          and branch_target(W(0x52EE4), 0x52EE4) == 0x53144)
    check("C3.5", "0x1C6D71 is read, then written from the uxtb of [fp,#-0x14]",
          W(0x53144) == 0xE3063D71 and W(0x53148) == 0xE340301C
          and W(0x5314C) == 0xE5D33000
          and W(0x5317C) == 0xE51B3014 and W(0x53180) == 0xE6EF2073
          and W(0x53184) == 0xE3063D71 and W(0x53188) == 0xE340301C
          and W(0x5318C) == 0xE5C32000)
    d = decode_ldrstr(W(0x5318C))
    check("C3.6", "0x5318C decodes as STRB r2,[r3] (byte-width store)",
          d and d["I"] == 0 and d["P"] == 1 and d["U"] == 1 and d["B"] == 1
          and d["W"] == 0 and d["L"] == 0 and d["Rn"] == 3 and d["Rd"] == 2
          and d["imm"] == 0, d)
    check("C3.7", "debug message at the setter names it a switch",
          S(0x158FC0) == "Switch debug flag to %d\n", S(0x158FC0))

    # ------------------------------------- C4: network reachability (negative)
    starts, edges = build_graph(words, text_lo, text_hi, e)
    seeds = [0x72218, 0x729DC, 0x73C64, 0x740C8, 0x50A78, 0x52138,
             0x519D4, 0x5C0D0]
    reach = bfs(seeds, edges, text_lo, text_hi)
    check("C4.1", "positive control: BFS from seeds reaches the write-side chain",
          {0x50A78, 0x59958, 0x2EDB0} <= reach, sorted(hex(x) for x in (reach & {0x59958, 0x2EDB0})))
    check("C4.2", "BFS from the T-137 seed set never reaches 0x21C5C",
          0x21C5C not in reach, len(reach))
    check("C4.3", "BFS from the T-137 seed set never reaches 0x52E30",
          0x52E30 not in reach)
    broad = [0x5B664, 0x384D4, 0x48A20, 0x73E04, 0x85D78, 0x854F0,
             0x84DC0, 0x84AFC] + seeds
    reach2 = bfs(broad, edges, text_lo, text_hi)
    check("C4.4", "BFS from a broader HTTP/PTP-IP entry set never reaches the dispatcher",
          0x21C5C not in reach2 and 0x52E30 not in reach2, len(reach2))
    check("C4.5", "only two .text addresses materialise 0x21C5C (the two BL callers)",
          [va for va, t in call_sites_pairs(words, text_lo) if t == 0x21C5C]
          == [0x5D4E0, 0x70B44]
          and not any(v == 0x21C5C for _, v in movwide_pairs(words, text_lo))
          and not any(v == 0x21C5C for _, v in ldr_literals(e, words, text_lo)))
    check("C4.6", "0x5D480 is materialised only at 0x5D68C (channel config)",
          [hex(va) for va, v in movwide_pairs(words, text_lo) if v == 0x5D480]
          == ["0x5d68c"]
          and not any(v == 0x5D480 for _, v in ldr_literals(e, words, text_lo))
          and [hex(a) for a, x in data_words(e) if x == 0x5D480] == [])
    check("C4.7", "0x70B14 is materialised only as the 0x1BE488 table word",
          not any(v == 0x70B14 for _, v in movwide_pairs(words, text_lo))
          and not any(v == 0x70B14 for _, v in ldr_literals(e, words, text_lo))
          and [hex(va) for va, v in data_words(e) if v == 0x70B14] == ["0x1be488"])
    check("C4.8", "0x70C7C is materialised only at 0x70E10 (tunnel init)",
          [hex(va) for va, v in movwide_pairs(words, text_lo) if v == 0x70C7C]
          == ["0x70e10"]
          and not any(v == 0x70C7C for _, v in data_words(e)))

    # ------------------------------------------- C5: how the input is wired
    check("C5.1", "0x5D668 is the monitor-channel init; config carries 0x5D480",
          W(0x5D68C) == 0xE30D3480 and W(0x5D690) == 0xE3403005
          and W(0x5D694) == 0xE50B3008)
    check("C5.2", "0x5D668 calls 0x5E6A0 with name \"Linux WiFiMonitor IPC channel\"",
          W(0x5D6A4) == 0xE30F2660 and W(0x5D6A8) == 0xE3402015
          and S(0x15F660) == "Linux WiFiMonitor IPC channel"
          and branch_target(W(0x5D6AC), 0x5D6AC) == 0x5E6A0)
    check("C5.3", "0x5E6A0 stores config+0xC into channel record +0x28",
          W(0x5E7E8) == 0xE592200C and W(0x5E7EC) == 0xE5832028)
    check("C5.4", "receive callback calls record+0x28 via blx (args from IPC receive)",
          W(0x5E26C) == 0xE593C028 and W(0x5E280) == 0xE12FFF3C
          and W(0x5E270) == 0xE51B0014 and W(0x5E274) == 0xE51B1018
          and W(0x5E278) == 0xE51B201C and W(0x5E27C) == 0xE59B3004)
    check("C5.5", "0x5E1EC (IPC receive callback) is registered with ChannelInit",
          W(0x5E810) == 0xE30E31EC and W(0x5E814) == 0xE3403005
          and branch_target(W(0x5E844), 0x5E844) == 0x15B94
          and stub2name.get(0x15B94) == "DualosIpc_ChannelInit"
          and S(0x15FD24) == "IPCService_RecieveCallback")
    check("C5.6", "0x70DC0 registers 0x70C7C with LnxIpc_TunnelInit(\"groupA\")",
          W(0x70E10) == 0xE3003C7C and W(0x70E14) == 0xE3403007
          and W(0x70E0C) == 0xE3A02032 and W(0x70E08) == 0xE3A01064
          and S(0x164F0C) == "groupA"
          and branch_target(W(0x70E18), 0x70E18) == 0x16224
          and stub2name.get(0x16224) == "LnxIpc_TunnelInit")
    check("C5.7", "tunnel callback 0x70C7C forwards the message to 0x70B88",
          branch_target(W(0x70DB4), 0x70DB4) == 0x70B88
          and W(0x70D94) == 0xE30D34E8 and W(0x70D98) == 0xE340301C)
    check("C5.8", "0x70B88 scans a {name,fn} table at 0x1BE484 (8-byte stride)",
          W(0x70BB0) == 0xE30E3484 and W(0x70BB4) == 0xE340301B
          and W(0x70BBC) == 0xE7932182 and W(0x70BD0) == 0xEBFE95F6
          and branch_target(W(0x70BD0), 0x70BD0) == 0x163B0
          and W(0x70C24) == 0xE12FFF3C)
    check("C5.9", "the single command entry is {\"net\" 0x164EDC, 0x70B14}",
          W(0x1BE484) == 0x164EDC and S(0x164EDC) == "net"
          and W(0x1BE488) == 0x70B14 and W(0x1BE48C) == 0)
    check("C5.10", "\"net\" handler formats a command line and dispatches it",
          branch_target(W(0x70B38), 0x70B38) == 0x70A4C
          and W(0x70B44) == 0xEBFEC444
          and branch_target(W(0x70B44), 0x70B44) == 0x21C5C
          and W(0x70A70) == 0xE30D0468 and W(0x70A74) == 0xE340001C
          and W(0x70A7C) == 0xE3A02080
          and branch_target(W(0x70AD0), 0x70AD0) == 0x15FB4
          and stub2name.get(0x15FB4) == "snprintf")
    check("C5.11", "main = 0x16538 (ldr r0,[pc,#0xC] -> pool 0x16420)",
          W(0x1640C) == 0xE59F000C and W(0x16420) == 0x16538
          and branch_target(W(0x16414), 0x16414) == 0x16200
          and stub2name.get(0x16200) == "__uClibc_main")
    check("C5.12", "main inits the monitor channel and the tunnel at startup",
          branch_target(W(0x165E0), 0x165E0) == 0x5D668
          and branch_target(W(0x1670C), 0x1670C) == 0x70DC0)
    check("C5.13", "the only sender on the monitor channel is behind the \"test\" command",
          [hex(va) for va, v in movwide_pairs(words, text_lo) if v == 0x1CD44C]
          == ["0x70528", "0x7060c", "0x70618"]
          and 0x7050C not in reach and 0x708CC not in reach)

    # ----------------------------------------------- C6: write-side consumer
    check("C6.1", "0x50A78 takes its request object from [ctx+0x2D84]",
          W(0x50AD4) == 0xE3023D84 and W(0x50AD8) == 0xE7923003
          and W(0x50B14) == 0xE50B3008)
    check("C6.2", "the SaveFile data argument is *(request+0xA8) (pointer field)",
          W(0x50C08) == 0xE51B3008 and W(0x50C0C) == 0xE59330A8
          and W(0x50C10) == 0xE50B30C4
          and W(0x50CC0) == 0xE51B10C4)
    check("C6.3", "gate read: movw/movt 0x1C6D71 @0x50CAC/0x50CB0; ldrb @0x50CB4",
          W(0x50CAC) == 0xE3063D71 and W(0x50CB0) == 0xE340301C
          and W(0x50CB4) == 0xE5D33000
          and W(0x50CB8) == 0xE3530001
          and branch_target(W(0x50CBC), 0x50CBC) == 0x50CDC)
    d6 = decode_ldrstr(W(0x50CB4))
    check("C6.4", "0x50CB4 decodes as LDRB r3,[r3]",
          d6 and d6["B"] == 1 and d6["L"] == 1 and d6["Rn"] == 3
          and d6["Rd"] == 3 and d6["imm"] == 0, d6)
    check("C6.5", "SaveFile call: path literal 0x1585A0, BL 0x59958",
          W(0x50CCC) == 0xE30805A0 and W(0x50CD0) == 0xE3400015
          and S(0x1585A0) == "/media/diskc/DCIM/test.txt"
          and W(0x50CD8) == 0xEB00231E
          and branch_target(W(0x50CD8), 0x50CD8) == 0x59958)
    check("C6.6", "SaveFile opens \"ab+\"/\"wb+\" and fwrite()s",
          W(0x5997C) == 0xE30C1270 and W(0x59980) == 0xE3401015
          and S(0x15C270) == "ab+"
          and W(0x599A0) == 0xE30C1274 and W(0x599A4) == 0xE3401015
          and S(0x15C274) == "wb+"
          and branch_target(W(0x59984), 0x59984) == 0x15F24
          and stub2name.get(0x15F24) == "fopen"
          and branch_target(W(0x599E4), 0x599E4) == 0x15EDC
          and stub2name.get(0x15EDC) == "fwrite")
    check("C6.7", "write-side handler is reached from 0x519D4 (JSON table entry)",
          branch_target(W(0x51A80), 0x51A80) == 0x50A78
          and W(0x1BB758) == 0x519D4)

    check("C6.8", "0x1C6D71 materialised at exactly three .text sites "
          "(read 0x50CAC, read 0x53144, write 0x53184) and no literal pool",
          [va for va, v in movwide_pairs(words, text_lo) if v == 0x1C6D71]
          == [0x50CAC, 0x53144, 0x53184]
          and not any(v == 0x1C6D71 for _, v in ldr_literals(e, words, text_lo))
          and [hex(a) for a, x in data_words(e) if x == 0x1C6D71] == [])
    check("C6.9", "groupA tunnel handle is used only for init and deinit (no send)",
          [hex(va) for va, v in movwide_pairs(words, text_lo) if v == 0x1CD4EC]
          == ["0x70e20", "0x70e40"]
          and branch_target(W(0x70E50), 0x70E50) == 0x16140
          and stub2name.get(0x16140) == "LnxIpc_TunnelDeinit")

    # ------------------------------------------- C7: ranges and zero callers
    ranges = [(0x52E30, 0x53228), (0x21C5C, 0x21D78), (0x5D480, 0x5D52C),
              (0x70B14, 0x70B88), (0x70C7C, 0x70DC0), (0x50A78, 0x50D80)]
    check("C7.1", "each cited function range ends with pop {..,pc} (end-exclusive)",
          all(W(hi - 4) in (0xE8BD8800, 0xE8BD8810) for _lo, hi in ranges),
          [(hex(lo), hex(hi), hex(W(hi - 4))) for lo, hi in ranges])
    check("C7.2", "0x52E30 has zero direct-BL callers",
          call_sites(words, text_lo, 0x52E30) == [])
    check("C7.3", "0x5D480 has zero direct-BL callers (callback only)",
          call_sites(words, text_lo, 0x5D480) == [])
    check("C7.4", "0x70B14 has zero direct-BL callers (table fn only)",
          call_sites(words, text_lo, 0x70B14) == [])
    check("C7.5", "0x70C7C has zero direct-BL callers (tunnel callback only)",
          call_sites(words, text_lo, 0x70C7C) == [])

    # -------------------------------------------------------- CTL: controls
    check("CTL.1", "BL mask accepts BL and rejects B / BLX(reg) / BNE",
          is_bl(0xEB00231E) and not is_bl(0xEA00231E)
          and not is_bl(0xE12FFF33) and not is_bl(0x1A000006))
    check("CTL.2", "MOVW/MOVT masks are disjoint",
          is_movw(0xE30F3A30) and not is_movw(0xE3403014)
          and is_movt(0xE3403014) and not is_movt(0xE30F3A30))
    check("CTL.3", "branch arithmetic known-answer: 0x50CD8 -> 0x59958, "
          "0x51A80 -> 0x50A78, 0x70B44 -> 0x21C5C",
          branch_target(0xEB00231E, 0x50CD8) == 0x59958
          and branch_target(0xEBFFFBFC, 0x51A80) == 0x50A78
          and branch_target(0xEBFEC444, 0x70B44) == 0x21C5C)
    check("CTL.4", "LDR-literal decoder known-answer: 0x1640C -> pool 0x16420",
          is_ldr_lit(0xE59F000C)
          and ldr_lit_target(0xE59F000C, 0x1640C) == 0x16420)
    check("CTL.5", "wrong address model (no -0x10000) reads a different string",
          e.cstr_at(0x14F9E8 - 0x10000, 8) != "json")
    check("CTL.6", "shifted-slot control: slot 0x14FA34 would read a fn as a name",
          not (0x14B358 <= W(0x14FA34) < 0x19C6BF))

    # ------------------------------------------------------------ summary
    failed = [c for c in CHECKS if not c[2]]
    print()
    print("%d checks, %d failed" % (len(CHECKS), len(failed)))
    if failed:
        for cid, name, _ok, detail in failed:
            print("  FAIL", cid, name, detail)
        return 1
    print("T138-C1 table/key PASS; C2 dispatcher PASS; C3 setter provenance PASS;")
    print("C4 no network path to the dispatcher PASS (scoped negative: IPC-only);")
    print("C5 IPC wiring PASS; C6 write-side chain PASS.")
    return 0


# ------------------------------------------------------------- scan helpers


def movwide_pairs(words, text_lo):
    out = []
    n = len(words)
    for k in range(n):
        if not is_movw(words[k]):
            continue
        rd = (words[k] >> 12) & 0xF
        lo = movw_imm(words[k])
        for j in range(1, 7):
            if k + j >= n:
                break
            w = words[k + j]
            if is_movt(w) and ((w >> 12) & 0xF) == rd:
                out.append((text_lo + 4 * k, (movw_imm(w) << 16) | lo))
                break
    return out


def ldr_literals(e, words, text_lo):
    out = []
    for k, w in enumerate(words):
        if not is_ldr_lit(w):
            continue
        tgt = ldr_lit_target(w, text_lo + 4 * k)
        try:
            out.append((text_lo + 4 * k, e.u32(tgt)))
        except KeyError:
            pass
    return out


def call_sites_pairs(words, text_lo):
    out = []
    for k, w in enumerate(words):
        if is_bl(w):
            out.append((text_lo + 4 * k, branch_target(w, text_lo + 4 * k)))
    return out


def call_sites(words, text_lo, target):
    return sorted(va for va, t in call_sites_pairs(words, text_lo) if t == target)


def data_words(e):
    out = []
    for secname in (".rodata", ".data.rel.ro", ".data", ".got"):
        s = e.sec(secname)
        for off in range(0, s["size"] - 3, 4):
            out.append((s["addr"] + off,
                        struct.unpack_from("<I", e.data, s["off"] + off)[0]))
    return out


def build_graph(words, text_lo, text_hi, e):
    """Function starts from BL targets + `push {..., lr}` prologues.

    Limitation (recorded in the report): boundaries are heuristic; the graph
    follows direct BL / BLX(imm) edges only.  Register-indirect calls are not
    followed except where this script resolves the specific `blx` sites by hand.
    """
    starts = set()
    calls = []
    for k, w in enumerate(words):
        va = text_lo + 4 * k
        if is_bl(w):
            t = branch_target(w, va)
            calls.append((va, t))
            if text_lo <= t < text_hi:
                starts.add(t)
        # BLX(imm): cond != 0xF, 1111 101H imm24
        if (w >> 25) & 0x7F == 0b1111101 and (w >> 28) != 0xF:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = ((va + 8) & ~3) + (imm << 2) + (((w >> 24) & 1) << 1)
            calls.append((va, t))
            if text_lo <= t < text_hi:
                starts.add(t)
        # STMDB sp!, {..., lr}
        if (w & 0xFFFF4000) == 0xE92D4000:
            starts.add(va)
    starts = sorted(starts)

    def func_of(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 else None

    edges = {}
    for va, t in calls:
        f = func_of(va)
        if f is None:
            continue
        edges.setdefault(f, set()).add(t)
    return starts, edges


def bfs(roots, edges, text_lo, text_hi):
    seen = set()
    frontier = [r for r in roots if text_lo <= r < text_hi]
    while frontier:
        nxt = []
        for va in frontier:
            if va in seen:
                continue
            seen.add(va)
            for t in edges.get(va, ()):
                if text_lo <= t < text_hi and t not in seen:
                    nxt.append(t)
        frontier = nxt
    return seen


if __name__ == "__main__":
    sys.exit(main())
