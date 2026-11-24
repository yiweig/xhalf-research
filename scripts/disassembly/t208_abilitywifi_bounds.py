#!/usr/bin/env python3
"""T-208: re-derive the parser-bounds facts for usr/sbin/AbilityWiFi (read-only).

usage: python3 -I t208_abilitywifi_bounds.py <path-to-AbilityWiFi>
Fails closed (exit 2) on a SHA-256 mismatch. Exit 1 if any assertion fails.
Requires capstone only for the optional disassembly column.
"""
import hashlib, struct, sys

SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BASE = 0x10000  # file offset 0 <-> VA 0x10000 (first PT_LOAD)

def main():
    if len(sys.argv) != 2:
        sys.exit("usage: t208_abilitywifi_bounds.py <AbilityWiFi>")
    d = open(sys.argv[1], "rb").read()
    h = hashlib.sha256(d).hexdigest()
    if h != SHA:
        print("HASH MISMATCH", h); sys.exit(2)
    print("sha256 OK", h, len(d))
    fails = []
    def chk(name, cond, detail=""):
        print(("PASS " if cond else "FAIL ") + name + (" :: " + detail if detail else ""))
        if not cond: fails.append(name)
    W = lambda va: struct.unpack_from("<I", d, va - BASE)[0]

    # ---- ELF hardening
    e_type, e_mach = struct.unpack_from("<HH", d, 16)
    e_phoff, = struct.unpack_from("<I", d, 28)
    e_phentsize, e_phnum = struct.unpack_from("<HH", d, 42)
    ph = [struct.unpack_from("<8I", d, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    types = {p[0]: p for p in ph}
    chk("ET_EXEC fixed base (not PIE)", e_type == 2 and e_mach == 40, f"e_type={e_type} first PT_LOAD vaddr=0x{[p for p in ph if p[0]==1][0][2]:x}")
    gs = types.get(0x6474e551)
    chk("PT_GNU_STACK present, no X flag (NX stack)", gs is not None and not (gs[6] & 1), f"flags=0x{gs[6]:x}" if gs else "")
    chk("no PT_GNU_RELRO", 0x6474e552 not in types)
    dyn = types[2]
    tags = {}
    for i in range(dyn[4] // 8):
        t, v = struct.unpack_from("<II", d, dyn[1] + i * 8)
        tags.setdefault(t, []).append(v)
    # DT_FLAGS=30, DT_FLAGS_1=0x6ffffffb, DT_BIND_NOW=24
    chk("no DT_BIND_NOW/DT_FLAGS/DT_FLAGS_1 (lazy binding, writable GOT)", not any(t in tags for t in (24, 30, 0x6ffffffb)))
    strtab = tags[5][0] - BASE; symtab = tags[6][0] - BASE
    nsym = (strtab - symtab) // 16
    names = set()
    for i in range(nsym):
        n, = struct.unpack_from("<I", d, symtab + 16 * i)
        e = d.index(b"\0", strtab + n); names.add(d[strtab + n:e].decode())
    chk("no __stack_chk_fail / *_chk imports", not any("stack_chk" in n or n.endswith("_chk") for n in names))
    chk("memcpy/recv imported (plain libc)", {"memcpy", "recv", "fwrite"} <= names)
    sh_off, = struct.unpack_from("<I", d, 32); shent, shnum, shstr = struct.unpack_from("<HHH", d, 46)
    secs = [struct.unpack_from("<10I", d, sh_off + i * shent) for i in range(shnum)]
    sn = secs[shstr]
    for s in secs:
        nm = d[sn[4] + s[0]:d.index(b"\0", sn[4] + s[0])].decode()
        if nm == ".bss":
            print(f".bss VA 0x{s[3]:x}..0x{s[3]+s[5]:x}")
            bss = (s[3], s[3] + s[5])
    for va in (0x1d0e88, 0x1d0eac, 0x1d2eac, 0x1cd5fc, 0x1cd610, 0x1cd640, 0x1cd4f8):
        chk(f"0x{va:x} inside .bss", bss[0] <= va < bss[1])

    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        dis = lambda va: " ".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(d[va-BASE:va-BASE+4], va))
    except Exception:
        dis = lambda va: ""
    def ins(va, word, note):
        chk(f"0x{va:x} {note}", W(va) == word, f"{W(va):08X} {dis(va)}")

    # ---- site 1: recv
    ins(0x73EE8, 0xE3A02A01, "per-connection buffer size = 4096 (Network_TCPServer_Init arg)")
    ins(0x84B28, 0xEB000000 | (((0x15c84 - (0x84B28 + 8)) >> 2) & 0xFFFFFF), "bl recv@plt (fd,buf,size,0)")
    ins(0x84B1C, 0xE51B1018, "recv: buf arg r1 = [fp-0x18]")
    ins(0x84B20, 0xE51B2014, "recv: len arg r2 = [fp-0x14] (=conn+0x24 via 0x84F28)")
    ins(0x84EEC, 0xE3A01000, "buffer memset(buf,0,conn+0x24) before each recv")
    ins(0x72238, 0xE1520003, "len>0x5B4 only logs (cmp r2,r3 ; bls)")
    ins(0x7223C, 0x9A000008, "bls skips the log-only block (no abort/return)")
    # ---- site 2: init hostname
    ins(0x72344, 0xE3A0003C, "alloc record = 60 bytes")
    ins(0x723B8, 0xE283301C, "src = pkt+28")
    ins(0x723B0, 0xE2832006, "dst = rec+6")
    ins(0x723C4, 0xE3A02036, "memcpy count = constant 54")
    # ---- site 3: staging
    chk("0x72264/68 movw/movt -> 0x1D0E88", W(0x72264) == 0xE3003E88 and W(0x72268) == 0xE340301D, f"{W(0x72264):08X} {W(0x72268):08X}")
    for va, nm in ((0x72674, "0x1016"), (0x72784, "0x9040"), (0x726B8, "0x9051"), (0x726FC, "0x9060"), (0x72740, "0x9804")):
        chk(f"0x{va:x} {nm}: bl memcpy with r2=recv len", W(va) >> 24 == 0xEB and W(va - 4) == 0xE51B2044, f"{W(va-4):08X}")
    # ---- site 4: Data container payload
    ins(0x728D4, 0xE243200C, "count = u32@pkt+0 - 12 (no check)")
    ins(0x728E0, 0xE5832020, "count stored to 0x1D0E88+0x20")
    ins(0x72900, 0xE1A02003, "memcpy r2 = count")
    chk("0x728F8 literal pool -> 0x1D0EAC", W(0x729D8) == 0x1D0EAC)
    ins(0x72914, 0xE2832024, "tunnel len = count + 36")
    # no compare between load of u32@+0 and the memcpy:
    seg = [W(v) for v in range(0x728C4, 0x72904, 4)]
    chk("no cmp/tst and no branch in [0x728C4,0x72904)", not any((w >> 20) & 0xFF in (0x35, 0x15, 0x37, 0x17, 0x31, 0x33) or (w >> 25) & 7 == 5 for w in seg))
    # ---- 0x710d0 tunnel copy
    ins(0x7123C, 0xEB000000 | (((0x15c3c - (0x7123C + 8)) >> 2) & 0xFFFFFF), "bl memcpy(dst+40, ptr, len) in 0x710D0")
    chk("0x71218..0x7123C only NULL tests before memcpy", [W(v) for v in (0x71200, 0x71210)] == [0xE3530000, 0xE3530000])
    # ---- site 5/6: partial data
    ins(0x71CAC, 0xE3530020, "header parse only when total > 32")
    ins(0x71CCC, 0xE3A02014, "hdr copy 1 count = 20")
    ins(0x71CF0, 0xE3A0200C, "hdr copy 2 count = 12")
    ins(0x71C58, 0xE0823003, "dst = [0x1CD5F8] + [0x1CD4F0]")
    ins(0x71C64, 0xE51B20CC, "append count = recv len")
    ins(0x71C88, 0xE5832000, "total += len (no clamp)")
    ins(0x7408C, 0xE3A00040, "alloc size low half 0x40")
    ins(0x74090, 0xE3400040, "alloc size high half 0x40 -> 0x400040")
    ins(0x71D74, 0xE3530000, "totalSize only tested != 0")
    # scan for size comparisons inside PartialData_Process
    big = []
    for va in range(0x71A74, 0x72138, 4):
        w = W(va)
        if (w >> 20) in (0xE35, 0xE37) and ((w & 0xFF) << (2 * ((w >> 8) & 0xF))) & 0xFFFFFFFF > 32:
            big.append(hex(va))
    chk("no cmp-immediate > 32 inside [0x71A74,0x72138)", not big, ",".join(big))
    # any movt that builds a >=0x400000 constant inside the function?
    mv = [hex(v) for v in range(0x71A74, 0x72138, 4) if (W(v) & 0x0FF00000) == 0x03400000 and ((W(v) >> 4 & 0xF000) | (W(v) & 0xFFF)) >= 0x40]
    chk("no movt of imm16>=0x40 (no 4 MiB bound constant built) inside function", not mv, ",".join(mv))
    # offset field (hdr+0xC) never read: only 0x71D1C ldr r1,[r3,#0xc] feeding the log
    rd = [hex(v) for v in range(0x71A74, 0x72138, 4) if W(v) == 0xE593100C]
    chk("hdr+0xC (Offset) read only for the log (0x71D1C)", rd == ["0x71d1c"], ",".join(rd))
    print("\nOVERALL", "FAIL: " + ", ".join(fails) if fails else "PASS (all assertions)")
    sys.exit(1 if fails else 0)

main()
