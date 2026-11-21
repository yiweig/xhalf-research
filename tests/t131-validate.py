#!/usr/bin/env python3
"""T-131 independent validation of T-130 zImage ipc-driver routing claims.

Independent derivation from primary bytes only.  This is NOT a re-run of
the T-130 investigator script: decoders here are written from ARM Thumb-2
encodings (raw halfword masks) and cross-checked against Capstone.

Primary input (read-only):
  firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin
  [0x82C3D20,0x84C0D90) slice as given, size 2,084,976,
  SHA-256 877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118
Decompressed Image is written only to a temp dir (never committed).

All "file" offsets below are offsets into the *decompressed* Image
(length 3,486,368), end-exclusive ranges are [start, end).
Load base BASE=0x90008000 is the inferred VA base (va = BASE + fileoff);
fork-deciding checks are also stated in base-independent form (relative
BL/TBH arithmetic and absolute MMIO literals).

Exit 0 iff every check passes; any mismatch raises AssertionError.
"""
import hashlib
import pathlib
import struct
import sys
import tempfile
import zlib

REPO = pathlib.Path(__file__).resolve().parent.parent
SLICE = REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
SLICE_SIZE = 2_084_976
SLICE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
IMG_SIZE = 3_486_368
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
BASE = 0x90008000

CHECKS = []


def check(name, cond, detail=""):
    assert cond, f"FAIL {name}: {detail}"
    CHECKS.append(name)
    print(f"PASS {name} {detail}")


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def bl_target_raw(b, off):
    """Decode a Thumb-2 BL (T1) at file offset `off` from raw halfwords.

    Encoding: h1=11110 S imm10, h2=11111 J1 1 J2 imm11.
    Masks are asserted here so a wrong opcode class fails loudly.
    """
    h1, h2 = u16(b, off), u16(b, off + 2)
    assert (h1 >> 11) == 0b11110, f"BL h1 mask fail at {off:#x}: {h1:#06x}"
    assert (h2 >> 11) == 0b11111, f"BL h2 mask fail at {off:#x}: {h2:#06x}"
    assert (h2 >> 12) & 1 == 1, f"BL h2 J-bit fail at {off:#x}: {h2:#06x}"
    s = (h1 >> 10) & 1
    imm10, imm11 = h1 & 0x3FF, h2 & 0x7FF
    j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
    i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return off + 4 + imm


def ldr_literal_raw(b, off, imm):
    """VA stored by a Thumb LDR-literal at `off` with displacement `imm`.

    PC for the literal is Align(PC,4) with PC = addr+4.
    """
    pc = (BASE + off + 4) & ~3
    lit_off = pc + imm - BASE
    return u32(b, lit_off), lit_off


def cstr(b, va):
    o = va - BASE
    assert 0 <= o < len(b), f"cstr va out of range {va:#x}"
    e = b.find(b"\x00", o)
    return b[o:e]


def main():
    # ---- fail-closed slice verification -------------------------------
    raw = SLICE.read_bytes()
    check("slice-size", len(raw) == SLICE_SIZE, f"size={len(raw)}")
    check("slice-sha256", hashlib.sha256(raw).hexdigest() == SLICE_SHA)
    # gzip piggy at 0x3193 (C1)
    check("gzip-magic", raw[0x3193:0x3195] == b"\x1f\x8b", raw[0x3193:0x3195].hex())
    d = zlib.decompressobj(31)
    img = d.decompress(raw[0x3193:])
    check("gzip-eof", d.eof is True)
    check("gzip-trailing", len(d.unused_data) == 57, f"unused={len(d.unused_data)}")
    check("img-size", len(img) == IMG_SIZE, f"size={len(img)}")
    check("img-sha256", hashlib.sha256(img).hexdigest() == IMG_SHA)
    check("img-linux-version", b"Linux version 3.18.11" in img)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="t131-"))
    (tmp / "Image").write_bytes(img)
    print(f"   (Image materialised only in {tmp})")

    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True

    def insns(start, end):
        assert 0 <= start < end <= len(img), (start, end)
        out = list(md.disasm(img[start:end], BASE + start))
        # coverage: linear sweep must consume the whole end-exclusive range
        assert out and out[-1].address + out[-1].size == BASE + end, (
            f"linear sweep did not cover [{start:#x},{end:#x}): "
            f"last ends {out[-1].address + out[-1].size:#x}" if out else "empty")
        return out

    def bl_sites(start, end):
        """{(fileoff): raw_bl_target} for every BL in range, raw+Capstone agreed."""
        res = {}
        for ins in insns(start, end):
            if ins.mnemonic == "bl":
                off = ins.address - BASE
                raw_t = bl_target_raw(img, off)
                # Capstone target VA must agree with raw decode
                cap_t = int(ins.op_str.lstrip("#"), 16) - BASE
                assert raw_t == cap_t, (hex(off), hex(raw_t), hex(cap_t))
                # bytes must be exactly the 4 raw bytes we decoded
                assert ins.bytes == img[off:off + 4]
                res[off] = raw_t
        return res

    def pc_literals(start, end):
        """Literal VA -> literal file offset for every LDR [pc,#imm] in range."""
        res = {}
        for ins in insns(start, end):
            if ins.mnemonic == "ldr" and "[pc" in ins.op_str:
                off = ins.address - BASE
                imm = ins.operands[1].mem.disp
                va, loff = ldr_literal_raw(img, off, imm)
                res.setdefault(va, []).append(loff)
        return res

    # sanity: Capstone and raw BL agree on a known site (positive control)
    check("control-bl-raw-vs-capstone",
          bl_target_raw(img, 0x17B46) == 0x16EB8, hex(bl_target_raw(img, 0x17B46)))

    # ---- C2: fops / ioctl dispatcher ----------------------------------
    fops = 0x335970
    check("C2-fops-ioctl-slot", u32(img, fops + 0x28) == 0x9001F9F9,
          hex(u32(img, fops + 0x28)))
    check("C2-fops-ioctl-is-dispatcher-thumb",
          (u32(img, fops + 0x28) - BASE) == 0x179F9, "thumb bit set, file 0x179f8")
    # dispatcher prologue bytes: sub.w r1,r1,#0x8200 (a1f50241) cmp r1,#6 (0629)
    check("C2-dispatcher-sub-word", img[0x179F8:0x179FC] == bytes.fromhex("a1f50241"),
          img[0x179F8:0x179FC].hex())
    check("C2-dispatcher-cmp6", img[0x17A04:0x17A06] == bytes.fromhex("0629"),
          img[0x17A04:0x17A06].hex())
    check("C2-dispatcher-tbh-word", img[0x17A0A:0x17A0E] == bytes.fromhex("dfe811f0"),
          img[0x17A0A:0x17A0E].hex())
    # TBH: table base is the address after the TBH (0x17a0e); entries are
    # halfwords scaled by 2.  Verify all 7 entries, not just index 1.
    tbh_base = 0x17A0E
    expect = {0: 0x17A1C, 1: 0x17A9C, 2: 0x17BB2, 3: 0x17CB0,
              4: 0x17D5C, 5: 0x17DFE, 6: 0x17DF6}
    for idx in range(7):
        e = u16(img, tbh_base + 2 * idx)
        tgt = tbh_base + 2 * e
        check(f"C2-tbh-entry-{idx}", tgt == expect[idx], f"entry={e:#x} tgt={tgt:#x}")
    check("C2-tbh-8201", tbh_base + 2 * u16(img, tbh_base + 2) == 0x17A9C)
    # negative control: the (wrong) table+entry formula must NOT give 0x17a9c
    check("C2-tbh-wrong-formula-control",
          tbh_base + u16(img, tbh_base + 2) != 0x17A9C,
          f"wrong={tbh_base + u16(img, tbh_base + 2):#x}")

    # ---- C3: 0x8201 handler fixed 0x70 copies --------------------------
    h8201 = (0x17A9C, 0x17BB2)  # next TBH handler starts at 0x17bb2
    sites = bl_sites(*h8201)
    check("C3-handler-bl-to-MsgSend", sites.get(0x17B46) == 0x16EB8,
          hex(sites.get(0x17B46, -1)))
    # copy_from_user site: movs r2,#0x70 (7022) immediately before BL
    check("C3-copyfrom-len-word", img[0x17B0E:0x17B10] == bytes.fromhex("7022"),
          img[0x17B0E:0x17B10].hex())
    check("C3-copyfrom-bl-target", sites.get(0x17B10) == 0x10EF9C,
          hex(sites.get(0x17B10, -1)))
    check("C3-copyto-len-word", img[0x17B8A:0x17B8C] == bytes.fromhex("7022"),
          img[0x17B8A:0x17B8C].hex())
    check("C3-copyto-bl-target", sites.get(0x17B8C) == 0x10F440,
          hex(sites.get(0x17B8C, -1)))
    # no LDR into r2 between the user-field extractions and either copy:
    # scan handler for any instruction other than the two movs r2,#0x70
    # that writes r2 with a value derived from memory in [0x17af8,0x17b8c).
    bad = []
    for ins in insns(*h8201):
        if ins.address - BASE >= 0x17AF8 and ins.address - BASE < 0x17B8C:
            if ins.mnemonic.startswith("ldr") and ins.op_str.startswith("r2"):
                bad.append((hex(ins.address - BASE), ins.mnemonic, ins.op_str))
    check("C3-no-user-length-load", bad == [], str(bad))

    # ---- C4: TX mailbox + SGIR (fork-decider) -------------------------
    tx = (0x166F4, 0x1675A)
    check("C4-tx-bl-sgir-helper", bl_sites(*tx).get(0x16752) == 0xB614,
          hex(bl_sites(*tx).get(0x16752, -1)))
    tx_lits = set(pc_literals(*tx))
    for va in (0xF1002000, 0x4950432D, 0xF1002010, 0x80000004):
        check(f"C4-tx-literal-{va:#x}", va in tx_lits)
    # SGIR call args at 0x1674a..0x16752: r0=0, r1=14, r3=0x80000004
    for ins in insns(*tx):
        off = ins.address - BASE
        if off == 0x1674C:
            check("C4-tx-sgir-arg-r0", ins.mnemonic == "movs" and ins.op_str == "r0, #0",
                  f"{ins.mnemonic} {ins.op_str}")
        if off == 0x1674E:
            check("C4-tx-sgir-arg-r1", ins.mnemonic == "movs" and ins.op_str == "r1, #0xe",
                  f"{ins.mnemonic} {ins.op_str}")
    # SGIR helper at file 0xb614: mov.w r3,#0x10000; ldr r2,[pc,#0xc]
    # (=0xF0401000 GICD); lsl r0,r3,r0; orr r1,r0; str r1,[r2,#0xf00]
    sg = (0xB614, 0xB628)
    sg_lits = set(pc_literals(*sg))
    check("C4-sgir-gicd-literal", 0xF0401000 in sg_lits, str([hex(x) for x in sg_lits]))
    sg_words = {ins.address - BASE: ins for ins in insns(*sg)}
    check("C4-sgir-movw-10000", sg_words[0xB614].bytes == bytes.fromhex("4ff48033"),
          sg_words[0xB614].bytes.hex())
    check("C4-sgir-str-f00", sg_words[0xB620].mnemonic == "str.w"
          and "[r2, #0xf00]" in sg_words[0xB620].op_str, sg_words[0xB620].op_str)
    # Independent GICD_SGIR decode of the computed value:
    # r0_in=0 -> lsl(0x10000,0)=0x10000 ; r1 = 14|0x10000 = 0x1000e
    # written to GICD+0xf00 = 0xF0401F00.
    val = 0x10000 | 14
    check("C4-sgir-value", val == 0x1000E and 0xF0401000 + 0xF00 == 0xF0401F00,
          hex(val))
    check("C4-sgir-sgi-number", (val & 0xF) == 14, f"sgi={val & 0xF}")
    check("C4-sgir-target-filter", ((val >> 16) & 0xFF) == 1,
          "filter=1 => target processor 0 (ARM GICv2 SGIR [23:16])")
    check("C4-sgir-cpumask", ((val >> 8) & 0xFF) == 0,
          "mask ignored under filter=1")
    # chain links (all raw BL, base-independent relative arithmetic)
    check("C4-MsgSend->queue-helper", bl_sites(0x16EB8, 0x16F98).get(0x16EE2) == 0x16C18)
    check("C4-worker->TX", bl_sites(0x16E48, 0x16E7E).get(0x16E62) == 0x166F4)
    check("C4-worker-dequeue1", bl_sites(0x16E48, 0x16E7E).get(0x16E4C) == 0x16D34)
    check("C4-worker-dequeue2", bl_sites(0x16E48, 0x16E7E).get(0x16E52) == 0x16CDC)
    check("C4-worker-requeue", bl_sites(0x16E48, 0x16E7E).get(0x16E5C) == 0x16DFC)
    # control-send also reaches the same TX directly
    check("C4-controlSend->TX", bl_sites(0x16FB8, 0x170DE).get(0x1704E) == 0x166F4)
    # reception: SGI registration init at 0x167e8
    rxinit = (0x167E8, 0x1682A)
    rxi = {ins.address - BASE: ins for ins in insns(*rxinit)}
    check("C4-rxinit-sgi13", rxi[0x16806].op_str == "r0, #0xd", rxi[0x16806].op_str)
    check("C4-rxinit-sgi12", rxi[0x16816].op_str == "r0, #0xc", rxi[0x16816].op_str)
    check("C4-rxinit-bl12", bl_sites(*rxinit).get(0x1681A) == 0xB668)
    check("C4-rxinit-bl13", bl_sites(*rxinit).get(0x16810) == 0xB668)
    rxi_lits = set(pc_literals(*rxinit))
    for va in (0xF1001000, 0xF1002000):
        check(f"C4-rxinit-literal-{va:#x}", va in rxi_lits)
    # handler VAs passed to the SGI registrar, paired by order in the code
    check("C4-rxinit-hdl-sgi13", 0x9001E4FD in rxi_lits, "file 0x164fc (thumb)")
    check("C4-rxinit-hdl-sgi12", 0x9001E44D in rxi_lits, "file 0x1644c (thumb)")
    # SGI12 handler reads 0xF1000000 (mov.w r2,#-0xf000000 at 0x1644e);
    # SGI13 handler reads 0xF1001000 via literal at 0x1654a.
    check("C4-rx12-movw-mailbox0", img[0x1644E:0x16452] == bytes.fromhex("4ff07142"),
          img[0x1644E:0x16452].hex())
    check("C4-rx12-mailbox0-val", (2**32 - 0x0F000000) == 0xF1000000)
    check("C4-rx13-mailbox1-literal", 0xF1001000 in set(pc_literals(0x164FC, 0x1657A)))

    # ---- C5: registry vs outgoing path --------------------------------
    table = 0x3358F0
    names = [cstr(img, u32(img, table + 4 * i)) for i in range(31)]
    check("C5-table-count-31", len(names) == 31)
    check("C5-table-index5-ampfs", names[5] == b"ampfs", names[5])
    check("C5-table-index0-inquiry", names[0] == b"inquiry")
    check("C5-table-last-end", names[30] == b"end", names[30])
    # ampIpcInit call site: ldr r0,=table ; movs r1,#0x1f ; bl ampIpcInit
    check("C5-initcall-r1-31", img[0x317A66:0x317A68] == bytes.fromhex("1f21"),
          img[0x317A66:0x317A68].hex())
    check("C5-initcall-bl", bl_target_raw(img, 0x317A68) == 0x174EA,
          hex(bl_target_raw(img, 0x317A68)))
    init_lits = set(pc_literals(0x317A5C, 0x317A7C))
    check("C5-initcall-table-lit", (BASE + table) in init_lits)
    # ampIpcInit (0x174ea) creates the "inquiry" thread with procInquiry VA
    ampinit_lits = set(pc_literals(0x174EA, 0x17586))
    check("C5-ampIpcInit-procInquiry-lit", 0x9001F46D in ampinit_lits,
          "thumb VA of 0x1746c")
    check("C5-ampIpcInit-inquiry-string", 0x902B76ED in ampinit_lits)
    # 0x8200 handler -> ampIpcInquiryReq ; inquiryReq -> control send
    check("C5-8200->inquiryReq", bl_sites(0x17A1C, 0x17A9C).get(0x17A7E) == 0x175AC)
    check("C5-inquiryReq->controlSend",
          bl_sites(0x175AC, 0x17610).get(0x175F2) == 0x16FB8)
    # control send forces channel 0xFFFF (movw r2,#0xffff at 0x1701a)
    cs = {ins.address - BASE: ins for ins in insns(0x16FB8, 0x170DE)}
    check("C5-controlSend-chan-ffff", cs[0x1701A].op_str == "r2, #0xffff",
          cs[0x1701A].op_str)
    # outgoing ranges must not reference the table VA or procInquiry VA
    table_va, proc_va = BASE + table, 0x9001F46C
    for name, rng in [("8201", h8201), ("8200", (0x17A1C, 0x17A9C)),
                      ("MsgSend", (0x16EB8, 0x16F98)), ("queue", (0x16C18, 0x16C94)),
                      ("worker", (0x16E48, 0x16E7E)), ("TX", tx),
                      ("inquiryReq", (0x175AC, 0x17610)),
                      ("controlSend", (0x16FB8, 0x170DE))]:
        lits = set(pc_literals(*rng))
        check(f"C5-outgoing-{name}-no-table-lit", table_va not in lits)
        check(f"C5-outgoing-{name}-no-procInquiry-lit",
              proc_va not in lits and (proc_va | 1) not in lits)

    # ---- C6: device_create ---------------------------------------------
    # class_create call at 0x17e38 with r1 = "ipc-class" literal
    init_lits = set(pc_literals(0x17E24, 0x18010))
    check("C6-class-name-lit", 0x902B791A in init_lits)
    check("C6-class-name", cstr(img, 0x902B791A) == b"ipc-class")
    check("C6-device-name", cstr(img, 0x902B7890) == b"ipc_send")
    check("C6-class-create-bl", bl_target_raw(img, 0x17E38) == 0x13430C,
          hex(bl_target_raw(img, 0x17E38)))
    # device_create wrapper call at 0x17e7a with r2 = MKDEV(100,0)
    check("C6-device-create-bl", bl_target_raw(img, 0x17E7A) == 0x1325E2,
          hex(bl_target_raw(img, 0x17E7A)))
    check("C6-mkdev-word", img[0x17E74:0x17E78] == bytes.fromhex("4ff0c862"),
          img[0x17E74:0x17E78].hex())
    # Linux 3.18 dev_t: MINORBITS=20, MKDEV(100,0) = 100<<20 = 0x6400000
    check("C6-mkdev-100-0", (100 << 20) == 0x06400000)
    # major request to the chrdev allocator: movs r0,#0x64 at 0x17e4e
    check("C6-major-100", img[0x17E4E:0x17E50] == bytes.fromhex("6420"),
          img[0x17E4E:0x17E50].hex())

    # ---- C7: kernel ampfs client ---------------------------------------
    check("C7-helper-ampfs-lit", 0x902B77D2 in set(pc_literals(0x181B0, 0x181D2)))
    check("C7-helper->inquiryReq", bl_sites(0x181B0, 0x181D2).get(0x181BC) == 0x175AC)
    check("C7-op11-word", img[0x18220:0x18222] == bytes.fromhex("0b23"),
          img[0x18220:0x18222].hex())
    check("C7-op11->MsgSend", bl_sites(0x181DC, 0x182BE).get(0x1824E) == 0x16EB8)
    check("C7-op12-word", img[0x18322:0x18324] == bytes.fromhex("0c23"),
          img[0x18322:0x18324].hex())
    check("C7-op12->MsgSend", bl_sites(0x182C4, 0x183B6).get(0x1837C) == 0x16EB8)

    # ---- C9: scoped negative scan over outgoing paths ------------------
    # Positive control first: the reverse-direction procInquiry path DOES
    # call the registry-search helper, so the scan is sensitive.
    search_sites = bl_sites(0x1746C, 0x174CA)
    check("C9-control-procInquiry-calls-search",
          0x17200 in search_sites.values(), str([hex(v) for v in search_sites.values()]))
    proc_search = bl_sites(0x17200, 0x17390)
    check("C9-control-search-calls-strcmp",
          0x1165EA in proc_search.values(), str([hex(v) for v in proc_search.values()]))

    outgoing = {
        "8201-handler": h8201,
        "8200-handler": (0x17A1C, 0x17A9C),
        "MsgSend": (0x16EB8, 0x16F98),
        "queue-alloc": (0x16C18, 0x16C94),
        "enqueue-worker": (0x16CA0, 0x16CDC),
        "dequeue-select": (0x16CDC, 0x16D34),
        "dequeue-wait": (0x16D34, 0x16DA4),
        "enqueue-channel": (0x16DA4, 0x16DFC),
        "requeue": (0x16DFC, 0x16E48),
        "worker": (0x16E48, 0x16E7E),
        "TX": tx,
        "inquiryReq": (0x175AC, 0x17610),
        "controlSend": (0x16FB8, 0x170DE),
    }
    forbidden_targets = {0x17200, 0x1165EA, 0x1746C, 0x17390, 0x169A4}
    for name, rng in outgoing.items():
        sites = bl_sites(*rng)
        bad = {hex(k): hex(v) for k, v in sites.items() if v in forbidden_targets}
        check(f"C9-{name}-no-registry-bl", bad == {}, str(bad))
        # no indirect call (BLX register) anywhere in the range
        blx = [hex(i.address - BASE) for i in insns(*rng)
               if i.mnemonic in ("blx", "blxj") and "lr" not in i.op_str]
        check(f"C9-{name}-no-blx-reg", blx == [], str(blx))
    # TX has exactly one exit-bearing BL (SGIR) plus memcpy: enumerate
    tx_sites = bl_sites(*tx)
    check("C9-TX-blset", set(tx_sites.values()) == {0xB614, 0x110C20},
          str({hex(k): hex(v) for k, v in tx_sites.items()}))

    print(f"\nALL {len(CHECKS)} CHECKS PASSED")


if __name__ == "__main__":
    main()
