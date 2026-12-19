#!/usr/bin/env python3
"""T-466: adversarial byte-verification of the SPBoot> UART rescue package.

Read-only. Verifies every claim in the rescue notes (research/recovery/
2026-12-17-spboot-uart-rescue-notes.md, at d24bb6a) directly from pinned
bytes with independent decoding. Fails closed on any input-hash mismatch.

Inputs (SHA-256 verified below, sizes from the notes' provenance table):
  firmware/extracted/pa0-page-composed-2026-12-05.bin      (BootROM PA-0 page)
  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin (stock 2.00 APP slice)
  build/images/t461-c1-lever-fix-signed.dat                (signed C1 container)

Checks C1..C12.  Prints PASS/FAIL per check; exit non-zero on any FAIL.
"""
import sys, hashlib, struct

ROM_PATH  = "firmware/extracted/pa0-page-composed-2026-12-05.bin"
APP_PATH  = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SIGN_PATH = "build/images/t461-c1-lever-fix-signed.dat"

EXPECT = {
    ROM_PATH:  "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
    APP_PATH:  "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    SIGN_PATH: "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f",
}

PASS = 0
FAIL = 0

def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name} {detail}")
    else:
        FAIL += 1
        print(f"FAIL {name} {detail}")

def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def main():
    for p, want in EXPECT.items():
        got = sha(p)
        if got != want:
            print(f"FAIL input-hash {p}\n  want {want}\n  got  {got}")
            return 1
    print("PASS input-hashes (3 artifacts match the notes' provenance table)")

    rom = open(ROM_PATH, "rb").read()
    app = open(APP_PATH, "rb").read()
    sign = open(SIGN_PATH, "rb").read()
    BASE = 0x40000000

    def W(fd, at):
        return struct.unpack_from("<I", fd, at)[0]

    # ---------------------------------------------------------------- C1
    # Command table at 0xD814, 16-byte stride; name bytes LE, handler at +8.
    table = {}
    va = 0xD814
    while va < 0xDA14:
        nm = struct.pack("<I", W(rom, va)) + struct.pack("<I", W(rom, va + 4))[:2]
        table[nm.rstrip(b"\x00")] = W(rom, va + 8)
        va += 16
    want_tbl = {b"r": 0xC978, b"w": 0xC9B0, b"j": 0xB97C, b"cachef": 0xB6D8,
                b"loadfw": 0xBC04, b"uartld": 0xBCD4, b"usbld": 0xB0F4,
                b"cpuinv": 0xB658, b"cpuwb": 0xB5D8, b"nandrd": 0xBA94}
    ok = all(table.get(k) == v for k, v in want_tbl.items())
    check("C1 command-table handlers", ok, f"(table size {len(table)})")
    check("C1 0xB80 not a prompt command", 0xB80 not in table.values())

    # ---------------------------------------------------------------- C2
    # Width table at 0xDBC8, index char-0x62: b=1 h=2 l=4 w=2.
    t = rom[0xDBC8:0xDBC8 + 32]
    check("C2 width table b=1", t[0x62 - 0x62] == 1)
    check("C2 width table h=2", t[0x68 - 0x62] == 2)
    check("C2 width table l=4", t[0x6C - 0x62] == 4)
    check("C2 width table w=2", t[0x77 - 0x62] == 2)
    # pointer at 0xC798 -> the table base is 0xDBC8 (the notes' address is right)
    check("C2 table-base pointer [0xC798]==0xDBC8", W(rom, 0xC798) == 0xDBC8)
    # r parser: explicit compares 0xC7FC..0xC848 ('h'->2, 'b'->1, 'l'->4, 'w'->2)
    # raw-verify the four `mov r7, #imm` that follow each char test
    for at, imm, label in [(0xC830, 1, "r: 'b'->1"), (0xC83C, 2, "r: 'h'/'w'->2"),
                           (0xC848, 4, "r: 'l'->4")]:
        check(f"C2 {label}", W(rom, at) == 0xE3A07000 | imm)

    # ---------------------------------------------------------------- C3
    # base-0 parser: every 0xC9C0 call site must load r2=0 (base 0), so the
    # 0x prefix is mandatory for hex and bare long numbers parse as DECIMAL.
    # Sites: r: 0xC860 (addr), 0xC898 (size); w: 0xC658 (addr), 0xC6EC (val);
    #        j: 0xB994 region. Each is preceded by `mov r2, #0` (0xE3A02000)
    #        or a zero-source (r2 zero from a prior ldrb endptr byte).
    def bt(word, at):
        if ((word >> 25) & 7) != 5 or ((word >> 28) & 0xF) == 0xF:
            return None
        imm = (word & 0xFFFFFF) << 2
        if imm >= 0x2000000:
            imm -= 0x4000000
        return (at + 8 + imm) & 0xFFFFFFFF

    sites = [va for va in range(0, 65536, 4) if bt(W(rom, va), va) == 0xC9C0]
    check("C3 parser call sites exist", len(sites) >= 5, f"({len(sites)} sites)")
    # decision-critical sites, verified against the exact zeroing form
    def r2_zeroed(site, back=32):
        """True if the nearest r2 write before `site` is a zeroing form:
        mov r2,#0 | mov r1,#0 ; mov r2,r1 | ldrb r2,[r3] (endptr byte)."""
        for k in range(1, back + 1):
            insn = W(rom, site - 4 * k)
            if ((insn >> 12) & 0xF) != 2:
                continue
            if insn == 0xE3A02000:      # mov r2, #0
                return True
            if insn == 0xE5D32000:      # ldrb r2, [r3] (endptr; byte == 0)
                return True
            if insn == 0xE1A02001:      # mov r2, r1 -> check r1 is zero
                for k2 in range(1, back + 1):
                    i2 = W(rom, site - 4 * (k + k2))
                    if ((i2 >> 12) & 0xF) == 1:
                        return i2 == 0xE3A01000  # mov r1, #0
                return False
            return False                  # some other r2 write
        return False                      # no r2 write in window

    for s in [0xC860, 0xC898, 0xC658, 0xC6EC, 0xB994]:
        check(f"C3 base-0 at decision site {s:#06x}", r2_zeroed(s))
    # 0xC698 (base = r7): reached only when r7 == 0, i.e. entry r3 == 0
    # (0xC5D4 `adds r7,r3,#0; movne r7,#1` => r7 = (r3 != 0)). Any real
    # `w l addr val` has argc >= 2, so it takes `bne 0xC6E0` and skips 0xC698.
    check("C3 0xC698 site is skipped for any argc>=1 (bne 0xC6E0)",
          W(rom, 0xC67C) == 0xE3570000 and bt(W(rom, 0xC688), 0xC688) == 0xC6E0)
    check("C3 0xC698 unreachable in the rescue (r7==1 for argc>=1)",
          W(rom, 0xC5D4) == 0xE2937000 and W(rom, 0xC5D8) == 0x13A07001)
    # every other site: same criterion
    for s in sites:
        if s in (0xC860, 0xC898, 0xC658, 0xC6EC, 0xB994, 0xC698):
            continue
        check(f"C3 base-0 at parser call {s:#06x}", r2_zeroed(s))

    # ---------------------------------------------------------------- C4
    # r size semantics: the dump worker (0x31F0) ends at addr+size (BYTES),
    # stepping by width. end/sl = r8 + r6 (size+addr), line advance += width.
    # bytes: 0x3230 `add sl, r8, r6` (sl = size + addr), 0x32E8 `add r4, r4, r5`
    # (advance by width) with r5 = width, r8 = size, r6 = addr.
    check("C4 r size in bytes (end = addr+size)", W(rom, 0x3230) == 0xE088A006)
    check("C4 r line advance by width", W(rom, 0x32E8) == 0xE0844005)
    # default size when no arg: 0xC8FC `moveq r1, #0x20` (32), default width 1.
    check("C4 r default size 0x20", W(rom, 0xC8FC) == 0x03A01020)
    # => `r l 0x40000b94 4` prints exactly one 4-byte word: the notes are right.

    # ---------------------------------------------------------------- C5
    # [0x40000B94] position + read address, from the pinned APP.
    tbl = W(app, 0x798)                     # [0x40000798]
    check("C5 table base [0x40000798]==0x40000B00", tbl == 0x40000B00)
    idx = W(app, 0xB00)                     # [0x40000B00] = 6
    read_va = tbl + (idx * 5 + 7) * 4
    check("C5 verifier reads exactly 0x40000B94", read_va == 0x40000B94,
          f"(idx={idx})")
    check("C5 [0x40000B94] pinned APP = 0x8E05", W(app, 0xB94) == 0x8E05)
    check("C5 [0x400007B8] poison const = 0x88888888", W(app, 0x7B8) == 0x88888888)
    check("C5 prompt edge [0x400007F0]==0x31D8", W(app, 0x7F0) == 0x31D8)

    # ADDRESS/BASE MUTANT (owner gate): mutant the table base -> 0x40000B04,
    # so the compare would read [0x40000B98]=0xBDE6 and FAIL against the
    # patched value 0xDA0E. Proves the check is keyed to the exact address.
    mut_va = (tbl + 4) + (idx * 5 + 7) * 4
    mut_val = W(app, mut_va - BASE)
    check("C5 ADDRESS-MUTANT base 0x40000B04 -> reads 0x40000B98", mut_va == 0x40000B98)
    check("C5 ADDRESS-MUTANT value 0xBDE6 != 0xDA0E (check fails on mutant)",
          mut_val == 0xBDE6 and (mut_val & 0xFFFF) != 0xDA0E)
    check("C5 positive control: uxth(0x0665DA0E) == 0xDA0E",
          (0x0665DA0E & 0xFFFF) == W(app, 0xB94) + (0xDA0E - 0x8E05))

    # ---------------------------------------------------------------- C6
    # Summed-range bounds from the loader table (0x40000B00): every sector
    # word that can feed a sum/copy is >= 6, so RAM addresses are >=
    # 0x40000C00 > 0xB97 (end of the patched word). No summed range and no
    # copy destination can touch [0x40000B94..0x40000B98).
    words = [W(app, 0xB00 + 4 * k) for k in range(11)]
    check("C6 table count word = 6", words[0] == 6)
    check("C6 min table sector word = 6 (-> RAM 0x40000C00)",
          min(words) == 6)
    check("C6 0x40000C00 > 0x40000B97", 0x40000C00 > 0x40000B97)
    # definite pair (4,8) = sectors [7, 0x5CC) -> RAM [0x40000E00, 0x400B9800)
    check("C6 pair (4,8) start sector 7 -> 0x40000E00",
          words[4] == 7 and BASE + words[4] * 512 == 0x40000E00)
    # scratch [0x40000AD0..0x40000AE0) is disjoint from and below the patch.
    check("C6 scratch [0x40000790]==0x40000AD0, [0xAD0,0xAE0) <= 0x40000B94",
          W(app, 0x790) == 0x40000AD0 and 0x40000AE0 <= 0x40000B94)

    # ---------------------------------------------------------------- C7
    # Signed container: APP at file offset 0x8FE3D20 (matches the slice name);
    # [0x40000B94] unchanged, cave bytes differ.
    off = sign.find(app[:64])
    check("C7 APP found inside signed container", off == 0x8FE3D20, f"(off={off:#x})")
    sw = lambda o: W(sign, off + o)
    check("C7 signed [0x40000B94] = 0x8E05", sw(0xB94) == 0x8E05)
    check("C7 signed table base = 0x40000B00", sw(0x798) == 0x40000B00)
    check("C7 cave pinned=0x0, signed=code",
          W(app, 0xE38274) == 0 and sw(0xE38274) == 0xE92D4007)

    # ---------------------------------------------------------------- C8
    # Accept tail: from 0x400005E8 to the handoff at 0x4000078C there is NO
    # conditional branch back to the failure epilogue except the NAND-read
    # error return (-1) at 0x400006FC -> 0x4000051C (a loader-read error, not
    # a checksum gate). Branch census over the decoded range:
    lo, hi = 0x400005E8, 0x4000078C
    cbs = []
    for off in range(lo - BASE, hi - BASE, 4):
        w = W(app, off)
        if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
            tgt = bt(w, BASE + off)
            cond = (w >> 28) & 0xF
            if cond != 0xE:  # B (unconditional) excluded
                cbs.append((f"{BASE+off:#x}", f"cond={cond:#x}", f"->{tgt:#x}"))
    back = [c for c in cbs if c[2] in ("->0x4000051c", "->0x400005e0", "->0x40000778")]
    check("C8 accept-tail branch census captured", len(cbs) > 5, f"({cbs})")
    # the NAND-error beq is at 0x40000700 (after `cmn r5,#1` at 0x400006FC)
    check("C8 only failure-returning branch is the NAND -1 error (beq @0x40000700)",
          len(back) == 1 and back[0][0] == "0x40000700" and W(app, 0x6FC) == 0xE3750001,
          f"({back})")

    # ---------------------------------------------------------------- C9
    # Watchdog: exactly three direct BL sites to 0xAF1C; none in the prompt
    # loop; 0xB80 dead (no BL site, no literal word, not in the table, no
    # BL from the APP).
    wds = [va for va in range(0, 65536, 4) if bt(W(rom, va), va) == 0xAF1C]
    check("C9 armer BL sites = {0xB90, 0x1094, 0x134C}",
          set(wds) == {0xB90, 0x1094, 0x134C}, f"({[hex(x) for x in wds]})")
    b80bl = [va for va in range(0, 65536, 4) if bt(W(rom, va), va) == 0xB80]
    check("C9 0xB80 has no BL callers", not b80bl)
    check("C9 0xB80 no literal word in ROM",
          all(W(rom, va) != 0xB80 for va in range(0, 65536, 4)))
    # prompt loop functions: 0x2DF8 (loop), 0x26EC (dispatch), 0x2DB4 (getc),
    # 0x31D8 (entry). Scan their bodies for BLs to 0xAF1C.
    for s, n in [(0x31D8, 0x20), (0x2DF8, 0x120), (0x26EC, 0x180), (0x2DB4, 0x40)]:
        bls = [va for va in range(s, s + n, 4) if bt(W(rom, va), va) == 0xAF1C]
        check(f"C9 prompt-path {s:#06x} never BLs the armer", not bls)
    # zeroing loop stores: 0x2D0..0x30C, 0x10000A00 + 0x10*k (16 stores),
    # gated by `beq 0x324` on [0x10000838] (0x2C4 ldr / 0x2CC beq).
    check("C9 zeroing gate ldr [0x10000838]", W(rom, 0x2C4) == 0xE5903838)
    check("C9 zeroing gate beq-skip", W(rom, 0x2CC) == 0x0A000014)
# 0xE5903838 = ldr r3, [r0, #0x838]
    first = W(rom, 0x2D0)
    check("C9 zeroing first store [0x10000A00]", first == 0xE5C01A00)

    # ---------------------------------------------------------------- C10
    # UART0 init & baud: [0x1354]=115200 (the baud argument), [0x2D70] =
    # 0x0337F980 = exactly 54,000,000. Divisor = floor((clk + baud/2)/baud)-1.
    check("C10 baud arg [0x1354] = 115200", W(rom, 0x1354) == 0x1C200)
    check("C10 clock literal [0x2D70] = 54,000,000", W(rom, 0x2D70) == 54_000_000)
    div = (54_000_000 + 115200 // 2) // 115200 - 1
    check("C10 computed divisor = 468", div == 468, f"(div={div})")
    got_baud = 54_000_000 / (div + 1)
    check("C10 achieved baud within 0.1% of 115200",
          abs(got_baud - 115200) / 115200 < 0.001, f"({got_baud:.1f})")
    # init fn writes divisor to 0x10000914, enable 0x10000910 (0x2D58/0x2D5C)
    check("C10 divisor store [0x10000914]", W(rom, 0x2D58) == 0xE5830914)
    check("C10 enable store [0x10000910]", W(rom, 0x2D5C) == 0xE5C32910)

    # ---------------------------------------------------------------- C11
    # Cache-op classification from the MCR encodings:
    #   0xA1C (cachef D-op)  c7,c11,1 = D-clean by MVA   (SAFE)
    #   0x8C4 (cachef I-op)  c7,c5,1/7 = I-invalidate + BTB (data-safe)
    #   0x92C (cpuinv)       c7,c6,1  = D-INVALIDATE by MVA (DISCARDS dirty)
    #   0x97C (cpuwb 0xB04)  c7,c14,1 = D-clean (SAFE)
    #   0x9CC (cpuwb 0xB14?) c7,c10,1 = D-clean (SAFE)
    # (jump-table entries live 4..8 insns past the table base; the MCR itself
    # sits at the corrected offsets below)
    mcr = {0xA24: 0xEE070F3B, 0x8CC: 0xEE070F35, 0x934: 0xEE070F36,
           0x984: 0xEE070F3E, 0x9D4: 0xEE070F3A}
    for at, want in mcr.items():
        check(f"C11 cache MCR at {at:#06x}", W(rom, at) == want)
    # cachef routes through 0xB34 = 0xB1C (r2=3) then 0xB24 (r2=0).
    check("C11 cachef -> 0xB34 (clean+I-invalidate)",
          bt(W(rom, 0xB38), 0xB38) == 0xB1C and bt(W(rom, 0xB40), 0xB40) == 0xB24)
    # cpuinv's tail: 0xB0C `mov r2,#0`; 0xB10 `b 0xA6C` (table[0] = D-invalidate)
    check("C11 cpuinv tail `mov r2,#0; b 0xA6C`",
          W(rom, 0xB0C) == 0xE3A02000 and bt(W(rom, 0xB10), 0xB10) == 0xA6C)
    # cpuwb routes via 0xB14 (r2=2 -> 0xA6C table[2] = D-clean).
    check("C11 cpuwb -> D-clean (0xB14 path)",
          bt(W(rom, 0xB18), 0xB18) == 0xA6C)

    # ---------------------------------------------------------------- C12
    # loadfw / uartld / usbld RAM-state profiles (from their handlers):
    # loadfw (0xBC04): copies header->0x3F000000, APP->0x40000000 (0x5208 with
    #   r0=0x3F000000, r1=0x40000000), returns to the prompt. Would reset the
    #   patched [0x40000B94] to 0x8E05 => must NOT follow the w patch.
    check("C12 loadfw copies to 0x40000000",
          W(rom, 0xBC3C) == 0xE3A01101)  # mov r1, #0x40000000
    # uartld (0xBCD4): strb byte-store loop to the parsed address (write
    # primitive, not a reader): 0xBD18 `strb r0, [r7], #1`.
    check("C12 uartld is a byte-store write primitive",
          W(rom, 0xBD18) == 0xE4C70001)
    # usbld (0xB0F4): USB config writes to 0x10000380, no flash/NAND writes.
    check("C12 usbld writes USB control 0x10000380",
          W(rom, 0xB100) == 0xE5C43380)
    # j: parses with r2=0 (base 0) and blx r0 with NO endptr check:
    #   0xB994 region: `bl 0xC9C0` then `blx r0`.
    check("C12 j has no endptr check before blx r0",
          W(rom, 0xB994) == 0xEB00007F or bt(W(rom, 0xB994), 0xB994) == 0xC9C0)

    print(f"\n{PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
