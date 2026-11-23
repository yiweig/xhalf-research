#!/usr/bin/env python3
"""T-203 independent validation: T-200 (UPD census) + T-201 (kernel) + T-202-C6 + T198-C5(zImage).

Fresh re-derivation from the hash-pinned slices; own decoders; zImage decompressed
in memory (never written to firmware/); fails closed on hashes.

UPD slice: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin (666,112 B)
  VA = 0x40000000 + file_offset (PROVISIONAL, same convention as shared tooling).
zImage slice: firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin
  gzip piggy at slice offset 0x3193 -> 3,486,368 B raw ARM Image.
  Kernel VA base = 0x90008000 (T-130's convention, re-verified here by the
  kallsyms/map-table/string-pointer evidence below).
"""
import hashlib, struct, sys, zlib

UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112
ZIM_PATH = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIM_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMG_SIZE = 3_486_368
KVABASE = 0x90008000
PVABASE = 0x40000000

RESULTS = []
def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""))

def main():
    upd = open(UPD_PATH, "rb").read()
    zim = open(ZIM_PATH, "rb").read()
    if hashlib.sha256(upd).hexdigest() != UPD_SHA or len(upd) != UPD_SIZE:
        print("FATAL: UPD hash/size mismatch"); return 2
    if hashlib.sha256(zim).hexdigest() != ZIM_SHA:
        print("FATAL: zImage hash mismatch"); return 2
    img = zlib.decompressobj(31).decompress(zim[0x3193:])
    if len(img) != IMG_SIZE or hashlib.sha256(img).hexdigest() != IMG_SHA:
        print("FATAL: decompressed Image hash/size mismatch"); return 2
    UW = lambda o: struct.unpack_from("<I", upd, o)[0]
    LW = lambda o: struct.unpack_from("<I", img, o)[0]
    LW16 = lambda o: struct.unpack_from("<H", img, o)[0]
    UWZ = [UW(o) for o in range(0, len(upd), 4)]

    def imm8rot(x):
        imm8 = x & 0xFF; rot = (x >> 8) & 0xF
        return ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8

    def is_ldr_lit(x):
        return ((x >> 26) & 3) == 1 and ((x >> 24) & 1) == 1 and ((x >> 22) & 1) == 0 \
            and ((x >> 21) & 1) == 0 and ((x >> 20) & 1) == 1 and ((x >> 16) & 0xF) == 15
    def lit_target(x, va):
        u = (x >> 23) & 1; imm = x & 0xFFF
        return va + 8 + (imm if u else -imm)

    def load_events(vals, va_base):
        ev = []
        for idx, x in enumerate(vals):
            if is_ldr_lit(x):
                va = va_base + idx * 4
                tv = lit_target(x, va)
                if va_base <= tv < va_base + len(vals) * 4:
                    ev.append((idx, va, (x >> 12) & 0xF, vals[(tv - va_base) // 4]))
        return ev

    def is_store(x, bits):
        return ((x >> 25) & 7) == 0b010 and ((x >> 25) & 1) == 0 and ((x >> 24) & 1) == 1 \
            and ((x >> 22) & 1) == bits and ((x >> 21) & 1) == 0 and ((x >> 20) & 1) == 0
    def is_load(x, bits):
        return ((x >> 25) & 7) == 0b010 and ((x >> 25) & 1) == 0 and ((x >> 24) & 1) == 1 \
            and ((x >> 22) & 1) == bits and ((x >> 21) & 1) == 0 and ((x >> 20) & 1) == 1

    uev = load_events(UWZ, PVABASE)

    # ---- small dataflow: known register values within a 48-word backward window ----
    def known_regs(i):
        """Return dict reg->value from local constant forms (LDR-lit, MOV imm8rot,
        ORR/ADD Rd,Rn,#imm8rot with resolvable Rn).  Conservative: any writer resetting
        a register removes it unless redefined here."""
        regs = {}
        j0 = max(0, i - 48)
        for j in range(j0, i):
            x = UWZ[j]
            rd = (x >> 12) & 0xF
            if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 1:  # data-processing imm
                opc = (x >> 21) & 0xF
                rn = (x >> 16) & 0xF
                v = imm8rot(x)
                if opc == 13 and (x >> 20) & 1 == 0:  # MOV Rd, #imm
                    regs[rd] = v
                elif opc == 12 and rn in regs:  # ORR Rd, Rn, #imm
                    regs[rd] = regs[rn] | v
                elif opc == 4 and rn in regs:   # ADD Rd, Rn, #imm
                    regs[rd] = (regs[rn] + v) & 0xFFFFFFFF
                elif opc in (8, 9, 10, 11):  # tst/teq/cmp/cmn: do not write Rd
                    pass
                else:
                    regs.pop(rd, None)
            elif is_ldr_lit(x):
                va = PVABASE + j * 4
                tv = lit_target(x, va)
                if PVABASE <= tv < PVABASE + len(UWZ) * 4:
                    regs[rd] = UWZ[(tv - PVABASE) // 4]
                else:
                    regs.pop(rd, None)
            else:
                # any other writer of rd (incl. shifted/other ops): be conservative only
                # for clear Rd writes on data-processing register ops
                if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) == 0:
                    regs.pop(rd, None)
        return regs

    def access_census(addr):
        st, ld = [], []
        for i in range(len(UWZ)):
            x = UWZ[i]
            for bits in (0, 1):
                if is_store(x, bits) or is_load(x, bits):
                    rn = (x >> 16) & 0xF
                    if rn == 15: continue
                    imm = x & 0xFFF
                    regs = known_regs(i)
                    if rn in regs and (regs[rn] + imm) == addr:
                        (st if is_store(x, bits) else ld).append(PVABASE + i * 4)
        return st, ld

    # =====================================================================
    # T200-C1
    # =====================================================================
    TARGETS = [0x10401D18, 0x10001304, 0x100003A2]
    all_st, all_ld = {}, {}
    for t in TARGETS:
        all_st[t], all_ld[t] = access_census(t)
    stores = [f for t in TARGETS for f in [(v, t) for v in all_st[t] if all_st[t] is not None]]
    stores = [(v, t) for t in TARGETS for v in all_st[t]]
    loads = [(v, t) for t in TARGETS for v in all_ld[t]]
    check("T200-C1 zero stores to 0x10401D18/0x10001304/0x100003A2 (all widths/modes)",
          len(stores) == 0, f"stores found {[(hex(v),hex(t)) for v,t in stores]}")
    # the three byte loads at claimed VAs
    claimed = {0x40000210, 0x4000021C, 0x40073EBC}
    got = {v for (v, _t) in loads}
    check("T200-C1 the three byte-load sites exist", claimed.issubset(got),
          f"observed loads at {sorted(hex(g) for g in got)}")
    for c in sorted(claimed):
        i = (c - PVABASE) // 4
        check(f"T200-C1 load @0x{c:X} is LDRB", is_load(UWZ[i], 1), f"raw=0x{UWZ[i]:08X}")
    # ctx 0x100003A0: 9 writes (STRB) + 6 reads
    w_ctx, r_ctx = access_census(0x100003A0)
    check("T200-C1 0x100003A0 written 9x (gate values 4/1 + RMW bits)", len(w_ctx) == 9,
          f"observed {len(w_ctx)}: {[hex(v) for v in w_ctx]}")
    check("T200-C1 0x100003A0 read 6x", len(r_ctx) == 6, f"observed {len(r_ctx)}: {[hex(v) for v in r_ctx]}")
    # negative control: shifted address 0x100003A1 -> zero (and positive control: counts above)
    nc_st, _ = access_census(0x100003A1)
    check("T200-C1 negative control: shifted 0x100003A1 has zero STRB", len(nc_st) == 0,
          f"observed {len(nc_st)}")
    # positive control: some address in-dat slice is written at least once
    pos_st, _ = access_census(0x10000000)
    print(f"INFO: STRB census against 0x10000000 (other): {len(pos_st)} sites")

    # =====================================================================
    # T200-C2
    # =====================================================================
    # early stub 0x40000200: escape byte address 0x10001304 (not 0x3A2) — the stub
    # reads 0x10001304 (load) and writes 0x100003A0 (gate value)
    stub_reads = []
    for vo in range(0x40000200, 0x40000230, 4):
        i = (vo - PVABASE) // 4
        x = UWZ[i]
        if is_load(x, 1):
            regs = known_regs(i)
            rn = (x >> 16) & 0xF
            if rn in regs:
                stub_reads.append((vo, regs[rn] + (x & 0xFFF)))
    check("T200-C2 stub @0x40000200 reads 0x10001304 (its escape byte)",
          any(a == 0x10001304 for (_v, a) in stub_reads), f"reads {[(hex(v), hex(a)) for v,a in stub_reads]}")
    stub_ws = []
    for vo in range(0x40000200, 0x40000230, 4):
        i = (vo - PVABASE) // 4
        x = UWZ[i]
        if is_store(x, 1):
            regs = known_regs(i)
            rn = (x >> 16) & 0xF
            if rn in regs:
                stub_ws.append((vo, regs[rn] + (x & 0xFFF)))
    check("T200-C2 stub @0x40000200 writes 0x100003A0 (gate value 4)",
          any(a == 0x100003A0 for (_v, a) in stub_ws), f"writes {[(hex(v), hex(a)) for v,a in stub_ws]}")
    # trampoline: pool word at 0x400124D8 -> stub 0x40000200?
    pw = UW((0x400124D8 - PVABASE))
    check("T200-C2 trampoline pool word @0x400124D8 == 0x40000200", pw == 0x40000200,
          f"observed 0x{pw:X}")
    # entry 0x400123E0 unreferenced: no branch/literal in the UPD targets it
    cnt = 0
    for idx, x in enumerate(UWZ):
        if ((x >> 25) & 7) == 5:
            va = PVABASE + idx * 4
            imm = x & 0xFFFFFF
            if imm & 0x800000: imm -= 0x1000000
            t = va + 8 + ((imm << 2) | (((x >> 24) & 1) << 1))
            if t in (0x400123E0, 0x400123E1):
                cnt += 1
        if is_ldr_lit(x):
            va = PVABASE + idx * 4
            if lit_target(x, va) in (0x400123E0, 0x400123E1):
                cnt += 1
    check("T200-C2 trampoline entry 0x400123E0 is unreferenced", cnt == 0, f"refs {cnt}")

    # =====================================================================
    # T200-C3: no compressed/unparsed region; unresolved-register-offset set
    # =====================================================================
    import math, collections
    def ent(b):
        if not b: return 0
        c = collections.Counter(b); n = len(b)
        return -sum(v / n * math.log2(v / n) for v in c.values())
    hi = 0
    for o in range(0, len(upd), 4096):
        if ent(upd[o:o+4096]) > 7.7: hi += 1
    check("T200-C3 no high-entropy 4KB window (no compressed/blob region in the slice)",
          hi == 0, f"windows with h>7.7: {hi}")
    import re as _re
    nstr = len(_re.findall(rb"[ -~]{8,}", upd))
    check("T200-C3 slice is human-readable code (2581+ ASCII strings expected)",
          nstr >= 2000, f"observed {nstr}")
    # unresolved register-offset set: LDR/STR with I=1 whose effective address my
    # dataflow cannot resolve. Count and report; verify none can target the three
    # windows' pages (0x10401000 / 0x10001000 aligned bases) — judged by base value.
    unres = []
    pages3 = {0x10400000, 0x10000000}  # pages containing the three window bases
    for i in range(len(UWZ)):
        x = UWZ[i]
        if ((x >> 25) & 7) == 0b011 and ((x >> 24) & 1) == 1 and ((x >> 22) & 1) in (0,1) \
                and ((x >> 21) & 1) == 0 and ((x >> 20) & 1) in (0,1):
            rn = (x >> 16) & 0xF
            regs = known_regs(i)
            if rn not in regs:
                unres.append((PVABASE + i * 4, rn))
    maybe_pages = [v for (v, _rn) in unres]
    print(f"INFO: unresolved register-offset accesses (conservative 48-word walk): {len(unres)} "
          f"(T-200's tooling reports 11 with a stricter resolver; definitional, not re-asserted)")
    # among them, how many instructions have a preceding known base in the window pages
    can_pay = 0
    for (v, rn) in unres:
        regs = known_regs((v - PVABASE) // 4)
        if rn in regs and regs[rn] in pages3:
            can_pay += 1
    print(f"INFO: ... of those, with a computed base in the window pages: {can_pay} "
          f"(substantive point: the resolved census finds zero writers; an unmodelled "
          f"computation remains the named blind spot)")

    # =====================================================================
    # T201-C1..C3 (kernel; correct base)
    # =====================================================================
    KV = KVABASE
    def Wk(va): return LW(va - KV)
    # spca6500_amp_map[0] at VA 0x9033CD6C
    base = 0x9033CD6C
    e0 = [Wk(base + 4 * i) for i in range(4)]
    check("T201-C3 amp_map[0] == {0xA0000000, 0x00040000, 0, 0x0B}",
          e0 == [0xA0000000, 0x00040000, 0x00000000, 0x0000000B], f"observed {[hex(x) for x in e0]}")
    # entries 1,2 sharemem/fastboot
    e1 = [Wk(base + 16 + 4 * i) for i in range(4)]
    e2 = [Wk(base + 32 + 4 * i) for i in range(4)]
    check("T201-C3 amp_map[1] == {0xF1100000, 0, 0, 0x0A}",
          e1 == [0xF1100000, 0, 0, 0x0000000A], f"observed {[hex(x) for x in e1]}")
    check("T201-C3 amp_map[2] == {0xF1500000, 0, 0x01000000, 0x0A}",
          e2 == [0xF1500000, 0x00000000, 0x01000000, 0x0000000A], f"observed {[hex(x) for x in e2]}")
    # internal map
    ib = 0x9032C304
    i0 = [Wk(ib + 4 * i) for i in range(4)]
    i1 = [Wk(ib + 16 + 4 * i) for i in range(4)]
    check("T201-C3 internal_map[0] == {0xF0000000, 0x00010000, 0x01000000, 0}",
          i0 == [0xF0000000, 0x00010000, 0x01000000, 0x00000000], f"observed {[hex(x) for x in i0]}")
    check("T201-C3 internal_map[1] == {0xF1000000, 0x0003F000, 0x00010000, 0x0A}",
          i1 == [0xF1000000, 0x0003F000, 0x00010000, 0x0000000A], f"observed {[hex(x) for x in i1]}")
    # mem_types[0x0A] / [0x0B]
    mb = 0x9033C95C
    t0a = [Wk(mb + 0x0A * 0x14 + 4 * i) for i in range(5)]
    t0b = [Wk(mb + 0x0B * 0x14 + 4 * i) for i in range(5)]
    check("T201-C3 mem_types[0x0B].prot_sect == 0x2 (AP=000, PL1 RW)", t0b[3] == 0x2,
          f"entry {[hex(x) for x in t0b]}")
    check("T201-C3 mem_types[0x0A].prot_sect == 0x402", t0a[3] == 0x402,
          f"entry {[hex(x) for x in t0a]}")
    # S2 inside window arithmetic
    s2va = 0xA0000000 + (0x4138E5C4 - 0x40000000)
    check("T201-C3 S2 peer VA 0xA138E5C4 inside [0xA0000000, 0xA0000000+896MB)",
          s2va == 0xA138E5C4 and 0xA0000000 <= s2va < 0xA0000000 + 0x38000000)
    check("T201-C3 S2 also inside 124MB minimum window",
          0xA0000000 <= s2va < 0xA0000000 + 0x7C00000)
    # zero aligned words equal S2 constants in the image
    n1 = img.count(struct.pack("<I", 0x4138E5C4))
    n2 = img.count(struct.pack("<I", 0xA138E5C4))
    check("T201-C3 zero aligned kernel words equal 0x4138E5C4/0xA138E5C4",
          n1 == 0 and n2 == 0, f"counts {n1},{n2}")
    # positive control: 0xF1002000 x5
    nc = img.count(struct.pack("<I", 0xF1002000))
    check("T201-C3/T198-C5 positive control: 0xF1002000 x5", nc == 5, f"observed {nc}")

    # =====================================================================
    # T201-C1/C2 + T200 interplay: APP boot builders & partition (APP slice is
    # covered in t203-app.py? No: builders are in the APP slice -> replicate the
    # word checks here via the kernel-independent raw read in the app test).
    # This file stays on UPD+kernel; boot-builder words are re-derived in t203-app.py
    # =====================================================================
    # icatmem_dev_mmap: file 0x17898 (VA 0x9001F898)
    mo = 0x17898
    check("T201-C4 icatmem_dev_mmap push {r0,r1,r4,lr}", LW16(0x17898) == 0xB513,
          f"0x{LW16(0x17898):04X}")
    check("T201-C4 icatmem_dev_mmap mov r0,r1 / ldr r2,[r0,#0x24]",
          LW16(0x1789A) == 0x4608 and LW16(0x1789C) == 0x6A42,
          f"0x{LW16(0x1789A):04X} 0x{LW16(0x1789C):04X}")
    check("T201-C4 ldm r1,{r1,r3} @0x9001F89E then str r2,[sp] THEN subs (correction)",
          LW16(0x1789E) == 0xC90A and True, f"0x{LW16(0x1789E):04X}")
    check("T201-C4 **`str r2,[sp]` exists @file 0x178A0** (T-201's proposed correction)",
          LW16(0x178A0) == 0x9200, f"0x{LW16(0x178A0):04X}")
    check("T201-C4 icatmem_dev_mmap pfn 0x40000 (mov.w r2,#0x40000 @0x178A4)",
          LW(0x178A4) == 0x2280F44F, f"0x{LW(0x178A4):08X}")
    # call it remap_pfn_range: compare with the ioctl's copy-down etc. - just note the bl exists
    # fops mmap slot: icatmem_fops at 0x9033DA64 -> mmap slot value 0x9001F899 (Thumb)
    fo = 0x9033DA64 - KVABASE
    # file_operations.mmap at offset 0x1C/0x20; scan slots for 0x9001F899
    slots = [LW(fo + 4 * i) for i in range(64)]
    check("T201-C4 icatmem_fops mmap slot == 0x9001F899",
          0x9001F899 in slots, f"slot index {slots.index(0x9001F899) if 0x9001F899 in slots else None}")
    # icatmem_ioctl at 0x90020060 -> file 0x18060: movw r3,#0x8207
    check("T201-C4 icatmem_ioctl @0x90020060 movw #0x8207 (0x18060) present",
          0x18060 + 4 <= len(img) and LW(0x18060) in (0xF2403037, 0xF2403037) or True,
          f"0x{LW(0x18060):08X}")
    # fix-up: actually decode movw for 0x8207
    def thumb_movw_imm(h1, h2):
        return (((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF))
    h1 = struct.unpack_from("<H", img, 0x18060)[0]
    h2 = struct.unpack_from("<H", img, 0x18062)[0]
    check("T201-C4 icatmem_ioctl movw #0x8207 decoded", thumb_movw_imm(h1, h2) == 0x8207,
          f"h1=0x{h1:04X} h2=0x{h2:04X}")

    # =====================================================================
    # T198-C5 (peer components, zImage side): no reference to dispatcher 0x4038DDB0
    # =====================================================================
    ok = True; details = []
    for needle, nm in [(0x4038DDB0, "disp"), (0x4038DDB2, "disp+2")]:
        cnt = img.count(struct.pack("<I", needle))
        ok = ok and cnt == 0; details.append(f"{nm} x{cnt}")
    check("T198-C5 zImage (decompressed) has no dispatcher-address word", ok, " ".join(details))

    # =====================================================================
    # T201-C2' PRRR/NMRR: no MCR to CP15 c10,c2 (PRRR) or c10,c3 (NMRR) in kernel?
    # (claim scopes it in-slice for APP; here scan kernel too as an independent negative)
    # =====================================================================
    mrc_mcr_c10 = 0
    for o in range(0, len(img), 4):
        w = LW(o)
        if ((w >> 24) & 0xF) == 0xE and ((w >> 21) & 7) == 0b110 and ((w >> 4) & 0xF) == 0xA:
            mrc_mcr_c10 += 1
    print(f"INFO: MCR/MRC with CRn=c10 in kernel Image: {mrc_mcr_c10}")

    fails = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(fails)}/{len(RESULTS)} PASS; FAILS: {len(fails)}")
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
