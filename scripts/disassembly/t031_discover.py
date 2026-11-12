#!/usr/bin/env python3
"""T-031 pass 1: whole-file structural discovery for A32-LE executable/loader evidence.

Read-only. Reads the given slice file, prints a bounded report to stdout.
No firmware execution; pure byte parsing + Capstone decode of sampled windows.

Usage: t031_discover.py <slice.bin> [base_va_hex]
"""
import sys, struct, collections
import capstone

CAP = 120

def hx(v):
    return "0x%08X" % v

def read(path):
    with open(path, "rb") as f:
        return f.read()

# ---- CP15 decode table (A32 MCR/MRC p15) --------------------------------
CACHE_OPS = {
    (7, 1, 0): "ICIALLUIS (ic ialluis)",
    (7, 5, 0): "ICIALLU  (ic iallu)",
    (7, 5, 1): "ICIMVAU/ICIVAU (ic ivau)",
    (7, 5, 4): "ISB  (isb)",
    (7, 5, 6): "BPIALL (bp iall)",
    (7, 1, 6): "BPIALLIS",
    (7, 6, 1): "DCIMVAC  (dc imvac)",
    (7, 6, 2): "DCISW    (dc isw)",
    (7, 10, 1): "DCCMVAC  (dc cmvac)",
    (7, 10, 2): "DCCSW    (dc csw)",
    (7, 10, 4): "DSB  (dsb)",
    (7, 10, 5): "DMB  (dmb)",
    (7, 11, 1): "DCCMVAU  (dc cmvau)",
    (7, 14, 1): "DCCIMVAC (dc cimvac)",
    (7, 14, 2): "DCCISW   (dc cisw)",
    (7, 4, 0):  "PLD/PRFM-ish (c7,c4,0)",
    (8, 7, 0):  "TLBIALL  (tlb iall)",
    (8, 6, 0):  "TLBIASID",
    (8, 3, 0):  "TLBIMVAA",
    (8, 5, 0):  "TLBIMVA",
    (8, 6, 2):  "TLBIMVAA(2)",
    (8, 7, 2):  "TLBIALLIS",
    (1, 0, 0):  "SCTLR  (control)",
    (1, 0, 1):  "ACTLR",
    (2, 0, 0):  "TTBR0",
    (2, 0, 1):  "TTBR1",
    (2, 0, 2):  "TTBCR",
    (3, 0, 0):  "DACR",
    (12, 0, 0): "VBAR",
    (13, 0, 1): "CONTEXTIDR",
    (5, 0, 0):  "DFSR",
    (6, 0, 0):  "DFAR",
    (5, 0, 1):  "IFSR",
    (15, 0, 0): "MIDR",
    (7, 8, 0):  "ATS1CPR (ats)",
}

def is_coproc15(w):
    return (w & 0x0F000000) == 0x0E000000 and ((w >> 8) & 0xF) == 0xF and ((w >> 4) & 1) == 1

def main():
    path = sys.argv[1]
    base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x40000000
    data = read(path)
    n = len(data)
    print("FILE %s" % path)
    print("SIZE %d (0x%X)  BASE_HYP %s  -> VA range [%s,%s)" % (n, n, hx(base), hx(base), hx(base + n)))
    print("MOD4 %d" % (n % 4))

    # ---- A. CP15 inventory + clustering ---------------------------------
    cp15 = []   # (off, a32word, kind, crn, crm, opc2, opc1, rt)
    for off in range(0, n - 4, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if not is_coproc15(w):
            continue
        L = (w >> 20) & 1
        crn = (w >> 16) & 0xF
        rt = (w >> 12) & 0xF
        opc1 = (w >> 21) & 7
        opc2 = (w >> 5) & 7
        crm = w & 0xF
        cp15.append((off, w, "MRC" if L else "MCR", crn, crm, opc2, opc1, rt))
    kinds = collections.Counter()
    for e in cp15:
        kinds[(e[3], e[4], e[5])] += 1
    print("\n[A] CP15 (MCR/MRC p15) count=%d" % len(cp15))
    for k, c in sorted(kinds.items(), key=lambda t: -t[1])[:28]:
        nm = CACHE_OPS.get(k, "")
        print("   c%-2d c%-2d opc2=%d  n=%-4d %s" % (k[0], k[1], k[2], c, nm))
    # clusters: group hits within 0x1000
    clusters = []
    for e in sorted(cp15, key=lambda t: t[0]):
        if clusters and e[0] - clusters[-1][-1][0] <= 0x1000:
            clusters[-1].append(e)
        else:
            clusters.append([e])
    clusters = [c for c in clusters if len(c) >= 3]
    clusters.sort(key=lambda c: -len(c))
    print("\n[A2] CP15 clusters (>=3 hits within 0x1000): %d" % len(clusters))
    for c in clusters[:12]:
        ops = collections.Counter(CACHE_OPS.get((e[3], e[4], e[5]), "c%d,c%d,%d" % (e[3], e[4], e[5])) for e in c)
        print("   [%s..%s) n=%d  %s" % (hx(c[0][0]), hx(c[-1][0] + 4), len(c),
              "; ".join("%s x%d" % (k.split(" ")[0], v) for k, v in ops.most_common(6))))

    # ---- B. indirect-branch / privilege inventory -----------------------
    PATS = [
        ("bx   rN", 0x012FFF10, 0x0FFFFFF0),
        ("blx  rN", 0x012FFF30, 0x0FFFFFF0),
        ("mov  pc,rN", 0x01A0F000, 0x0FFFF000),
        ("add  pc,rN,imm", 0x0080F000, 0x0FE0F000),
        ("ldr  pc,[rN,#i]", 0x059FF000, 0x0F7FF000),
        ("pop  {..,pc}", 0x08BD8000, 0x0FFF8000),
        ("ldm  rN,{..,pc}", 0x0880C000, 0x0FE0C000),
        ("msr  cpsr/spsr", 0x0120F000, 0x0DB0F000),
        ("svc  #imm", 0x0F000000, 0x0F000000),
        ("smc  #imm", 0x01600070, 0x0FFF0FFF),
        ("blx  imm(hi)", 0xFA000000, 0xFF000000),
        ("bkpt", 0x01200070, 0x0FF000F0),
        ("mrs  rN,cpsr", 0x010F0000, 0x0FFF0FF0),
    ]
    print("\n[B] control-transfer / privilege words")
    flags = collections.defaultdict(list)
    for off in range(0, n - 4, 4):
        w = struct.unpack_from("<I", data, off)[0]
        for name, val, mask in PATS:
            if (w & mask) == val:
                flags[name].append(off)
                break
    for name, _, _ in PATS:
        lst = flags.get(name, [])
        print("   %-16s n=%-6d first: %s" % (name, len(lst), " ".join(hx(x) for x in lst[:8])))
    # density of indirect branches in 64K blocks
    ind = sorted(flags.get("bx   rN", []) + flags.get("blx  rN", []) + flags.get("mov  pc,rN", []))
    blocks = collections.Counter(o >> 16 for o in ind)
    print("\n[B2] indirect-branch density by 64K block (top 10)")
    for b, c in blocks.most_common(10):
        print("   block %s..%s  n=%d" % (hx(b << 16), hx((b << 16) + 0x10000), c))

    # ---- C. pointer-like literals ---------------------------------------
    lo, hi = base, base + n
    ptr = []
    for off in range(0, n - 4, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if lo <= w < hi:
            ptr.append((off, w))
    print("\n[C] literals inside [%s,%s): n=%d" % (hx(lo), hx(hi), len(ptr)))
    tgt = collections.Counter((w - base) for _, w in ptr)
    print("    distinct targets=%d ; top targets (file-offset -> #refs): %s" % (len(tgt),
          " ".join("%s:%d" % (hx(t), c) for t, c in tgt.most_common(10))))

    # ---- D. container / compression / elf magics ------------------------
    print("\n[D] format/compression magic")
    magics = [(b"\x7fELF", "ELF"), (b"\x1f\x8b\x08", "gzip"), (b"\x5d\x00\x00", "lzma"),
              (b"\x78\x9c", "zlib-9c"), (b"\x78\x01", "zlib-01"), (b"\x78\xda", "zlib-da"),
              (b"hsqs", "squashfs"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"UBI#", "ubi"),
              (b"\x27\x05\x19\x56", "uImage"), (b"ANDROID!", "android-boot"),
              (b"\x89PNG", "png"), (b"PK\x03\x04", "zip"), (b"\xd0\x0d\xfe\xed", "macho")]
    for m, nm in magics:
        c, i = 0, data.find(m)
        offs = []
        while i >= 0 and c < 4:
            offs.append(i); c += 1; i = data.find(m, i + 1)
        if c:
            print("   %-12s n>=%d first %s" % (nm, c, " ".join(hx(o) for o in offs)))
        else:
            print("   %-12s ABSENT" % nm)

    # ---- E. keyword strings --------------------------------------------
    KW = [b"cache", b"CACHE", b"TLB", b"tlb", b"MMU", b"mmu", b"memcpy", b"memmove",
          b"flush", b"inval", b"clean", b"DRAM", b"IRAM", b"SRAM", b"boot", b"BOOT",
          b"updat", b"UPDAT", b"firm", b"FIRM", b"image", b"IMAGE", b"verify",
          b"crc", b"CRC", b"sha", b"SHA", b"aes", b"AES", b"FAT", b"fat", b"parti",
          b"vector", b"VECTOR", b"entry", b"ENTRY", b"insmod", b"dlopen", b"mprotect",
          b"mmap", b"exec", b"module", b"MODULE", b"reloc", b"symbol", b"jump",
          b"JUMP", b"handoff", b"HANDOFF", b"chain", b"loader", b"LOADER",
          b"/brn", b"SPCA", b"generalplus", b"Generalplus", b"sunplus", b"Sunplus",
          b"linux", b"Linux", b"u-boot", b"U-Boot", b"uboot", b"rtos", b"RTOS",
          b"eCos", b"ThreadX", b"FreeRTOS", b"\x00ELF"]
    print("\n[E] keyword occurrence counts (substring, overlapping-free)")
    hits = []
    for k in KW:
        c = data.count(k)
        if c:
            hits.append((k.decode("latin1"), c, data.find(k)))
    for name, c, first in sorted(hits, key=lambda t: -t[1])[:60]:
        print("   %-14s n=%-5d first=%s" % (name, c, hx(first)))

    # ---- F. decode validity map (sampled) -------------------------------
    print("\n[F] sampled decode validity (1KB window every 64KB)")
    md_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
    md_arm.detail = True
    md_th = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_LITTLE_ENDIAN)
    md_th.detail = True
    rows = []
    for w0 in range(0, max(1, n - 0x400), 0x10000):
        chunk = data[w0:w0 + 0x400]
        for nm, md in (("ARM", md_arm), ("THUMB", md_th)):
            tot = bad = 0
            for ins in md.disasm(chunk, base + w0):
                tot += 1
                if ins.id == 0:
                    bad += 1
            # capstone stops early on undecodable; account for uncovered bytes
            covered = sum(i.size for i in md.disasm(chunk, base + w0))
            rows.append((w0, nm, tot, bad, covered))
    for nm in ("ARM", "THUMB"):
        sub = [r for r in rows if r[1] == nm]
        good = [r for r in sub if r[2] and (r[3] / r[2]) < 0.02 and r[4] > 0x300]
        avgcov = sum(r[4] for r in sub) / max(1, len(sub))
        print("   %-5s windows=%d cleanly-decoding(>75%% cov,<2%% inval)=%d avg_bytes_covered=%d/1024"
              % (nm, len(sub), len(good), avgcov))
        print("         best windows: %s" % " ".join(hx(r[0]) for r in good[:12]))

if __name__ == "__main__":
    main()
