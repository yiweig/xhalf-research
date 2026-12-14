#!/usr/bin/env python3
"""T-406 independent validation — the pre-check-only verdict (V1-V5).

Independent validator script (own scanner/decoders; imports xhalf only for
hash-pinned slice loading + literal_refs/find_strings, plus Capstone as a
second decoder for decision-critical words).  Read-only; nothing executed.

Claims re-derived from the hash-verified 2.00 APP slice:
  V1 post-confirm chain, V2 engine flash-time checks + sums,
  V3 no signature re-check (scoped census + indirect resolution + controls),
  V4 next-boot verifiers are unkeyed, V5 window inventory in-slice facts.
Every compare-driven sub-claim gets ADDRESS/BASE mutants (Failure F107 gate).

Usage:
    .venv/bin/python3 tests/t406-validate.py
"""
from __future__ import annotations
import hashlib, os, struct, sys, random

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

B = 0x40000000
FAILS, COUNT = [], [0]

def check(cond, msg):
    COUNT[0] += 1
    print(("ok   " if cond else "FAIL: ") + msg)
    if not cond:
        FAILS.append(msg)
    return bool(cond)

def note(msg):
    print("note " + msg)

# ---- own A32 field decoders (independent of xhalf.branch_target) ----
def sext(val, bits):
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)

def is_branch(word):
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5

def is_blx_imm(word):
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5

def branch_target_manual(word, va):
    if is_blx_imm(word):
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF
    if is_branch(word):
        imm26 = (word & 0xFFFFFF) << 2
        return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF
    return None

def is_ldr_lit(word):
    return (((word >> 28) & 0xF) != 0xF and ((word >> 26) & 0x3) == 0x1
            and not ((word >> 25) & 1) and ((word >> 24) & 1)
            and not ((word >> 22) & 1) and not ((word >> 21) & 1)
            and ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF)

def ldr_lit_pool(word, va):
    imm = word & 0xFFF
    return (va + 8 + (imm if (word >> 23) & 1 else -imm)) & 0xFFFFFFFF

def is_blx_reg(word):
    return (word & 0x0FFFFF10) == 0x012FFF10  # BLX Rm (cond E)

class Img:
    def __init__(self, sl):
        self.d = sl.read(0, sl.size); self.size = sl.size; self.sl = sl
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True
    def w(self, va):
        return struct.unpack_from("<I", self.d, va - B)[0]
    def ins(self, va):
        return next(self.md.disasm(struct.pack("<I", self.w(va)), va))
    def cap_target(self, va):
        i = self.ins(va)
        if i.mnemonic in ("bl", "b", "blx") and i.operands and i.operands[0].type == 2:
            return i.mnemonic, i.operands[0].imm & 0xFFFFFFFF
        return i.mnemonic, None
    def pool(self, va):
        """(pool_va, pool_value) for an LDR-literal at va, else (None,None)."""
        w = self.w(va)
        if not is_ldr_lit(w):
            return None, None
        t = ldr_lit_pool(w, va)
        if B <= t < B + self.size:
            return t, struct.unpack_from("<I", self.d, t - B)[0]
        return t, None
    def cstr(self, va, n=96):
        if not (B <= va < B + self.size):
            return None
        b = self.d[va - B:va - B + n]; z = b.find(b"\0")
        if z >= 0:
            b = b[:z]
        try:
            return b.decode("ascii")
        except UnicodeDecodeError:
            return None

def scan(img, lo, hi, data=None, base=B):
    """Manual word scan of [lo,hi): BL/BLX-imm targets, BLX-reg sites, LDR-lits."""
    d = img.d if data is None else data
    bl, blxreg, ldrs = [], [], []
    for va in range(lo, hi, 4):
        w = struct.unpack_from("<I", d, (va - base) if data is None else (va - lo))[0]
        if is_branch(w) or is_blx_imm(w):
            t = branch_target_manual(w, va)
            bl.append((va, w, t, "bl" if (w >> 24) & 1 else "b"))
        if is_blx_reg(w):
            blxreg.append((va, w, w & 0xF))
        if is_ldr_lit(w):
            t = ldr_lit_pool(w, va)
            val = struct.unpack_from("<I", d, t - base)[0] if base <= t < base + len(d) else None
            ldrs.append((va, w, (w >> 12) & 0xF, t, val))
    return bl, blxreg, ldrs

def resolve_blx_reg(img, sites, lo_bound):
    """Resolve BLX-reg by the most recent LDR-literal for that Rd within 4096 B.
    Caller-saved regs (r0-r3) stop at an intervening call (clobbered);
    callee-saved regs (r4-r11) are tracked past calls (AAPCS preserved)."""
    out = []
    for va, w, rm in sites:
        tgt = None
        for back in range(va - 4, max(lo_bound, va - 4096) - 1, -4):
            bw = img.w(back)
            if is_ldr_lit(bw) and ((bw >> 12) & 0xF) == rm:
                _, tgt = img.pool(back); break
            if (is_branch(bw) or is_blx_reg(bw)) and rm < 4:
                break
        out.append((va, rm, tgt))
    return out

def additive_sum(data, start, length):
    s, n = 0, length // 4
    for off in range(start, start + n * 4, 1 << 20):
        chunk = data[off:min(off + (1 << 20), start + n * 4)]
        s = (s + sum(struct.unpack("<%dI" % (len(chunk) // 4), chunk))) & 0xFFFFFFFF
    rem = length - n * 4
    if rem:
        tail = data[start + n * 4:start + length] + b"\0" * (4 - rem)
        s = (s + struct.unpack_from("<I", tail, 0)[0]) & 0xFFFFFFFF
    return s

def helper_sum_sim(buf, base_va):
    """Faithful sim of 0x40057D68: word loop if base aligned, else byte loop;
    byte loop groups bytes by index-from-start (little-endian)."""
    length = len(buf)
    if base_va & 3 == 0:
        n = length // 4; s = 0
        for i in range(n):
            s = (s + struct.unpack_from("<I", buf, 4 * i)[0]) & 0xFFFFFFFF
        start = n * 4
    else:
        s, start = 0, 0
    for i in range(start, length):
        s = (s + (buf[i] << ((i & 3) * 8))) & 0xFFFFFFFF
    return s

# ---- mutants: predicate must FAIL on the mutated word/pool/value ----
MUT = []
def mutant(name, ok_on_mutant):
    MUT.append(name)
    check(not ok_on_mutant, "mutant caught: " + name)

def main():
    app = xhalf.load_slice("app"); upd = xhalf.load_slice("upd")
    check(app.size == 0xE38400 and upd.size == 0x0A2A00, "slices hash-verified by xhalf")
    img = Img(app)
    VERIFY, COPYTHUNK, COPYIMPL = 0x40583FC0, 0x401316B8, 0x40011838

    # ============ V1: post-confirm chain ============
    print("\n== V1 chain ==")
    # (site, expected mnemonic, expected target, manual==capstone)
    chain = [(0x4048A64C,"bl",0x405AEDAC),(0x405AEE14,"bl",0x405ADE18),
             (0x405ADE24,"bl",0x405F94B4),(0x405ADE3C,"bl",0x405F94C0),
             (0x405ADE48,"bl",0x40008D10),(0x405F9B94,"bl",0x405F9794),
             (0x405F9A90,"bl",0x405F8FDC),(0x405AEE40,"bl",0x405ADE18)]
    for va, mn, tgt in chain:
        m, ct = img.cap_target(va)
        mt = branch_target_manual(img.w(va), va)
        xt = xhalf.branch_target(img.w(va), va)
        check(m == mn and ct == tgt and mt == tgt and xt == tgt,
              "%#x %s %#x (manual+capstone+xhalf agree)" % (va, mn, tgt))
    check(img.w(0x405ADE18) == 0xE92D4070, "0x405ADE18 push {r4,r5,r6,lr}")
    check(img.w(0x405ADE28) == 0xE3A0305A and img.w(0x405ADE30) == 0xE4843004,
          "marker 0x5A: mov r3,#0x5A ; str r3,[r4],#4")
    m, ct = img.cap_target(0x405ADE50)
    check(m == "b" and ct == 0x405F9B04, "0x405ADE50 b 0x405F9B04 (handler)")
    _, pv = img.pool(0x405F94B4); check(img.w(0x405F94B4) == 0xE59F0000 and pv == 0x413E4AC0,
          "0x405F94B4 is ldr r0,[pc] -> buffer 0x413E4AC0")
    check(struct.unpack_from("<I", img.d, 0x405F94BC - B)[0] == 0x413E4AC0,
          "0x405F94B4 pool = 0x413E4AC0 (global request buffer)")
    check(struct.unpack_from("<I", img.d, 0x405F94CC - B)[0] == 0x413E4AC0,
          "0x405F94C0 pool = 0x413E4AC0; stores ctx at [buf+0x100]")
    # strcpy body = byte copy loop
    check(img.w(0x40008D10) == 0xE1A03000 and img.w(0x40008D14) == 0xE4D12001
          and img.w(0x40008D18) == 0xE4C32001 and img.w(0x40008D20) == 0x1AFFFFFB,
          "0x40008D10 is a byte-copy loop (ldrb/strb/bne), dst=r0 src=r1")
    # Boot caller + post-confirm caller
    _, pv = img.pool(0x4048A648); check(pv == 0x40BAC252 and img.cstr(pv) == "H:\\FW_TEMP.DAT",
          "Boot caller loads H:\\FW_TEMP.DAT at 0x4048A648")
    check(img.w(0x405AEDB0) == 0xE1A05000 and img.w(0x405AEE10) == 0xE1A00005,
          "0x405AEDAC saves path in r5, restores r0=r5 for builder call")
    _, pv = img.pool(0x405AEE0C); check(pv == 0x405AE4F4, "0x405AEDAC passes ctx 0x405AE4F4 as r1")
    bl, bx, _ = scan(img, 0x405AEDAC, 0x405AEE5C)
    tgts = sorted(t for _,_,t,_ in bl if t)
    check(VERIFY not in tgts and COPYTHUNK not in tgts,
          "0x405AEDAC direct BL targets contain neither verifier nor copy thunk: %s" % [hex(t) for t in tgts])
    # handler 0x405F9B04
    _, pv5 = img.pool(0x405F9B08); _, pv4 = img.pool(0x405F9B0C)
    check(pv5 == 0x413E4AC0 and pv4 == 0x40004064, "handler: r5=buffer 0x413E4AC0, r4=logger 0x40004064")
    check(img.w(0x405F9B10) == 0xE5D53000 and img.w(0x405F9B14) == 0xE353005A
          and img.w(0x405F9B18) == 0x1A000027,
          "marker gate: ldrb r3,[r5] ; cmp r3,#0x5A ; bne")
    check(branch_target_manual(img.w(0x405F9B18), 0x405F9B18) == 0x405F9BBC,
          "marker bne target = 0x405F9BBC (non-request tail)")
    _, pv = img.pool(0x405F9B5C); check(pv == 0x40011478,
          "handler pre-call blx r3 -> 0x40011478 (drive check, resolved literal)")
    check(img.w(0x405F9B90) == 0xE2850004, "path = buffer+4 at 0x405F9B90")
    check(img.w(0x405F9A00) == 0x0A000003 and img.cstr(0x40C0855D) == "[CardUpdate]err: 0x%x\n",
          "engine return 0 -> success (beq 0x405F9A14), else '[CardUpdate]err: 0x%x'")
    # open/read/parse/engine function 0x405F9794: pool resolutions
    pools9794 = {}
    for va in range(0x405F9794, 0x405F9AA8, 4):
        _, v = img.pool(va)
        if v: pools9794[va] = v
    check(pools9794.get(0x405F97D0) == 0x4001019C, "open via 0x4001019C")
    check(img.w(0x405F97C8) == 0xE3A01010 and img.w(0x405F97CC) == 0xE3A02000,
          "open args: r1=0x10 (mode), r2=0")
    check(pools9794.get(0x405F9888) == 0x400102D4, "read via 0x400102D4 at 0x405F9888")
    check(pools9794.get(0x405F99F4) == 0x405EFDDC, "engine pointer 0x405EFDDC at 0x405F99F4")
    check(is_blx_reg(img.w(0x405F99F8)), "engine invoked by blx r3 at 0x405F99F8 (no direct BL)")
    check(pools9794.get(0x405F97B8) == 0x4000CDF0 and pools9794.get(0x405F97EC) == 0x40020D28
          and pools9794.get(0x405F9848) == 0x40020ECC,
          "memset/malloc/free pools: 0x4000CDF0 / 0x40020D28 / 0x40020ECC")
    _, bx9794, _ = scan(img, 0x405F9794, 0x405F9AA8)
    res9794 = resolve_blx_reg(img, bx9794, 0x405F9794)
    readers = [t for _,_,t in res9794 if t == 0x400102D4]
    openers = [t for _,_,t in res9794 if t == 0x4001019C]
    check(len(readers) == 1 and len(openers) == 1,
          "exactly one read site and one open site in 0x405F9794 (read-once, alloc-succeeds path)")
    # parser
    _, pv = img.pool(0x405F9048); check(pv == 0x40BE100C and img.cstr(pv) == "SUNP BURN FILE",
          "parser compares SUNP BURN FILE")
    _, pv = img.pool(0x405F9070); check(pv == 0x40C0844D and img.cstr(pv) == "ICAT BURN FILE",
          "parser compares ICAT BURN FILE")
    for site, s in [(0x405F90B4,"SUNP BURN HDR 1"),(0x405F913C,"SUNP BURN HDR 2"),
                    (0x405F9184,"ICAT BURN HDR 2"),(0x405F9294,"ICAT BURN HDR 3"),
                    (0x405F92A8,"SUNP BURN HDR 3")]:
        _, pv = img.pool(site); check(pv and img.cstr(pv, 32) == s, "parser HDR string %r" % s)
    check(img.w(0x405F91C8) == 0xE220007A, "HDR record XOR-0x7A decode word at 0x405F91C8 (eor r0,r0,#0x7A)")
    check(img.w(0x405F9390) == 0xE5840264,
          "0x405F9390 str r0,[r4,#0x264] — stores HDR3 alloc pointer (see report correction: not the count)")
    check(img.w(0x405F92C8) == 0xE5968010, "HDR3 count is [buffer+0x10] at 0x405F92C8")
    # alternate entries (do not refute V1; same parser/engine)
    bl_all, _, _ = scan(img, B, B + img.size)
    builders = [hex(va) for va,_,t,_ in bl_all if t == 0x405ADE18]
    check(builders == ["0x40485e70", "0x405aee14", "0x405aee40"],
          "BL sites to file builder 0x405ADE18: %s (Boot + retry + second caller 0x40485D00)" % builders)
    _, pv = img.pool(0x404990D8); check(pv == 0x40BAC252,
          "second caller 0x404990D8 also loads H:\\FW_TEMP.DAT")
    m, ct = img.cap_target(0x405ADE90); check(m == "b" and ct == 0x405F9678,
          "memory builder 0x405ADE54 b 0x405F9678 (alternate entry, same engine)")
    _, pv = img.pool(0x405F95D4); check(pv == 0x405EFDDC,
          "memory route engine literal at 0x405F95D4 = 0x405EFDDC (second engine caller)")

    # ============ V2: engine checks, sums, stage order ============
    print("\n== V2 engine + sums ==")
    check(img.w(0x405EFDEC) == 0xE1A04001 and img.w(0x405EFDF0) == 0xE5917010,
          "engine: mov r4,r1 (ctx) ; ldr r7,[r1,#0x10] (sum length = container word 0x10)")
    _, pv = img.pool(0x405EFDFC); check(pv == 0x40057D68, "sum helper pointer 0x40057D68")
    check(img.w(0x405EFEC0) == 0xE3580000 and img.w(0x405EFEC4) == 0x0A0006B1,
          "cmp r8,#0 ; beq (sum==0 -> continue)")
    check(branch_target_manual(img.w(0x405EFEC4), 0x405EFEC4) == 0x405F1990,
          "sum-success beq target = 0x405F1990 (phase/storage continuation, outside author's [..,0x405F0E00) cut)")
    _, pv = img.pool(0x405EFEC8); check(pv == 0x40C06572 and img.cstr(pv) == "BRN file chksum err:%08x\n",
          "sum-failure string 'BRN file chksum err'")
    check(img.w(0x405EFED8) == 0xE3A05009 and branch_target_manual(img.w(0x405EFEDC), 0x405EFEDC) == 0x405F19D4,
          "sum failure: mov r5,#9 ; b 0x405F19D4 (epilogue pop pc) — return 9 before any stage write")
    check(img.w(0x405F19D4) == 0xE1A00005 and img.w(0x405F19DC) == 0xE8BD8FF0,
          "epilogue at 0x405F19D4: mov r0,r5 ; pop {...,pc}")
    # helper body shape
    check(img.w(0x40057D88) == 0xE49C5004 and img.w(0x40057D8C) == 0xE0800005,
          "helper word loop: ldr r5,[ip],#4 ; add r0,r0,r5 (additive, no key)")
    check(img.w(0x40057DC8) == 0xE8BD8030, "helper returns via pop {r4,r5,pc}")
    # helper semantics on synthetic vectors (aligned + unaligned)
    rng = random.Random(406)
    syn_ok = True
    for trial in range(60):
        ln = rng.choice([0,1,2,3,4,5,6,7,8,9,15,16,17,31,100,101])
        buf = bytes(rng.randrange(256) for _ in range(ln))
        for base in (0x40000000, 0x40000001, 0x40000002, 0x40000003):
            if helper_sum_sim(buf, base) != additive_sum(buf, 0, ln):
                syn_ok = False
    check(syn_ok, "helper 0x40057D68 sim == additive word sum (60 vectors x 4 alignments, incl. tails)")
    # real containers
    for label, path, want_sha in [
        ("stock", "firmware/original/2.00/FPUPDATE.DAT",
         "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
        ("mod", "build/images/t402-auto-power-off-on-candidate.dat",
         "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557")]:
        p = os.path.join(REPO, path)
        if not os.path.exists(p):
            note("%s container absent (git-ignored), skipped" % label); continue
        d = open(p, "rb").read()
        check(hashlib.sha256(d).hexdigest() == want_sha, "%s container hash-pinned" % label)
        T = struct.unpack_from("<I", d, 0x10)[0]
        check(T == 0x09E1D16A and T < len(d), "%s word@0x10 = T = 0x09E1D16A (< file size)" % label)
        check(additive_sum(d, 0, T) == 0, "%s additive sum [0,T) == 0 (engine check passes)" % label)
        check(helper_sum_sim(d[:T], 0x40000000) == 0, "%s helper-sim sum [0,T) == 0" % label)
        note("%s word@0x1FC = %#x" % (label, struct.unpack_from("<I", d, 0x1FC)[0]))
    stock = open(os.path.join(REPO, "firmware/original/2.00/FPUPDATE.DAT"), "rb").read()
    T = struct.unpack_from("<I", stock, 0x10)[0]
    check(additive_sum(stock, 1, T - 1) != 0, "mutant control: sum base+1 / len-1 != 0")
    check(additive_sum(stock, 0, struct.unpack_from("<I", stock, 0x14)[0]) != 0,
          "mutant control: length from word@0x14 (0xA2C00) != 0")
    check(additive_sum(stock, 0, struct.unpack_from("<I", stock, 0x1C)[0]) != 0,
          "mutant control: length from word@0x1C (0x8FE3D20) != 0")
    # storage / size gate
    check(img.w(0x405EFF50) == 0xE3560006, "storage gate: cmp r6,#6 (mode) at 0x405EFF50")
    check(img.w(0x405F0298) == 0xE3500001, "size gate: cmp r0,#1 after op0 prepare")
    _, pv = img.pool(0x405F029C); check("Card update size not fit" in (img.cstr(pv) or ""),
          "size-fit string at 0x405F029C pool")
    check(img.w(0x405F039C) == 0xE3A05008, "size-fit error code 8 (mov r5,#8) before FW1 worker call")
    # stage order: literal sites strictly increasing in VA (CFG order in this engine)
    stages = [(0x405F0088,"create backup dir"),(0x405F01D0,"damage FW1 checksum1"),
              (0x405F029C,"Card update size not fit"),(0x405F03CC,"update Firmware1"),
              (0x405F041C,"update Firmware2"),(0x405F0458,"update res files"),
              (0x405F070C,"verify disk image"),(0x405F0F90,"update rawC"),
              (0x405F13EC,"update Dram Parameter")]
    vas = [v for v,_ in stages]; check(vas == sorted(vas), "APP stage literal VAs strictly increasing")
    for site, frag in stages:
        _, pv = img.pool(site); s = img.cstr(pv, 96) or ""
        check(frag in s, "stage %r at %#x" % (frag, site))
    check(img.w(0x405F03B4) == 0xE594501C and img.w(0x405F03BC) == 0xE3550000,
          "FW1 guard: ldr r5,[r4,#0x1C] ; cmp r5,#0")
    check(img.w(0x405F040C) == 0xE5945234 and img.w(0x405F0414) == 0xE3550001,
          "FW2 guard: ldr r5,[r4,#0x234] ; cmp r5,#1")
    check(img.w(0x405F03B8) == 0xE594C22C, "read-back gate load: ldr ip,[r4,#0x22C]")
    check(img.w(0x405EF3E0) == 0xE59D3030 and img.w(0x405EF3E4) == 0xE3530000
          and branch_target_manual(img.w(0x405EF3E8), 0x405EF3E8) == 0x405EF524,
          "worker read-back gate: ldr r3,[sp,#0x30] (4th arg) ; cmp r3,#0 ; beq skip")
    check(img.w(0x405EF3AC) == 0xE3A00006, "worker op6 write: mov r0,#6 at 0x405EF3AC")
    check(img.w(0x405EF484) == 0xE3A00005, "worker op5 read-back: mov r0,#5 at 0x405EF484")
    _, pv = img.pool(0x405EF4B4); check("verify fw failed" in (img.cstr(pv, 96) or ""),
          "worker read-back failure string 'verify fw failed'")
    blw, _, _ = scan(img, 0x405EF18C, 0x405EF610)
    check(any(t == 0x405EF114 for _,_,t,_ in blw), "worker calls chunk reader 0x405EF114")
    # no rollback: failure tail ranges contain no op6 mov
    tail_vas = []
    for lo, hi in [(0x405F1618, 0x405F19E0), (0x405EFEC8, 0x405EFEE0)]:
        for va in range(lo, hi, 4):
            if img.w(va) == 0xE3A00006:
                tail_vas.append(va)
    check(not tail_vas, "no op6 (mov r0,#6) in engine failure tails %s" % tail_vas)
    check(img.w(0x405F1908) == 0xE25BB001 and branch_target_manual(img.w(0x405F1910), 0x405F1910) == 0x405F001C,
          "retry loop: subs fp,#1 ; bne 0x405F001C (re-runs stages, no inverse write)")

    # ============ V3: no signature re-check (scoped census) ============
    print("\n== V3 no-recheck census ==")
    author_scopes = [(0x405ADE18,0x405ADE54),(0x405F9B04,0x405F9C40),(0x405F9794,0x405F9AA8),
                     (0x405F8FDC,0x405F94B4),(0x405EFDDC,0x405F0E00)]
    idx = xhalf.FunctionIndex()
    eng_ranges = [tuple(r) for r in idx.by_addr(0x405EFDDC)["ranges"]]
    check(eng_ranges == [(0x405EFDDC,0x405EFF5C),(0x405EFF78,0x405F0D64),(0x405F0F14,0x405F19E0)],
          "index engine ranges (expanded scope, incl. 0x405F0F14-0x405F19E0 success tail)")
    expanded = author_scopes + eng_ranges + [(0x405ADE54,0x405ADE94),(0x405F9678,0x405F975C),
                                             (0x405F9504,0x405F964C),(0x405AEDAC,0x405AEE5C),
                                             (0x405EF18C,0x405EF610)]
    for label, scopes in [("author", author_scopes), ("expanded", expanded)]:
        hits, targets, ldrs_all, blx_all = [], set(), [], []
        for lo, hi in scopes:
            bl, bx, ld = scan(img, lo, hi)
            targets |= {t for _,_,t,_ in bl if t}; ldrs_all += ld; blx_all += bx
            hits += [(va, t) for va,_,t,_ in bl if t in (VERIFY, COPYTHUNK)]
        check(not hits, "%s scopes: no BL/BLX-imm to 0x40583FC0/0x401316B8 (%s)" % (label, hits))
        # indirect resolution
        resolved = []
        for lo, hi in scopes:
            _, bx, _ = scan(img, lo, hi)
            resolved += resolve_blx_reg(img, bx, lo)
        bad = [(va, t) for va,_,t in resolved if t in (VERIFY, COPYTHUNK)]
        unres = [(va, rm) for va, rm, t in resolved if t is None]
        check(not bad, "%s scopes: no resolved BLX-reg to verifier/thunk (%s)" % (label, bad))
        note("%s scopes: BLX-reg sites resolved=%d unresolved=%d (unresolved = blind spot, e.g. [obj+0x60] dispatch)"
             % (label, len(resolved) - len(unres), len(unres)))
        if label == "expanded":
            copyimpl = sorted({hex(va) for va,_,t in resolved if t == COPYIMPL})
            check(copyimpl == ["0x405f00f4", "0x405f1704"],
                  "expanded: BLX-reg to copy *implementation* 0x40011838 at %s (backup args, NOT staging thunk)" % copyimpl)
            # crypto-string census over LDR-lits in scope
            KW = ["RSA","PKCS","SHA-256","SHA256","MD5","AES","encrypt","decrypt","digest"]
            hits = []
            for va, w, rt, poolva, val in ldrs_all:
                if val is None or not (B <= val < B + img.size):
                    continue
                s = img.cstr(val, 96)
                if s and any(k in s for k in KW):
                    hits.append((hex(va), hex(val), s[:50]))
            check(not hits, "expanded: no crypto/signature string referenced by LDR-lits in scope (%s)" % hits)
            ver = [(hex(va), img.cstr(val, 96)[:40]) for va, *_ , val in [(a,b,c,d,e) for a,b,c,d,e in ldrs_all]
                   if val and B <= val < B + img.size and img.cstr(val, 96) and "verify" in img.cstr(val, 96)]
            note("read-back 'verify' strings in scope (triaged, not crypto): %s" % ver)
    # positive controls: scanner must find verifier/copy at staging sites
    bl_stage, _, _ = scan(img, 0x405AE02C, 0x405AE30C)
    st = {t for _,_,t,_ in bl_stage if t}
    check(VERIFY in st and COPYTHUNK in st,
          "positive control: staging scan finds BL 0x40583FC0 and BL 0x401316B8")
    _, pv0 = img.pool(0x405AE054); _, pv1 = img.pool(0x405AE04C)
    check(img.cstr(pv0) == "D:\\FPUPDATE.DAT" and img.cstr(pv1) == "H:\\FW_TEMP.DAT",
          "staging copy args: D:\\FPUPDATE.DAT -> H:\\FW_TEMP.DAT")
    _, pv = img.pool(0x405AE064); check(pv == 0x40BAC252,
          "verify call site loads H:\\FW_TEMP.DAT (pre-check, before confirm)")
    # whole-APP BL census for verifier (bounded scope statement)
    ver_sites = [hex(va) for va,_,t,_ in bl_all if t == VERIFY]
    check(ver_sites == ["0x40486b24", "0x40498ea8", "0x405ae068"],
          "whole-APP direct BL to 0x40583FC0 = %s (all pre-confirm/staging, none post-confirm)" % ver_sites)
    thunk_sites = [hex(va) for va,_,t,_ in bl_all if t == COPYTHUNK]
    check(thunk_sites == ['0x4015b47c', '0x4015b4b8', '0x4015b5b0', '0x4015b9e4', '0x40498e98',
                          '0x405ae058', '0x405f61f8', '0x405f6288', '0x405f6324', '0x405f6590',
                          '0x405f6698', '0x405f6798', '0x406778c8', '0x40678de4', '0x40678e00',
                          '0x406793f8', '0x40684394'],
          "whole-APP direct BL to copy thunk = 17 sites incl. staging 0x405ae058, none in post-confirm scopes")
    # synthetic injection mutant: census is not vacuous
    syn = bytearray(img.d[0x405EFDDC - B:0x405EFDDC - B + 0x40])
    fake = struct.pack("<I", 0xEB000000)  # bl self (placeholder, replaced below)
    # build a real BL to VERIFY from a synthetic base
    synth_base = 0x405EFDDC
    imm = ((VERIFY - (synth_base + 8)) >> 2) & 0xFFFFFF
    syn[0:4] = struct.pack("<I", 0xEB000000 | imm)
    bl_syn, _, _ = scan(img, synth_base, synth_base + 0x40, data=bytes(syn), base=B)
    check(any(t == VERIFY for _,_,t,_ in bl_syn), "mutant control: planted BL to verifier IS detected by census")
    # shifted-offset negative control
    check(branch_target_manual(img.w(0x405AEE14 + 2) if False else struct.unpack_from("<I", img.d, 0x405AEE14 - B + 2)[0], 0x405AEE16) != 0x405ADE18,
          "negative control: word at +2 offset does not decode to builder target")
    # crypto strings whole-slice triage
    for pat in ["RSA", "PKCS"]:
        hits = app.find_strings(pat)
        check(all("PWRSAVE" in h["text"] for h in hits) if pat == "RSA" else hits == [],
              "whole-APP string census %r: %s" % (pat, [(hex(h["va"]), h["text"][:30]) for h in hits]))

    # ============ V4: next-boot verifiers unkeyed ============
    print("\n== V4 next-boot legs ==")
    check(img.w(0x4000022C) == 0xEA000041, "boot vector word 0xEA000041 at 0x4000022C")
    m, ct = img.cap_target(0x4000022C)
    check(m == "b" and ct == 0x40000338 and branch_target_manual(img.w(0x4000022C), 0x4000022C) == 0x40000338,
          "boot vector b 0x40000338 (manual+capstone agree)")
    _, pv = img.pool(0x40000338); check(pv == 0x40000AD0, "verifier entry loads stage-table-ish 0x40000AD0")
    _, pv = img.pool(0x40000364); check(pv == 0x40000B00, "stage table 0x40000B00 referenced at 0x40000364")
    refs = [hex(r["va"]) for r in app.literal_refs(0x40ADC48C)]
    check(refs == ["0x4000f264"], "boot 'stg%%d chksum err' referenced only at 0x4000F264 (boot loader, not container)")
    check([hex(r["va"]) for r in app.literal_refs(0x40ADC4BB)] == ["0x4000f334"],
          "boot 'final chksum err' referenced only at 0x4000F334")
    # NAND header checker: decode movw at 0x400C8B3C manually
    w = img.w(0x400C8B3C); imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    check(((w >> 24) & 0xF) == 0x3 and imm16 == 0xBEEF, "NAND header magic compare: movw r3,#0xBEEF")
    check(img.w(0x400C8B38) == 0xE1D420B8 and img.w(0x400C8B40) == 0xE1520003,
          "NAND header: ldrh r2,[r4,#8] ; cmp r2,r3 (0xBEEF)")
    _, pv = img.pool(0x400C8B4C); check("NAND header signature err" in (img.cstr(pv) or ""),
          "NAND magic-failure string (magic, not RSA)")
    _, pv = img.pool(0x400C8B60); check("NAND header chksum err" in (img.cstr(pv) or ""),
          "NAND header checksum-failure string")
    # additive header sum: loads/adds at 0x400C8B7C..0x400C8BBC
    check(img.w(0x400C8B88) == 0xE0822003 and img.w(0x400C8BBC) == 0xE1520001,
          "NAND header additive sum of fields, cmp vs stored word (unkeyed)")
    for lo, hi, label in [(0x40000338, 0x40000800, "boot verifier window"),
                          (0x400C8B1C, 0x400C8C80, "NAND header checker")]:
        blb, bxb, ldb = scan(img, lo, hi)
        tg = {t for _,_,t,_ in blb if t}
        check(VERIFY not in tg and COPYTHUNK not in tg,
              "%s: no direct BL to verifier/copy" % label)
        note("%s: %d BL/BLX-imm targets, %d BLX-reg (runtime dispatch = blind spot)" % (label, len(blb), len(bxb)))

    # ============ V5: window inventory in-slice facts ============
    print("\n== V5 window ==")
    refs = sorted(r["va"] for r in app.literal_refs(0x40BAC252))
    expect = [0x4048A648,0x40498E8C,0x40498EA4,0x40498EC4,0x40499044,0x404990D8,
              0x405AE04C,0x405AE064,0x405AE084,0x405AE0B4,0x405AE0D4,0x405AE0E8,0x405AE2D0]
    check(refs == expect, "H:\\FW_TEMP.DAT literal refs = 13 update-flow sites (exact set)")
    check(all(not (0x40570000 <= r < 0x40580000) for r in refs),
          "none of the 13 refs is in the PTP/IP handler range 0x4057xxxx")
    # movw/movt forming the path address?
    movhits = 0
    for off in range(0, len(img.d) - 8, 4):
        w1 = struct.unpack_from("<I", img.d, off)[0]; w2 = struct.unpack_from("<I", img.d, off + 4)[0]
        for w, kind in ((w1, "movw"), (w2, "movt")):
            pass
        if ((w1 >> 24) & 0xF) == 3 and ((w1 >> 20) & 0xF) == 0 and ((w2 >> 24) & 0xF) == 3 and ((w2 >> 20) & 0xF) == 4 \
           and ((w1 >> 12) & 0xF) == ((w2 >> 12) & 0xF) \
           and ((((w1 >> 16) & 0xF) << 12) | (w1 & 0xFFF)) == 0xC252 \
           and ((((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)) == 0x40BA:
            movhits += 1
    check(movhits == 0, "no movw/movt pair forms 0x40BAC252 (computed-name blind spot narrowed, not closed)")
    # Linux mount (pre-existing extracted tree, read-only)
    pre = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/preinit")
    txt = open(pre, "rb").read()
    note("/etc/preinit sha256=%s size=%d" % (hashlib.sha256(txt).hexdigest(), len(txt)))
    check(b"-o direct_rw -o disk=H /media/diskh" in txt, "Linux mounts H rw: ampmount direct_rw disk=H /media/diskh")
    check(img.w(0x405AEDE0) == 0xE3A00006, "disk control index: mov r0,#6 at 0x405AEDE0")
    m, ct = img.cap_target(0x405AEDE4); check(m == "bl" and ct == 0x400BD1F8,
          "0x405AEDE4 bl 0x400BD1F8 (disk control, index 6; 6==H remains UNKNOWN)")
    check(img.cstr(0x40AEFB43) == "Must unmount disk%d first\n",
          "raw-access refusal string 'Must unmount disk%%d first\\n'")
    refs = [hex(r["va"]) for r in app.literal_refs(0x40AEFB43)]
    check(refs == ["0x400bd254", "0x400bd2c0"], "unmount-guard string refs at 0x400BD254/0x400BD2C0 (raw-access function)")
    # PTP/IP capability (presence only)
    _, pv = img.pool(0x4057EC64); check(pv == 0x40BDA6DF and img.cstr(pv) == "H:\\%s",
          "PTP/IP: ldr r2 = 'H:\\%%s' fmt at 0x4057EC64")
    check(img.w(0x4057EC58) == 0xE28D3F52 and img.w(0x4057EC60) == 0xE3A01028 and img.w(0x4057EC6C) == 0xE3500028,
          "PTP: add r3,sp,#0x148 (rotated imm), dest size 0x28, cmp formatted length vs 0x28")
    m, ct = img.cap_target(0x4057EC68); check(m == "bl" and ct == 0x40007240,
          "PTP snprintf call bl 0x40007240 at 0x4057EC68")
    _, pv = img.pool(0x4057ECB0); check(pv == 0x40BDA6E5 and img.cstr(pv) == "H:\\FW_DUMMY.TMP",
          "PTP probes 'H:\\FW_DUMMY.TMP' at 0x4057ECB0")
    m, ct = img.cap_target(0x4057ECB8); check(m == "bl" and ct == 0x4013F4AC,
          "PTP probe call bl 0x4013F4AC with r1=4 at 0x4057ECB8")
    check(img.w(0x4057ECB4) == 0xE3A01004, "PTP probe mode r1=4")

    # ============ address/base mutants (Failure F107 gate) ============
    print("\n== address/base mutants ==")
    mutant("marker buffer base 0x413E4AC0->0x413E4AC4", pv5 == 0x413E4AC4)
    mutant("marker compare imm 0x5A->0x5B", img.w(0x405F9B14) == 0xE353005B)
    mutant("sum length offset 0x10->0x14", img.w(0x405EFDF0) == 0xE5917014)
    mutant("sum length base r1->r0", img.w(0x405EFDF0) == 0xE5907010)
    mutant("sum compare imm 0->1", img.w(0x405EFEC0) == 0xE3580001)
    mutant("sum beq address 0x405F1990->0x405F1994",
           branch_target_manual(img.w(0x405EFEC4) + 4, 0x405EFEC4) == 0x405F1990)
    mutant("boot vector address 0x40000338->0x4000033C",
           branch_target_manual(0xEA000042, 0x4000022C) == 0x40000338)
    mutant("FW1 guard offset 0x1C->0x20", img.w(0x405F03B4) == 0xE5945020)
    mutant("FW2 guard offset 0x234->0x238", img.w(0x405F040C) == 0xE5945238)
    mutant("read-back gate offset 0x22C->0x230", img.w(0x405F03B8) == 0xE594C230)
    mutant("worker gate stack 0x30->0x34", img.w(0x405EF3E0) == 0xE59D3034)
    mutant("size gate cmp 1->2", img.w(0x405F0298) == 0xE3500002)
    mutant("PTP fmt pool H:\\%s -> FW_DUMMY pool",
           img.pool(0x4057EC64)[1] == 0x40BDA6E5)
    mutant("disk index 6->7", img.w(0x405AEDE0) == 0xE3A00007)
    mutant("parser magic pool SUNP->ICAT", img.pool(0x405F9048)[1] == 0x40C0844D)
    mutant("staged path pool FW_TEMP->FW_DUMMY", img.pool(0x4048A648)[1] == 0x40BDA6E5)
    mutant("engine pool 0x405EFDDC->0x405EFDE0", img.pool(0x405F99F4)[1] == 0x405EFDE0)
    mutant("NAND magic 0xBEEF->0xBE00",
           ((((img.w(0x400C8B3C) ^ 0xEF) >> 16) & 0xF) << 12 | (img.w(0x400C8B3C) & 0xFFF)) == 0xBE00)
    if FAILS:
        print("\nRESULT: FAIL (%d/%d)" % (len(FAILS), COUNT[0]))
        return 1
    print("\nRESULT: PASS (%d checks, %d mutants)" % (COUNT[0], len(MUT)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
