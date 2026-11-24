#!/usr/bin/env python3
"""T-210: independent audit of T-207 (EnableTest override / Clbt power-on path).

Read-only, deterministic.  Usage:
    python3 -I tests/t210-enabletest-override-audit.py [path-to-2.00-APP-slice]

Exit codes: 0 all PASS, 1 any FAIL, 2 slice missing / hash mismatch.

Built on its own decoding (raw A32 bit-field decoders below plus a small
concrete compare-tree emulator on Capstone 5 as a second decoder).  It does
NOT import T-207's script or scripts/analysis/xhalf.py.
Address convention (PROVISIONAL): VA = 0x40000000 + file offset.
"""
import collections
import hashlib
import os
import struct
import sys

SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SIZE = 14910464
BASE = 0x40000000
M32 = 0xFFFFFFFF
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(HERE, "..", "firmware", "extracted", "2.00",
                       "main-app_0x8FE3D20-0x9E1C120.bin")

path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
try:
    with open(path, "rb") as fh:
        D = fh.read()
except OSError as e:
    print(f"ERROR: cannot read slice: {e}")
    sys.exit(2)
if len(D) != SIZE or hashlib.sha256(D).hexdigest() != SHA:
    print("ERROR: slice size/SHA-256 mismatch")
    sys.exit(2)

try:
    import capstone
    from capstone import arm as A
except ImportError:
    print("ERROR: capstone not available")
    sys.exit(2)

NW = len(D) // 4
W = struct.unpack("<%dI" % NW, D[:NW * 4])
results = []


def check(cid, cond, detail=""):
    results.append(bool(cond))
    print(f"{'PASS' if cond else 'FAIL'} {cid}: {detail}")


# ---------------------------------------------------------------- decoders
def w(va):
    return W[(va - BASE) // 4]


def cstr(va, n=96):
    o = va - BASE
    return D[o:o + n].split(b"\0")[0].decode("latin1")


def is_b(x):        # B/BL imm, any non-0xF condition
    return (x & 0x0E000000) == 0x0A000000 and (x >> 28) != 0xF


def is_bl(x):
    return is_b(x) and bool(x & 0x01000000)


def btgt(x, va):
    off = x & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + off * 4) & M32


def bl_to(va, tgt):
    x = w(va)
    return is_bl(x) and (x >> 28) == 0xE and btgt(x, va) == tgt


def b_to(va, tgt, cond=0xE):
    x = w(va)
    return is_b(x) and not (x & 0x01000000) and (x >> 28) == cond and btgt(x, va) == tgt


def ldr_lit(va):
    """ldr rt,[pc,#+-imm12] -> (rt, literal address, value) or None."""
    x = w(va)
    if (x & 0x0F7F0000) != 0x051F0000:
        return None
    imm = x & 0xFFF
    lit = va + 8 + (imm if x & 0x00800000 else -imm)
    return (x >> 12) & 0xF, lit, w(lit)


def lit_is(va, value):
    r = ldr_lit(va)
    return r is not None and r[2] == value


def a32_imm(x):     # data-processing rotated immediate
    rot = ((x >> 8) & 0xF) * 2
    v = x & 0xFF
    return ((v >> rot) | (v << (32 - rot))) & M32 if rot else v


def is_ret(x):
    if (x >> 28) != 0xE:
        return False
    return ((x & 0x0FFFFFFF) == 0x012FFF1E or (x & 0x0FFF8000) == 0x08BD8000
            or (x & 0x0E108000) == 0x08108000 or x == 0xE49DF004)


# ------------------------------------------- recursive descent (own, raw)
def explore(entry, stop=(), window=0x2000):
    seen, work, calls, tails = set(), [entry], set(), set()
    while work:
        pc = work.pop()
        while BASE <= pc < BASE + len(D) and pc not in seen and pc not in stop:
            seen.add(pc)
            x = w(pc)
            c = x >> 28
            if c == 0xF:
                pc += 4
                continue
            if is_b(x):
                t = btgt(x, pc)
                if x & 0x01000000:
                    calls.add(t)
                    pc += 4
                    continue
                if entry <= t < entry + window or abs(t - entry) <= window:
                    work.append(t)
                else:
                    tails.add(t)
                if c == 0xE:
                    break
                pc += 4
                continue
            if is_ret(x):
                break
            if (x & 0x0FFFFFF0) == 0x012FFF10 and c == 0xE:
                break
            if ((x >> 12) & 0xF) == 15 and (x & 0x0C100000) == 0x04100000 and c == 0xE:
                break
            pc += 4
    return calls, tails, seen


LEAF = {0x40004064, 0x400410CC, 0x400410BC, 0x4000CD00}


def bfs(entry, stop=(), depth=4):
    dep, q, ins = {entry: 0}, collections.deque([(entry, 0, stop)]), {}
    edges = set()
    while q:
        f, d, st = q.popleft()
        c, t, s = explore(f, st)
        for a in s:
            ins[a] = f
        for g in c | t:
            edges.add((f, g))
            if g in dep or g in LEAF or d + 1 > depth:
                continue
            dep[g] = d + 1
            q.append((g, d + 1, ()))
    return dep, ins, edges


# --------------------------- concrete compare-tree emulator (Capstone 5)
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.detail = True


def _cond(c, f):
    N, Z, C, V = f
    return {A.ARM_CC_AL: True, A.ARM_CC_INVALID: True, A.ARM_CC_EQ: Z,
            A.ARM_CC_NE: not Z, A.ARM_CC_HS: C, A.ARM_CC_LO: not C,
            A.ARM_CC_HI: C and not Z, A.ARM_CC_LS: (not C) or Z,
            A.ARM_CC_MI: N, A.ARM_CC_PL: not N, A.ARM_CC_GE: N == V,
            A.ARM_CC_LT: N != V, A.ARM_CC_GT: (not Z) and N == V,
            A.ARM_CC_LE: Z or N != V, A.ARM_CC_VS: V, A.ARM_CC_VC: not V}[c]


def _sub(a, b):
    r = (a - b) & M32
    return r, (bool(r >> 31), r == 0, a >= b, bool(((a ^ b) & (a ^ r)) >> 31))


def emulate(entry, r0, mem=None, maxn=600):
    """Follow a compare tree concretely; stop at the first taken BL/return/
    indirect transfer.  Returns (stop_va, path_list)."""
    mem = mem or {}
    regs = {A.ARM_REG_R0: r0}
    f = (False, False, False, False)
    pc, path = entry, []
    for _ in range(maxn):
        i = next(md.disasm(D[pc - BASE:pc - BASE + 4], pc))
        path.append(pc)
        ok = _cond(i.cc, f)
        ops = i.operands
        mn = i.mnemonic
        base = mn[:-2] if (i.cc not in (A.ARM_CC_AL, A.ARM_CC_INVALID)) else mn

        def val(o):
            if o.type == A.ARM_OP_IMM:
                return o.imm & M32
            v = regs[o.reg]
            if o.shift.type == A.ARM_SFT_LSL:
                v = (v << o.shift.value) & M32
            return v
        if base == "b":
            if ok:
                pc = ops[0].imm
                continue
        elif base in ("bl", "blx", "bx", "pop", "ldm") or i.op_str.startswith("pc"):
            if ok:
                return pc, path
        elif base == "cmp":
            if ok:
                f = _sub(val(ops[0]), val(ops[1]))[1]
        elif base in ("mov", "movw"):
            if ok:
                try:
                    regs[ops[0].reg] = val(ops[1])
                except KeyError:
                    regs.pop(ops[0].reg, None)
        elif base == "and" and len(ops) == 3 and ops[2].type == A.ARM_OP_IMM:
            if ok:
                regs[ops[0].reg] = val(ops[1]) & val(ops[2])
        elif base in ("sub", "subs", "add", "adds"):
            if ok:
                a = val(ops[1]) if len(ops) == 3 else regs[ops[0].reg]
                b = val(ops[-1])
                if base.startswith("sub"):
                    r, ff = _sub(a, b)
                else:
                    r, ff = (a + b) & M32, f
                regs[ops[0].reg] = r
                if base.endswith("s"):
                    f = ff
        elif base == "ldr" and ops[1].type == A.ARM_OP_MEM and ops[1].mem.base == A.ARM_REG_PC:
            if ok:
                d = ops[1].mem.disp * (-1 if ops[1].subtracted else 1)
                regs[ops[0].reg] = w(pc + 8 + d)
        elif base in ("ldr", "ldrh", "ldrb"):
            if ok:
                mo = ops[1].mem
                b = regs.get(mo.base)
                x = regs.get(mo.index) if mo.index else 0
                regs.pop(ops[0].reg, None)      # after the address is formed
                if b is not None and x is not None and (b + x + mo.disp) & M32 in mem:
                    regs[ops[0].reg] = mem[(b + x + mo.disp) & M32]
        elif base in ("push", "str", "strh", "strb"):
            pass
        else:
            return ("UNSUPPORTED", pc), path
        pc += 4
    return ("MAX", pc), path


# ======================================================================
print(f"slice {path}: {len(D)} B sha256 {SHA[:8]}..{SHA[-8:]} OK")

# ---- decoder controls (a known BL and a known literal) ----------------
check("CTL-1", w(0x404025F8) == 0xEBFFF9D4 and btgt(0xEBFFF9D4, 0x404025F8) == 0x40400D50,
      "branch arithmetic control: 0x404025F8 EBFFF9D4 -> 0x40400D50")
ci = next(md.disasm(D[0x404025F8 - BASE:0x404025FC - BASE], 0x404025F8))
check("CTL-2", ci.mnemonic == "bl" and ci.operands[0].imm == 0x40400D50,
      "Capstone agrees on the same word")
check("CTL-3", not is_bl(w(0x405DD6C8)) and not lit_is(0x405175B0, 0xF200000F),
      "negative controls: a mov is not a BL; pool 0x405179C8 is not 0xF200000F")
check("CTL-4", cstr(0x40BC87DC) == "D:\\EnableTest.txt" and lit_is(0x40521988, 0x40BC87DC),
      "literal decoder control: 0x40521988 -> 'D:\\EnableTest.txt'")

# ---- F1: delivery of 0xF2000012 --------------------------------------
check("F1-L1", lit_is(0x4051759C, 0xF200000F) and bl_to(0x405175A0, 0x4006F330)
      and lit_is(0x405175B0, 0xF2000012) and bl_to(0x405175B4, 0x4006F330),
      "Clbt arm posts 0xF200000F then 0xF2000012 via 0x4006F330")
check("F1-L2", w(0x4006F33C) == 0xE3A00001 and bl_to(0x4006F340, 0x4006993C)
      and w(0x4006F35C) == 0xE3A00001 and bl_to(0x4006F36C, 0x40069A48),
      "post/receive pair both on queue id 1 (0x4006993C send / 0x40069A48 recv)")
check("F1-L3", bl_to(0x400DEFD0, 0x40402574) and b_to(0x400DEFD4, 0x400DEFD0)
      and bl_to(0x4040259C, 0x4006F34C) and w(0x404025E8) == 0xE59D0000
      and bl_to(0x404025F8, 0x40400D50),
      "App_Main loop -> pump: receive q1, reload word0 into r0, call 0x40400D50")
stop, _ = emulate(0x40400D50, 0xF2000012)
check("F1-L4", stop == ("UNSUPPORTED", 0x404024AC),
      f"central dispatcher compare tree: 0xF2000012 -> default 0x404024AC (got {stop})")
stop2, _ = emulate(0x40400D50, 0xF200000F)
check("F1-L4b", stop2 == ("UNSUPPORTED", 0x404024AC), "0xF200000F also reaches default")
stopc, _ = emulate(0x40400D50, 0x10)
check("F1-L4c", stopc == 0x40400F8C,
      f"positive control: msg 0x10 is matched (stops at 0x40400F8C bl, got {stopc})")
check("F1-L5", w(0x404024AC) == 0xE1A06824 and w(0x404024B0) == 0xE1A06806
      and w(0x404024B4) == 0xE356033F and w(0x404024B8) == 0xE1A00004
      and (w(0x404024C0) >> 28) == 0x1 and btgt(w(0x404024C0), 0x404024C0) == 0x404024E8
      and bl_to(0x404024F0, 0x404DB31C),
      "default: (msg&0xFFFF0000)!=0xFC000000 -> r0=msg, bl 0x404DB31C")
ST = 0x40E65950 + 0x1008
stop, _ = emulate(0x404DB31C, 0xF2000012, {ST: 1})
check("F1-L6", stop == 0x404DB394 and b_to(0x404DB398, 0x404D51B0),
      f"router: state 1 (&0xF000==0) -> pop/b 0x404D51B0 (got {stop})")
stopr, _ = emulate(0x404DB31C, 0xF2000012, {ST: 0x1001})
check("F1-L6c", stopr == 0x404DB3A4,
      f"negative control: state 0x1001 (source nibble 1) is routed elsewhere (got {stopr})")
stop, path = emulate(0x404D51B0, 0xF2000012, {ST: 1})
check("F1-L7", stop == 0x404D55AC and b_to(0x404D55B0, 0x40517B18) and 0x404D5598 in path,
      f"UI dispatcher: 0xF2000012 unmatched, state==1 -> b 0x40517B18 (got {stop})")
stopn, pathn = emulate(0x404D51B0, 0xF2000084, {ST: 1})
check("F1-L7c", 0x404D5598 not in pathn,
      "negative control: 0xF2000084 IS matched by the UI dispatcher (never reaches default)")
stop0, _ = emulate(0x404D51B0, 0xF2000012, {ST: 0})
check("F1-L7d", stop0 == 0x404D51C4, "state==0 -> UI dispatcher returns without dispatch")
check("F1-L8", w(0x40517B18) == 0xE280040E and ((0xF2000012 + a32_imm(0xE280040E)) & M32) == 0x12
      and w(0x40517B20) == 0xE3500023 and w(0x40517B24) == 0x979FF100,
      "entry: add r0,#0x0E000000 -> 0x12; cmp #0x23; ldrls pc,[pc,r0,lsl#2]")
check("F1-L9", w(0x40517B2C + 4 * 0x12) == 0x405183FC and w(0x40517B2C + 4 * 0xF) == 0x40517FC8
      and w(0x40517B2C) == 0x405180F0 and 0x40517B2C + 0x24 * 4 == 0x40517BBC,
      "jump table [0x40517B2C,0x40517BBC): [0]=0x405180F0 [0xF]=0x40517FC8 [0x12]=0x405183FC")
check("F1-L10", b_to(0x40518424, 0x405DD4F0), "case 0x12 tail b 0x405DD4F0")
check("F1-L11", w(0x40517484) == 0xE3013008 and w(0x40517488) == 0xE18210B3
      and w(0x40517480) == 0xE3A01001 and lit_is(0x4051747C, 0x40E65950),
      "ProcessPowerOnEvent sets [0x40E65950+0x1008]=1 at 0x40517488")
# no +0x1008 halfword store reachable from case 0xF (delivered first)
st1008 = set()
for k, x in enumerate(W):
    if (x & 0x0FF00000) == 0x03000000 and ((((x >> 4) & 0xF000) | (x & 0xFFF)) == 0x1008):
        rd = (x >> 12) & 0xF
        for j in range(k + 1, min(k + 12, NW)):
            y = W[j]
            if (y & 0x0E5000F0) == 0x000000B0 and (y & 0xF) == rd:
                st1008.add(BASE + 4 * j)
depF, insF, _ = bfs(0x40517FC8)
hit = sorted(a for a in st1008 if a in insF)
check("F1-L12", len(st1008) > 200 and not hit,
      f"no 'movw #0x1008 ... strh [..,reg]' site reachable from case 0xF (depth 4, "
      f"{len(depF)} funcs; {len(st1008)} sites scanned)")

# ---- F2: key gate -----------------------------------------------------
pairs = {}
for va in range(0x400DF3FC, 0x400DF43C, 8):
    t, o = w(va), w(va + 4)
    if (t & 0x0FF0F000) == 0x03100000 and (o & 0x0FF00000) == 0x03800000 and (o >> 28) == 0x1:
        pairs[a32_imm(t).bit_length() - 1] = a32_imm(o)
check("F2-1", pairs.get(14) == 0x2 and pairs.get(4) == 0x100000 and pairs.get(7) == 0x200000
      and pairs.get(0) == 0x40 and pairs.get(12) == 0x80 and pairs.get(2) == 0x8
      and pairs.get(5) == 0x10,
      f"BootKey map decoded: {{{', '.join(f'{k}:{v:#x}' for k, v in sorted(pairs.items()))}}}")
check("F2-2", lit_is(0x405174E0, 0x40D6D014) and lit_is(0x405174E4, 0x300002)
      and w(0x405174EC) == 0xE5932008 and w(0x405174F4) == 0xE0023003
      and w(0x405174F8) == 0xE1530001
      and (w(0x405174FC) >> 28) == 1 and btgt(w(0x405174FC), 0x405174FC) == 0x4051756C,
      "gate: (mask & 0x300002) == 0x300002 else -> 0x4051756C")
check("F2-3", w(0x4051756C) == 0xE3120002 and btgt(w(0x40517570), 0x40517570) == 0x4051760C
      and bl_to(0x40517574, 0x4012526C) and bl_to(0x40517580, 0x40125284)
      and btgt(w(0x40517588), 0x40517588) == 0x40517500,
      "route 2: bit1 && 0x4012526C() && 0x40125284() -> 0x40517500")
check("F2-4", lit_is(0x400DF2B4, 0x300002) and w(0x400DF2B8) == 0xE3540060 and w(0x400DF2BC) == 0x01A04003,
      "state-flag route: ([0x40E4AE65]&0x60)==0x60 -> base 0x300002")
check("F2-5", w(0x400DF1A0) == 0x13A04002 and w(0x400DF2AC) == 0x03A04006
      and b_to(0x400DF2B0, 0x400DF3F0, cond=0x0),
      "CORRECTION: base values 2 / 6 (bit1 set) arise without any key -> route 2 is not PLAY-only")
check("F2-6", w(0x4012526C + 4) == 0xE1D306B8 and w(0x40125274) == 0xE2200008
      and w(0x40125278) == 0xE7E001D0 and lit_is(0x4012526C, 0x40E4DF02),
      "0x4012526C = 1 iff (CalibData+0x68 bit3) clear")
check("F2-7", w(0x40125288) == 0xE1D306BA and w(0x40125294) == 0xE200000F
      and w(0x401252A0) == 0xE2500008 and w(0x401252A8) == 0x13A00001,
      "0x40125284 = 1 iff (CalibData+0x6A & 0xF) != 8")
check("F2-8", lit_is(0x40122F74, 0x10009000) and w(0x40122F7C) == 0xE5D2203C
      and w(0x40122F84) == 0xE2222020 and w(0x40122F88) == 0xE7E022D2 and w(0x40122F8C) == 0xE7CE3712,
      "scan bit14 = NOT(byte[0x1000903C] bit5)")
check("F2-9", lit_is(0x40680BB4, 0x10009000) and w(0x40680BBC) == 0xE5D3103C
      and w(0x40680BC4) == 0xE2211020 and w(0x40680BC8) == 0xE7E012D1
      and lit_is(0x40680BB8, 0x40CE60D1) and cstr(0x40CE60D1).startswith("IS_PLAYBACK_BUTTON_PRESSED"),
      "label: identical expression printed as IS_PLAYBACK_BUTTON_PRESSED -> scan14 = PLAYBACK")
check("F2-10", w(0x40122F20) == 0xE3A0100E and w(0x40122F30) == 0xE3A00004 and bl_to(0x40122F38, 0x40043454)
      and w(0x40122F40) == 0xE2700001 and w(0x40122F48) == 0xE7C43210,
      "scan bit4 = NOT GPIO(4,14) via 0x40043454")
check("F2-11", w(0x406739DC) == 0xE3A0100E and w(0x406739E4) == 0xE3A00004 and bl_to(0x406739E8, 0x40043454)
      and w(0x406739EC) == 0xE2702001 and lit_is(0x406739F8, 0x40CDFE28)
      and "IS_IO_KEY_MVS_PRESSED" in cstr(0x40CDFE28),
      "label: NOT GPIO(4,14) printed as IS_IO_KEY_MVS_PRESSED (2nd %d) -> scan4 = IO_KEY_MVS")
check("F2-12", lit_is(0x40122EFC, 0x1000A000) and w(0x40122F50) == 0xE5D4210D
      and w(0x40122F58) == 0xE7E022D2 and w(0x40122F5C) == 0xE7C73392,
      "scan bit7 = byte[0x1000A10D] bit5 (no in-binary name found: UNKNOWN)")
check("F2-13", bl_to(0x405175E4, 0x405219A0) and (w(0x405175EC) >> 28) == 1
      and btgt(w(0x405175EC), 0x405175EC) == 0x40517618
      and not any(is_b(w(a)) and btgt(w(a), a) in range(0x405175D8, 0x4051760C)
                  and not (0x405175D8 <= a < 0x4051760C)
                  for a in range(0x40517454, 0x40517998, 4)),
      "CORRECTION: flag override 0x405175F0 is reached only if a 2nd DisableTest read returns 0")

# ---- F3: persistent writes -------------------------------------------
check("F3-1", bl_to(0x40518074, 0x40535DC8) and b_to(0x4051807C, 0x405179FC) and w(0x40535DC8) == 0xE12FFF1E,
      "case 0xF gated arm tail-branches to 0x405179FC (outside T-207's extent)")
check("F3-2", lit_is(0x40517A58, 0x40BC482E) and "FormatInternal" in cstr(0x40BC482E)
      and bl_to(0x40517A68, 0x405AEE70) and bl_to(0x405AEE88, 0x40536348)
      and w(0x40536384) == 0xE3A00009 and bl_to(0x40536388, 0x40233D64)
      and "sp5kDcfFsFileOperate" in cstr(0x40BCE082),
      "0x405179FC: 'HCE> FormatInternal' -> 0x405AEE70 -> 0x40536348 -> sp5kDcfFsFileOperate(9)")
check("F3-3", w(0x40517A1C) == 0x08BD80F8 and w(0x40517A4C) == 0x18BD80F8
      and w(0x40518004) == 0x05C13F8C and w(0x40535E5C) == 0xE2233020 and w(0x40535E60) == 0xE7E032D3
      and "IS_SD_CARD_EXIST" in cstr(0x40BCDE70),
      "format gates: +0xF8E (mount fail)!=0 and +0xF8C==0 (set only when IS_SD_CARD_EXIST==0)")
check("F3-4", w(0x405DD56C) == 0xE2033020 and (w(0x405DD578) >> 28) == 0
      and bl_to(0x405DD580, 0x405365FC) and bl_to(0x405DD59C, 0x405AEE70)
      and "Mount NAND error" in cstr(0x40C01A87),
      "calibration_entry: card absent + internal mount fail -> FormatInternal (0x405DD59C)")
check("F3-5", bl_to(0x405DD724, 0x405DAA2C) and b_to(0x405DD6BC, 0x405DD6DC)
      and all(not is_b(w(a)) or (btgt(w(a), a) in (0x405DD718,) and a in (0x405DD700, 0x405DD714))
              or is_bl(w(a)) for a in range(0x405DD6D8, 0x405DD724, 4))
      and not any(is_ret(w(a)) for a in range(0x405DD6D8, 0x405DD724, 4)),
      "after USB start both arms join and call 0x405DAA2C ('InitClbtData') unconditionally")
body = range(0x405DAA2C, 0x405DAD44, 4)
check("F3-6", bl_to(0x405DAD44, 0x40518C10) and not any(is_ret(w(a)) for a in body)
      and all((not is_b(w(a))) or is_bl(w(a)) or (a < btgt(w(a), a) <= 0x405DAD44) for a in body)
      and lit_is(0x405DAA60, 0x40C011A1) and cstr(0x40C011A1) == "InitClbtData",
      "0x405DAA2C reaches bl 0x40518C10 on every path (only forward local branches, no return)")
check("F3-7", lit_is(0x40518C18, 0x40C0366E) and cstr(0x40C0366E) == "A:\\RO_RES\\COLDDATA.BIN"
      and w(0x40518C28) == 0xE3A02B01 and b_to(0x40518C2C, 0x40125E4C)
      and not is_bl(w(0x40518C2C)),
      "0x40518C10 sets CalibData+4/+6/+8 and TAIL-B (not BL) to COLDDATA save 0x40125E4C")
check("F3-8", bl_to(0x40125EDC, 0x4015B928) and b_to(0x4015B928, 0x4015B840)
      and w(0x4015B87C) == 0xE3A01020 and bl_to(0x4015B880, 0x4013F4AC)
      and bl_to(0x4015B8AC, 0x401408E8) and b_to(0x40140934, 0x40010330)
      and lit_is(0x40010348, 0x40ADC7B4) and cstr(0x40ADC7B4) == "vfsWrite",
      "COLDDATA save -> open mode 0x20 -> 0x401408E8 -> tail b vfsWrite 0x40010330")
check("F3-9", w(0x400DE164) == 0xE3A00002 and w(0x400DE16C) == 0xE3A00000 and w(0x400DE174) == 0xE3A00006,
      "values written to CalibData+4/+6/+8: 2, 0, 6 ('Hce version info')")
depC, _, edC = bfs(0x405DD4F0)
check("F3-10", (0x40518C10, 0x40125E4C) in edC and 0x40125E4C in depC,
      "own recursive-descent BFS from calibration_entry reaches the COLDDATA save (tail edge)")
check("F3-11", bl_to(0x405DD660, 0x4029A364) and w(0x405DD664) == 0xE2504000
      and btgt(w(0x405DD668), 0x405DD668) == 0x405DD684 and lit_is(0x405DD670, 0xF2000083)
      and b_to(0x405DD680, 0x4006F330),
      "guard: 0x4029A364()!=0 -> post 0xF2000083 and return (skips USB + COLDDATA write)")
check("F3-12", w(0x40613DAC) == 0xE5930004 and lit_is(0x40613DA8, 0x413E6030)
      and w(0x40613DBC) == 0xE5830004
      and not any(is_b(x) and btgt(x, BASE + 4 * k) == 0x40613DB8 for k, x in enumerate(W))
      and 0x40613DB8 not in set(W),
      "arm select [0x413E6030+4]: setter 0x40613DB8 has no direct branch and no pointer literal")

# ---- re-checks (a)(b)(c) ----------------------------------------------
check("RA-1", [w(0x40521984 + 4 * i) for i in range(6)] ==
      [0xE92D4008, 0xE59F000C, 0xEBF0EAE6, 0xE2900000, 0x13A00001, 0xE8BD8008]
      and bl_to(0x4052198C, 0x4015C52C) and w(0x4015C530) == 0xE3A01010,
      "EnableTest predicate = size(D:\\EnableTest.txt)!=0 (open mode 0x10)")
check("RA-2", lit_is(0x405219B4, 0x40C0366E) and bl_to(0x405219B8, 0x40125D94)
      and w(0x405219BC) == 0xE5D4000A and lit_is(0x405219A4, 0x40E4DF02),
      "DisableTest getter: reload COLDDATA, ldrb CalibData+0x0A (BYTE, struct field is a halfword)")
check("RA-3", bl_to(0x4051755C, 0x405219A0) and (w(0x40517564) >> 28) == 1
      and btgt(w(0x40517564), 0x40517564) == 0x405175CC and b_to(0x40517568, 0x40517590)
      and bl_to(0x405175CC, 0x40521984) and btgt(w(0x405175D4), 0x405175D4) == 0x40517590,
      "DisableTest==0 -> Clbt 0x40517590; !=0 -> EnableTest predicate !=0 -> Clbt")
rows = {cstr(struct.unpack_from("<I", D, 0x40D6418C - BASE + 8 * i)[0]):
        struct.unpack_from("<I", D, 0x40D6418C - BASE + 8 * i + 4)[0] for i in range(5)}
check("RB-1", rows.get("D:") == 2 and rows.get("A:") == 0 and rows.get("B:") == 7 and rows.get("C:") == 1,
      f"letter->id table 0x40D6418C: {rows}")
check("RB-2", w(0x400BC5EC) == 0xE3A03002 and lit_is(0x400BC600, 0x4004B9DC) and w(0x400BC608) == 0xE58D2040
      and lit_is(0x4004BA00, 0x40AE4778) and cstr(0x40AE4778) == "sdVfsMount",
      "key-2 disk record op slot 0x4004B9DC logs 'sdVfsMount'")
check("RC-1", w(0x405DD6C8) == 0xE3A00004 and bl_to(0x405DD6CC, 0x4038D6D0)
      and w(0x405DD6D0) == 0xE3A00001 and bl_to(0x405DD6D4, 0x4038D764)
      and bl_to(0x405DD6A4, 0x40613DA8) and btgt(w(0x405DD6AC), 0x405DD6AC) == 0x405DD6C0,
      "C4/C5: arm==0 -> mov r0,#4; bl usb_mode_setter; mov r0,#1; bl USB start")

n_fail = results.count(False)
print(f"OVERALL: {'PASS' if n_fail == 0 else 'FAIL'} ({results.count(True)} PASS, {n_fail} FAIL)")
sys.exit(1 if n_fail else 0)
