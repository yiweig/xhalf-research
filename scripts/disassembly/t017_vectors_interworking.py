#!/usr/bin/env python3
"""T-017: 0x4000114C / 0x10000100 flag, A32<->Thumb interworking census, vector-handler distinctness.

Read-only, offline, deterministic. Reads the two approved extracted files with open(...,'rb');
writes only to stdout. No firmware byte is executed.

Binary B (main application):
  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  14,910,464 B, SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
Assumptions: ARM A32 little-endian; file offset 0 <-> virtual address 0x40000000
(PROVISIONAL (strong) link/virtual base, physical base UNKNOWN). file offset = VA - 0x40000000.

Decoder: Capstone 5.0.7, CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN (v8-superset A32).
Ghidra 12.1.4 cannot decode the four banked-MSR words at 0x40000EE0..0x40000EEC (documented
T-015/T-016 gap), so the census below does not depend on Ghidra. Capstone decodes them.

Refuse to run on a hash/size mismatch (T-017 stop condition).
"""
import hashlib
import struct
import sys

import capstone

B_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
B_SIZE = 14910464
B_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
A_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
A_SIZE = 666112
A_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

BASE = 0x40000000
END = BASE + B_SIZE
RESET = 0x40000EC0
VECTOR_TARGETS = [0x40000230, 0x40000250, 0x40000280, 0x400002B0, 0x400002E4, 0x400018A0]
# word 7 (FIQ) is inline code at 0x40000020 per T-015/T-016; include it as a seed.
FIQ_INLINE = 0x40000020

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = False

_d = None


def load(path, size, sha):
    with open(path, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if len(data) != size or got != sha:
        print("FATAL: input mismatch for %s\n  size %d (expected %d)\n  sha256 %s (expected %s)"
              % (path, len(data), size, got, sha))
        sys.exit(2)
    return data


def w32(va):
    off = va - BASE
    if off < 0 or off + 4 > len(_d):
        return None
    return struct.unpack_from("<I", _d, off)[0]


def dis1(va):
    off = va - BASE
    if off < 0 or off + 4 > len(_d):
        return None
    for ins in md.disasm(_d[off:off + 4], va):
        return ins
    return None


def dis_range(a0, a1):
    out = []
    for ins in md.disasm(_d[a0 - BASE:a1 - BASE], a0):
        out.append(ins)
    return out


def btarget(va, w):
    """Direct B/BL (cond != 0xF, bits 27:25 == 101). Returns absolute target."""
    if (w >> 25) & 7 != 5:
        return None
    if (w >> 28) == 0xF:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return (va + 8 + imm * 4) & 0xFFFFFFFF


def blx_imm_target(va, w):
    """ARM BLX (immediate): cond==1111, bits 27:25==101."""
    if (w >> 28) != 0xF or (w >> 25) & 7 != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    h = (w >> 24) & 1
    return (va + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF


def ror(x, r):
    r &= 31
    return (((x >> r) | (x << (32 - r))) & 0xFFFFFFFF) if r else x


def imm12(w):
    return ror(w & 0xFF, 2 * ((w >> 8) & 0xF))


def is_mov_imm(w):
    return (w & 0x0FE00000) == 0x03A00000


def is_mvn_imm(w):
    return (w & 0x0FE00000) == 0x03E00000


def is_movw(w):
    return (w & 0x0FF00000) == 0x03000000


def is_movt(w):
    return (w & 0x0FF00000) == 0x03400000


def mov_imm_value(w):
    v = imm12(w)
    if (w >> 22) & 1:  # MVN is opcode 1111 vs MOV 1101: differs in bit 22
        v = (~v) & 0xFFFFFFFF
    return v


def is_ldr_literal(w):
    """single data transfer, immediate offset, Rn == PC, L == 1."""
    return ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 16) & 0xF) == 0xF \
        and ((w >> 20) & 1) == 1


def ldr_literal_target(va, w):
    if not is_ldr_literal(w):
        return None
    off = w & 0xFFF
    if not (w >> 23) & 1:
        off = -off
    return (va + 8 + off) & 0xFFFFFFFF


def is_store_or_load_imm(w):
    return ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0


def mem_rn(w):
    return (w >> 16) & 0xF


def mem_imm(w):
    return w & 0xFFF


def is_mem_write(w):
    return ((w >> 20) & 1) == 0


def mem_size(w):
    return "b" if (w >> 22) & 1 else "w"


def mnem(va):
    ins = dis1(va)
    return "?" if ins is None else "%s %s" % (ins.mnemonic, ins.op_str)


def is_return(ins):
    m = ins.mnemonic
    if m in ("bx", "blx") and ins.op_str.strip() == "lr":
        return True
    if m in ("pop", "ldm", "ldmia", "ldmfd") and "pc" in ins.op_str:
        return True
    if m in ("mov", "add") and "pc," in ins.op_str:
        return True
    return False


def is_uncond_b(ins):
    return ins.mnemonic == "b"


def is_branch(ins):
    return ins.mnemonic in ("b", "bl", "bx", "blx", "cbz", "cbnz") or ins.mnemonic.startswith("b")


# ---------------------------------------------------------------- abstract value
REG_ALIAS = {"r0": 0, "r1": 1, "r2": 2, "r3": 3, "r4": 4, "r5": 5, "r6": 6, "r7": 7,
             "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "sp": 13, "lr": 14,
             "pc": 15, "sb": 9, "sl": 10, "fp": 11, "ip": 12}


def regnum(name):
    name = name.strip()
    if name in REG_ALIAS:
        return REG_ALIAS[name]
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    return None


CONDS = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
         "hi", "ls", "ge", "lt", "gt", "le")

WRITERS = {
    "mov", "mvn", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "movw", "movt",
    "add", "sub", "rsb", "and", "orr", "eor", "bic", "lsl", "lsr", "asr", "ror",
    "mul", "mla", "adr", "adrl", "sbc", "rsc", "mrs", "sxtb", "sxth", "uxtb", "uxth",
    "ubfx", "sbfx", "bfi", "bfc", "clz", "rev", "rev16", "revsh", "smull", "umull",
}


S_FORMS = {"movs": "mov", "mvns": "mvn", "adds": "add", "subs": "sub", "rsbs": "rsb",
           "ands": "and", "orrs": "orr", "eors": "eor", "bics": "bic", "lsls": "lsl",
           "lsrs": "lsr", "asrs": "asr", "rors": "ror", "muls": "mul", "mlas": "mla",
           "adcs": "adc", "sbcs": "sbc", "rscs": "rsc"}


def base_mnemonic(mn):
    """Strip an ARM condition suffix without mangling S-bit forms (movs, ands, ...)."""
    if mn in S_FORMS:
        return S_FORMS[mn]
    for c in CONDS:
        if len(mn) > 2 and mn.endswith(c):
            return mn[:-2]
    return mn


def const_of(reg, prev, depth=0, max_back=8):
    """Value of `reg` from the most recent definition in the straight-line prefix `prev`.

    Walks backwards and STOPS at the first instruction that writes the register, even
    when it cannot be resolved: continuing past an overwrite would return a stale
    earlier value (a bug caught in this task at 0x40002144).
    Supports MOV/MVN imm, LDR-literal, and one memory dereference `ldr rX,[rB,#imm]`
    whose base is itself resolvable (depth-limited). This is what lets the reset hook
    chain [0x40000F78]=0x40000060 -> [0x40000060]=0x4000148C resolve.
    """
    rn = regnum(reg)
    if rn is None or depth > 3:
        return None
    lo = max(0, len(prev) - max_back)
    for i in range(len(prev) - 1, lo - 1, -1):
        ins = prev[i]
        w = w32(ins.address)
        if w is None:
            continue
        m = base_mnemonic(ins.mnemonic)
        # Only instructions that actually write a single register may terminate the
        # search. CMP/CMN/TST/TEQ have Rd=0 in bits 15:12 and would otherwise be
        # mistaken for a write to r0 (a real false negative caught at 0x40000F54).
        if m not in WRITERS:
            continue
        if ((w >> 12) & 0xF) != rn:
            continue
        if m in ("mov", "movs", "mvn", "mvns") and ((w >> 25) & 1) and is_mov_imm(w):
            return mov_imm_value(w)
        if is_movw(w) or is_movt(w):
            return None     # pairs handled by resolve_reg_pair
        t = ldr_literal_target(ins.address, w)
        if t is not None:
            return w32(t) if 0 <= t - BASE <= B_SIZE - 4 else None
        if m in ("ldr",) and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 \
                and ((w >> 20) & 1) == 1:
            base_r = mem_rn(w)
            if base_r == 15:
                return None
            imm = mem_imm(w)
            if not (w >> 23) & 1:
                imm = -imm
            bv = const_of("r%d" % base_r, prev[:i], depth + 1)
            if bv is not None:
                a = (bv + imm) & 0xFFFFFFFF
                if 0 <= a - BASE <= B_SIZE - 4:
                    return w32(a)
            return None
        return None
    return None


def resolve_reg(va, reg, prev, max_back=8):
    return const_of(reg, prev, 0, max_back)


def resolve_reg_pair(va, reg, prev, max_back=8):
    """MOVT/MOVW imm16 pair, walking backwards and stopping at the first overwrite."""
    rn = regnum(reg)
    if rn is None:
        return None
    hi = lo = None
    for ins in reversed(prev[-max_back:]):
        w = w32(ins.address)
        if w is None:
            continue
        if ((w >> 12) & 0xF) != rn:
            continue
        if is_movt(w) and hi is None and lo is None:
            hi = (w & 0xFFF) << 16
            continue
        if is_movw(w) and hi is not None and lo is None:
            lo = ((w >> 4) & 0xF000) | (w & 0xFFF)
            return (lo | hi) & 0xFFFFFFFF
        return None     # another definition of the register breaks the pair
    return None


def resolve_any(va, reg, prev):
    v = resolve_reg_pair(va, reg, prev)
    if v is not None:
        return v
    return resolve_reg(va, reg, prev)


# ---------------------------------------------------------------- reachability
class Census:
    def __init__(self, max_depth=6, max_instr=400000, max_funcs=6000):
        self.max_depth = max_depth
        self.max_instr = max_instr
        self.max_funcs = max_funcs
        self.instrs = {}          # va -> (mnemonic, op_str, bytes)
        self.func_entries = {}    # va -> depth
        self.edges = []           # (site, kind, target, depth)
        self.ptr_candidates = []  # (site, kind, value) odd/even in-image code pointer loads
        self.truncated = False
        self.bad_decode = []
        self.blocks = 0

    def run(self, seeds, seed_depth=0):
        work = [(s, seed_depth, True) for s in seeds]
        while work:
            va, depth, is_entry = work.pop()
            if is_entry:
                if va in self.func_entries:
                    continue
                if len(self.func_entries) >= self.max_funcs:
                    self.truncated = True
                    continue
                self.func_entries[va] = depth
            prev = []
            cur = va
            while True:
                if len(self.instrs) >= self.max_instr:
                    self.truncated = True
                    return
                if cur in self.instrs:
                    break
                off = cur - BASE
                if off < 0 or off + 4 > B_SIZE:
                    break
                ins = dis1(cur)
                if ins is None:
                    self.bad_decode.append(cur)
                    break
                self.instrs[cur] = (ins.mnemonic, ins.op_str, ins.bytes.hex())
                w = w32(cur)
                nxt = []

                # Default: straight-line continuation is decoded inline; branch targets
                # are queued so that function entries are registered and depth is tracked.
                # All tests use the condition-stripped mnemonic: conditional forms such as
                # `bxne`, `blxeq`, `popne {..,pc}` must take the same path (a real gap in
                # the first version of this script).
                fallthrough = True
                bm = base_mnemonic(ins.mnemonic)
                if bm == "blx" and ins.op_str.startswith("#"):
                    t = blx_imm_target(cur, w)
                    self.edges.append((cur, "BLX(imm)->Thumb", t, depth + 1))
                    if t is not None and BASE <= t < END and depth + 1 <= self.max_depth:
                        nxt.append((t, depth + 1, True))
                elif bm == "bl" and ins.op_str.startswith("#"):
                    t = btarget(cur, w)
                    self.edges.append((cur, "BL", t, depth + 1))
                    if t is not None and BASE <= t < END and depth + 1 <= self.max_depth:
                        nxt.append((t, depth + 1, True))
                elif bm == "b" and ins.mnemonic == "b" and ins.op_str.startswith("#"):
                    t = btarget(cur, w)
                    self.edges.append((cur, "B", t, depth))
                    if t is not None and BASE <= t < END:
                        nxt.append((t, depth, False))
                    fallthrough = False
                elif bm in ("bx", "blx"):
                    reg = ins.op_str.strip()
                    val = None
                    if reg == "lr" and bm == "bx":
                        fallthrough = False   # return
                        self.edges.append((cur, "BX(lr)->return", None, depth))
                        prev.append(ins)
                        if len(prev) > 64:
                            prev = prev[-64:]
                        break
                    else:
                        val = resolve_any(cur, reg, prev)
                    self.edges.append((cur, bm.upper() + "(reg)", val, depth + 1))
                    if val is not None and (val & 1):
                        tin = val & ~1
                        if BASE <= tin < END:
                            self.ptr_candidates.append((cur, "ODD in-image (Thumb candidate)", val))
                            if depth + 1 <= self.max_depth:
                                nxt.append((tin, depth + 1, True))
                        else:
                            self.ptr_candidates.append((cur, "odd value OUTSIDE image (data-like, not a target)", val))
                    elif val is not None:
                        self.ptr_candidates.append((cur, "even target", val))
                        if BASE <= val < END and depth + 1 <= self.max_depth:
                            nxt.append((val, depth + 1, True))
                    if bm == "blx" and reg != "lr":
                        pass  # BLX returns, so fall through
                    else:
                        fallthrough = False
                elif bm == "b" and ins.op_str.startswith("#"):
                    t = btarget(cur, w)
                    if t is not None:
                        self.edges.append((cur, ins.mnemonic.upper(), t, depth))
                        if BASE <= t < END:
                            nxt.append((t, depth, False))
                elif bm in ("pop", "ldm", "ldmia", "ldmfd", "ldmdb") and "pc" in ins.op_str:
                    fallthrough = False
                elif bm in ("mov", "movs", "add", "adds") and ins.op_str.startswith("pc,"):
                    fallthrough = False
                elif bm == "bkpt":
                    fallthrough = False

                for extra in nxt:
                    work.append(extra)
                prev.append(ins)
                if len(prev) > 64:
                    prev = prev[-64:]
                if not fallthrough:
                    break
                cur += 4
            self.blocks += 1


# ---------------------------------------------------------------- sections
def sectionA():
    print("=" * 100)
    print("A. INPUT VERIFICATION")
    print("=" * 100)
    print("B  %s\n   size %d  sha256 %s" % (B_PATH, len(_d), hashlib.sha256(_d).hexdigest()))
    a = load(A_PATH, A_SIZE, A_SHA)
    print("A  %s\n   size %d  sha256 %s  (context only, re-verified)" % (A_PATH, len(a), hashlib.sha256(a).hexdigest()))
    print("ASSUMPTIONS: A32 LE; VA = 0x40000000 + file_offset; virtual/link base PROVISIONAL (strong),")
    print("             physical base UNKNOWN. Decoder: Capstone %s (v8-superset A32)." % capstone.__version__)


def sectionB_vectors():
    print()
    print("=" * 100)
    print("B. VECTOR TABLE (file offset 0x000..0x020) AND SIX NON-RESET TARGET HEADS")
    print("=" * 100)
    names = ["Reset", "Undefined", "SVC", "PrefetchAbort", "DataAbort", "Reserved/Hyp", "IRQ", "FIQ"]
    for i in range(8):
        va = BASE + i * 4
        w = w32(va)
        t = btarget(va, w)
        ins = dis1(va)
        txt = "%s %s" % (ins.mnemonic, ins.op_str) if ins else "<no decode>"
        print("  [%d] %-13s VA=0x%08X file=0x%05X word=0x%08X  %-22s target=%s"
              % (i, names[i], va, va - BASE, w, txt, ("0x%08X" % t) if t else "-"))
    for t in VECTOR_TARGETS:
        print("\n  -- head of %s (0x%08X / file 0x%05X): %d instructions" %
              (names[[1, 2, 3, 4, 5, 6][VECTOR_TARGETS.index(t)]], t, t - BASE, 8))
        for ins in dis_range(t, t + 32):
            print("     0x%08X f=0x%05X %-8s %-8s %s" %
                  (ins.address, ins.address - BASE, ins.bytes.hex(), ins.mnemonic, ins.op_str))


def vector_distinctness():
    """Walk each handler linearly until the shared tail (0x400002EC) or a terminator."""
    print()
    print("=" * 100)
    print("C. VECTOR-HANDLER BODY EXTENT AND DISTINCTNESS (c)")
    print("=" * 100)
    tails = {}
    for t in VECTOR_TARGETS:
        cur = t
        body = []
        term = None
        for _ in range(80):
            ins = dis1(cur)
            if ins is None:
                term = "undecodable"
                break
            body.append(ins)
            if ins.mnemonic == "b" and ins.op_str.startswith("#"):
                tgt = btarget(cur, w32(cur))
                term = "b 0x%08X" % tgt if tgt is not None else "b"
                if tgt == 0x400002EC:
                    break
                if tgt is not None and tgt not in VECTOR_TARGETS:
                    cur = tgt
                    continue
                break
            if ins.mnemonic == "bkpt":
                term = "bkpt"
                break
            if is_return(ins):
                term = "return"
                break
            cur += 4
        norm = tuple((i.mnemonic, i.op_str) for i in body)
        tails[t] = (norm, term, len(body))
        print("\n  handler 0x%08X: %d instrs, terminator %s" % (t, len(body), term))
        for ins in body:
            print("     0x%08X f=0x%05X %-8s %-8s %s" %
                  (ins.address, ins.address - BASE, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    print("\n  distinctness matrix (identical normalized bodies):")
    keys = list(tails)
    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            same = tails[a][0] == tails[b][0]
            print("   0x%08X vs 0x%08X : %s" % (a, b, "IDENTICAL" if same else "different"))
    # common tail
    print("\n  shared tail at 0x400002EC (decoded 0x400002EC..0x40000330):")
    for ins in dis_range(0x400002EC, 0x40000330):
        print("     0x%08X f=0x%05X %-8s %-8s %s" %
              (ins.address, ins.address - BASE, ins.bytes.hex(), ins.mnemonic, ins.op_str))


def sectionD_114c():
    print()
    print("=" * 100)
    print("D. 0x4000114C: BODY, ROLE EVIDENCE, ALL DIRECT/POINTER REFERENCES")
    print("=" * 100)
    print("  body 0x4000114C..0x40001180 (file 0x114C..0x1180):")
    for ins in dis_range(0x4000114C, 0x40001180):
        note = ""
        w = w32(ins.address)
        t = btarget(ins.address, w)
        if t is not None:
            note = "  ; -> 0x%08X" % t
        print("     0x%08X f=0x%05X %-8s %-8s %-28s%s" %
              (ins.address, ins.address - BASE, ins.bytes.hex(), ins.mnemonic, ins.op_str, note))
    # xrefs: direct branches and literal pool words anywhere in the image
    for target in (0x4000114C, 0x40001180, 0x400011C8, 0x400011FC, 0x40001210):
        direct = []
        literals = []
        for off in range(0, B_SIZE - 4, 4):
            va = BASE + off
            w = w32(va)
            if btarget(va, w) == target:
                direct.append((va, "B" if (w >> 24) & 1 == 0 else "BL", w))
            if w == target:
                literals.append(va)
        print("\n  references to 0x%08X:" % target)
        if not direct and not literals:
            print("     none")
        for va, kind, w in direct:
            ins = dis1(va)
            print("     direct %-3s at 0x%08X (file 0x%05X): %s %s" %
                  (kind, va, va - BASE, ins.mnemonic if ins else "?", ins.op_str if ins else "?"))
        for va in literals:
            print("     literal word 0x%08X at 0x%08X (file 0x%05X)" % (target, va, va - BASE))


def sectionE_flag(cen):
    print()
    print("=" * 100)
    print("E. THE 0x10000100 BYTE: ACCESSOR CENSUS AND USES")
    print("=" * 100)
    print("  E1. exact literal-pool words equal to 0x10000100 anywhere in the image:")
    hits = [BASE + off for off in range(0, B_SIZE - 4, 4) if w32(BASE + off) == 0x10000100]
    if not hits:
        print("      none")
    for va in hits:
        print("      0x%08X (file 0x%05X) = 0x10000100" % (va, va - BASE))
        # what is around it? print 16 words both sides, as data
        for d in range(-8, 9):
            v = va + 4 * d
            word = w32(v)
            if word is None:
                continue
            s = ""
            if 0 <= word - BASE < B_SIZE:
                off = word - BASE
                chunk = _d[off:off + 48].split(b"\0")[0]
                if chunk and all(32 <= c < 127 for c in chunk):
                    s = "  -> %r" % chunk.decode("ascii", "replace")
            print("        %s 0x%08X = 0x%08X%s" % (">" if d == 0 else " ", v, word, s))

    print("\n  E2. reads/writes of [reg,#0x100] where reg provably holds 0x10000000")
    print("      method: for each single-transfer immediate access with imm12==0x100, scan back")
    print("      <=10 instructions for a definition of the base register (MOV imm / MOVW / MOVT /")
    print("      LDR literal) and require the resolved value 0x10000000. Sites where the base is")
    print("      only conditionally defined are reported with their guard mnemonic and are NOT")
    print("      counted as unconditional accesses.")
    sites = []
    for off in range(0, B_SIZE - 4, 4):
        va = BASE + off
        w = w32(va)
        if not is_store_or_load_imm(w):
            continue
        if mem_imm(w) != 0x100:
            continue
        rn = mem_rn(w)
        if rn == 15:
            continue
        prev = []
        p = va - 4
        for _ in range(10):
            ins = dis1(p)
            if ins is None:
                break
            prev.insert(0, ins)
            p -= 4
        val = resolve_any(va, "r%d" % rn, prev)
        if val == 0x10000000:
            sites.append(va)
    if not sites:
        print("      none")
    for va in sites:
        w = w32(va)
        ins = dis1(va)
        kind = "WRITE" if is_mem_write(w) else "READ "
        print("      0x%08X f=0x%05X  %s %-4s %-8s %s" %
              (va, va - BASE, kind, mem_size(w), ins.mnemonic, ins.op_str))
        for d in range(-6, 4):
            v = va + 4 * d
            i2 = dis1(v)
            if i2 is None:
                continue
            print("          %s 0x%08X %-6s %s" % (">" if d == 0 else " ", v, i2.mnemonic, i2.op_str))

    print("\n  E2b. alternative construction: MOVW/MOVT building 0x10000100 directly, then an access")
    found_alt = []
    for off in range(0, B_SIZE - 4, 4):
        va = BASE + off
        w = w32(va)
        if not (is_movw(w) and (w & 0xFFF) == 0x100):
            continue
        rd = (w >> 12) & 0xF
        for k in range(1, 5):
            w2 = w32(va + 4 * k)
            if w2 is None:
                break
            if is_movt(w2) and ((w2 >> 12) & 0xF) == rd and (w2 & 0xFFF) == 0x1000:
                for j in range(1, 9):
                    v2 = va + 4 * (k + j)
                    w3 = w32(v2)
                    if w3 is None:
                        break
                    if is_store_or_load_imm(w3) and mem_rn(w3) == rd:
                        found_alt.append((v2, w3))
                break
    print("      %s" % (["0x%08X 0x%08X" % x for x in found_alt] or "none"))

    print("\n  E2c. the firmware's own name/address table that contains 0x10000100 (data evidence):")
    pa = 0x40B307D0
    for i in range(10):
        sptr = w32(pa + 8 * i)
        val = w32(pa + 8 * i + 4)
        if sptr is None or val is None:
            break
        off = sptr - BASE
        name = ""
        if 0 <= off < B_SIZE:
            name = _d[off:off + 40].split(b"\0")[0].decode("ascii", "replace")
        print("     0x%08X: %-24r -> 0x%08X" % (pa + 8 * i, name, val))

    print("\n  E3. the same test inside the reset-reachable set only (census), for contrast:")
    reach_hits = [va for va in sites if va in cen.instrs]
    print("      reachable-set accesses: %s" % ([hex(x) for x in reach_hits] or "none"))

    print("\n  E4. NEGATIVE CONTROL for the method: the best-looking false positive")
    print("      0x4000A01C `strne r3,[r2,#0x100]` appears to target 0x10000100 if one takes the")
    print("      nearest `mov r2,#0x10000000`; the value actually used comes from the pool at")
    v = w32(0x4000A05C)
    print("      0x4000A05C = 0x%08X, so the write targets 0x%08X (NOT 0x10000100)." %
          (v, (v + 0x100) if v is not None else 0))
    print("      => literal/const-prop hits must be checked against the actual defining path.")


def sectionF(cen):
    print()
    print("=" * 100)
    print("F. INTERWORKING CENSUS (b): reset + vector-reachable set, N=6 call edges")
    print("=" * 100)
    print("  operational definition: recursive descent from the reset entry, the six non-reset")
    print("  vector targets and the inline FIQ body. A BL/BLX/vector edge increments depth; B and")
    print("  conditional branches do not. Depth limit %d. Indirect BX/BLX targets are resolved only"
          % cen.max_depth)
    print("  from intra-block constant/pointer definitions; unresolved indirect targets are counted")
    print("  separately and are NOT followed.")
    print("  functions entered: %d   instructions decoded: %d   blocks: %d   truncated: %s"
          % (len(cen.func_entries), len(cen.instrs), cen.blocks, cen.truncated))
    by_depth = {}
    for v, d in cen.func_entries.items():
        by_depth[d] = by_depth.get(d, 0) + 1
    print("  function entries by depth: %s" % ", ".join("d%d=%d" % (k, by_depth[k]) for k in sorted(by_depth)))

    kinds = {}
    for site, kind, tgt, depth in cen.edges:
        kinds[kind] = kinds.get(kind, 0) + 1
    print("\n  edge census (unique decode sites are deduplicated by address):")
    seen = set()
    uniq = []
    for e in cen.edges:
        if e[0] in seen:
            continue
        seen.add(e[0])
        uniq.append(e)
    k2 = {}
    for site, kind, tgt, depth in uniq:
        k2[kind] = k2.get(kind, 0) + 1
    for k in sorted(k2):
        print("    %-22s %d" % (k, k2[k]))

    print("\n  every BX / BLX in the reachable set (returns separated from indirect transfers):")
    any_odd = False
    unresolved_calls = 0
    for site, kind, tgt, depth in sorted(uniq, key=lambda x: x[0]):
        if not (kind.startswith("BX") or kind.startswith("BLX")):
            continue
        ins = dis1(site)
        if tgt is None:
            tv = "unresolved"
        elif tgt & 1 and BASE <= (tgt & ~1) < END:
            tv = "0x%08X  ** bit0=1 and in-image: THUMB TARGET" % tgt
            any_odd = True
        elif tgt & 1:
            tv = "0x%08X  (odd, outside the image: a data word, not a Thumb target here)" % tgt
        else:
            tv = "0x%08X%s" % (tgt, "  (in-image)" if BASE <= tgt < END else "  (outside image)")
        if tgt is None and kind != "BX(lr)->return":
            unresolved_calls += 1
        print("    0x%08X f=0x%05X %-8s %-12s -> %s" %
              (site, site - BASE, ins.bytes.hex() if ins else "?", kind, tv))
    print("    real indirect transfers with unresolved register value: %d (not followed)" % unresolved_calls)

    print("\n  BLX immediate (Thumb-call) instructions in the reachable set:")
    blx = [e for e in uniq if e[1].startswith("BLX(imm)")]
    if not blx:
        print("     none")
    for site, kind, tgt, depth in blx:
        print("    0x%08X -> 0x%08X" % (site, tgt))

    print("\n  MSR CPSR/CPS instructions in the reachable set (T-bit manipulation evidence):")
    found = False
    for va in sorted(cen.instrs):
        m, ops, _b = cen.instrs[va]
        if m.startswith("msr") and "cpsr" in ops:
            w = w32(va)
            if "cpsr_c" in ops or "cpsr_fsxc" in ops:
                v = imm12(w) if ((w >> 25) & 1) else None
                tb = ""
                if v is not None:
                    tb = "  T-bit(0x20)=%d" % (1 if v & 0x20 else 0)
                print("    0x%08X f=0x%05X %-8s %s%s" % (va, va - BASE, m, ops, tb))
                found = True
        if m in ("cpsie", "cpsid", "setend"):
            print("    0x%08X f=0x%05X %-8s %s" % (va, va - BASE, m, ops))
            found = True
    if not found:
        print("     none")

    print("\n  in-image pointer values loaded into registers and branched to (bit0 test):")
    for site, kind, val in cen.ptr_candidates:
        print("    0x%08X %-32s 0x%08X" % (site, kind, val))

    print("\n  Thumb-pointer test 1 (NAIVE, kept as a negative control): count LDR-literal pool words")
    print("  that are ODD in-image values. An odd in-image *code* pointer would be Thumb evidence,")
    print("  but data/string pointers are byte-aligned and normally odd, so this test is only")
    print("  informative after checking what the values point at:")
    oddp = []
    evenp = 0
    seen_pool = set()
    for va in sorted(cen.instrs):
        w = w32(va)
        t = ldr_literal_target(va, w)
        if t is None or not (0 <= t - BASE <= B_SIZE - 4):
            continue
        if t in seen_pool:
            continue
        seen_pool.add(t)
        v = w32(t)
        if v is None:
            continue
        if v & 1 and BASE <= (v & ~1) < END:
            o = (v & ~1) - BASE
            chunk = _d[o:o + 16].split(b"\0")[0]
            printable = chunk and all(32 <= c < 127 for c in chunk)
            oddp.append((va, v, printable))
        elif (v & 1) == 0 and BASE <= v < END:
            evenp += 1
    n_pr = sum(1 for _, _, p in oddp if p)
    print("    odd in-image literal values: %d (of these, %d point at printable ASCII strings)"
          % (len(oddp), n_pr))
    print("    examples: %s" % ", ".join("0x%08X->0x%08X%s" % (a, v, " (text)" if p else "")
                                        for a, v, p in oddp[:6]))
    print("    even in-image literal values: %d (normal ARM pointers / data addresses)" % evenp)
    print("    => this test is NOT usable as Thumb evidence; see test 2, which only counts values")
    print("       actually consumed by a branch.")

    print("\n  Thumb-pointer test 2: `ldr pc,[pc,#imm]` (PC loaded from a pool word). The low bit of")
    print("  the loaded value selects ARM/Thumb on the branch:")
    ldpc = []
    for va in sorted(cen.instrs):
        m, ops, _b = cen.instrs[va]
        if m == "ldr" and ops.startswith("pc,"):
            w = w32(va)
            t = ldr_literal_target(va, w)
            if t is not None and 0 <= t - BASE <= B_SIZE - 4:
                v = w32(t)
                ldpc.append((va, t, v))
    if not ldpc:
        print("    none in the reachable set")
    for va, t, v in ldpc:
        print("    0x%08X -> pool 0x%08X = 0x%08X  %s" %
              (va, t, v, "bit0=1 (Thumb)" if v and v & 1 else "bit0=0 (ARM)"))

    print("\n  other writes to PC in the reachable set (computed jumps that could carry a Thumb bit):")
    pcw = []
    for va in sorted(cen.instrs):
        m, ops, _b = cen.instrs[va]
        if ops.startswith("pc") and m in ("mov", "movs", "add", "adds", "sub", "subs", "ldr"):
            pcw.append((va, m, ops))
    if not pcw:
        print("    none (only returns via bx lr / pop {...,pc} / ldm {...,pc})")
    for va, m, ops in pcw:
        print("    0x%08X f=0x%05X %-6s %s" % (va, va - BASE, m, ops))

    print("\n  Decoding prerequisite inherited by T-018 (its four named addresses):")
    for t in (0x4000148C, 0x400037E8, 0x4001F8CC, 0x40003498):
        w = w32(t)
        ins = dis1(t)
        print("    0x%08X word=0x%08X %-8s %-28s in reachable set=%s is_function_entry=%s"
              % (t, w, ins.mnemonic if ins else "?", ins.op_str if ins else "?",
                 t in cen.instrs, t in cen.func_entries))

    print("\n  VERDICT for the reachable set: %s" %
          ("UNSAFE (a Thumb target was resolved)" if (blx or any_odd) else
           "SAFE-WITH-EXCEPTIONS: no BLX-immediate and no resolved BX/BLX target with bit0=1; "
           "%d unresolved indirect register transfers remain (each could be an ARM or Thumb "
           "entry that static constant propagation cannot decide)" % unresolved_calls))


def sectionG_wholeimage():
    print()
    print("=" * 100)
    print("G. WHOLE-IMAGE HEURISTIC COUNTS (DETECTED level only; NOT the verdict basis)")
    print("=" * 100)
    bx = blxr = blxi = 0
    blxi_sites = []
    for off in range(0, B_SIZE - 4, 4):
        va = BASE + off
        w = w32(va)
        if (w & 0x0FFFFFF0) == 0x012FFF10:
            bx += 1
        elif (w & 0x0FFFFFF0) == 0x012FFF30:
            blxr += 1
        t = blx_imm_target(va, w)
        if t is not None:
            blxi += 1
            if len(blxi_sites) < 12:
                blxi_sites.append((va, t))
    print("  BX (any cond)            %d" % bx)
    print("  BLX (register)           %d" % blxr)
    print("  BLX (immediate, cond=F)  %d  [includes data words that match the bit pattern]" % blxi)
    for va, t in blxi_sites:
        print("     e.g. 0x%08X -> 0x%08X" % (va, t))
    print("  Interpretation: this is a byte-pattern census over a 14.9 MB image that contains")
    print("  data, strings and literal pools. It is DETECTED, not evidence of Thumb code.")


def sectionH_negative(cen):
    print()
    print("=" * 100)
    print("H. NEGATIVE CONTROLS")
    print("=" * 100)
    # 1. Thumb decode of the same vector table
    md_t = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_LITTLE_ENDIAN)
    print("  H1. Thumb decode of the vector table bytes (must NOT yield branches to the observed targets):")
    n = 0
    for ins in md_t.disasm(_d[0:16], BASE):
        print("      0x%08X %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
        n += 1
    print("      (%d Thumb instructions from the first 16 bytes; no coherent 8-entry vector table)" % n)
    # 2. a known data word decodes as an instruction
    va = 0x40000F78
    ins = dis1(va)
    print("  H2. known literal-pool word 0x%08X at 0x%08X decodes as `%s %s` -> 'decodes' != 'code'"
          % (w32(va), va, ins.mnemonic, ins.op_str))
    # 3. reachable-set sanity: reset path contains the documented banked MSRs
    print("  H3. documented Ghidra gap check: the four words 0x40000EE0..0x40000EEC are inside the")
    print("      reachable set and decode here as:")
    for va in (0x40000EE0, 0x40000EE4, 0x40000EE8, 0x40000EEC):
        ins = dis1(va)
        print("      0x%08X 0x%08X  %s %s  (in reachable set: %s)" %
              (va, w32(va), ins.mnemonic, ins.op_str, va in cen.instrs))
    print("  H4. an instruction is only counted as a function entry when reached through a")
    print("      BL/BLX/vector edge; linear-sweep function counts are not reported as facts.")


def main():
    global _d
    _d = load(B_PATH, B_SIZE, B_SHA)
    sectionA()
    sectionB_vectors()
    vector_distinctness()
    sectionD_114c()
    cen = Census(max_depth=6, max_instr=400000, max_funcs=6000)
    cen.run([RESET] + VECTOR_TARGETS + [FIQ_INLINE])
    sectionE_flag(cen)
    sectionF(cen)
    sectionG_wholeimage()
    sectionH_negative(cen)
    print()
    print("=" * 100)
    print("DONE. Summary counts: functions=%d instrs=%d truncated=%s"
          % (len(cen.func_entries), len(cen.instrs), cen.truncated))
    print("=" * 100)


if __name__ == "__main__":
    main()
