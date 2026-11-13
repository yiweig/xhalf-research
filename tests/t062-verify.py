#!/usr/bin/env python3
"""T-062 independent validation (fresh implementation).

Read-only, offline static. A32-LE, VA=0x40000000+f PROVISIONAL.
Implements its own B/BL/BLX target arithmetic, PC-relative literal resolution,
and ARM flag-precise emulation of the 0x4051d918 idiom, cross-checked against
Capstone listings. Includes negative controls and known test-quality probes.

Exit 0 iff all positive checks pass AND all negative controls behave as expected.
"""
import sys, struct, hashlib
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

BIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
ORIG_BASE = 0x8FE3D20

fails = []
pos = [0]
neg = [0]

def main():
    d = open(BIN, "rb").read()
    h = hashlib.sha256(d).hexdigest()
    if h != SHA:
        print(f"FATAL hash {h}", file=sys.stderr); sys.exit(2)
    print(f"# bin size={len(d)} hex={len(d):#x} sha256={h}")
    print(f"# image VA range [{BASE:#x},{BASE+len(d):#x}) orig [{ORIG_BASE:#x},{ORIG_BASE+len(d):#x})")

    def w(va):
        f = va - BASE
        return struct.unpack_from("<I", d, f)[0]
    def check(name, got, want):
        if got == want:
            pos[0]+=1; print(f"PASS {name}: {got:#x}" if isinstance(got,int) else f"PASS {name}: {got}")
        else:
            fails.append(name); print(f"FAIL {name}: got {got!r} want {want!r}")
    def negcheck(name, got, bad):
        if got != bad:
            neg[0]+=1; print(f"PASS(neg) {name}: {got!r} != {bad!r} as expected")
        else:
            fails.append(name); print(f"FAIL(neg) {name}: unexpectedly equal {got!r}")

    # ---- independent branch arithmetic (ARM ARM A32) ----
    def b_target(va, word):
        imm = word & 0xFFFFFF
        if imm & 0x800000: imm -= 1<<24
        return (va + 8 + (imm<<2)) & 0xFFFFFFFF
    def blx_target(va, word):
        imm = word & 0xFFFFFF
        h = (word >> 24) & 1
        if imm & 0x800000: imm -= 1<<24
        return (va + 8 + (imm<<2) + (h<<1)) & 0xFFFFFFFF
    def kind(word):
        cond = (word >> 28) & 0xF
        if (word & 0xFE000000) == 0xFA000000:
            return "BLX"  # cond=1111
        if (word & 0x0F000000) == 0x0B000000:
            return "BL_AL" if cond==0xE else "BL_cond"  # bit24=1, bits27-25=101
        if (word & 0x0E000000) == 0x0A000000 and cond != 0xF:
            return "B_AL" if cond==0xE else "B_cond"  # bit24=0
        return "other"

    # Cross-check hand arithmetic vs Capstone immediate operands on real bytes
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    def cap_target(va):
        code = d[va-BASE:va-BASE+4]
        for ins in md.disasm(code, va):
            # Capstone renders conditional branches as beq/bne/... with a single IMM operand
            if ins.operands and ins.operands[0].type==ARM_OP_IMM and (ins.mnemonic.startswith("b") or ins.mnemonic.startswith("bl")):
                return ins.mnemonic, ins.operands[0].imm
        return None, None

    cases = [
        (0x405DD668, 0x0A000005, 0x405DD684, "B_cond"),
        (0x405DD680, 0xEAEA472A, 0x4006F330, "B_AL"),
        (0x405DD6AC, 0x0A000003, 0x405DD6C0, "B_cond"),
        (0x405DD6BC, 0xEA000006, 0x405DD6DC, "B_AL"),
        (0x405DD6CC, 0xEBF6BFFF, 0x4038D6D0, "BL_AL"),
        (0x405DD724, 0xEBFFF4C0, 0x405DAA2C, "BL_AL"),
        (0x405DAD44, 0xEBFCF7B1, 0x40518C10, "BL_AL"),
        (0x40518C2C, 0xEAF03486, 0x40125E4C, "B_AL"),
        (0x405DAAA8, 0x0A00000B, 0x405DAADC, "B_cond"),
        (0x405DAABC, 0x0A000006, 0x405DAADC, "B_cond"),
        (0x405DAAD8, 0x0A000005, 0x405DAAF4, "B_cond"),
        (0x405DAAE4, 0x0A000002, 0x405DAAF4, "B_cond"),
        (0x405DAD8C, 0xEAF98ACA, 0x4043D8BC, "B_AL"),
    ]
    for va, word, tgt, k in cases:
        check(f"word@{va:#x}", w(va), word)
        check(f"kind@{va:#x}", kind(w(va)), k)
        check(f"hand-target@{va:#x}", b_target(va, w(va)), tgt)
        m, imm = cap_target(va)
        check(f"cap-target@{va:#x}", imm, tgt)
        # H=1 BLX trap probe: synthetic BLX with H=1 must differ by 2 from imm<<2-only
    # BLX H probe (synthetic, negative control for T061 cfg bug)
    synthetic = 0xFA000001  # BLX, H=0, imm=1
    syntheticH = 0xFB000001  # BLX, H=1, imm=1 -> target differs by +2
    check("BLX H=0 vs H=1 differ", blx_target(0x1000, syntheticH) - blx_target(0x1000, synthetic), 2)
    # T061 cfg's btarget (no H) would compute H=1 target wrong by 2:
    check("T061-cfg-style BLX would be wrong", abs(blx_target(0x1000, syntheticH) - b_target(0x1000, syntheticH)), 2)
    negcheck("BLX target with H ignored != true", b_target(0x1000, syntheticH), blx_target(0x1000, syntheticH))
    # PC+8 sensitivity negative control
    negcheck("shifted PC changes target", b_target(0x405DD66C, w(0x405DD668)), 0x405DD684)
    # cond BL classification probe: synthetic BLNE 0x1B000000 must classify BL_cond, not B
    check("BLNE classification", kind(0x1B000000), "BL_cond")
    # BE control
    be = struct.unpack_from(">I", d, 0)[0]
    le = struct.unpack_from("<I", d, 0)[0]
    check("word0 LE is B", le, 0xEA0003AE)
    check("word0 BE not B/BL opcode", ((be>>24) in (0xEA,0xEB)), False)

    # ---- literals / strings ----
    def lit(va):
        word = w(va); pc = (va+8) & ~3; imm = word & 0xFFF
        return (pc + imm if word & (1<<23) else pc - imm) & 0xFFFFFFFF
    def cstr(va):
        f = va - BASE; e = d.index(b"\0", f); return d[f:e].decode("latin-1")
    check("lit 0x405dd670 -> 0xf2000083", w(lit(0x405DD670)), 0xF2000083)
    check("lit const", lit(0x405DD670), 0x405DDA20)
    check("path save", cstr(0x40C0366E), "A:\\RO_RES\\COLDDATA.BIN")
    check("path checksum-cmp", cstr(0x40B000B5), "A:\\RO_RES\\COLDDATA.BIN")
    check("uvctestcmd", cstr(0x40C055BF), "uvctestcmd")
    check("UVC start", cstr(0x40C01AAE), "[Clbt] UVC interface start...\n")
    check("API start", cstr(0x40C01ACD), "[Clbt] API Test mode interface start...\n")
    # file offsets + orig forms
    for va, f, orig in [(0x405DD668, 0x5DD668, 0x95C1210-0x40000000+0x405DD668-0x8FE3D20 if False else None)]:
        pass
    # Explicit VA/f/orig triples
    triples = [(0x405DD668, 0x5DD668), (0x405DAD44, 0x5DAD44), (0x40C0366E, 0xC0366E)]
    for va, f in triples:
        want_orig = ORIG_BASE + f
        check(f"triple VA->f {va:#x}", va - BASE, f)
        check(f"triple f->orig {f:#x}", want_orig, ORIG_BASE + (va-BASE))
    # version halfword stores
    check("store1 word", w(0x40518C14), 0xE1C300B4)
    check("store2 word", w(0x40518C1C), 0xE1C310B6)
    check("store3 word", w(0x40518C20), 0xE1C320B8)
    check("rec literal", w(0x40518C30), 0x40E4DF02)
    check("path literal", w(0x40518C34), 0x40C0366E)
    check("ver2", w(0x400DE164), 0xE3A00002)
    check("ver0", w(0x400DE16C), 0xE3A00000)
    check("ver6", w(0x400DE174), 0xE3A00006)
    # mode mov
    check("mov r0,#4", w(0x405DD6C8), 0xE3A00004)
    check("selector query word", w(0x405DD6A4), 0xEB00D9BF)
    check("uvc bl word", w(0x405DD6B4), 0xEB00245B)
    # record base literals elsewhere
    check("rec lit init r4", w(0x405DAD94), 0x40E4DF02)
    check("rec lit gate", w(0x4051D934), 0x40E4DF02)
    check("rec lit load", w(0x40125DB0), 0x40E4DF02)
    check("selector base 0x413e6030", w(0x40613DB4), 0x413E6030)
    check("selector byte base", w(0x405DDA30), 0x40E65950)

    # ---- entry CFG inventory [0x405DD4F0,0x405DD728) ----
    def transfers(lo, hi):
        out=[]
        for va in range(lo, hi, 4):
            word = w(va); k = kind(word)
            if k in ("B_AL","B_cond","BL_AL","BL_cond"):
                out.append((va,k,b_target(va,word),word))
            elif k=="BLX":
                out.append((va,k,blx_target(va,word),word))
        return out
    ET = transfers(0x405DD4F0, 0x405DD728)
    EB = [x for x in ET if x[1] in ("B_AL","B_cond")]
    print("\n# entry transfers")
    for va,k,t,word in EB:
        print(f"  {va:#x} {word:08x} {k} -> {t:#x}")
    check("entry B count", len(EB), 8)
    check("entry B targets", sorted(t for _,_,t,_ in EB),
          sorted([0x405DD5A0,0x405DD5A0,0x405DD684,0x4006F330,0x405DD6C0,0x405DD6DC,0x405DD718,0x405DD718]))
    exits = [(va,t) for va,k,t,_ in EB if k=="B_AL" and not (0x405DD4F0<=t<0x405DD728)]
    check("entry exits", exits, [(0x405DD680, 0x4006F330)])
    bl_init = [va for va,k,t,_ in ET if k=="BL_AL" and t==0x405DAA2C]
    check("BL->init", bl_init, [0x405DD724])
    check("cond BL in entry", [x for x in ET if x[1]=="BL_cond"], [])
    check("BLX in entry", [x for x in ET if x[1]=="BLX"], [])

    # ---- init CFG inventory [0x405DAA2C,0x405DAD90) ----
    IT = transfers(0x405DAA2C, 0x405DAD90)
    IB = [x for x in IT if x[1] in ("B_AL","B_cond")]
    print("\n# init transfers")
    for va,k,t,word in IB:
        print(f"  {va:#x} {word:08x} {k} -> {t:#x}")
    conds = [x for x in IB if x[1]=="B_cond"]
    check("init cond B count", len(conds), 7)
    check("init cond targets", sorted(t for _,_,t,_ in conds),
          sorted([0x405DAADC,0x405DAADC,0x405DAAF4,0x405DAAF4,0x405DACEc if False else 0x405DACEc, 0x405DACEc, 0x405DACF8]))
    # none skip save
    skips = [(va,t) for va,k,t,_ in IB if va < 0x405DAD44 and t >= 0x405DAD44]
    check("init skips save", skips, [])
    bl_save = [va for va,k,t,_ in IT if k=="BL_AL" and t==0x40518C10]
    check("BL->save wrapper", bl_save, [0x405DAD44])
    tails = [(va,t) for va,k,t,_ in IB if k=="B_AL"]
    check("init tail B", tails, [(0x405DAD8C, 0x4043D8BC)])
    check("cond BL in init", [x for x in IT if x[1]=="BL_cond"], [])
    check("BLX in init", [x for x in IT if x[1]=="BLX"], [])

    # indirect exits / BX / pop-pc before save (Capstone scan)
    def has_indirect_before(lo, hi, upto):
        bad=[]
        for ins in md.disasm(d[lo-BASE:hi-BASE], lo):
            if ins.address >= upto: break
            if ins.mnemonic in ("bx","blx","svc") or (ins.mnemonic.startswith("ldm") or ins.mnemonic=="pop") and "pc" in ins.op_str:
                bad.append((ins.address, ins.mnemonic, ins.op_str))
        return bad
    check("no BX/pop-pc before save", has_indirect_before(0x405DAA2C, 0x405DAD90, 0x405DAD44), [])
    check("no BX/pop-pc before init-call", has_indirect_before(0x405DD4F0, 0x405DD728, 0x405DD724), [])

    # ---- gate semantics: flag-precise ARM emulation over full halfword input ----
    # ldrh r0,[r3,#0x6c]; and r0,r0,#0xf; subs r3,r0,#8; rsbs r0,r3,#0; adcs r0,r0,r3; bx lr
    def subs(a,b):
        r=(a-b)&0xFFFFFFFF; c=1 if a>=b else 0; return r,c
    def gate_halfword(x):
        # x is full halfword (0..65535); and masks low nibble
        r0 = x & 0xF
        r3,c = subs(r0, 8)           # subs r3, r0, #8
        r0,c = subs(0, r3)           # rsbs r0, r3, #0  (0 - r3)
        r0 = (r0 + r3 + c) & 0xFFFFFFFF  # adcs r0, r0, r3
        return r0
    # verify ==8 over all 65536 halfword values (covers masking)
    good=True
    for x in range(0x10000):
        want = 1 if (x & 0xF)==8 else 0
        if gate_halfword(x)!=want:
            good=False; print(f"gate mismatch at x={x:#x}"); break
    check("gate ==8 over 0..65535", good, True)
    # nibble table + negative controls (<=8 falsified)
    tbl={x: gate_halfword(x) for x in range(16)}
    check("gate nibble 8", tbl[8], 1)
    negcheck("gate[0] != (0<=8)", tbl[0], 1)
    negcheck("gate[6] != (6<=8)", tbl[6], 1)
    negcheck("gate[7] != (7<=8)", tbl[7], 1)
    check("gate[9]", tbl[9], 0)
    # upper bits irrelevant
    check("gate 0x18==1 (0x18&0xf=8)", gate_halfword(0x18), 1)
    check("gate 0x08==1", gate_halfword(0x08), 1)
    check("gate 0xF8==1", gate_halfword(0xF8), 1)

    # ---- load + write chain words ----
    check("load bl word", w(0x405DAA5C), 0xEBED2CCD)
    check("load target", b_target(0x405DAA5C, w(0x405DAA5C)), 0x40125D98)
    check("writer len word", w(0x40125E8C), 0xE3560B01)
    check("writer off word", w(0x40125E90), 0x03570000)
    check("writer BL", w(0x40125EDC), 0xEB00D691)
    check("writer target", b_target(0x40125EDC, w(0x40125EDC)), 0x4015B928)
    check("open mode load", w(0x4015BA74), 0xE3A01010)
    check("open mode save", w(0x4015B87C), 0xE3A01020)
    # checksum function is byte-sum (uxtb) not 16-bit: verify word at 0x4015bd6c is uxtb
    check("checksum uxtb word", w(0x4015BD6C), 0xE6EF3073)
    # 0x4015b928 tail b
    check("0x4015b928 word", w(0x4015B928), 0xEAFFFFC4)
    check("0x4015b928 target", b_target(0x4015B928, w(0x4015B928)), 0x4015B840)

    print(f"\npositive={pos[0]} negative={neg[0]} failures={len(fails)}")
    if fails:
        print("FAILURES:", fails); sys.exit(1)
    sys.exit(0)

if __name__=="__main__":
    main()
