#!/usr/bin/env python3
"""T-031 pass 2 helper: bounded A32 disassembly, call/xref scan, literal resolution.

Read-only analysis of an analyst-supplied slice file. Not firmware execution.

Subcommands:
  dis   <file> <off> <len> [base]      linear A32 disasm with annotations
  blscan <file> <target_off> [base]    find BL/BLX-imm callers of a file offset
  litref <file> <value> [base]         find literal words == value (A32 pool refs)
  fnstart <file> <off> [base]          heuristics for enclosing function start
"""
import sys, struct, collections
import capstone

CACHE = {
    (7,1,0):"ICIALLUIS",(7,5,0):"ICIALLU",(7,5,1):"ICIMVAU/ICIVAU",(7,5,4):"ISB",
    (7,5,6):"BPIALL",(7,1,6):"BPIALLIS",(7,6,1):"DCIMVAC",(7,6,2):"DCISW",
    (7,10,1):"DCCMVAC",(7,10,2):"DCCSW",(7,10,4):"DSB",(7,10,5):"DMB",
    (7,11,1):"DCCMVAU",(7,14,1):"DCCIMVAC",(7,14,2):"DCCISW",(8,7,0):"TLBIALL",
    (8,6,0):"TLBIASID",(8,3,0):"TLBIMVAA",(8,5,0):"TLBIMVA",(1,0,0):"SCTLR",
    (1,0,1):"ACTLR",(2,0,0):"TTBR0",(2,0,1):"TTBR1",(2,0,2):"TTBCR",(3,0,0):"DACR",
    (12,0,0):"VBAR",(13,0,1):"CONTEXTIDR",(5,0,0):"DFSR",(6,0,0):"DFAR",
    (5,0,1):"IFSR",(15,0,0):"MIDR",(7,8,0):"ATS1CPR",
}

def load(p):
    with open(p, "rb") as f:
        return f.read()

def sext(v, b):
    m = 1 << (b - 1)
    return (v & (m - 1)) - (v & m)

def cp15name(w):
    if (w & 0x0F000000) != 0x0E000000 or ((w >> 8) & 0xF) != 0xF or ((w >> 4) & 1) != 1:
        return None
    L=(w>>20)&1; crn=(w>>16)&0xF; rt=(w>>12)&0xF; opc1=(w>>21)&7; opc2=(w>>5)&7; crm=w&0xF
    nm = CACHE.get((crn,crm,opc2), "")
    return "%s p15,%d,r%d,c%d,c%d,%d%s" % ("MRC" if L else "MCR", opc1, rt, crn, crm, opc2,
                                           ("   ; "+nm) if nm else "")

def bl_target(w, off):
    """BL/BLX-immediate target file offset (with ARM PC bias), else None."""
    if (w & 0x0F000000) == 0x0B000000:            # BL (cond != 0xF)
        return off + 8 + (sext(w & 0xFFFFFF, 24) << 2)
    if (w & 0xFE000000) == 0xFA000000:            # BLX imm (uncond)
        imm = ((w & 0x01000000) >> 24) << 1 | ((w & 0xFFFFFF) << 2)
        return off + 8 + sext(imm, 26)
    return None

def _resilient(md, data, off, ln, base, stride=4):
    """Yield decoded insns; on failure emit synthetic data so we always advance."""
    class Fake:
        pass
    i = off
    end = min(len(data), off + ln)
    while i + 2 <= end:
        got = None
        for ins in md.disasm(data[i:i+4], base+i):
            got = ins; break
        if got is not None and got.size in (2,4) and got.address == base+i:
            yield got
            i += got.size
        else:
            f = Fake(); f.address = base + i; f.mnemonic = ".hword" if stride==2 else ".word"
            v = struct.unpack_from("<H", data, i)[0] if stride==2 else struct.unpack_from("<I", data, i)[0]
            f.op_str = "0x%04X" % v if stride==2 else "0x%08X" % v
            f.operands = []; yield f
            i += stride

def cmd_dis(a):
    path, off, ln = a[0], int(a[1], 0), int(a[2], 0)
    base = int(a[3], 0) if len(a) > 3 else 0x40000000
    mode = a[4] if len(a) > 4 else "arm"
    data = load(path); md = capstone.Cs(capstone.CS_ARCH_ARM,
        (capstone.CS_MODE_THUMB if mode=="thumb" else capstone.CS_MODE_ARM) | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    print("# dis %s f=[0x%X,0x%X) VA=[0x%X,0x%X)" % (path, off, off+ln, base+off, base+off+ln))
    for ins in _resilient(md, data, off, ln, base, 2 if mode=="thumb" else 4):
        f = ins.address - base
        w = struct.unpack_from("<I", data, f)[0]
        note = ""
        c = cp15name(w)
        if c: note = "  ; " + c
        t = bl_target(w, f)
        if t is not None and 0 <= t < len(data):
            note += "  ; -> f=0x%X VA=0x%X" % (t, base + t)
        if ins.mnemonic.startswith("ldr") and ins.op_str.startswith("pc, [pc"):
            try:
                imm = ins.operands[1].mem.disp
                addr = (base + f) + 8 + imm
                fo = addr - base
                if 0 <= fo <= len(data) - 4:
                    v = struct.unpack_from("<I", data, fo)[0]
                    note += "  ; [pc]->0x%08X" % v
                    if base <= v < base + len(data):
                        note += " (f=0x%X)" % (v - base)
            except Exception:
                pass
        if ins.mnemonic in ("bl", "blx") and ins.op_str.startswith("#"):
            pass
        print("f=0x%06X VA=0x%08X  %-8s %-28s %s" % (f, base + f, ins.mnemonic, ins.op_str, note))

def cmd_blscan(a):
    path = a[0]
    tgts = set(int(x, 0) for x in a[1].split(","))
    base = int(a[2], 0) if len(a) > 2 else 0x40000000
    data = load(path); out = collections.defaultdict(list)
    for off in range(0, len(data) - 4, 4):
        w = struct.unpack_from("<I", data, off)[0]
        t = bl_target(w, off)
        if t in tgts:
            kind = "BLX" if (w & 0xFE000000) == 0xFA000000 else "BL"
            out[t].append((off, kind))
    for tgt in sorted(tgts):
        lst = out.get(tgt, [])
        print("# callers of f=0x%X (VA=0x%X): %d" % (tgt, base + tgt, len(lst)))
        for off, k in lst[:40]:
            print("   %s f=0x%X VA=0x%X" % (k, off, base + off))

def cmd_litref(a):
    path, val = a[0], int(a[1], 0)
    base = int(a[2], 0) if len(a) > 2 else 0x40000000
    data = load(path); out = []
    pat = struct.pack("<I", val & 0xFFFFFFFF)
    i = data.find(pat)
    while i >= 0:
        if i % 4 == 0:
            out.append(i)
        i = data.find(pat, i + 1)
    print("# literal words == 0x%08X : %d (4-aligned)" % (val, len(out)))
    for o in out[:60]:
        print("   pool f=0x%X VA=0x%X" % (o, base + o))

def cmd_fnstart(a):
    path, off = a[0], int(a[1], 0)
    data = load(path)
    lim = max(0, off - 0x2000)
    cands = []
    for o in range(off, lim, -4):
        w = struct.unpack_from("<I", data, o)[0]
        # push {..,lr} = 0xE92D4xxx with bit14 set ; stmdb sp! = 0xE92D....
        if (w & 0xFFFF4000) == 0xE92D4000:
            cands.append((o, "push{..,lr}"))
        if (w & 0xFFFFF000) == 0xE24DD000 and cands:
            cands.append((o, "sub sp,sp,#"))
        if len(cands) >= 4:
            break
    print("# candidate enclosing starts before f=0x%X: %s" % (off, cands[:6]))

if __name__ == "__main__":
    c = sys.argv[1]
    a = sys.argv[2:]
    {"dis": cmd_dis, "blscan": cmd_blscan, "litref": cmd_litref, "fnstart": cmd_fnstart}[c](a)
