#!/usr/bin/env python3
"""T-031: find 'cache/MMU maintenance call' co-located with an indirect transfer.

This is the discriminating signature for a load-and-handoff route: bytes are
prepared, made coherent, then control leaves through a *computed* target.

Read-only. Pure pattern scan (no firmware execution).

Usage: t031_handoff.py <slice.bin> <base_hex> <flush_off,flush_off,...> [window]
"""
import sys, struct, collections
import capstone

CACHE = {
    (7,5,1):"ICIMVAU",(7,5,4):"ISB",(7,5,0):"ICIALLU",(7,1,0):"ICIALLUIS",
    (7,6,1):"DCIMVAC",(7,6,2):"DCISW",(7,10,1):"DCCMVAC",(7,10,2):"DCCSW",
    (7,10,4):"DSB",(7,10,5):"DMB",(7,11,1):"DCCMVAU",(7,14,1):"DCCIMVAC",
    (7,14,2):"DCCISW",(8,7,0):"TLBIALL",(1,0,0):"SCTLR",(2,0,0):"TTBR0",
    (12,0,0):"VBAR",(3,0,0):"DACR",
}

def sext(v,b):
    m=1<<(b-1); return (v&(m-1))-(v&m)

def bl_tgt(w,off):
    if (w&0x0F000000)==0x0B000000:
        return off+8+(sext(w&0xFFFFFF,24)<<2)
    return None

def cp15(w):
    if (w&0x0F000000)!=0x0E000000 or ((w>>8)&0xF)!=0xF or ((w>>4)&1)!=1: return None
    crn=(w>>16)&0xF; opc2=(w>>5)&7; crm=w&0xF; L=(w>>20)&1
    return ("MRC" if L else "MCR", crn, crm, opc2, CACHE.get((crn,crm,opc2),""))

def main():
    path=sys.argv[1]; base=int(sys.argv[2],0)
    flushes=set(int(x,0) for x in sys.argv[3].split(","))
    win=int(sys.argv[4],0) if len(sys.argv)>4 else 0x100
    strict = len(sys.argv)>5 and sys.argv[5]=="strict"
    d=open(path,"rb").read(); n=len(d)

    calls=collections.defaultdict(list); ind=[]; cp=[]
    for off in range(0,n-4,4):
        w=struct.unpack_from("<I",d,off)[0]
        t=bl_tgt(w,off)
        if t in flushes: calls[t].append(off)
        if (w&0x0FFFFFF0)==0x012FFF10:
            if not (strict and (w&0xF)==14): ind.append((off,"bx",(w&0xF)))
        elif (w&0x0FFFFFF0)==0x012FFF30:
            if not (strict and (w&0xF)==14): ind.append((off,"blx",(w&0xF)))
        elif (w&0x0FFFF000)==0x01A0F000: ind.append((off,"mov pc",(w&0xF)))
        elif (w&0x0FFFD000)==0x059FD000: ind.append((off,"ldr pc",(w&0xF)))
        elif (w&0x0FFF8000)==0x08BD8000:
            if not strict: ind.append((off,"pop pc",None))
        elif (w&0x0FE0C000)==0x0880C000:
            if not strict: ind.append((off,"ldm pc",None))
        c=cp15(w)
        if c: cp.append((off,)+c)

    allcalls=sorted((o,t) for t,l in calls.items() for o in l)
    print("# file=%s n=0x%X base=0x%X flushes=%s" % (path,n,base,
          ",".join("0x%X"%x for x in sorted(flushes))))
    print("# flush-lib call sites: %d ; indirect transfers: %d ; cp15 ops: %d"
          % (len(allcalls),len(ind),len(cp)))
    hits=[]
    for co,ct in allcalls:
        for io,kind,reg in ind:
            if 0 <= io-co <= win:
                hits.append((co,io,ct,kind,reg))
    print("# flush-call -> indirect-transfer within 0x%X : %d" % (win,len(hits)))
    print("# summary (flush-site -> transfer-site, kind, reg):")
    for co,io,ct,kind,reg in hits:
        print("   0x%05X -> 0x%05X  bl 0x%05X  %s r%s" % (co,io,ct,kind,reg if reg is not None else "?"))
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM|capstone.CS_MODE_LITTLE_ENDIAN)
    for co,io,ct,kind,reg in hits[:14]:
        print("\n## f=0x%X (VA=0x%X): bl f=0x%X  ..  %s r%s at f=0x%X" %
              (co,base+co,ct,kind,reg if reg is not None else "?",io))
        lo=max(0,co-0x20); hi=min(n,io+0x18)
        for ins in md.disasm(d[lo:hi],base+lo):
            f=ins.address-base
            mark=">>" if f in (co,io) else "  "
            print("  %s f=0x%05X  %-7s %s"%(mark,f,ins.mnemonic,ins.op_str))

if __name__=="__main__":
    main()
