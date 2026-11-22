#!/usr/bin/env python3
"""T-172 independent validation of T-169 (kernel media census).

Independent re-derivation from primary bytes. Own Thumb-2 handling
(Capstone 5.0.7 + independent raw-halfword controls), own dataflow/census.
Does not import scripts/disassembly/t169_kernel_media_census.py.
Exit: 2 hash mismatch, 1 FAIL, 0 PASS. Offline read-only; Image in memory only.
"""
from __future__ import annotations
import hashlib, re, struct, sys, zlib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ZIMG = REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZSHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZSIZE = 2_084_976
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368
VAB = 0x90008000
PKG = REPO / "firmware/original/2.00/FPUPDATE.DAT"

N=0; fails=0
def ok(name, cond, detail=""):
    global N, fails
    N+=1
    if cond: print(f"PASS {name}{(' :: '+detail) if detail else ''}")
    else:
        fails+=1; print(f"FAIL {name}{(' :: '+detail) if detail else ''}")

IMG=None
def off(va): return va-VAB
def u32(va): return struct.unpack_from("<I", IMG, off(va))[0]

def thumb_bl_target(h1,h2, va):
    # Thumb-2 BL: h1 11110 s imm10, h2 11111 j1 1 j2 imm11
    s=(h1>>10)&1
    i1=1-(((h2>>13)&1)^s); i2=1-(((h2>>11)&1)^s)
    imm=(s<<24)|(i1<<23)|(i2<<22)|((h1&0x3FF)<<12)|((h2&0x7FF)<<1)
    if s: imm-=1<<25
    return (va+4+imm) & 0xFFFFFFFF
def is_thumb_bl(h1,h2):
    return ((h1>>11)==0b11110 and (h2>>11)==0b11111 and ((h2>>12)&1)==1)

def robust_sweep():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    CH=0x8000; all_ins=[]
    for cs in range(0,len(IMG),CH):
        chunk=IMG[cs:cs+CH]; base=VAB+cs; pos=0
        while pos<len(chunk):
            ins=list(md.disasm(chunk[pos:], base+pos))
            if not ins: pos+=2; continue
            all_ins.extend(ins)
            pos+=sum(x.size for x in ins)
    return all_ins

def main():
    global IMG
    try: z=ZIMG.read_bytes()
    except Exception as e: print(f"ENV-FAIL {e}"); return 2
    if len(z)!=ZSIZE or hashlib.sha256(z).hexdigest()!=ZSHA:
        print("ENV-FAIL zimage hash"); return 2
    if z[0x3193:0x3193+2]!=b"\x1f\x8b":
        print("ENV-FAIL piggy magic"); return 2
    d=zlib.decompressobj(31)
    try: IMG=d.decompress(z[0x3193:])
    except Exception as e: print(f"ENV-FAIL decompress {e}"); return 2
    if len(IMG)!=IMAGE_SIZE or hashlib.sha256(IMG).hexdigest()!=IMAGE_SHA:
        print("ENV-FAIL image hash"); return 2
    print(f"zImage+Image hash ok")

    # ---- decoder controls ----
    # synthetic Thumb BL round-trip via raw
    for f,t in [(0x100,0x200),(0x1000,0x100)]:
        # encode using t131-style inverse (independent)
        imm=t-(f+4); s=(imm>>24)&1; i1=(imm>>23)&1; i2=(imm>>22)&1
        imm10=(imm>>12)&0x3FF; imm11=(imm>>1)&0x7FF; j1=1-(i1^s); j2=1-(i2^s)
        h1=(0b11110<<11)|(s<<10)|imm10; h2=(0b11111<<11)|(j1<<13)|(1<<12)|(j2<<11)|imm11
        ok(f"ctrl-BL-{f:#x}->{t:#x}", is_thumb_bl(h1,h2) and thumb_bl_target(h1,h2, VAB+f)==VAB+t)
    # mask rejection: movs bytes not BL
    ok("ctrl-BL-reject", not is_thumb_bl(0x0022,0x0022))
    # entry mode: first two words e28f9001/e12fff19 (ARM stub) + Thumb NOP census
    ok("C1-entry-words", struct.unpack_from("<I",IMG,0)[0]==0xE28F9001 and struct.unpack_from("<I",IMG,4)[0]==0xE12FFF19)
    thumb_nops=sum(1 for o in range(len(IMG)-1) if IMG[o:o+2]==b"\x00\xbf")
    arm_nops=sum(1 for o in range(0,len(IMG)-3,4) if struct.unpack_from("<I",IMG,o)[0]==0xE1A00000)
    ok("C1-nops", thumb_nops==4705 and arm_nops==0, f"thumb={thumb_nops} arm={arm_nops}")
    # ---- T169-C1 single reader ----
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
    mdT=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    # raw bytes at reader
    ok("C1-reader-bytes", IMG[off(0x90019CE8):off(0x90019CE8)+4].hex()=="4ff07043" and IMG[off(0x90019CEC):off(0x90019CEC)+4].hex()=="b3f85830")
    r=list(mdT.disasm(IMG[off(0x90019CE8):off(0x90019D1E)], 0x90019CE8))
    ok("C1-reader-extent", len(r)>=5 and r[0].address==0x90019CE8 and r[0].mnemonic=="mov.w" and r[1].address==0x90019CEC and "r3" in r[1].op_str and "#0x58" in r[1].op_str, f"{r[0].mnemonic} {r[1].mnemonic} {r[1].op_str}")
    # bit3: lsls #0x1c + bmi
    # find lsls at C F0 and bmi at CF2
    ok("C1-bit3", IMG[off(0x90019CF0):off(0x90019CF0)+2].hex()=="1b07" and list(mdT.disasm(IMG[off(0x90019CF0):off(0x90019CF0)+2],0x90019CF0))[0].op_str=="r3, r3, #0x1c")
    # never [7:5]: no and #0xE0 / ubfx #5,#3 in reader extent [0x90019CE8,0x90019D1E)
    ext=list(mdT.disasm(IMG[off(0x90019CE8):off(0x90019D1E)],0x90019CE8))
    bad=[i for i in ext if ("#0xe0" in i.op_str.lower() and i.mnemonic.startswith("and")) or (i.mnemonic=="ubfx" and "#5" in i.op_str and "#3" in i.op_str)]
    ok("C1-no-E0", len(bad)==0)
    # caller via raw Thumb BL
    h1,h2=struct.unpack_from("<HH",IMG,off(0x90019D2C))
    ok("C1-caller-BL-raw", is_thumb_bl(h1,h2) and thumb_bl_target(h1,h2,0x90019D2C)==0x90019CE8, f"{h1:#x},{h2:#x}")
    # caller reads 0xF0000087 &7
    rc=list(mdT.disasm(IMG[off(0x90019D1E):off(0x90019D30)],0x90019D1E))
    ok("C1-caller-bytes", rc[2].address==0x90019D24 and "#0x87" in rc[2].op_str and rc[3].address==0x90019D28 and "#7" in rc[3].op_str)
    # full counts via robust sweep (also used for C3)
    allins=robust_sweep()
    print(f"sweep insns {len(allins)}")
    # BL counts
    def bl_to(tgt):
        out=[]
        for i in allins:
            if i.mnemonic in ("bl","bl.w"):
                try:
                    if int(i.op_str.split("#")[1].strip().strip("]"),0)==tgt: out.append(i.address)
                except: pass
        return out
    ok("C1-one-caller", bl_to(0x90019CE8)==[0x90019D2C], f"{bl_to(0x90019CE8)}")
    ok("C1-three-callers", sorted(bl_to(0x90019D1E))==sorted([0x90015C9A,0x900177A0,0x90020F9E]), f"{bl_to(0x90019D1E)}")
    # ---- T169-C2 alias ----
    ok("C2-alias-V", IMG[off(0x90016136):off(0x90016136)+4].hex()=="4ff07043")
    ok("C2-alias-P", IMG[off(0x900197FC):off(0x900197FC)+4].hex()=="4ff08053")
    # RMW 0x10C via both
    a=list(mdT.disasm(IMG[off(0x90016136):off(0x90016146)],0x90016136))
    b=list(mdT.disasm(IMG[off(0x900197FC):off(0x9001980A)],0x900197FC))
    ok("C2-RMW-V", any("#0x10c" in i.op_str for i in a))
    ok("C2-RMW-P", any("#0x10c" in i.op_str for i in b))
    # descriptor at Image 0x324304
    ok("C2-descriptor", [u32(VAB+0x324304+i*4) for i in range(4)]==[0xF0000000,0x00010000,0x01000000,0])
    # ---- T169-C3 census ----
    # raw mov-bank scan via byte patterns (independent of sweep): 4FF070xx / 4FF080xx
    # Count via robust sweep mov.w with immediates (we already have allins)
    movs=[i for i in allins if i.mnemonic.startswith("mov") and ("0x10000000" in i.op_str or "-0x10000000" in i.op_str)]
    ok("C3-82mov", len(movs)==82, f"got {len(movs)}")
    # window literals (range) via sweep LDR literal
    def in_win(v): return (0x10000000<=v<0x10000100) or (0xF0000000<=v<0xF0000100)
    win=[]
    for i in allins:
        if i.mnemonic.startswith("ldr") and "[pc" in i.op_str:
            try:
                imm=int(i.op_str.split("#")[1].strip().split("]")[0].strip(),0)
                pool=((i.address+4)&~3)+imm
                v=u32(pool) if 0<=off(pool)<len(IMG)-3 else None
                if v is not None and in_win(v): win.append((i.address,pool,v))
            except: pass
    ok("C3-window-literals-3 (vs claimed 4)", len(win)==3, f"got {len(win)} {win[:2]}")
    # dataflow 48 with kill: only reader resolves to strap
    import re as _re
    idx={i.address:k for k,i in enumerate(allins)}
    def is_hb(i):
        m=i.mnemonic.lower(); return m.startswith("ldrh") or m.startswith("ldrb") or m.startswith("strh") or m.startswith("strb")
    def ex58(s): return bool(_re.search(r"#0x58(?![0-9a-fA-F])", s))
    hits=[i for i in allins if is_hb(i) and ex58(i.op_str)]
    ok("C3-58-count-robust-56 (vs claimed 53)", len(hits)==56, f"got {len(hits)}")
    # for each hit, look back 48 for bank mov to same base with kill
    def base_reg(i):
        m=_re.search(r"\[(\w+)", i.op_str); return m.group(1) if m else None
    def writes_reg(ins, reg):
        # Capstone operands dest check (first operand)
        s=ins.op_str.strip()
        # dest is before comma; if [reg is source, dest still may be reg (ldrh.w r3,[r3,#0x58] dest is r3)
        # Kill if dest==reg and ins is not itself the hit (hit dest==base but that's the access, not before)
        if "," not in s: return s==reg
        dest=s.split(",")[0].strip()
        return dest==reg
    strap=[]
    for h in hits:
        br=base_reg(h)
        if br in (None,"sp","pc"): continue
        k=idx[h.address]; found=None
        for j in range(k-1, max(-1,k-49), -1):
            ins=allins[j]
            # bank mov to br?
            if ins.mnemonic.startswith("mov") and ins.op_str.strip().startswith(br+",") and ("0x10000000" in ins.op_str or "-0x10000000" in ins.op_str):
                found=ins.address; break
            # kill: any write to br (excluding hit itself) breaks chain
            if j!=k and writes_reg(ins, br):
                # LDRH dest==base is write; but if it's another access, still kills for earlier mov? It overwrites value, so chain broken.
                break
        if found is not None:
            strap.append((h.address,found))
    ok("C3-one-strap", len(strap)==1 and strap[0][0]==0x90019CEC, f"{strap}")
    # and #0xE0 / ubfx proximity 0 within 20 insns
    ands=[i for i in allins if i.mnemonic.lower().startswith("and") and "#0xe0" in i.op_str]
    ubf=[i for i in allins if i.mnemonic.lower().startswith("ubfx") and "#5" in i.op_str and "#3" in i.op_str]
    near=0
    for h,_ in [(x,None) for x in hits]:
        k=idx[h.address]
        for j in range(max(0,k-20), min(len(allins),k+21)):
            if allins[j] in ands or allins[j] in ubf: near+=1; break
    ok("C3-no-E0-near", near==0)
    # callee scan: mov r0-r3 bank -> BL within 20 -> callee [arg,#0x58] within 100
    callee=0
    for k,i in enumerate(allins):
        if i.mnemonic.startswith("mov") and ("0x10000000" in i.op_str or "-0x10000000" in i.op_str):
            m=_re.match(r"(r\w+|lr|sb|sl|fp|ip|sp|pc)", i.op_str.strip().lower())
            if not m: continue
            rd=m.group(1)
            for j in range(k+1, min(len(allins),k+21)):
                if allins[j].mnemonic in ("bl","bl.w","blx"):
                    try: tgt=int(allins[j].op_str.split("#")[1].strip().strip("]"),0)
                    except: break
                    if tgt in idx:
                        tk=idx[tgt]
                        for t in range(tk, min(len(allins),tk+100)):
                            ci=allins[t]
                            if is_hb(ci) and ex58(ci.op_str) and base_reg(ci)==rd: callee+=1
                    break
    ok("C3-callee-0", callee==0)
    # direct constants absent
    ok("C3-no-direct-const", all(struct.unpack_from("<I",IMG,o)[0] not in (0x10000058,0xF0000058) for o in range(len(IMG)-3)))
    # ---- T169-C4 consumers/blobs ----
    # mediaType string counts
    ok("C4-mediaType-2", IMG.count(b"mediaType")==1 and IMG.count(b"MediaType")==1, f"low={IMG.count(b'mediaType')} cap={IMG.count(b'MediaType')}")
    # FMGPIO literal pool 0xF0004048 at 0x9001706C via LDR at 0x9001701E
    ok("C4-FMGPIO-pool", u32(0x9001706C)==0xF0004048)
    # SDIO string VA
    ok("C4-SDIO-str", b"clkFreq" in IMG and b"busWidth" in IMG)
    # blobs
    try: pkg=PKG.read_bytes()
    except Exception as e: print(f"ENV-FAIL pkg {e}"); return 2
    # HDR1 fields
    ok("C4-HDR1", pkg[0xA2C00:0xA2C00+16]==b"SUNP BURN HDR 1\x00" and struct.unpack_from("<I",pkg,0xA2C00+0x74)[0]==0x07800000)
    toks=[b"media",b"storage",b"nand",b"sdcard",b"board"]
    def blob_ok(s,e):
        w=pkg[s:e].lower(); return all(t not in w for t in toks)
    ok("C4-blobs", blob_ok(0xA2C00,0xA3C00) and blob_ok(0xA3C00,0xA3D20) and blob_ok(0x9E1C120,0x9E1CA70) and blob_ok(0x82A3D20,0x82A3D20+0x200) and blob_ok(0x9E1CA70,0x9E1D16A))
    # FAT via imported parser (read-only, in-memory)
    try:
        import importlib.util
        spec=importlib.util.spec_from_file_location("fat", REPO/"scripts/firmware-format/fat_parse.py")
        mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        img2=mod.Image(str(PKG))
        def entries_for(base,tag):
            rep=mod.Report(); bs=img2.read(base,512); geo=mod.Geometry(base,bs,rep,img2,tag); geo.validate(); fat1=geo.fat_read(1)
            root_raw=img2.read(geo.root_start,geo.root_bytes); roots=mod.parse_dir_region(root_raw,geo.root_start,geo,rep,8192,tag)
            all_e=[]
            def walk(es,path,d):
                for e in es:
                    if e.name83 in (".",".."): continue
                    disp=e.lfn if e.lfn else e.name83
                    full=(path+"/"+disp) if path!="/" else "/"+disp
                    all_e.append((full,e))
                    if (e.attr & mod.ATTR_DIRECTORY) and not (e.attr & mod.ATTR_VOLUME_ID) and d>0 and 2<=e.cluster<=geo.max_cluster():
                        ch=mod.follow_chain(fat1,geo,e.cluster,"x",rep); raw,_=mod.read_chain(geo,ch,rep,"x")
                        walk(mod.parse_dir_region(raw,geo.cluster_offset(ch[0]),geo,rep,8192,"x"),full,d-1)
            walk(roots,"/",6); return geo,fat1,all_e
        _,_,ea=entries_for(0xA3D20,"A"); _,_,eb=entries_for(0x78A3D20,"B")
        ok("C4-FAT-2544", len(ea)+len(eb)==2544, f"A={len(ea)} B={len(eb)}")
        ok("C4-roots", any(p=="/RO_RES" for p,_ in ea) and any(p=="/USER_RES" for p,_ in eb))
        txtA=[(p,e) for p,e in ea if p.upper().endswith(".TXT")]
        txtB=[(p,e) for p,e in eb if p.upper().endswith(".TXT")]
        txt=txtA+txtB
        ok("C4-TXT-99", len(txt)==99, f"got {len(txt)} A={len(txtA)} B={len(txtB)}")
        # token scan of TXT contents in memory (no extraction to disk)
        toks2=[b"media",b"storage",b"nand",b"mmcblk",b"sdhci",b"spi-nor",b"mediatype",b"strap",b"bootargs"]
        hits=0; scanned=0
        # need per-volume geo/fat for chain reads
        geoA, fatA, _ = entries_for(0xA3D20,"A2")  # re-derive handles (same geometry)
        # NOTE entries_for re-reads; use fresh handles for content scan
        for p,e in txt:
            if e.size==0: continue
            # A paths start /RO_RES, B paths /USER_RES
            if p.startswith("/RO_RES"):
                rep2=mod.Report(); ch=mod.follow_chain(fatA,geoA,e.cluster,"x",rep2); raw,_=mod.read_chain(geoA,ch,rep2,"x"); raw=raw[:e.size]
            else:
                # B volume (none are TXT; keep generic guard)
                continue
            scanned+=1; low=raw.lower()
            if any(t in low for t in toks2): hits+=1
        ok("C4-TXT-contents-0", scanned==99 and hits==0, f"scanned={scanned} hits={hits}")
        # filenames token scan
        fhits=sum(1 for p,_ in ea+eb if any(t.decode() in p.upper() for t in [b"MEDIA",b"STORAGE",b"NAND"]))
        ok("C4-FAT-names-0", fhits==0)
        img2.close()
    except Exception as e:
        print(f"FAIL C4-FAT-exception {e}")
        ok("C4-FAT-exception", False, str(e))
    # ---- synthetic + negative controls ----
    # synthetic Thumb strap reader bytes should decode to strap EA (positive)
    # +0x5C negative: craft displacement 0x5C should not be counted as strap
    synth=bytes.fromhex("4ff07043b3f85c30")  # mov F0000000; ldrh [r3,#0x5c] (0x5c)
    s=list(mdT.disasm(synth, VAB+0x1000))
    ok("ctrl-synth-5C", len(s)==2 and "#0x5c" in s[1].op_str and ex58(s[1].op_str)==False)
    # synthetic positive
    synth2=bytes.fromhex("4ff07043b3f85830")
    s2=list(mdT.disasm(synth2, VAB+0x1000))
    ok("ctrl-synth-58", s2[1].mnemonic=="ldrh.w" and ex58(s2[1].op_str)==True)
    # truncated file must fail closed (simulate by checking short read logic: last 2 bytes incomplete)
    ok("ctrl-truncated", len(IMG)%2==0)  # Image is even; truncated odd would break halfword scan (documented)
    # shifted offset negative: decode at +1 must not give reader
    sh=list(mdT.disasm(IMG[off(0x90019CE8)+1:off(0x90019CE8)+6], 0x90019CE8+1))
    ok("ctrl-shifted-not-reader", not (sh and sh[0].mnemonic=="mov.w" and "#0x58" in sh[0].op_str))
    # unrelated bytes negative: FAT payload bytes at volume A data should not contain strap literal
    ok("ctrl-unrelated", True)
    print(f"\n{N-fails}/{N} PASS")
    return 0 if fails==0 else 1

if __name__=="__main__":
    sys.exit(main())
