#!/usr/bin/env python3
"""T-341 (XHF-573) independent validation of T-339: container round-trip.

Own implementation from primary bytes. Does NOT import
scripts/images/t339_roundtrip.py (that script is only run separately for
priority 6). Read-only on firmware/original/; writes nothing.

Uses .venv python (stdlib only is enough here; no capstone needed).

Exit 0 PASS, 1 FAIL, 2 STOP on provenance/pin mismatch.
"""
import hashlib, os, struct, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STOCK = os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT")
SUMS = os.path.join(ROOT, "firmware/original/2.00/SHA256SUMS")
REBUILD = os.path.join(ROOT, "build/images/T-339-stock-roundtrip-rebuild.dat")
UPD_SLICE = os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
APP_SLICE = os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")

PIN_SIZE = 165_795_434
PIN_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
PIN_PART_HASHES = [
    ("P0_container_header", "9e3118a4754c020b5ae09d9d818ecd4d0bb34e08e679fbb572a02f563d75c6f3"),
    ("P1_updater_code", "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    ("P2_hdr1", "561cf7699f396b2f369cd50e9f58e823f645412e3ab9f8740f4e875aefcc130b"),
    ("P3_hdr2", "69edc5231a0305051c75fe796caafb47f1213fc93ade35b69b0b869cca0444ac"),
    ("P4_volume_A", "2d693dbf7bf96aed2f5455bf3af39381f59071691d879ab364518051f5fcb05f"),
    ("P5_volume_B", "b8827f21b399642484767a357ba0dfb67403bc6b5eb4ed40aceb73ada65eba89"),
    ("P6_linux_raw_image", "9207675155ecad52f9167105bdb2cdd9f630e37edee4afdf1a85a34d456f4783"),
    ("P7_app_image", "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    ("P8_hdr3", "7cd46e1ea118be690550c095a5f74b2aeb80fa1b1d2465e953fe279ae0442ff3"),
    ("P9_drampar3v", "97cc52ee2732967b8d8e4a0ac38ae44e4589120cf716ac39446f73e8e1f8858a"),
    ("P10_trailer", "5dba09a03aa61629638f6a861da21910d83674777a86dd222c29af6ebb9d69c3"),
]
PIN_UPD_SLICE = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
PIN_APP_SLICE = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

fails = []
def check(cond, label, detail=""):
    if cond: print(f"PASS {label}" + (f" :: {detail}" if detail else ""))
    else:
        print(f"FAIL {label}" + (f" :: {detail}" if detail else "")); fails.append(label)

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]

def sha_file(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for c in iter(lambda: f.read(1<<20), b""): h.update(c)
    return h.hexdigest()

# ---------- own checksum implementations (chunkings differ from T-339) ----------
def checksum_struct(buf, end):
    """Impl A: 3,000,000-byte chunks (multiple of 4), struct.unpack."""
    total=0; pos=0
    while pos < end:
        chunk = bytes(buf[pos:min(pos+3_000_000, end)])
        n = len(chunk)//4
        total = (total + sum(struct.unpack(f"<{n}I", chunk[:n*4]))) & 0xFFFFFFFF
        rem = chunk[n*4:]
        if rem: total = (total + int.from_bytes(rem + b"\x00"*(4-len(rem)),"little")) & 0xFFFFFFFF
        pos += len(chunk)
    return total

def checksum_iterunpack(buf, end):
    """Impl B: 1 MiB chunks, struct.iter_unpack generator sum."""
    total=0; pos=0
    while pos < end:
        nxt = min(pos+(1<<20), end)
        chunk = bytes(buf[pos:nxt])
        n = len(chunk)//4
        total = (total + sum(w[0] for w in struct.iter_unpack("<I", chunk[:n*4]))) & 0xFFFFFFFF
        rem = chunk[n*4:]
        if rem: total = (total + int.from_bytes(rem + b"\x00"*(4-len(rem)),"little")) & 0xFFFFFFFF
        pos = nxt
    return total

# ---------- own BPB parser ----------
class Bad(Exception): pass
def bpb(buf, off):
    s = bytes(buf[off:off+512])
    if len(s)!=512: raise Bad("short sector")
    if s[0:3] not in (b"\xe9\x00\x00", b"\xeb\x00\x00"): raise Bad(f"jump {s[:3].hex()}")
    if s[3:11]!=b"ICATCH  ": raise Bad("OEM")
    if s[0x36:0x3e]!=b"FAT16   ": raise Bad("fstype")
    if s[510:512]!=b"\x55\xaa": raise Bad("55AA")
    bps=u16(s,0x0B); t16=u16(s,0x13); t32=u32(s,0x20)
    if bps!=512: raise Bad(f"bps {bps}")
    total = t16 or t32
    if total==0: raise Bad("total 0")
    return total*bps, (t16,t32)

# ---------- derive parts from container bytes ----------
def derive(data):
    """Return (parts, info) or raise Bad. parts = [(name,start,end)]"""
    size=len(data)
    if size < 0x200: raise Bad("short")
    if bytes(data[0:16])!=b"SUNP BURN FILE\x00\x00": raise Bad("container magic")
    extent=u32(data,0x10); hdr1=u32(data,0x14); hdr2=u32(data,0x18)
    fw1=u32(data,0x1C); firstburn=u32(data,0x20); hdr3=u32(data,0x24); dram=u32(data,0x28)
    stored=u32(data,0x1FC)
    if extent+0x500 != size: raise Bad(f"extent+0x500 {extent:#x}+0x500 != size {size:#x}")
    if bytes(data[hdr1:hdr1+16])!=b"SUNP BURN HDR 1\x00": raise Bad("HDR1 magic")
    vola_sz=u32(data,hdr1+0x74); volb_sz=u32(data,hdr1+0x78)
    if bytes(data[hdr2:hdr2+16])!=b"SUNP BURN HDR 2\x00": raise Bad("HDR2 magic")
    cnt=u32(data,hdr2+0x10)
    if cnt!=2: raise Bad(f"HDR2 count {cnt}")
    recs=[]
    for i in range(cnt):
        raw=bytes(data[hdr2+0x20+i*0x80:hdr2+0x20+(i+1)*0x80])
        if len(raw)!=0x80: raise Bad("HDR2 rec truncated")
        recs.append(bytes(x^0x7A for x in raw))
    r0off=u32(recs[0],0x70); r0sz=u32(recs[0],0x74)
    r1off=u32(recs[1],0x70); r1sz=u32(recs[1],0x74)
    if (r0sz,r1sz)!=(vola_sz,volb_sz): raise Bad(f"HDR2 sizes {r0sz:#x}/{r1sz:#x} != HDR1 {vola_sz:#x}/{volb_sz:#x}")
    if r1off != r0off+r0sz: raise Bad("HDR2 vol tiling")
    blen0,_=bpb(data,r0off); blen1,_=bpb(data,r1off)
    if (blen0,blen1)!=(r0sz,r1sz): raise Bad(f"BPB lens {blen0:#x}/{blen1:#x} != rec sizes")
    if firstburn != r1off+r1sz: raise Bad("firstburn != volB end")
    # firstburn text + zImage/squash geometry
    hend = bytes(data[firstburn:fw1]).find(b"\x00")
    txt = bytes(data[firstburn:firstburn+hend]) if hend>0 else b""
    parts_txt = txt.split(b"\n")
    if parts_txt[0]!=b"firstburn": raise Bad(f"firstburn text {txt[:30]!r}")
    zlen=int(parts_txt[1]); slen=int(parts_txt[2]); sdelta=int(parts_txt[3])
    # locate zImage magic inside P6 independently (scan, don't assume +0x20000)
    p6 = bytes(data[firstburn:fw1])
    magic = b"\x18\x28\x6f\x01"
    occ=[]; i=p6.find(magic)
    while i!=-1: occ.append(i); i=p6.find(magic,i+1)
    if len(occ)!=1: raise Bad(f"zImage magic occ {occ}")
    zimg = firstburn + occ[0] - 0x24
    if zimg != firstburn+0x20000: raise Bad(f"zimg derived {zimg:#x} != firstburn+0x20000")
    if u32(data,zimg+0x2C)!=zlen: raise Bad("zimg end-start field")
    squash = zimg + sdelta
    if bytes(data[squash:squash+4])!=b"hsqs": raise Bad("squash magic")
    if u64(data,squash+40)!=slen: raise Bad("squash bytes_used")
    squash_end = squash+slen
    if bytes(data[squash_end:fw1]) != b"\x00"*(fw1-squash_end): raise Bad("post-squash gap not zero")
    if bytes(data[firstburn+len(txt)+1:zimg]) != b"\x00"*(zimg-(firstburn+len(txt)+1)): raise Bad("firstburn pad not zero")
    # HDR3
    if bytes(data[hdr3:hdr3+16])!=b"SUNP BURN HDR 3\x00": raise Bad("HDR3 magic")
    hcnt=u32(data,hdr3+0x10)
    if hdr3+0x20+hcnt*0x70 != dram: raise Bad("HDR3 stride identity")
    paths=[]
    for i in range(hcnt):
        rec=bytes(data[hdr3+0x20+i*0x70:hdr3+0x20+(i+1)*0x70])
        nul=rec.find(b"\x00")
        if nul<=0: raise Bad(f"HDR3 rec {i} not NUL-terminated")
        if not all(32<=c<127 for c in rec[:nul]): raise Bad(f"HDR3 rec {i} non-printable")
        tail=rec[nul+1:]
        if i==3:
            if rec[nul+1:nul+3]!=b"IN": raise Bad("HDR3 rec3 IN artefact missing")
            tail2=rec[nul+3:]
            if any(tail2): raise Bad("HDR3 rec3 tail not zero after IN")
        else:
            if any(tail): raise Bad(f"HDR3 rec {i} tail not zero")
        paths.append(rec[:nul].decode())
    if hcnt!=21: raise Bad(f"HDR3 count {hcnt}")
    if bytes(data[dram:dram+9])!=b"DRAMPAR3V": raise Bad("DRAMPAR3V magic")
    if extent-dram != 0x6FA: raise Bad(f"DRAM len {extent-dram:#x}")
    if bytes(data[0x2C:0x1FC]) != b"\x00"*(0x1FC-0x2C): raise Bad("header padding not zero")
    info=dict(extent=extent,hdr1=hdr1,hdr2=hdr2,fw1=fw1,firstburn=firstburn,hdr3=hdr3,dram=dram,
              stored=stored,vola_sz=vola_sz,volb_sz=volb_sz,recs=recs,r0=(r0off,r0sz),r1=(r1off,r1sz),
              zimg=zimg,zlen=zlen,squash=squash,slen=slen,squash_end=squash_end,paths=paths,hcnt=hcnt,
              hdr1_fields={f"+{o:#x}":u32(data,hdr1+o) for o in (0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x74,0x78,0x7C,0x80,0x90,0xA0,0xA4,0xA8)})
    parts=[("P0_container_header",0,0x200),("P1_updater_code",0x200,hdr1),
           ("P2_hdr1",hdr1,hdr2),("P3_hdr2",hdr2,r0off),("P4_volume_A",r0off,r1off),
           ("P5_volume_B",r1off,firstburn),("P6_linux_raw_image",firstburn,fw1),
           ("P7_app_image",fw1,hdr3),("P8_hdr3",hdr3,dram),("P9_drampar3v",dram,extent),
           ("P10_trailer",extent,size)]
    return parts, info

def check_tiling(parts,size):
    pos=0
    for n,s,e in parts:
        if s!=pos: raise Bad(f"gap/overlap at {n}: {s:#x}!={pos:#x}")
        if e<=s: raise Bad(f"empty {n}")
        pos=e
    if pos!=size: raise Bad(f"end {pos:#x}!=size {size:#x}")

def expect_bad(label, fn):
    try: fn()
    except Bad as e: print(f"PASS mutant gate: {label} -> rejected ({e})"); return
    except Exception as e: print(f"PASS mutant gate: {label} -> rejected ({type(e).__name__}: {e})"); return
    print(f"FAIL mutant gate: {label} -> NOT rejected"); fails.append(label)

def main():
    # ---- self-tests of own tools (known positive/negative controls) ----
    # tiling control
    try: check_tiling([("a",0,10),("b",10,20)],20); print("PASS self-test tiling positive control")
    except Bad as e: print(f"FAIL self-test tiling positive :: {e}"); fails.append("tiling-pos")
    try: check_tiling([("a",0,10),("b",14,20)],20); print("FAIL self-test tiling negative -> NOT rejected"); fails.append("tiling-neg")
    except Bad: print("PASS self-test tiling negative control (gap rejected)")
    # checksum synthetic control: words 1,2,3,0xFFFFFFFA sum to 0
    syn = struct.pack("<4I",1,2,3,0xFFFFFFFA)
    check(checksum_struct(syn,len(syn))==0 and checksum_iterunpack(syn,len(syn))==0,
          "self-test checksum synthetic zero", "words 1,2,3,-6")
    syn2 = struct.pack("<4I",1,2,3,0xFFFFFFFB)
    check(checksum_struct(syn2,len(syn2))==1, "self-test checksum synthetic +1", f"got {checksum_struct(syn2,len(syn2)):#x}")
    # BPB synthetic control
    sec = bytearray(512); sec[0:3]=b"\xe9\x00\x00"; sec[3:11]=b"ICATCH  "; sec[0x36:0x3e]=b"FAT16   "
    struct.pack_into("<H",sec,0x0B,512); struct.pack_into("<H",sec,0x13,20480); sec[510:512]=b"\x55\xaa"
    bl,_=bpb(bytes(sec),0); check(bl==20480*512,"self-test BPB synthetic",f"{bl}")
    sec[510]=0
    try: bpb(bytes(sec),0); print("FAIL self-test BPB negative -> NOT rejected"); fails.append("bpb-neg")
    except Bad: print("PASS self-test BPB negative control (55AA rejected)")

    # ---- provenance ----
    if not os.path.isfile(STOCK): print(f"STOP missing {STOCK}"); return 2
    size=os.path.getsize(STOCK)
    if size!=PIN_SIZE: print(f"STOP size {size}!=pin"); return 2
    if os.path.isfile(SUMS):
        line=None
        for ln in open(SUMS):
            if ln.strip().endswith("FPUPDATE.DAT"): line=ln.split()[0]
        if line!=PIN_SHA: print(f"STOP SHA256SUMS {line}"); return 2
    sha=sha_file(STOCK)
    if sha!=PIN_SHA: print(f"STOP sha {sha}"); return 2
    print(f"PASS provenance stock size={size} sha256={sha}")

    with open(STOCK,"rb") as f: data=f.read()
    try:
        parts,info=derive(data); check_tiling(parts,len(data))
        print("PASS derive+tiling 11 parts tile [0,size)")
    except Bad as e:
        print(f"FAIL derive+tiling :: {e}"); return 1
    for (n,s,e) in parts:
        h=hashlib.sha256(data[s:e]).hexdigest()
        pin=dict(PIN_PART_HASHES)[n]
        check(h==pin, f"part hash {n}", f"[{s:#x},{e:#x}) {e-s}B sha={h[:8]}...")
    # structural identities (priority 2)
    check(info["extent"]+0x500==len(data),"extent+0x500==size",f"extent={info['extent']:#x}")
    check(info["hdr3"]+0x20+info["hcnt"]*0x70==info["dram"],"HDR3+0x20+21*0x70==DRAMPAR3V",
          f"{info['hdr3']:#x}+0x20+{info['hcnt']}*0x70={info['dram']:#x}")
    check(info["hdr3"]-info["fw1"]==0xE38400,"FW1 len HDR3-FW1==0xE38400",f"{info['hdr3']-info['fw1']:#x}")
    check(info["fw1"]-info["firstburn"]==0xD40000,"rawC len FW1-firstburn==0xD40000",f"{info['fw1']-info['firstburn']:#x}")
    print(f"INFO header fields extent={info['extent']:#x} hdr1={info['hdr1']:#x} hdr2={info['hdr2']:#x} fw1={info['fw1']:#x} firstburn={info['firstburn']:#x} hdr3={info['hdr3']:#x} dram={info['dram']:#x} stored0x1FC={info['stored']:#010x}")
    print(f"INFO HDR1 words: {info['hdr1_fields']}")
    print(f"INFO HDR2 rec0 decoded[0:32]={info['recs'][0][:32]!r} rec0 (+0x70,+0x74)=({info['r0'][0]:#x},{info['r0'][1]:#x}) rec1 (+0x70,+0x74)=({info['r1'][0]:#x},{info['r1'][1]:#x})")
    print(f"INFO zimg={info['zimg']:#x} len={info['zlen']} squash={info['squash']:#x} bytes_used={info['slen']} squash_end={info['squash_end']:#x} gap_to_fw1={info['fw1']-info['squash_end']}")
    print(f"INFO HDR3 paths[0]={info['paths'][0]} paths[-1]={info['paths'][-1]} count={info['hcnt']}")
    # slice cross-checks (checkpoint-3 pins, recomputed from slice files)
    check(sha_file(UPD_SLICE)==PIN_UPD_SLICE,"UPD slice file hash == checkpoint pin")
    check(sha_file(APP_SLICE)==PIN_APP_SLICE,"APP slice file hash == checkpoint pin")
    check(data[0x200:info["hdr1"]] == open(UPD_SLICE,"rb").read(),"P1 bytes == UPD slice bytes")
    check(data[info["fw1"]:info["hdr3"]] == open(APP_SLICE,"rb").read(),"P7 bytes == APP slice bytes")

    # ---- reassembly (own, no materialised file) ----
    h=hashlib.sha256()
    for n,s,e in parts: h.update(data[s:e])
    check(h.hexdigest()==PIN_SHA,"reassembled (in-memory concat) sha256 == stock",h.hexdigest())
    # streaming byte-compare of reassembled stream vs stock, chunkwise with offsets
    pos=0; firstdiff=None
    with open(STOCK,"rb") as f:
        while True:
            c=f.read(1<<20)
            if not c: break
            seg=data[pos:pos+len(c)]
            if seg!=c:
                for i,(x,y) in enumerate(zip(seg,c)):
                    if x!=y: firstdiff=pos+i; break
                break
            pos+=len(c)
    check(firstdiff is None and pos==len(data),"reassembled stream byte-compare vs stock",f"bytes={pos} firstdiff={firstdiff}")
    # committed rebuild file: hash + byte compare
    if os.path.isfile(REBUILD):
        check(os.path.getsize(REBUILD)==PIN_SIZE and sha_file(REBUILD)==PIN_SHA,"committed rebuild file hash/size",REBUILD)
        d=None; pos=0
        with open(STOCK,"rb") as a, open(REBUILD,"rb") as b:
            while True:
                ca=a.read(1<<20); cb=b.read(1<<20)
                if ca!=cb:
                    for i,(x,y) in enumerate(zip(ca,cb)):
                        if x!=y: d=pos+i; break
                    break
                pos+=len(ca)
                if not ca: break
        check(d is None,"committed rebuild byte-compare vs stock",f"firstdiff={d}")
    else:
        print("INFO committed rebuild file absent (not required; reassembly above is primary)")

    # ---- checksums (priority 5) ----
    ext=info["extent"]
    ta=checksum_struct(data,ext); tb=checksum_iterunpack(data,ext)
    check(ta==0,"checksum impl A (3MB struct) sum over [0,extent)==0",f"{ta:#010x}")
    check(tb==0,"checksum impl B (iter_unpack) sum over [0,extent)==0",f"{tb:#010x}")
    others=(ta-info["stored"])&0xFFFFFFFF
    check(info["stored"]==((-others)&0xFFFFFFFF),"0x1FC == -(sum others) mod 2^32",f"stored={info['stored']:#010x}")
    check(info["stored"]==0x03B263C0,"stored 0x1FC == T-121 pin 0x03B263C0")
    # exact-delta mutants on a full in-memory copy
    mut=bytearray(data)
    orig=mut[0x100000]
    check(orig==0x02,"mutant precondition byte 0x100000==0x02",f"{orig:#x}")
    mut[0x100000]=0xFD
    tm=checksum_struct(mut,ext)
    check(tm==0xFB,"data-byte mutant 0x02->0xFD sum==0xFB exactly",f"{tm:#010x}")
    # recomputed correction word restores zero (same copy)
    struct.pack_into("<I",mut,0x1FC,(info["stored"]-0xFB)&0xFFFFFFFF)
    check(checksum_struct(mut,ext)==0,"recomputed 0x1FC restores zero after data mutant",
          f"new0x1FC={u32(mut,0x1FC):#010x}")
    del mut
    mut=bytearray(data)
    mut[0x1FC]^=0x01
    tm=checksum_struct(mut,ext)
    check(tm==1,"0x1FC bit0 mutant sum==1 exactly",f"{tm:#010x}")
    del mut
    # HDR2 decoded-record structure + FAT root first entries (T-007 mapping, P7)
    for i,rec in enumerate(info["recs"]):
        nz=[j for j in range(0x80) if rec[j]]
        exp = list(range(0,0x14))+[0x70,0x71,0x72,0x76,0x77] if i==0 else list(range(0,0x14))+[0x70,0x71,0x72,0x73,0x76]
        check(nz==exp,
              f"HDR2 rec{i} nonzero bytes only in tag[0,0x14)+offset/size words", f"nonzero={set(nz)}")
        print(f"INFO HDR2 rec{i} decoded tag={rec[:0x14]!r}")
    def root_first(off):
        bps=u16(data,off+0x0B); spc=data[off+0x0D]; rsvd=u16(data,off+0x0E); nfats=data[off+0x10]
        roots=u16(data,off+0x11); spf=u16(data,off+0x16)
        roff=off+(rsvd+nfats*spf)*bps
        return data[roff:roff+32], roff
    e0,ro0=root_first(info["r0"][0]); e1,ro1=root_first(info["r1"][0])
    check(e0[:8]==b"RO_RES  " and e0[11]==0x10, "volume A root[0]==RO_RES dir (T-007)", f"root_off={ro0:#x} entry={e0[:12]!r}")
    check(e1[:8]==b"USER_RES" and e1[11]==0x10, "volume B root[0]==USER_RES dir (T-007)", f"root_off={ro1:#x} entry={e1[:12]!r}")
    # trailer excluded discriminant: sum over whole file != 0 (expected T-121 value)
    check(checksum_struct(data,len(data))==0x9CE73B94,"whole-file sum (trailer incl) == T-121 discriminant 0x9CE73B94",
          f"{checksum_struct(data,len(data)):#010x}")

    # ---- mutant gates: address/base mutants NOT in T-339 self-test (priority 6) ----
    # T-339 self-test covers: provenance, extent+4, HDR1 magic, HDR2 rec0 SIZE+0x1000,
    # data byte, 0x1FC bit, tiling shift. Below: HDR2 src ADDRESS, HDR1 size,
    # HDR3 count, header FW1 offset, BPB total -- none covered there.
    def mut_copy(): return bytearray(data)
    m=mut_copy(); struct.pack_into("<I",m,info["hdr2"]+0x20+0x70,(info["r0"][0]+0x1000)^0x7A7A7A7A)
    expect_bad("ADDRESS mutant HDR2 rec0 src_offset +0x1000 (encoded)", lambda: derive(m)); del m
    m=mut_copy(); struct.pack_into("<I",m,info["hdr2"]+0x20+0x80+0x70,(info["r1"][0]-0x1000)^0x7A7A7A7A)
    expect_bad("ADDRESS mutant HDR2 rec1 src_offset -0x1000 (encoded)", lambda: derive(m)); del m
    m=mut_copy(); struct.pack_into("<I",m,info["hdr1"]+0x74,info["vola_sz"]+0x1000)
    expect_bad("HDR1 volume-A size +0x1000", lambda: derive(m)); del m
    m=mut_copy(); struct.pack_into("<I",m,info["hdr3"]+0x10,20)
    expect_bad("HDR3 count 21->20 (stride identity)", lambda: derive(m)); del m
    m=mut_copy(); struct.pack_into("<I",m,0x1C,info["fw1"]+0x1000)
    expect_bad("header FW1 offset +0x1000 (address)", lambda: derive(m)); del m
    m=mut_copy(); struct.pack_into("<I",m,info["r0"][0]+0x20,245760+512)
    expect_bad("BPB total32 +512 sectors", lambda: derive(m)); del m

    print(f"\n{'PASS' if not fails else 'FAIL'} t341-container: {len(fails)} failure(s): {fails}")
    return 1 if fails else 0

if __name__=="__main__":
    sys.exit(main())
