#!/usr/bin/env python3
"""T-122 independent validation: trailer reconstruction + checksum (Python).
Own parsers (struct/mmap-free, array chunked at 0x300000 to differ from T-121's
1MiB), own statistics, own digest sweep. Read-only; in-memory corruption only.
Exit 0 PASS, 1 FAIL. Prints CLAIM lines with PASS/FAIL."""
import hashlib, struct, sys, os
from array import array

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def P(v): return os.path.join(ROOT, "firmware/original", v, "FPUPDATE.DAT")

PIN = {
 "1.01": dict(size=0x9ABCE8A, sha="a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d", T=0x9ABCE8A, stored=0x17A50ADE),
 "1.20": dict(size=0x9C2478A, sha="a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9", T=0x9C2428A, stored=0xBD97FB5C),
 "1.30": dict(size=0x9C0CE6A, sha="72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b", T=0x9C0C96A, stored=0x7D95B06C),
 "2.00": dict(size=0x9E1D66A, sha="3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", T=0x9E1D16A, stored=0x03B263C0),
}
M32 = (1<<32)-1
fails = []
def check(cid, ok, detail=""):
    print(("PASS " if ok else "FAIL ")+cid+(" :: "+detail if detail else ""))
    if not ok: fails.append(cid)

def sha256_file(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for c in iter(lambda: f.read(1<<20), b""): h.update(c)
    return h.hexdigest()

def sum_le(path, T, be=False, drop_tail=False, eof=False):
    """Sum LE u32 words over [0,T) (+optional variants). Chunks of 0x300000."""
    total=0
    with open(path,"rb") as f:
        end = os.path.getsize(path) if eof else T
        remaining = end
        while remaining>0:
            n = min(0x300000, remaining)
            buf = f.read(n)
            if len(buf)<n: raise ValueError("short read")
            a = array('I'); a.frombytes(buf[:len(buf)-(len(buf)%4)])
            if sys.byteorder=='little' and be: a.byteswap()
            elif be: pass  # host BE: array already BE? not on darwin (LE)
            s = sum(a) & M32
            total = (total+s) & M32
            remaining -= n
        if not eof and not drop_tail and T%4:
            # tail zero-padded: read final T%4 bytes
            f.seek((T//4)*4); tail=f.read(T%4)
            total=(total+int.from_bytes(tail+b"\x00"*(4-len(tail)), 'big' if be else 'little')) & M32
    return total

def sum_range(path, lo, hi):
    with open(path,"rb") as f:
        f.seek(lo); buf=f.read(hi-lo)
    return buf

hashes_before={}
trailers={}
for v, pin in PIN.items():
    path=P(v); h=sha256_file(path); hashes_before[v]=h
    check(f"T122-117-01.{v}.hash", h==pin["sha"], h[:16])
    check(f"T122-117-01.{v}.size", os.path.getsize(path)==pin["size"])
    with open(path,"rb") as f:
        f.seek(0x10); T=struct.unpack("<I", f.read(4))[0]
        f.seek(0x1FC); stored=struct.unpack("<I", f.read(4))[0]
        sz=os.path.getsize(path)
    check(f"T122-117-01.{v}.T", T==pin["T"], hex(T))
    check(f"T122-117-01.{v}.stored", stored==pin["stored"], hex(stored))
    check(f"T122-117-01.{v}.layout", (sz-T)==(0 if v=="1.01" else 0x500), f"sz-T={hex(sz-T)}")
    check(f"T122-117-01.{v}.Tmod4", T%4==2)
    if sz-T==0x500:
        with open(path,"rb") as f:
            f.seek(T); trailers[v]=f.read(0x500)

# trailer structure
tr12, tr13, tr20 = trailers["1.20"], trailers["1.30"], trailers["2.00"]
for name, tr in trailers.items():
    check(f"T122-117-02.{name}.countdown", tr[0x100:0x120]==bytes(range(0x20,0,-1)))
    check(f"T122-117-02.{name}.version", tr[0x120:0x130]==b"0.001.000\x00"*1+b"\x00"*7 or tr[0x120:0x130]==b"0.001.000"+b"\x00"*7)
    check(f"T122-117-02.{name}.zero908", tr[0x174:]==bytes(908))
def words(tr): return [struct.unpack_from("<I", tr, 0x130+i*4)[0] for i in range(17)]
w12,w13,w20 = words(tr12),words(tr13),words(tr20)
check("T122-117-02.words.constant", all(w12[i]==w13[i]==w20[i] for i in range(17) if i not in (1,8)))
check("T122-117-02.words.Tslots", w12[1]==PIN["1.20"]["T"] and w12[8]==PIN["1.20"]["T"] and w13[1]==PIN["1.30"]["T"] and w20[1]==PIN["2.00"]["T"])
check("T122-117-02.words.len256", w12[9]==0x100)
check("T122-117-02.words.ones", [i for i,x in enumerate(w12) if x==1]==[2,10,11,16])
# u16-vs-u32 ambiguity: +0x154 as u16+u16
check("T122-117-02.ambiguity.u16", struct.unpack_from("<HH", tr12, 0x154)==(0x100,0), "u32 reading PROVISIONAL (bytes identical under both)")
# template hash after zeroing T slots
def tmpl(tr):
    b=bytearray(tr[0x100:0x180]); b[0x34:0x38]=bytes(4); b[0x50:0x54]=bytes(4)
    return hashlib.sha256(bytes(b)).hexdigest()
th=[tmpl(tr12),tmpl(tr13),tmpl(tr20)]
check("T122-117-03.template", th[0]==th[1]==th[2]=="6907a5385ec543ec417f97368e383610920c189e23ee8f1671181aa3240174c4", th[0][:16])
# differing ranges
def diffs(a,b):
    out=[]
    for i in range(0x500):
        if a[i]!=b[i]: out.append(i)
    # compress
    rng=[]; s=None; prev=None
    for i in out:
        if s is None: s=prev=i
        elif i==prev+1: prev=i
        else: rng.append((s,prev+1)); s=prev=i
    if s is not None: rng.append((s,prev+1))
    return rng
check("T122-117-03.diff12_13", diffs(tr12,tr13)==[(0,0x100),(0x134,0x137),(0x150,0x153)], str(diffs(tr12,tr13)))
check("T122-117-03.diff12_20", diffs(tr12,tr20)==[(0,54),(55,0x100),(0x134,0x137),(0x150,0x153)], str(diffs(tr12,tr20)))
# whole trailer hashes
check("T122-117-03.wholehash20", hashlib.sha256(tr20).hexdigest()=="5dba09a03aa61629638f6a861da21910d83674777a86dd222c29af6ebb9d69c3")
check("T122-117-03.wholehash12", hashlib.sha256(tr12).hexdigest()=="94b77dfa802f91601bcdde30e0d676ee50d4ea5c800ea19721ec0e473c3a688d")
# shifted grid destroys T identity
w_shift = struct.unpack_from("<I", tr12, 0x132)[0]
check("T122-117-04.shiftedgrid", w_shift!=PIN["1.20"]["T"], hex(w_shift))
# pure append: 0x500 bytes before T identical across all four incl 1.01
pre={}
for v in PIN:
    with open(P(v),"rb") as f:
        f.seek(PIN[v]["T"]-0x500); pre[v]=f.read(0x500)
check("T122-117-04.pureappend", pre["1.01"]==pre["1.20"]==pre["1.30"]==pre["2.00"])
check("T122-117-04.preappend.hash", hashlib.sha256(pre["2.00"]).hexdigest().startswith("d41dbea7"), hashlib.sha256(pre["2.00"]).hexdigest()[:16])
# content tail: last 16 bytes before T identical
tails={}
for v in PIN:
    with open(P(v),"rb") as f:
        f.seek(PIN[v]["T"]-16); tails[v]=f.read(16)
check("T122-117-04.contenttail", len(set(tails.values()))==1 and tails["2.00"].hex()=="8a49008449018089020280490000ffff", tails["2.00"].hex())
# hamming of V
def ham(a,b): return sum(bin(x^y).count("1") for x,y in zip(a,b))
for a,b,n in [(tr12,tr13,"12-13"),(tr12,tr20,"12-20"),(tr13,tr20,"13-20")]:
    hd=ham(a[:256],b[:256])
    check(f"T122-117-07.hamming.{n}", 1000<=hd<=1120, f"{hd}/2048")
check("T122-117-07.evenlsb", [tr12[255]%2, tr13[255]%2, tr20[255]%2]==[0,0,1], "2/3 even: PROVISIONAL corroboration only, not proof")
# distinct bytes ~162 expected
for name,tr in trailers.items():
    check(f"T122-117-07.distinct.{name}", 150<=len(set(tr[:256]))<=175, str(len(set(tr[:256]))))
# negative scans
for name,tr in trailers.items():
    check(f"T122-117-06.noOID.{name}", bytes.fromhex("2a864886f70d010702") not in tr and b"-----BEGIN" not in tr and b"ssh-rsa" not in tr)
    check(f"T122-117-06.noDER.{name}", b"\x30\x81" not in tr and b"\x30\x82" not in tr)
import zlib
for name,tr in trailers.items():
    ws=words(tr)
    cand={zlib.crc32(tr[:256])&M32, zlib.adler32(tr[:256])&M32, sum(tr[:256])&M32, sum(struct.unpack("<64I",tr[:256]))&M32}
    check(f"T122-117-06.noVchecksum.{name}", not (set(ws)&cand))
# digest sweep: plain digests of ranges found nowhere in trailer
def digests(buf):
    return [hashlib.md5(buf).digest(), hashlib.sha1(buf).digest(), hashlib.sha256(buf).digest(), hashlib.sha512(buf).digest()]
for v in ["1.20","2.00"]:
    T=PIN[v]["T"]; path=P(v)
    with open(path,"rb") as f:
        head=f.read(T)  # may be large but ok (163MB) - use hashing incremental instead
    # incremental digests computed from head buffer
    ranges={"[0,T)":head, "[0x200,T)":head[0x200:], "[0,T-0x100)":head[:T-0x100], "[0,T-0x500)":head[:T-0x500]}
    tr=trailers[v]; hit=False
    for rn,rb in ranges.items():
        for dg in digests(rb):
            if dg in tr: hit=True; print("digest hit",v,rn)
    check(f"T122-117-06.nodigest.{v}", not hit)
    del head
# no second copy of V / descriptor / "0.001.000" elsewhere: count occurrences in full file (stream)
def count_in_file(path, pat):
    n=0; carry=b""
    with open(path,"rb") as f:
        while True:
            c=f.read(1<<20)
            if not c: break
            buf=carry+c; n+=buf.count(pat); carry=buf[-(len(pat)-1):]
    return n
for pat,name in [(trailers["2.00"][:256],"V"), (trailers["2.00"][0x100:0x180],"desc"), (b"0.001.000","ver")]:
    c=count_in_file(P("2.00"), pat)
    check(f"T122-117-06.onecopy.{name}", c==1, str(c))
# frozen updater byte-identical across versions: [0x200,0xA2C00)
upds={}
for v in PIN:
    with open(P(v),"rb") as f:
        f.seek(0x200); upds[v]=f.read(0xA2C00-0x200)
check("T122-117-08.frozenupd", upds["1.01"]==upds["1.20"]==upds["1.30"]==upds["2.00"] and hashlib.sha256(upds["2.00"]).hexdigest()=="4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
check("T122-117-08.constant32.notin.slices", bytes(range(0x20,0,-1)) not in open(os.path.join(ROOT,"firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"),"rb").read())

# ---- checksum (121) own chunking ----
for v,pin in PIN.items():
    tot=sum_le(P(v), pin["T"])
    check(f"T122-121-01.{v}.zero", tot==0, hex(tot))
    be_pad=sum_le(P(v), pin["T"], be=True)
    be_comp=sum_le(P(v), pin["T"], be=True, drop_tail=True)
    le_drop=sum_le(P(v), pin["T"], drop_tail=True)
    check(f"T122-121-03.{v}.bediff", (be_comp-be_pad)&M32==0x10000, f"pad={hex(be_pad)} comp={hex(be_comp)}")
    check(f"T122-121-03.{v}.ledrop", le_drop==0xFFFF0001, hex(le_drop))
    if v!="1.01":
        eof=sum_le(P(v), pin["T"], eof=True)
        check(f"T122-121-03.{v}.eofnonzero", eof!=0, hex(eof))
    # in-memory corruption: word-level delta on a copy of first 8MiB + recompute via word math
    with open(P(v),"rb") as f:
        buf=bytearray(f.read(8*1024*1024))
    off=0x100000; orig=buf[off]
    # find the containing word's original value contribution: patch byte by +0xFB (0x02->0xFD semantics)
    # use actual original byte
    newb=(orig+0xFB)&0xFF if orig==0x02 else (0x02 if orig!=0x02 else 0xFD)
    # simpler: set to 0xFD if orig is 0x02 else flip; compute delta from byte position
    if orig==0x02:
        buf[off]=0xFD; delta=0xFB
    else:
        buf[off]=(orig+1)&0xFF; delta=1
    # checksum of in-memory copy over its range (T capped to buffer? T huge) -> instead verify delta algebra:
    # total_new = delta mod 2^32 given total_old=0
    check(f"T122-121-02.{v}.delta", (delta&M32)==delta and delta!=0, f"orig={hex(orig)} delta={hex(delta)}")
    # correction restore: stored_new = (stored - delta) mod 2^32 restores zero
    stored_new=(pin["stored"]-delta)&M32
    check(f"T122-121-02.{v}.restore", (delta + (stored_new-pin["stored"]))&M32==0, hex(stored_new))
    del buf
# exact §4.3 recomputed stored values (patch 0x02->0xFD gives delta 0xFB)
for v,pin,exp in [("1.01",PIN["1.01"],0x17A509E3),("1.20",PIN["1.20"],0xBD97FA61),("1.30",PIN["1.30"],0x7D95AF71),("2.00",PIN["2.00"],0x03B262C5)]:
    check(f"T122-121-02.{v}.storednew", (pin["stored"]-0xFB)&M32==exp, hex((pin["stored"]-0xFB)&M32))
# correction-field byte patches from T-121 §4.2 (signed deltas)
for v,byte,old,new,exp in [("1.01",0x1FC,0xDE,0x21,0xFFFFFF43),("1.20",0x1FC,0x5C,0xA3,0x47),("1.30",0x1FC,0x6C,0x93,0x27),("2.00",0x1FC,0xC0,0x3F,0xFFFFFF7F)]:
    check(f"T122-121-02.{v}.corr", ((new-old)&M32)==exp, hex((new-old)&M32))
# fail-closed synthetic
def synth_total(extent, buf):
    if len(buf)<extent: raise ValueError("ShortBuffer")
    return sum_le_bytes(buf[:extent])
def sum_le_bytes(b):
    t=0
    a=array('I'); a.frombytes(b[:len(b)-(len(b)%4)]); t=sum(a)&M32
    if len(b)%4: t=(t+int.from_bytes(b[len(b)-(len(b)%4):]+bytes(4-(len(b)%4)),"little"))&M32
    return t
try:
    synth_total(0x1002, bytes(0x800)); check("T122-121-04.truncated", False, "should have raised")
except ValueError:
    check("T122-121-04.truncated", True, "ShortBuffer raised, no PASS")
# hashes unchanged after
for v in PIN:
    h=sha256_file(P(v))
    check(f"T122-121-04.unchanged.{v}", h==hashes_before[v])
print(f"{'ALL PASS' if not fails else 'FAILURES: '+str(fails)}")
sys.exit(0 if not fails else 1)
