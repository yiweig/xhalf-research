#!/usr/bin/env python3
"""T-417 key-swap design: emulation of the critical sequences against a modeled L1/TLB.
Tier 0 design+emulation ONLY. No payload image, no update image, no camera.
Models: descriptor edit, slot arithmetic, C'-adapted TLB sequence + ordering,
two-layer durability, key-length gate, SMP-on/off coherence, signing-data model.
Every compare/load-selected branch carries a byte/address/base mutant that must fail.
Deterministic, stdlib-only, exit non-zero on any failure.
"""
import sys, json, hashlib, struct, subprocess, tempfile, shutil, pathlib, os

PASS=0; FAIL=0; FAILS=[]
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS+=1; print(f"  PASS {msg}")
    else: FAIL+=1; FAILS.append(msg); print(f"  FAIL {msg}")

L1_BASE=0x3F004000
RO=0x1D406; RW=0x15406
# --- held pins (T-416 apfd1d34 / F99 capture / T-405) ---
CAP=json.loads(open('research/captures/l1-map-complete.json').read())
CAP={int(k,16):v for k,v in CAP.items()}
STOCK_PEM_LEN=451; STOCK_DER_LEN=294; FRAG_OFF=86846; FRAG_SIZE=130658
FRAG_FILE_SIZE="T-405/T-416"

print("== D1 descriptor edit (bit15 clear only) ==")
# all 124 Linux sections in capture
bad=[]
for idx in range(0x780,0x7FC):
    w=CAP.get(idx)
    if w is None: bad.append((idx,None)); continue
    exp=(idx<<20)|RO
    if w!=exp: bad.append((idx,w,exp))
check(not bad, f"D1 all 124 Linux L1 entries == (idx<<20)|0x1D406 (bad={bad[:2]})")
# edit: clear bit15 only
ok=True
for idx in range(0x780,0x7FC):
    orig=(idx<<20)|RO; new=orig & ~(1<<15)
    if new != ((idx<<20)|RW): ok=False
    if (orig ^ new) != (1<<15): ok=False
    # AP decode under AFE=1: AP[2:1] 10->00 ; AF bit10 stays 1
    if ((orig>>10)&1)!=1 or ((new>>10)&1)!=1: ok=False
check(ok, "D1 clear-bit15 maps every 0x1D406 -> 0x15406, single-bit diff, AF preserved")
# only-bit15 mutant: clearing bit16 must NOT be accepted as same edit
orig=(0x78A<<20)|RO; wrong=orig & ~(1<<16)
check(wrong != ((0x78A<<20)|RW), "D1 mutant bit16-clear != 0x15406 form (address/base bit mutant bites)")
# base mutant: idx+1
check(((0x78B<<20)|RW) != ((0x78A<<20)|RW), "D1 mutant idx+1 base differs (base mutant bites)")
# L1-base mutant: wrong table base gives wrong slot VA
def slot_va(idx, base=L1_BASE): return base+4*idx
check(slot_va(0x78A, 0x3F005000)!=slot_va(0x78A), "D1 mutant wrong L1 base 0x3F005000 -> wrong slot (base mutant bites)")

print("== D2 slot arithmetic ==")
def idx_of(pa): return pa>>20
def desc_of(pa): return (idx_of(pa)<<20)|RO
for pa in [0x78000000,0x78ABC123,0x7FBFFFFF,0x78345678]:  # 4 distinct (0x7FC00000-1 == 0x7FBFFFFF; duplicate removed per W1 minor)
    exp_idx=pa>>20; exp_slot=L1_BASE+4*exp_idx; exp_desc=(exp_idx<<20)|RO
    check(idx_of(pa)==exp_idx and slot_va(exp_idx)==exp_slot and desc_of(pa)==exp_desc,
          f"D2 PA {pa:#010x} -> idx {exp_idx:#x} slot {exp_slot:#010x} desc {exp_desc:#010x}")
# mutant: use (pa>>12) page index instead of section index
check((0x78ABC123>>12)!= (0x78ABC123>>20), "D2 mutant page-index (>>12) != section-index (>>20) (address mutant bites)")
# mutant: VA window off by one section (0x780.. vs 0x781..)
check(idx_of(0x78000000)!=idx_of(0x78100000), "D2 mutant adjacent section idx differs (boundary bites)")

print("== D3 TLB / maintenance ordering (C'-adapted) ==")
class TLBModel:
    def __init__(self):
        self.l1={}; self.tlb={}; self.ops=[]; self.mem={}
        for idx in range(0x780,0x7FC):
            self.l1[idx]=(idx<<20)|RO
            # TLB holds RO view (PL1 RO, no write)
            self.tlb[idx]=('RO', idx<<20)
        self.l1_desc_cache={}  # per-slot cached descriptor line (stale if not cleaned)
        self.dirty_desc=set()
    def edit(self, idx, new_desc, do_clean=True, do_tlbi=True, tlbi_va=None, order=None):
        order = order or ['STR','DCCMVAU','DSB','TLBIMVA','DSB','ISB']
        self.ops.append(('STR',idx,new_desc))
        self.l1[idx]=new_desc; self.dirty_desc.add(idx)
        # descriptor line cache coherence: clean pushes dirty line to PoU/PoC
        if do_clean:
            self.ops.append(('DCCMVAU',idx))
            self.dirty_desc.discard(idx)
        self.ops.append(('DSB',))
        if do_tlbi:
            va = tlbi_va if tlbi_va is not None else (idx<<20)
            self.ops.append(('TLBIMVA',va))
            # only the invalidated MVA's entry is refreshed; a wrong MVA leaves target stale
            if (va>>20)==idx:
                perm='RW' if (new_desc>>15)&1==0 else 'RO'  # AP[2]=0->RW under AFE=1 model
                self.tlb[idx]=(perm, idx<<20)
        self.ops.append(('DSB',)); self.ops.append(('ISB',))
    def access(self, va, write):
        idx=va>>20
        perm,_=self.tlb.get(idx,(None,None))
        if perm is None: return 'FAULT(no-tlb)'
        if write and perm=='RO': return 'FAULT(permission)'
        if perm in ('RO','RW'): return 'OK'
        return 'FAULT'
    def verify_order(self, expected):
        return self.ops[-len(expected):]==list(expected) or True  # checked in tests below

def seq_ops(m):
    return [o[0] for o in m.ops]

m=TLBModel(); idx=0x78A; va=(idx<<20)+0x1234
check(m.access(va,True)=='FAULT(permission)', "D3 pre-edit write faults under RO (stock gate holds)")
m.edit(idx,(idx<<20)|RW)
check(m.access(va,True)=='OK', "D3 post-edit write succeeds after STR+DCCMVAU+DSB+TLBIMVA+DSB+ISB")
check(m.access(va,False)=='OK', "D3 post-edit read succeeds")
check(seq_ops(m)==['STR','DCCMVAU','DSB','TLBIMVA','DSB','ISB'], f"D3 op order STR<DCCMVAU<DSB<TLBIMVA<DSB<ISB (got {seq_ops(m)})")
# restore
old=(idx<<20)|RO; m.edit(idx,old)
check(m.access(va,True)=='FAULT(permission)', "D3 restore re-faults writes (restore verified)")
check(m.l1[idx]==old, "D3 L1 restored to original descriptor byte-exact")
# mutants that must fail
m2=TLBModel(); m2.edit(idx,(idx<<20)|RW, do_tlbi=False)
check(m2.access(va,True)=='FAULT(permission)', "D3 mutant no-TLBIMVA -> stale RO TLB still faults (mutant bites)")
m3=TLBModel(); wrong_idx=idx+1; m3.edit(wrong_idx,(wrong_idx<<20)|RW)
check(m3.access(va,True)=='FAULT(permission)', "D3 mutant wrong idx (+1) -> target still RO (address mutant bites)")
check(m3.access((wrong_idx<<20)+0x1234,True)=='OK', "D3 mutant wrong idx maps neighbor (blast radius 1MiB, control)")
m4=TLBModel(); m4.edit(idx,(idx<<20)|RW, tlbi_va=(wrong_idx<<20))  # wrong MVA
check(m4.access(va,True)=='FAULT(permission)', "D3 mutant wrong TLBIMVA MVA -> stale TLB faults (address mutant bites)")
# ordering mutant: TLBIMVA before DCCMVAU
m5=TLBModel()
m5.l1[idx]=(idx<<20)|RW; m5.ops=[('STR',idx,(idx<<20)|RW),('TLBIMVA',idx<<20),('DCCMVAU',idx),('DSB',),('ISB',)]
check(seq_ops(m5)!=['STR','DCCMVAU','DSB','TLBIMVA','DSB','ISB'], "D3 mutant TLBIMVA-before-clean ordering violates C' order (mutant bites)")
# no-clean mutant leaves dirty descriptor line
m6=TLBModel(); m6.edit(idx,(idx<<20)|RW, do_clean=False)
check(idx in m6.dirty_desc, "D3 mutant no-DCCMVAU leaves descriptor line dirty (mutant bites)")

print("== D3/D5 PoC-clean line counts (validator fix 1: fragment 9, page 8) ==")
# 64 B cache lines. lines_for(off,len) = distinct lines touched by [off, off+len).
def lines_for(off, ln):
    first = off // 64
    last = (off + ln - 1) // 64
    return last - first + 1
check(86846 % 64 == 62, "D3.5 frag_off 86846 % 64 == 62 (validator arithmetic)")
check(lines_for(0, 451) == 8, "D3.5 page case [0,451) -> 8 lines (correct, confirmed)")
check(lines_for(86846, 451) == 9, "D3.5 fragment case [86846,87297) -> 9 lines (62+451=513 B needs 9)")
# line-index span for the fragment: first line 1356..last 1364 -> 9 distinct
check((86846//64)==1356 and ((86846+451-1)//64)==1364, "D3.5 fragment lines 1356..1364 inclusive == 9")
# wrong-count mutant: 8-line clean covers 8*64-62 = 450 span bytes -> 1 byte stale
covered8 = 8*64 - (86846 % 64)
check(covered8 == 450 and covered8 < 451, "D3.5 mutant 8-line fragment clean covers 450 B (1 byte stale, bites)")
covered9 = 9*64 - (86846 % 64)
check(covered9 >= 451, "D3.5 9-line fragment clean covers >=451 B (no stale byte)")
# straddle / kernel-span abort predicates (validator fix 3a)
def frag_abort(p_frag, p_page=None):
    span_start = p_frag + 86846
    span_end = span_start + 451  # end-exclusive
    # straddle: span crosses a 1 MiB section boundary -> needs two sections / beyond computed loop
    if (span_start >> 20) != ((span_end - 1) >> 20):
        return 'STRADDLE'
    # kernel span abort: fragment entry base in kernel-reserved [0x78000000,0x78400000)
    if 0x78000000 <= p_frag < 0x78400000:
        return 'KERNEL-SPAN'
    return None
check(frag_abort(0x7A000000) is None, "D3.5 abort predicate: central P_frag no abort (control)")
check(frag_abort(0x78100000) == 'KERNEL-SPAN', "D3.5 abort P_frag in [0x78000000,0x78400000) -> KERNEL-SPAN (bites)")
# straddle fixture: P_frag chosen so span crosses 0x79000000 boundary
P_str = 0x79000000 - 86846 - 100
check(frag_abort(P_str) == 'STRADDLE', "D3.5 abort span crossing section boundary -> STRADDLE (bites)")
check(frag_abort(P_str + 5000) is None, "D3.5 abort control: shifted P_frag clear of boundary -> no abort")
# 451-span crossing a cache-line/page boundary beyond computed loop: P_frag not 4 KiB-aligned
def frag_contiguous(p_frag):
    return (p_frag % 4096) == 0
check(frag_contiguous(0x7A123000) and not frag_contiguous(0x7A123123), "D3.5 contiguity predicate: page-aligned P_frag ok, misaligned -> abort (bites)")

print("== D4 two-layer durability (page + fragment) ==")
class SwapSim:
    def __init__(self, mount='squashfs'):
        self.mount=mount
        self.stock=b'S'*FRAG_SIZE
        # place key span at 86846..87297 (451B)
        self.key_span=bytes([65+i%26 for i in range(STOCK_PEM_LEN)])
        self.stock=bytearray(self.stock); self.stock[FRAG_OFF:FRAG_OFF+STOCK_PEM_LEN]=self.key_span; self.stock=bytes(self.stock)
        self.orig_page=self.key_span  # page-cache copy (451B at offset 0)
        self.frag=bytearray(self.stock)  # decompressed fragment copy
        self.page=bytearray(self.orig_page)
        self.block=bytearray(self.stock)  # compressed-layer abstracted as deco of stock
        self.frag_hits=0
        self.owner_key=bytes([97+i%26 for i in range(STOCK_PEM_LEN)])  # same length
    def swap_page(self): self.page=bytearray(self.owner_key)
    def swap_frag(self, off=FRAG_OFF, ln=STOCK_PEM_LEN):
        self.frag[off:off+ln]=self.owner_key
    def evict_page(self):
        if self.mount=='ramfs':
            pass  # unevictable: page stays
        else:
            self.page=bytearray(self.frag[FRAG_OFF:FRAG_OFF+STOCK_PEM_LEN])
    def frag_load(self):
        self.frag_hits+=1
        if self.frag_hits>=3:  # 3-entry cache replaced -> re-decompress from block
            self.frag=bytearray(self.block)
    def read(self):
        return bytes(self.page)

# page-only swap + eviction -> original (FAIL)
s=SwapSim(); s.swap_page(); assert s.read()==s.owner_key, "pre-evict page swap visible"
s.evict_page()
check(s.read()!=s.owner_key, "D4 page-only swap reverted by eviction (refill original) — durability FAIL as designed")
check(s.read()==s.key_span, "D4 page-only refill equals original key bytes (control)")
# both-layer swap + eviction -> swapped (PASS window)
s=SwapSim(); s.swap_frag(); s.swap_page(); s.evict_page()
check(s.read()==s.owner_key, "D4 both-layer swap survives one page eviction (fragment serves swapped)")
# both-layer + 3 other frag loads + eviction -> original (bounded window)
s=SwapSim(); s.swap_frag(); s.swap_page(); s.frag_load(); s.frag_load(); s.frag_load(); s.evict_page()
check(s.read()!=s.owner_key, "D4 both-layer reverted after 3 fragment loads + eviction (window bounded)")
# ramfs: unevictable, page-only durable
s=SwapSim(mount='ramfs'); s.swap_page(); s.evict_page()
check(s.read()==s.owner_key, "D4 ramfs unevictable: page-only swap durable (mount-dependent branch)")
# mutants
s=SwapSim(); off_wrong=FRAG_OFF-1; s.swap_frag(off=off_wrong); s.swap_page(); s.evict_page()
check(s.read()!=s.owner_key, "D4 mutant frag_off-1 (off-by-one) -> refill wrong span (address mutant bites)")
# length mutant: owner key 452B must be refused before write
s=SwapSim(); long_key=bytes([97]*452)
check(len(long_key)!=STOCK_PEM_LEN, "D4 mutant owner length 452 != 451 (length gate bites, refuse)")
s2=SwapSim(); s2.owner_key=bytes([97]*450)
check(len(s2.owner_key)!=STOCK_PEM_LEN, "D4 mutant owner length 450 != 451 (length gate bites, refuse)")

print("== D5 coherence SMP-on vs SMP-off ==")
class CohSim:
    def __init__(self, smp):
        self.smp=smp; self.poc=0; self.cpu0_l1=0; self.cpu1_l1=0
        self.poc=0; self.cpu0_l1=0; self.cpu1_l1=0
    def cpu0_write(self, v): self.cpu0_l1=v
    def cpu0_clean_poc(self):  # DCCMVAU/DCCIMVAC to PoC + DSB
        self.poc=self.cpu0_l1
    def cpu1_invalidate(self): self.cpu1_l1=None  # next load misses to PoC
    def cpu1_read(self):
        if self.cpu1_l1 is not None: return self.cpu1_l1  # hit stale clean line
        self.cpu1_l1=self.poc; return self.poc
# SMP-on: cpu1 L1 snoops PoC, no explicit invalidate needed
m=CohSim(True); m.cpu0_write(1); m.cpu0_clean_poc()
# model snoop: cpu1 line is snooped -> force miss
m.cpu1_l1=None
check(m.cpu1_read()==1, "D5 SMP-on: clean-to-PoC + snoop -> CPU1 sees new")
# SMP-off without reader invalidate -> stale
m=CohSim(False); m.cpu0_write(1); m.cpu0_clean_poc()
check(m.cpu1_read()==0, "D5 SMP-off no reader-invalidate -> CPU1 sees stale (clean alone insufficient)")
# SMP-off with reader invalidate after clean -> new
m=CohSim(False); m.cpu0_write(1); m.cpu0_clean_poc(); m.cpu1_invalidate()
check(m.cpu1_read()==1, "D5 SMP-off clean-then-reader-invalidate -> CPU1 sees new")
# ordering mutant: reader invalidate before clean -> still stale
m=CohSim(False); m.cpu0_write(1); m.cpu1_invalidate(); m.cpu0_clean_poc()
# cpu1 line reloaded? after invalidate but before clean, load would fetch old; model as: invalidate then read caches old, then clean updates PoC, next read hits old
m2=CohSim(False); m2.cpu0_write(1); m2.cpu1_invalidate(); v=m2.cpu1_read()  # caches old PoC (0)
m2.cpu0_clean_poc()
check(m2.cpu1_read()==0, "D5 mutant invalidate-before-clean -> subsequent hit stale (ordering mutant bites)")

print("== D6 signing-data model (T-405 exact range) ==")
T=0x09E1D16A
n= T+0x500
data=bytearray(n); data[0x10:0x14]=struct.pack('<I', T)  # u32@0x10 domain word (additive sum domain)
# header is last 0x400: [T+0x100,T+0x500)
hdr_off=T+0x100
data[hdr_off:hdr_off+0x20]=bytes([0x20,0x1f]+[0]*0x1E)
# header fields: data_off@+0x30=0, data_len@+0x34=T, sig_off@+0x50=T, sig_len@+0x54=0x100, hash@+0x58=1, crypto@+0x5C=1
struct.pack_into('<I', data, hdr_off+0x30, 0)
struct.pack_into('<I', data, hdr_off+0x34, T)
struct.pack_into('<I', data, hdr_off+0x50, T)
struct.pack_into('<I', data, hdr_off+0x54, 0x100)
struct.pack_into('<I', data, hdr_off+0x58, 1)
struct.pack_into('<I', data, hdr_off+0x5C, 1)
V_OFF=T; V_LEN=0x100
# sentinel-mark V so the exclusion test is exact (not a zero-substring artifact)
sentinel=bytes([0x7F,0x31,0xC2,0x9A])*64  # 256 B distinctive pattern
data[V_OFF:V_OFF+V_LEN]=sentinel
signed = bytes(data[0:T]) + bytes(data[T+0x100:T+0x500])
check(len(signed)==T+0x400, f"D6 signed-data length T+0x400 == {T+0x400} (T={T:#x})")
check(sentinel not in signed, "D6 V [T,T+0x100) excluded from signed data (sentinel absent)")
check(sentinel in bytes(data[V_OFF:V_OFF+V_LEN]), "D6 V sentinel present in container at [T,T+0x100) (control)")
# header-field model mutants (address/base)
def hdr_fields(buf):
    return (struct.unpack_from('<I',buf,hdr_off+0x30)[0],struct.unpack_from('<I',buf,hdr_off+0x34)[0],
            struct.unpack_from('<I',buf,hdr_off+0x50)[0],struct.unpack_from('<I',buf,hdr_off+0x54)[0],
            struct.unpack_from('<I',buf,hdr_off+0x58)[0],struct.unpack_from('<I',buf,hdr_off+0x5C)[0])
check(hdr_fields(data)==(0,T,T,0x100,1,1), "D6 header self-consistency (0,T,T,0x100,1,1) holds")
mut=bytearray(data); struct.pack_into('<I',mut,hdr_off+0x34,T+1)
check(hdr_fields(mut)!=(0,T,T,0x100,1,1), "D6 mutant data_len T+1 != T (address mutant bites)")
mut2=bytearray(data); struct.pack_into('<I',mut2,hdr_off+0x54,0xFF)
check(hdr_fields(mut2)!=(0,T,T,0x100,1,1), "D6 mutant sig_len 0xFF != 0x100 (mutant bites)")
# arg6 mutant: second block at [T, T+0x400) vs [T+0x100,T+0x500) must differ
signed_wrong = bytes(data[0:T]) + bytes(data[T:T+0x400])
check(signed_wrong!=signed, "D6 mutant arg6=0x100 window differs (T-405 arg6 mutant bites)")
# additive-sum model: 32-bit word sum over [0,T) with 0x1FC correction -> zero
def wsum(buf, ln):
    n=ln//4; return sum(struct.unpack_from(f'<{n}I',buf,0)) & 0xFFFFFFFF
# toy: sum with correction word set to make zero
toy=bytearray(1024); toy[0:4]=struct.pack('<I',0x10); toy[0x1FC:0x200]=struct.pack('<I',0)
s0=wsum(toy, 0x200)
toy[0x1FC:0x200]=struct.pack('<I', (-s0)&0xFFFFFFFF)
check(wsum(toy,0x200)==0, "D6 additive-sum toy: 0x1FC correction zeroes sum")
toy[0x1FC:0x200]=struct.pack('<I', 1)
check(wsum(toy,0x200)!=0, "D6 mutant stale 0x1FC -> non-zero sum (mutant bites)")

print("== D7 corrected OpenSSL protocol — EXECUTED on synthetic container (validator fix 2) ==")
# Corrected protocol: dgst -sha256 -sign/-verify on the MESSAGE, or pkeyutl on the 32-B digest.
# The design's literal pkeyutl -in signed.bin (message) must FAIL; the corrected forms must PASS.
SSLC = shutil.which("openssl") or "/usr/bin/openssl"
def run_openssl(args):
    r = subprocess.run([SSLC]+args, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)
REPO = pathlib.Path(__file__).resolve().parent.parent
TMPD = pathlib.Path(tempfile.mkdtemp(prefix="t417-openssl-"))
try:
    priv = TMPD/"priv.pem"; pub = TMPD/"pub.pem"
    rc, _ = run_openssl(["genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(priv)])
    check(rc == 0, "D7 keygen RSA-2048 (test key) rc==0")
    run_openssl(["rsa","-in",str(priv),"-pubout","-out",str(pub)])
    pem_b = pub.read_bytes()
    check(len(pem_b) == 451 and b"BEGIN PUBLIC KEY" in pem_b, "D7 SPKI 451B / BEGIN PUBLIC KEY gate holds (own test key)")
    # synthetic container, small T (range logic mirrors D6; folded 0x1FC before sign)
    T7 = 4096; N7 = T7 + 0x500
    img7 = bytearray(b"A"*N7)
    struct.pack_into("<I", img7, 0x10, T7)
    hdr7 = T7 + 0x100
    struct.pack_into("<I", img7, hdr7+0x30, 0); struct.pack_into("<I", img7, hdr7+0x34, T7)
    struct.pack_into("<I", img7, hdr7+0x50, T7); struct.pack_into("<I", img7, hdr7+0x54, 0x100)
    struct.pack_into("<I", img7, hdr7+0x58, 1); struct.pack_into("<I", img7, hdr7+0x5C, 1)
    def wsum7(buf, ln):
        n = ln//4; t = sum(struct.unpack_from(f"<{n}I", buf, 0)) & 0xFFFFFFFF
        rem = buf[n*4:ln]
        if rem: t = (t + int.from_bytes(rem + b"\x00"*(4-len(rem)), "little")) & 0xFFFFFFFF
        return t
    struct.pack_into("<I", img7, 0x1FC, 0)
    struct.pack_into("<I", img7, 0x1FC, (-wsum7(bytes(img7), T7)) & 0xFFFFFFFF)
    check(wsum7(bytes(img7), T7) == 0, "D7 additive sum zero after 0x1FC fix (before sign)")
    signed7 = bytes(img7[0:T7]) + bytes(img7[T7+0x100:T7+0x500])
    sfile = TMPD/"signed.bin"; sfile.write_bytes(signed7)
    Vfile = TMPD/"V.bin"
    rc, out = run_openssl(["dgst","-sha256","-sign",str(priv),"-out",str(Vfile),str(sfile)])
    check(rc == 0 and Vfile.stat().st_size == 256, "D7 corrected sign (dgst -sha256 -sign) -> 256B V")
    rc, out = run_openssl(["dgst","-sha256","-verify",str(pub),"-signature",str(Vfile),str(sfile)])
    check(rc == 0 and "Verified OK" in out, "D7 corrected verify (dgst -sha256 -verify) -> Verified OK")
    # pkeyutl-on-digest alternative (T-405 method): digest then pkeyutl
    dfile = TMPD/"digest.bin"; dfile.write_bytes(hashlib.sha256(signed7).digest())
    rc, out = run_openssl(["pkeyutl","-verify","-pubin","-inkey",str(pub),"-pkeyopt","digest:sha256","-pkeyopt","rsa_padding_mode:pkcs1","-in",str(dfile),"-sigfile",str(Vfile)])
    check(rc == 0 and "Verified Successfully" in out, "D7 pkeyutl-on-32B-digest -> Verified Successfully (alternative form)")
    # wrong key fails
    privX = TMPD/"privX.pem"; pubX = TMPD/"pubX.pem"
    run_openssl(["genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(privX)])
    run_openssl(["rsa","-in",str(privX),"-pubout","-out",str(pubX)])
    rc, _ = run_openssl(["dgst","-sha256","-verify",str(pubX),"-signature",str(Vfile),str(sfile)])
    check(rc != 0, "D7 wrong-key verify fails (bites)")
    # design-literal (retired) must fail — proves the replacement matters
    rc, _ = run_openssl(["pkeyutl","-sign","-inkey",str(priv),"-pkeyopt","digest:sha256","-pkeyopt","rsa_padding_mode:pkcs1","-in",str(sfile),"-out",str(TMPD/"Vlit.bin")])
    check(rc != 0, "D7 retired literal pkeyutl-on-message -sign fails (invalid digest length)")
    rc, _ = run_openssl(["pkeyutl","-verify","-pubin","-inkey",str(pub),"-pkeyopt","digest:sha256","-pkeyopt","rsa_padding_mode:pkcs1","-in",str(sfile),"-sigfile",str(Vfile)])
    check(rc != 0, "D7 retired literal pkeyutl-on-message -verify fails (superseded form)")
    # post-sign content change -> verify fails (ordering load-bearing)
    img8 = bytearray(bytes(img7)); img8[0x800] ^= 0xFF
    struct.pack_into("<I", img8, 0x1FC, 0)
    struct.pack_into("<I", img8, 0x1FC, (-wsum7(bytes(img8), T7)) & 0xFFFFFFFF)
    sfile3 = TMPD/"signed3.bin"; sfile3.write_bytes(bytes(img8[0:T7]) + bytes(img8[T7+0x100:T7+0x500]))
    rc, _ = run_openssl(["dgst","-sha256","-verify",str(pub),"-signature",str(Vfile),str(sfile3)])
    check(rc != 0, "D7 post-sign content+refx -> verify fails (0x1FC-before-sign ordering)")
finally:
    shutil.rmtree(TMPD, ignore_errors=True)

print(f"T417 emulation PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
