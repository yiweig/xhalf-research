#!/usr/bin/env python3
"""T-433b V5+V6: address/base mutants on FIXED binaries (own emulator, shared
head with t433b-v2), gates re-run, driver O1/run_round, candidate cross-check.
Run: python3 tests/t433b-v5v6-mutants.py
"""
import hashlib, os, struct, sys, subprocess, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "patches"))
REPO=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS=[]; OKS=[]
def chk(name,cond,note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}"); (OKS if cond else FAILS).append(name)
src=open(os.path.join(REPO,"tests","t433b-v2-emul.py")).read()
exec(src.split("p1=open")[0], globals())
exec(src.split("p1=open")[1].split("PEM=pem451()")[0].join(["p1=open",""]), globals()) if False else None
# load binaries + helpers defined between p1 load and the test body
_seg=src.split("# P1 R40")[0]
exec(_seg.split("p1=open",1)[1].join(["p1=open",""]) if False else _seg, globals())
PEM=pem451(); PA40,W40=0x7CE00000,0x7CE1D406; PA60,W60=0x7F60033E,0x7F61D406
slot40=L1BASE+4*(PA40>>20)
def patch_word(code,old,new):
    b=bytearray(code); needle=old.to_bytes(4,"little"); i=b.find(needle)
    assert i>=0, f"pool {hex(old)} not found"
    b[i:i+4]=new.to_bytes(4,"little"); return bytes(b)
def run_p1(code,pa,exp,**kw):
    mem=build_setup(pa,exp,**kw)
    try:
        _,m=emulate(bytes(code),mem); return read32(m,OUT_VA+0x24),m
    except Exception as e: return ("FAULT:"+str(e),None)
# --- binary address/base mutants (must bite at real compares) ---
st,_=run_p1(patch_word(p1,0x3F004000,0x3F004004),PA40,W40)
chk("V5 M1 L1-base+4 bites P1 (never clean 1)", st==0xE1 or str(st).startswith("FAULT"), f"status={st}")
st,_=run_p1(patch_word(p1,0x53573433,0x53573434),PA40,W40)
chk("V5 M2 magic+1 bites P1 E1", st==0xE1, f"{st}")
st,m3=run_p1(patch_word(p1,0x5A5A0001,0x5A5A0002),PA40,W40)
chk("V5 M3 counter-seed+1 bites (no-op no-write)", st==0 and read32(m3,slot40)==W40)
st,_=run_p1(patch_word(p1,0x40E4EAC8,0x40E4EACC),PA40,W40)
chk("V5 M4 REQ-base+4 bites P1 (never clean 1)", st==0xE1 or str(st).startswith("FAULT"), f"{st}")
# remap word +1 in P2 vs truly live slot
p2_m=patch_word(p2,0x15406,0x15407)
mem=build_setup(PA40,W40); _,m1=emulate(p1,mem); ram=dict(m1.mem)
for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ram[OUT_VA+0x20+i]=b
_,m4=emulate(p2_m,ram)
chk("V5 M5 remap-word+1 bites P2 (E1 vs live)", read32(m4,OUT_VA+0x24)==0xE1, hex(read32(m4,OUT_VA+0x24)))
# PLACE base +4 in P1 only: P1 reports 1 with shifted span, P2 (true source) must F0+restore
p1_m=patch_word(p1,0x40E4E900,0x40E4E904)
mem=build_setup(PA40,W40)
for a in range(SPARE_VA+115,SPARE_VA+128): mem[a]=0  # adjacent OBJ bytes (mapped on HW); mutant reads 4 past spare
_,mp1=emulate(p1_m,mem); span_m=readbytes(mp1,PA40,451)
print(f"   PLACE+4 P1 span==PEM? {span_m==PEM} status={hex(read32(mp1,OUT_VA+0x24))}")
ram=dict(mp1.mem)
for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ram[OUT_VA+0x20+i]=b
_,mp2=emulate(p2,ram)
chk("V5 M6 PLACE+4 (P1-only) caught by P2 F0+restore (P1 itself cannot self-check source)", read32(mp2,OUT_VA+0x24)==0xF0 and read32(mp2,slot40)==W40, f"P2={hex(read32(mp2,OUT_VA+0x24))}")
# input address/base mutants (stale REQ)
for label,pa,exp,slotw in [("idx+1 stale REQ",PA40+0x100000,W40,(((PA40+0x100000)>>20)<<20)|0x1D406),
                            ("idx-1 stale REQ",PA40-0x100000,W40,(((PA40-0x100000)>>20)<<20)|0x1D406),
                            ("low12+1 stale",PA40+1,W40,W40)]:
    mem=build_setup(pa,W40,slot_word=slotw); _,mm=emulate(p1,mem)
    chk(f"V5 input mutant {label} bites E1", read32(mm,OUT_VA+0x24)==0xE1, hex(read32(mm,OUT_VA+0x24)))
# boundaries
mem=build_setup(PA40,W40); _,m=emulate(p2,mem)
chk("V5 P2 not-live boundary E1 no-write", read32(m,OUT_VA+0x24)==0xE1 and read32(m,slot40)==W40)
mem=build_setup(PA40,W40,counter=0x5A5A0001); _,m=emulate(p1,mem)
chk("V5 P1 double-entry boundary no-op", read32(m,OUT_VA+0x24)==0 and read32(m,slot40)==W40)
# gates re-run (engineer's, as a re-run not as evidence)
r=subprocess.run(["python3",os.path.join(REPO,"scripts/patches/t433_gates.py")],capture_output=True,text=True)
chk("V5 gates re-run 74/74 exit0", r.returncode==0 and "74 PASS" in r.stdout, r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr[:200])
# --- V6 driver O1 ---
import t433_session_driver as D
ctxP={0x7CE00000:{"before":b"\x00"*64,"after":b"\x11"*256,"pagebase_ok":True,"zerorun":False}}
ctxF={0x7F60033E:{"before":b"\x22"*64,"after":b"\x33"*256,"pagebase_ok":True,"zerorun":False}}
chk("V6 O1 window: low-byte [0,0x1B] fails", D.classify_hits([0x00,0x1B],{0x00:ctxP[0x7CE00000],0x1B:ctxP[0x7CE00000]})[0] is None)
chk("V6 O1 no-context -> OTHER label", D.classify_hits([0x7CE00000],{})[3].get(0x7CE00000)=="OTHER")
chk("V6 O1 no-context counts in other list (cap accounting)", 0x7CE00000 in D.classify_hits([0x7CE00000],{})[2], f"other={D.classify_hits([0x7CE00000],{})[2]}")
chk("V6 O1 HEAP satisfies nothing + counts", D.classify_hits([0x7CE00000],{0x7CE00000:{"before":b"\x40\x00\x00\x00"+b"\x00"*60,"after":b"\x00"*256,"pagebase_ok":True,"zerorun":True}})[0] is None and 0x7CE00000 in D.classify_hits([0x7CE00000],{0x7CE00000:{"before":b"\x40\x00\x00\x00"+b"\x00"*60,"after":b"\x00"*256,"pagebase_ok":True,"zerorun":True}})[2])
chk("V6 O1 FRAGMENT zero-after -> OTHER", D.classify_hits([0x7F60033E],{0x7F60033E:{"before":b"\x22"*64,"after":b"\x00"*256,"pagebase_ok":True,"zerorun":False}})[1] is None)
chk("V6 O1 exactly-one PAGE (two PAGE must not silently pick first)", D.classify_hits([0x7CE00000,0x7CF00000],{0x7CE00000:ctxP[0x7CE00000],0x7CF00000:ctxP[0x7CE00000]})[0] is None, f"got {D.classify_hits([0x7CE00000,0x7CF00000],{0x7CE00000:ctxP[0x7CE00000],0x7CF00000:ctxP[0x7CE00000]})[0]}")
chk("V6 O1 PAGE pair requires B64 +27 companion (single PEM must fail)", D.classify_hits([0x7CE00000],ctxP)[0] is None, f"got {D.classify_hits([0x7CE00000],ctxP)[0]}")
r40,r60,other,labels=D.classify_hits([0x7CE00000,0x7CE0001B,0x7F60033E,0x7F600359],{0x7CE00000:ctxP[0x7CE00000],0x7CE0001B:ctxP[0x7CE00000],0x7F60033E:ctxF[0x7F60033E],0x7F600359:ctxF[0x7F60033E]})
chk("V6 O1 full sweep incl B64 gives PAGE+FRAG with no OTHER pollution", r40==0x7CE00000 and r60==0x7F60033E and other==[], f"r40={r40} r60={r60} other={other}")
_fn=D.classify_hits([0x7CE00000],{0x7CE00000:{"before":(0x200000).to_bytes(4,"little")+b"\x00"*60,"after":b"\x11"*256,"pagebase_ok":True,"zerorun":False}})[0]
chk("V6 O1 malloc false-negative (chunk size >1MiB) must not label PAGE", _fn is None, f"got {_fn}")
# driver fail-closed / legs
chk("V6 driver fail-closed + legs + ceiling", D.SESSION_APPROVED is False and D.SWAP_LEGS==["SWAP_R40_P1","SWAP_R40_P2","SWAP_R60_P1","SWAP_R60_P2"] and not D.breach(30.0) and D.breach(30.0001))
# run_round / real_run live path
class FakeLink:
    def __init__(self): self.writes=[]
    def read16(self,off): return (0x2001,[0,0,0,0,0])
    def write16(self,off,words): self.writes.append((off,list(words))); return (0x2001,None)
    def arm(self): pass
    def trigger(self): pass
class FakeMod:
    def brn_guard(self,io,fn): return True
    def _zp_restore(self,io): return 1
try:
    rec,_=D.run_round(FakeLink(),object(),FakeMod(),0,b"\x00"*16,b"blob",print)
    chk("V6 run_round executes with fakes (returns OK)", rec.get("status")=="OK", str(rec))
except Exception as e:
    chk("V6 run_round executes with fakes (returns OK)", False, f"{type(e).__name__}: {e}")
try:
    D.wr_blocks(FakeLink(), D.INST_OFF, p1); chk("V6 wr_blocks accepts pinned P1 472B as-is", True)
except Exception as e: chk("V6 wr_blocks accepts pinned P1 472B as-is", False, f"{type(e).__name__}: {e}")
chk("V6 driver writes full PEM2 115B (not 112)", "pem2[:112]" not in open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read(), "source contains pem2[:112]")
chk("V6 driver preserves OUT counter/record on REQ write (no 496B zero over OUT)", "req + b\"\\0\" * 464" not in open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read() and "req+b" not in open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read(), "HDR 496B zeroing present")
srcD=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
chk("V6 driver seeds counter per round (COUNTER_SEED used)", srcD.count("COUNTER_SEED")>1, f"count={srcD.count('COUNTER_SEED')}")
chk("V6 driver implements pre-arm stock/TTBR check before arm", ("51527686" in srcD or "stock" in srcD.lower() and "pre" in srcD.lower()) and "TTBR" in srcD, "no pre-arm stock/TTBR code in driver")
chk("V6 real_run has no hardcoded placeholder PAs", "PLACEHOLDERS" not in srcD)
# driver-memory simulation: apply run_round's literal writes (HDR 496B zero, PLACE 336, spare 112, no counter seed) then run P1
memD=build_setup(PA40,W40)
# HDR write: req(32B) + 464 zeros at HDR_VA covers OUT_VA..OUT+0x1CF
for i,b in enumerate((b"\0"*496)): memD[HDR_VA+i]=b
# restore only REQ header fields (as make_req_pem would, before zeroing in same blob -- blob is req+zeros, so header survives)
hdr=bytearray(32); struct.pack_into("<I",hdr,0,0x53573433); struct.pack_into("<I",hdr,4,PA40); struct.pack_into("<I",hdr,8,W40); struct.pack_into("<I",hdr,12,451)
for i,b in enumerate(hdr): memD[HDR_VA+i]=b
for i,b in enumerate(PEM[:336]): memD[PLACE_VA+i]=b
for i,b in enumerate(PEM[336:336+112]): memD[SPARE_VA+i]=b
print(f"   driver-image counter={hex(read32(type('X',(),{'mem':memD})(),OUT_VA+0x20)) if False else 'see probe'} record={hex(sum(memD.get(OUT_VA+0x34+i,0)<<(8*i) for i in range(4)))} counter={hex(sum(memD.get(OUT_VA+0x20+i,0)<<(8*i) for i in range(4)))}")
try:
    _,mD=emulate(p1,memD); stD=read32(mD,OUT_VA+0x24)
except Exception as e: stD="FAULT:"+str(e)
chk("V6 driver literal image lets P1 enter (counter seeded)", stD==1, f"P1 status on driver image={stD} (counter zeroed by HDR write -> guard no-op)")
# record destruction between phases: zero OUT+0x34 as HDR write does, then P2 (after ideal P1) restores 0
memR=build_setup(PA40,W40); _,mR1=emulate(p1,memR); ramR=dict(mR1.mem)
for i in range(4): ramR[OUT_VA+0x34+i]=0
for i,b in enumerate(struct.pack("<I",0x5A5A0000)): ramR[OUT_VA+0x20+i]=b
_,mR2=emulate(p2,ramR)
chk("V6 record survives driver inter-phase writes (P2 restores stock, not 0)", read32(mR2,slot40)==W40, f"P2 slot after record-zeroing={hex(read32(mR2,slot40))} status={hex(read32(mR2,OUT_VA+0x24))}")
# candidate cross-check
r=subprocess.run(["python3",os.path.join(REPO,"scripts/patches/t433_candidate_build.py"),"verify","/nonexistent.pub"],capture_output=True,text=True)
chk("V6 candidate verify missing-final fail-closed rc!=0, no GO line", r.returncode!=0 and "Candidate passed" not in (r.stdout+r.stderr), f"rc={r.returncode} {r.stdout.strip()[:80]}")
srcC=open(os.path.join(REPO,"scripts/patches/t433_candidate_build.py")).read()
chk("V6 candidate verify is two-directional in source (OWNER pass + STOCK fail)", srcC.count("openssl_verify(")>=2 and "stock_pem_path" in srcC and "absent (fail-closed" in srcC)
# independent openssl both directions (ephemeral owner key)
import t433_candidate_build as CB
stock=open(os.path.join(REPO,CB.STOCK),"rb").read(); cand,_,_=CB.build_unsigned(stock); sd,T=CB.signed_data(cand)
def ov(pub,signed,v):
    rr=subprocess.run(["openssl","dgst","-sha256","-verify",pub,"-signature",v,signed],capture_output=True,text=True); return rr.returncode
with tempfile.TemporaryDirectory() as td:
    priv=os.path.join(td,"k.pem"); pub=os.path.join(td,"k.pub")
    subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",priv],check=True,capture_output=True)
    subprocess.run(["openssl","rsa","-in",priv,"-pubout","-out",pub],check=True,capture_output=True)
    sdp=os.path.join(td,"s.bin"); open(sdp,"wb").write(sd); vp=os.path.join(td,"V.bin")
    subprocess.run(["openssl","dgst","-sha256","-sign",priv,"-out",vp,sdp],check=True,capture_output=True)
    chk("V6 cross candidate-vs-OWNER passes", ov(pub,sdp,vp)==0)
    stock_pem=os.path.join(REPO,"firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
    chk("V6 cross candidate-vs-STOCK fails", ov(stock_pem,sdp,vp)!=0)
    ssd,sT=CB.signed_data(stock); sdp2=os.path.join(td,"ss.bin"); open(sdp2,"wb").write(ssd); vp2=os.path.join(td,"sV.bin"); open(vp2,"wb").write(stock[sT:sT+0x100])
    chk("V6 cross stock-vs-OWNER fails + stock-vs-stock passes (control)", ov(pub,sdp2,vp2)!=0 and ov(stock_pem,sdp2,vp2)==0)
print(f"\nV5V6: {len(OKS)} PASS, {len(FAILS)} FAIL ({FAILS})")
sys.exit(0 if not FAILS else 1)
