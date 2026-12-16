#!/usr/bin/env python3
"""T-440 driver attacks (V3, V6) — validator's own. Offline only.

  python3 tests/t440-driver-attacks.py   # exit 0 iff 0 FAIL
"""
import ast, hashlib, os, struct, sys
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
OKS, FAILS = [], []
def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)
def sha(p): return hashlib.sha256(open(p,"rb").read()).hexdigest()
chk("pin driver", sha(os.path.join(REPO,"scripts/patches/t440_session_driver.py"))=="afe0182d5a6572d32da573625b62ed5b5df8702f842c1f414239ba1bfbd8c1d7")
chk("pin wrapper", sha(os.path.join(REPO,"scripts/patches/t440_live_wrapper.py"))=="fb7c477b751e8bff75465d381559ca6b1c05167e978e12f4e6a0f5f9f1a85f7e")
chk("pin t437 driver", sha(os.path.join(REPO,"scripts/patches/t437_session_driver.py"))=="90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152")
import t440_session_driver as D
import t437_session_driver as D437

PEM=b"A"*451
def refuses(fn):
    try: fn(); return False
    except (ValueError, TypeError, struct.error): return True
def allows(fn):
    try: fn(); return True
    except Exception: return False

# ---- V3: section-straddle compensation (check_pa_window) ----
SEC=0x7CE00000; END=SEC+0x100000
chk("V3 check_pa_window: PA=end-451 exactly ALLOWED (slice end == section end)",
    allows(lambda: D.check_pa_window(END-451)))
chk("V3 check_pa_window: PA=end-452 ALLOWED (452B remain, 1 spare)",
    allows(lambda: D.check_pa_window(END-452)))
chk("V3 check_pa_window: PA=end-450 REFUSED (450B remain, 451B straddles by 1)", refuses(lambda: D.check_pa_window(END-450)))
chk("V3 check_pa_window: PA=section base ALLOWED", allows(lambda: D.check_pa_window(SEC)))
chk("V3 check_pa_window: PA=LINUX_HI REFUSED, PA=LINUX_HI-1-section-end REFUSED (straddle)",
    refuses(lambda: D.check_pa_window(0x7FC00000)) and refuses(lambda: D.check_pa_window(0x7FC00000-100)))
chk("V3 check_pa_window: kernel PA REFUSED, below-window REFUSED, negative REFUSED",
    refuses(lambda: D.check_pa_window(0x78000000)) and refuses(lambda: D.check_pa_window(0x77FFFFFF)) and refuses(lambda: D.check_pa_window(-1)))
# make_req_slice attacks
chk("V3 make_req_slice: straddle PA (end-100) REFUSED", refuses(lambda: D.make_req_slice(END-100,PEM,0,336,D.PLACE_VA)))
chk("V3 make_req_slice: PA=end-451 ALLOWED (boundary, slice end == window end)",
    allows(lambda: D.make_req_slice(END-451,PEM,336,115,D.OUT_SPARE_VA)))
chk("V3 make_req_slice: zero len REFUSED", refuses(lambda: D.make_req_slice(SEC,PEM,0,0,D.PLACE_VA)))
chk("V3 make_req_slice: negative len REFUSED", refuses(lambda: D.make_req_slice(SEC,PEM,0,-5,D.PLACE_VA)))
chk("V3 make_req_slice: negative off REFUSED", refuses(lambda: D.make_req_slice(SEC,PEM,-1,10,D.PLACE_VA)))
chk("V3 make_req_slice: off+len=451 ALLOWED (336+115), 452 REFUSED",
    allows(lambda: D.make_req_slice(SEC,PEM,336,115,D.OUT_SPARE_VA)) and refuses(lambda: D.make_req_slice(SEC,PEM,336,116,D.OUT_SPARE_VA)))
chk("V3 make_req_slice: exactly 336 ALLOWED, 337-crossing REFUSED, 1-byte slice ALLOWED",
    allows(lambda: D.make_req_slice(SEC,PEM,0,336,D.PLACE_VA)) and refuses(lambda: D.make_req_slice(SEC,PEM,0,337,D.PLACE_VA)) and allows(lambda: D.make_req_slice(SEC,PEM,0,1,D.PLACE_VA)))
chk("V3 make_req_slice: cross-336 (300+100) REFUSED, wrong src REFUSED, PEM len!=451 REFUSED",
    refuses(lambda: D.make_req_slice(SEC,PEM,300,100,D.PLACE_VA)) and refuses(lambda: D.make_req_slice(SEC,PEM,0,336,D.OUT_SPARE_VA)) and refuses(lambda: D.make_req_slice(SEC,b"A"*450,0,336,D.PLACE_VA)))
chk("V3 make_req_slice: huge len / huge off REFUSED (no Python wrap)",
    refuses(lambda: D.make_req_slice(SEC,PEM,0,10**12,D.PLACE_VA)) and refuses(lambda: D.make_req_slice(SEC,PEM,10**12,1,D.PLACE_VA)))
chk("V3 make_req_slice: slice-end==section-end via off (PA=end-451, off0 len336) ALLOWED",
    allows(lambda: D.make_req_slice(END-451,PEM,0,336,D.PLACE_VA)))
# make_req_pem / verify also refuse straddle (full-span REQs)
chk("V3 make_req_pem/verify: straddle PA REFUSED, good PA ALLOWED",
    refuses(lambda: D.make_req_pem(END-100,PEM)) and refuses(lambda: D.make_req_verify(END-100,PEM)) and allows(lambda: D.make_req_verify(SEC,PEM)))
# REQ contents of the allowed boundary REQ (own decode)
req=D.make_req_slice(END-451,PEM,336,115,D.OUT_SPARE_VA)
chk("V3 boundary REQ fields decode (PA, stock, 451, off336, len115, src)",
    struct.unpack_from("<IIIIIII",req,0)==(0x53573433,END-451,D.l1_word_for(END-451),451,336,115,D.OUT_SPARE_VA))
# payload alone does NOT enforce len>0 / straddle (crafted REQ bypassing driver):
# len=0 write loop counts down from 0 -> does not terminate in bounded steps.
# Proven in t440-validate's own emu? Here: builder gates already record the spin;
# we assert the driver is the ONLY gate by checking payload bytes have no len>0
# branch: census of cmp/bne pairs for len (REQ+20 load @0x5c, next cmp is off+len @0x6c).
al=open(os.path.join(REPO,"build/payloads/t440_alias.bin"),"rb").read()
def W(o): return struct.unpack_from("<I",al,o)[0]
chk("V3 payload has NO len>0 check (REQ+20 load @0x5c feeds only off+len add @0x64; no cmp r3,#0 on len)",
    W(0x5c)==0xE5903014 and W(0x60)==0xE5902010 and W(0x64)==0xE0823003)
chk("V3 payload has NO section/straddle check (no bic+0x100000 compare like frozen P1 @0xa8-0xbc)",
    all(W(o)!=0xE1C12002 for o in range(0,len(al),4)))

# ---- V6: round composition, gating, wrapper ----
chk("V6 PHASES/SWAP_LEGS/SLICES constants",
    D.SWAP_LEGS==["SWAP_R40_ALIAS1","SWAP_R40_ALIAS2","SWAP_R40_VERIFY","SWAP_R60_ALIAS1","SWAP_R60_ALIAS2","SWAP_R60_VERIFY"]
    and D.SLICES==[(0,336,D.PLACE_VA),(336,115,D.OUT_SPARE_VA)] and len(D.PHASES)==12)
chk("V6 fail-closed + go string", D.SESSION_APPROVED is False and D.GO_REQUIRED=="OWNER-GO-T440-DRYRUN")
chk("V6 alias constants", D.ALIAS_IDX==0x200 and D.ALIAS_SLOT_VA==0x3F004800 and D.ALIAS_BASE_VA==0x20000000)
chk("V6 payload pins in driver", D.ALIAS_SHA=="e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249" and D.VERIFY_SHA=="1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda")
# wrapper pins via AST (not import: wrapper runs pre-flight on import)
tree=ast.parse(open(os.path.join(REPO,"scripts/patches/t440_live_wrapper.py")).read())
pins=None
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and getattr(node.targets[0],"id","")=="pins":
        pins=ast.literal_eval(node.value)
chk("V6 wrapper pins present (6) and all match files", pins is not None and len(pins)==6 and all(sha(os.path.join(REPO,p))==w for p,w in pins.items()), str(pins))
chk("V6 wrapper default log is NEW (t440-session-live.log), no install/flash path in wrapper+driver code",
    "t440-session-live.log" in open(os.path.join(REPO,"scripts/patches/t440_live_wrapper.py")).read()
    and all(k not in open(os.path.join(REPO,f)).read().lower() for f in ("scripts/patches/t440_live_wrapper.py","scripts/patches/t440_session_driver.py") for k in ("fpupdate","flash")))
# leg_swap gating with stubbed transport (order + abort semantics)
calls=[]
orig_pre, orig_rr, orig_inv = D.pre_arm, D.run_round, D.live_slot_invariant
def stub_pre(mod,io,link,guarded,chosen,pa,pem,print_fn=print):
    calls.append(("pre",pa)); return {"status":"PREARM_PASS"}
def stub_rr(link,io,mod,guarded,chosen,code,pa,pem,print_fn=print,req_override=None):
    calls.append(("run",pa,req_override)); return ({"status":"OK","payload_status":1,"hook_restore":"PASS"}, None)
def stub_inv(mod,io,link,guarded,chosen,pa,print_fn=print):
    calls.append(("inv",pa)); return True
D.pre_arm, D.run_round, D.live_slot_invariant = stub_pre, stub_rr, stub_inv
swap=D.leg_swap(object(),object(),object(),[0],0,(0x7CE00000,0x7F60033E),PEM,PEM,print_fn=lambda *a:None)
seq=[c[0] for c in calls]
chk("V6 leg_swap stubbed: SWAP_OK, order pre,(run,inv)x3 per copy, 6 runs, 6 invs, 2 pres",
    swap["status"]=="SWAP_OK" and seq==["pre","run","inv","run","inv","run","inv","pre","run","inv","run","inv","run","inv"] and len(swap["recs"])==6, str(seq))
# verify failure -> no SWAP_OK, abort before R60
calls.clear()
def fail_verify(link,io,mod,guarded,chosen,code,pa,pem,print_fn=print,req_override=None):
    calls.append(("run",pa))
    if struct.unpack_from("<I",req_override,20)[0]==451: return ({"status":"PAYLOAD_REFUSED","payload_status":0xF0}, None)
    return ({"status":"OK","payload_status":1,"hook_restore":"PASS"}, None)
D.run_round=fail_verify
swap=D.leg_swap(object(),object(),object(),[0],0,(0x7CE00000,0x7F60033E),PEM,PEM,print_fn=lambda *a:None)
chk("V6 VERIFY failure -> SWAP_REFUSED (no SWAP_OK without VERIFY), R60 never armed",
    swap["status"]=="SWAP_REFUSED" and all(c[1]==0x7CE00000 for c in calls if c[0]=="run"))
# alias failure -> abort, verify never armed
calls.clear()
def fail_alias(link,io,mod,guarded,chosen,code,pa,pem,print_fn=print,req_override=None):
    calls.append(("run",pa)); return ({"status":"PAYLOAD_REFUSED","payload_status":0xF1}, None)
D.run_round=fail_alias
swap=D.leg_swap(object(),object(),object(),[0],0,(0x7CE00000,0x7F60033E),PEM,PEM,print_fn=lambda *a:None)
chk("V6 alias F1 -> SWAP_REFUSED after exactly 1 run (no VERIFY, no R60)",
    swap["status"]=="SWAP_REFUSED" and len([c for c in calls if c[0]=="run"])==1)
# invariant failure
D.run_round=stub_rr; D.live_slot_invariant=lambda *a,**k: False
swap=D.leg_swap(object(),object(),object(),[0],0,(0x7CE00000,0x7F60033E),PEM,PEM,print_fn=lambda *a:None)
chk("V6 live-slot invariant failure -> SWAP_LIVE_SLOT_FAIL", swap["status"]=="SWAP_LIVE_SLOT_FAIL")
# pre-arm failure -> zero runs
D.live_slot_invariant=stub_inv; D.pre_arm=lambda *a,**k: {"status":"PREARM_REFUSE"}
calls.clear()
swap=D.leg_swap(object(),object(),object(),[0],0,(0x7CE00000,0x7F60033E),PEM,PEM,print_fn=lambda *a:None)
chk("V6 pre-arm failure -> SWAP_PREARM_FAIL, zero swap rounds armed", swap["status"]=="SWAP_PREARM_FAIL" and not any(c[0]=="run" for c in calls))
D.pre_arm, D.run_round, D.live_slot_invariant = orig_pre, orig_rr, orig_inv
# pre_arm logic with stubbed _read_round: alias read present + fail-closed
seen=[]
def fake_read_round(mod,io,link,guarded,chosen,entries,print_fn=print):
    seen.append(list(entries))
    # entries: (va,len,desc) in order; build data: live slot, alias, span...
    out=b""
    for va,ln,desc in entries:
        if va==0x3F005F38: out+=struct.pack("<I",D.l1_word_for(0x7CE00000))
        elif va==D.ALIAS_SLOT_VA: out+=struct.pack("<I",0)
        else: out+=PEM[:ln] if ln<=451 else b"x"*ln
    # span entries are (pa,344) and (pa+344,107): PEM slices
    return ("READ_OK", out, True)
D._read_round=fake_read_round
# need span assembly: round1 = slot+alias+span344, round2=span107 starting at 344
def fake_read_round2(mod,io,link,guarded,chosen,entries,print_fn=print):
    seen.append(list(entries)); out=b""
    for va,ln,desc in entries:
        if va==0x3F005F38: out+=struct.pack("<I",D.l1_word_for(0x7CE00000))
        elif va==D.ALIAS_SLOT_VA: out+=struct.pack("<I",0)
        elif va==0x7CE00000: out+=PEM[:344]
        elif va==0x7CE00000+344: out+=PEM[344:]
    return ("READ_OK", out, True)
D._read_round=fake_read_round2
pre=D.pre_arm(object(),object(),object(),[0],0,0x7CE00000,PEM,print_fn=lambda *a:None)
chk("V6 pre_arm PASS (alias zero, live stock, span stock) and alias slot read BEFORE any swap round",
    pre["status"]=="PREARM_PASS" and any(e[0]==D.ALIAS_SLOT_VA for r in seen for e in r), str(pre))
def fake_alias_nonzero(mod,io,link,guarded,chosen,entries,print_fn=print):
    out=b""
    for va,ln,desc in entries:
        if va==0x3F005F38: out+=struct.pack("<I",D.l1_word_for(0x7CE00000))
        elif va==D.ALIAS_SLOT_VA: out+=struct.pack("<I",0x7CE15406)
        elif va==0x7CE00000: out+=PEM[:344]
        elif va==0x7CE00000+344: out+=PEM[344:]
    return ("READ_OK", out, True)
D._read_round=fake_alias_nonzero
pre=D.pre_arm(object(),object(),object(),[0],0,0x7CE00000,PEM,print_fn=lambda *a:None)
chk("V6 pre_arm alias NONZERO -> PREARM_REFUSE (req 1: stop)", pre["status"]=="PREARM_REFUSE" and pre["checks"]["alias_slot_zero"] is False)
import importlib; importlib.reload(D)  # restore _read_round binding is module-level name in D437; ensure no leakage
# .brn guard delegation: D.guard calls mod.brn_guard; run_round/_read_round in D437 call guard first (T-437 validated; verify textually)
src437=open(os.path.join(REPO,"scripts/patches/t437_session_driver.py")).read()
chk("V6 .brn guard: D437 run_round+_read_round call guard(mod...) before arm; D.guard delegates to brn_guard",
    src437.count("if not guard(mod, io")>=2 and "return mod.brn_guard(io, print_fn)" in open(os.path.join(REPO,"scripts/patches/t440_session_driver.py")).read())
# fake-link pop census (real leg_swap through fake transport)
try:
    import t440_fake as F
    ram={}
    F.plant_l1(ram)
    F.wr32_of(ram, D.REC_BASE+F.ZP_HOOK_OFF, F.ZP_WORKER)
    link=F.make_link(ram); mod,io,guarded,chosen=F.bootstrap(link)
    pops=[]
    orig_pop=link.pop
    def counting_pop():
        img=F.rd_bytes(ram,0x40E4EF10,512)
        hook=F.rd32_of(ram, D.REC_BASE+F.ZP_HOOK_OFF)
        kind="alias" if (hook==0x40E4EF10 and img[:464]==open(os.path.join(REPO,"build/payloads/t440_alias.bin"),"rb").read()) else ("verify" if (hook==0x40E4EF10 and img[:316]==open(os.path.join(REPO,"build/payloads/t437_verify.bin"),"rb").read()) else "vehicle")
        pops.append(kind); orig_pop()
    link.pop=counting_pop
    stock=open(os.path.join(REPO,"firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"),"rb").read()
    F.plant(ram,0x7CE00000,stock); F.plant(ram,0x7F60033E,stock)
    pem=bytes((i*11+7)&0xFF for i in range(451))
    swap=F.D.leg_swap(mod,io,link,guarded,chosen,(0x7CE00000,0x7F60033E),pem,stock,lambda *a:None)
    chk("V6 fake leg_swap SWAP_OK; armed pops: alias==4, verify==2, total pops==48 (16 composed rounds x3)",
        swap["status"]=="SWAP_OK" and pops.count("alias")==4 and pops.count("verify")==2 and len(pops)==48, f"pops={len(pops)} alias={pops.count('alias')} verify={pops.count('verify')}")
    chk("V6 fake end-state: alias 0, live slots stock, spans PEM",
        F.rd32_of(ram,0x3F004800)==0 and all(F.rd32_of(ram,0x3F004000+4*((pa>>20)&0xFFF))==F.D.l1_word_for(pa) for pa in (0x7CE00000,0x7F60033E)) and all(F.rd_bytes(ram,pa,451)==pem for pa in (0x7CE00000,0x7F60033E)))
except Exception as e:
    import traceback; traceback.print_exc(limit=3); chk("V6 fake pop census", False, str(e)[:160])

print(f"\nDRIVER-ATTACKS: {len(OKS)} PASS, {len(FAILS)} FAIL")
sys.exit(0 if not FAILS else 1)
