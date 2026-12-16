#!/usr/bin/env python3
"""T-434v U4: harvest+gating, status offset from bytes, session negatives (own re-derivation)."""
import os, sys, struct
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D
import t434_fake as F
import capstone
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} U4 {name} {note}")
    if cond: oks+=1
    else: fails+=1

# --- 1. status offset from SHIPPED BYTES (both phases str r3,[ip,#0x24], OUT=0x40E4EB00) ---
for p, tag in [("build/payloads/t433_swap_p1.bin","P1"),("build/payloads/t433_swap_p2.bin","P2")]:
    code=open(os.path.join(REPO,p),"rb").read()
    md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins=list(md.disasm(code, 0x40E4EF10))
    stores=[i for i in ins if i.mnemonic=="str" and "[ip, #0x24]" in i.op_str]
    chk(f"{tag} stores status at [ip,#0x24] (OUT+0x24)", len(stores)>=1, f"n={len(stores)} at {[hex(i.address) for i in stores]}")
    # OUT base: first ldr ip,[pc,#..] pool must be 0x40E4EB00
    import re
    first=ins[0]
    off=int(re.search(r"#(0x[0-9a-fA-F]+)", first.op_str).group(1),16)
    pool=first.address+8+off
    val=struct.unpack_from("<I",code,(pool-0x40E4EF10)//4*4)[0]
    chk(f"{tag} OUT base 0x40E4EB00", val==0x40E4EB00, hex(val))
    chk(f"{tag} has NO str at [ip,#0x20] as status (counter is +0x20, status +0x24 distinct)", all("[ip, #0x20]" not in i.op_str or "str" not in i.mnemonic for i in stores))
    # zero mrc (no CP15 read) confirms TTBR-invisible claim
    chk(f"{tag} zero mrc (no CP15)", sum(1 for i in ins if i.mnemonic=="mrc")==0)
src=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
chk("driver STATUS_OFF == 0x24", "STATUS_OFF = 0x24" in src)
chk("run_round reads OUT_OFF+0x20 block word[1] (== OUT+0x24)", "OUT_OFF + 0x20" in src and "status_words[1]" in src)

# --- 2. real hook_restore (not hardcoded) + abort on non-1 ---
chk("no restore_ok=True hardcode", "restore_ok=True" not in src)
chk("restore recorded from real result", 'rec["hook_restore"]' in src and 'rec["restore_ok"]' in src)
chk("run_round marks PAYLOAD_REFUSED on non-1", "PAYLOAD_REFUSED" in src and "payload_status != 1" in src)
chk("leg_swap aborts on non-OK + non-PASS restore", "SWAP_REFUSED" in src and "SWAP_RESTORE_FAIL" in src)

# --- 3. leg order: does real_run == design (R0->SCAN->REVERIFY->GONOGO->SWAP->REREAD)? ---
# extract real_run body order of leg calls
import re
m=re.search(r"def real_run.*?def main", src, re.S)
body=m.group(0)
order=[body.index("leg_r0"), body.index("leg_scan"), body.index("leg_reverify"), body.index("leg_gonogo"), body.index("leg_swap"), body.index("leg_reread")]
chk("real_run order R0<SCAN<REVERIFY<GONOGO<SWAP<REREAD", order==sorted(order), str(order))
# classify_hits called in real_run path (leg_scan)
chk("leg_scan calls classify_hits", "classify_hits(hits" in src)
# GONOGO LAST among new-address reads: REVERIFY before GONOGO in code
chk("REVERIFY code precedes GONOGO code in real_run", body.index("leg_reverify") < body.index("leg_gonogo"))
# PHASES constant order (dry_run print) vs execution: record
phas=re.search(r'PHASES = \[(.*?)\]', src, re.S).group(1)
print("INFO PHASES:", phas)
chk("PHASES constant matches execution order (REVERIFY before GONOGO)", phas.index("REVERIFY") < phas.index("GONOGO"), "MISMATCH -> stale PHASES")

# --- 4. own fake-link full session: nominal ---
# replicate t434-session world building (own copy, re-derived PAs)
R40,R60=0x7CE00000,0x7F60033E
STOCK=D.load_stock_pem()
def _mut(pem):
    alpha=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i in range(200,430):
        if pem[i] in alpha:
            for c in alpha:
                if c!=pem[i]:
                    cand=pem[:i]+bytes([c])+pem[i+1:]
                    if D._spki_ok(cand): return bytes(cand)
    raise AssertionError("no pos")
OWNER=_mut(STOCK)
chk("owner parse-valid != stock", D._spki_ok(OWNER) and OWNER!=STOCK)
def build(ram, second=False, gonogo=(1,1,0x6040,0,0,0x6040), r40=None, r60=None):
    F.plant_l1(ram)
    F.plant(ram, R40-64, b"\x00"*64); F.plant(ram, R40, r40 if r40 is not None else STOCK); F.plant(ram, R40+451, b"\x11"*256)
    F.plant(ram, R60-64, b"A"*64); F.plant(ram, R60, r60 if r60 is not None else STOCK); F.plant(ram, R60+451, b"B"*256)
    if second:
        P2=0x7CF00000; F.plant(ram, P2-64, b"\x00"*64); F.plant(ram, P2, STOCK); F.plant(ram, P2+451, b"\x11"*256)
    gate,result,blobA,state,mailbox,blobB=gonogo
    F.wr32_of(ram, 0x40E48C2C, gate); F.wr32_of(ram, 0x40E48C30, result); F.wr32_of(ram, 0x40E48D20, blobA)
    F.wr32_of(ram, 0x40E48D58, state); F.wr32_of(ram, 0x5FC04000, mailbox); F.wr32_of(ram, 0x5FC041B0, blobB)

# nominal (fake: shows wiring; live will differ due to U1 seeding defect - see counter-aware test below)
ram={}; build(ram)
link,codes=F.make_link(ram)
lines=[]
rc=D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lines.append)
chk("nominal fake session rc==0", rc==0, f"rc={rc} lines={lines[-3:]}")
chk("nominal spans==owner slots==stock", F.rd_bytes(ram,R40,451)==OWNER and F.rd_bytes(ram,R60,451)==OWNER and F.rd32_of(ram,0x3F004000+4*0x7CE)==0x7CE1D406 and F.rd32_of(ram,0x3F004000+4*0x7F6)==0x7F61D406)
toks=["leg R0","leg SCAN","leg REVERIFY (advisory)","leg GONOGO","leg SWAP","leg REREAD"]
pos=[next((i for i,ln in enumerate(lines) if ln.startswith(t)), -1) for t in toks]
chk("leg order observable in log", all(p>=0 for p in pos) and pos==sorted(pos), str(pos))
chk("classification harvested (PAGE/FRAGMENT logged)", any(ln.startswith("scan:") and str(R40) in ln and str(R60) in ln for ln in lines), str([ln for ln in lines if ln.startswith("scan:")]))
chk("completion line", any("session complete" in ln for ln in lines))

# --- negatives (own runs, same skeletons as prompt) ---
def run_neg(name, ram, expect_rc, extra=None):
    link,codes2=F.make_link(ram)
    rc2=D.real_run(F.FakeMod(), F.FakeIO(), link, OWNER, lambda *a: None)
    chk(f"negative {name} rc=={expect_rc}", rc2==expect_rc, f"rc={rc2}")
    return link,codes2,rc2

ram={}; build(ram, second=True)
link,codes2,rc2=run_neg("two-PAGE -> no arm (SCAN AMBIGUOUS)", ram, 7)
chk("two-PAGE: P1 never armed", F.rd_bytes(ram,0x40E4EF10,472)!=codes2["p1"])

ram={}; build(ram, gonogo=(1,0,0,0,0,0))
_,_,_=run_neg("NO-GO -> refuse", ram, 8)
chk("NO-GO: no swap", F.rd_bytes(ram,R40,451)==STOCK)

ram={}; build(ram)
link_n,codes_n=F.make_link(ram)
done={"hit":False}
def evict(link_, n):
    img=F.rd_bytes(link_.ram, 0x40E4EF10, 472)
    if img==codes_n["p1"] and not done["hit"]:
        done["hit"]=True; link_.ram[R40+100]^=0xFF
link_n.on_trigger.append(evict)
rc3=D.real_run(F.FakeMod(), F.FakeIO(), link_n, OWNER, lambda *a: None)
chk("in-gap corruption -> P2 F0 + slot restored (rc5)", rc3==5 and done["hit"] and F.rd32_of(ram,0x3F004000+4*0x7CE)==0x7CE1D406 and F.rd_bytes(ram,R60,451)==STOCK, f"rc={rc3} hit={done}")

ram={}; build(ram, r40=OWNER)
link4,codes4,rc4=run_neg("non-stock -> pre-arm refuse", ram, 6)
chk("non-stock: P1 not written", F.rd_bytes(ram,0x40E4EF10,472)!=codes4["p1"])

ram={}; F.plant_l1(ram)
link5,codes5=F.make_link(ram)
rec,_=D.run_round(link5, F.FakeIO(), F.FakeMod(), 0, codes5["p2"], R40, OWNER, lambda *a: None)
chk("P2-alone E1 -> PAYLOAD_REFUSED (never OK)", rec["status"]=="PAYLOAD_REFUSED" and rec["payload_status"]==0xE1, str(rec)[:160])
class Bad(F.FakeMod):
    def _zp_restore(self, io): return 0
ram2={}; F.plant_l1(ram2)
link6,codes6=F.make_link(ram2)
rec2,_=D.run_round(link6, F.FakeIO(), Bad(), 0, codes6["p1"], R40, OWNER, lambda *a: None)
chk("bad restore -> recorded FAIL", rec2["hook_restore"]=="FAIL", str(rec2)[:160])

# --- 5. COUNTER-AWARE live refutation: wrap fake to enforce seed+status ---
# Replace FakeLink.trigger's read_model with a counter-aware check: if counter != seed, no-op (status stays)
# This models live behavior that t434_fake ignores. Show nominal fails live.
class CounterAwareLink(F.FakeLink):
    def _read_model(self):
        # live: counter must be 0x5A5A0000 before trigger (driver seeds); otherwise payload no-ops
        if F.rd32_of(self.ram, 0x40E4EB20) != 0x5A5A0000:
            # no-op: leave status/data as-is (stale)
            return
        return super()._read_model()
    def _sweep_model(self):
        if F.rd32_of(self.ram, 0x40E4EB20) != 0x5A5A0000:
            return
        return super()._sweep_model()

ram={}; build(ram)
# need custom make_link with our class: replicate make_link but with CounterAwareLink
read_code=open(os.path.join(REPO,"build/payloads/t422_read_code.bin"),"rb").read()
sweep_code=open(os.path.join(REPO,"build/payloads/t424_sweep_code.bin"),"rb").read()
p1b=open(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"),"rb").read()
p2b=open(os.path.join(REPO,"build/payloads/t433_swap_p2.bin"),"rb").read()
clink=CounterAwareLink(ram, read_code, sweep_code, p1b, p2b)
rclive=D.real_run(F.FakeMod(), F.FakeIO(), clink, OWNER, lambda *a: None)
chk("counter-aware live nominal FAILS (refutation: _read_round never seeds)", rclive!=0, f"rc={rclive} (expected R0_FAIL=10)")

print(f"\nU4: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
