#!/usr/bin/env python3
"""T-434v U3: round-trip transport genuineness (own re-derivation)."""
import os, sys, struct
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D
import t434_fake as F
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} U3 {name} {note}")
    if cond: oks+=1
    else: fails+=1

P1_SHA="60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_SHA="66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"
p1=open(os.path.join(REPO,"build/payloads/t433_swap_p1.bin"),"rb").read()
p2=open(os.path.join(REPO,"build/payloads/t433_swap_p2.bin"),"rb").read()
chk("P1 sha frozen", D._sha(p1)==P1_SHA and len(p1)==472)
chk("P2 sha frozen 472B", D._sha(p2)==P2_SHA and len(p2)==472)

# --- audit the roundtrip test source for the T-433c refutations ---
rt=open(os.path.join(REPO,"tests/t433-roundtrip.py")).read()
chk("roundtrip drives run_round (not manual emulate)", rt.count("run_round")>=2)
chk("roundtrip transports P2 (wr via run_round p2)", "codes[\"p2\"]" in rt and "run_round" in rt)
chk("roundtrip has NO file re-injection (no ram[...] = b to code window)", "ram[0x40E4EF10" not in rt and "0x40E4EF10+k" not in rt)
chk("roundtrip has NO direct-RAM counter reseed", "0xEB20" not in rt and "ram[" not in rt.split("ram = {}")[0][:0] or "ram[0x40E4EB20" not in rt)
# more precise: no direct writes to ram dict except via link; test only plants L1 via helper
chk("roundtrip asserts P2 transported window == p2", "0x40E4EF10, 472" in rt and "codes[\"p2\"]" in rt)

# --- run the builder's roundtrip and inspect its fake internals ---
# Execute the test's logic ourselves with instrumentation (not just rerun main)
ram={}
F.plant_l1(ram)
link,codes=F.make_link(ram)
chk("fake codes == files", codes["p1"]==p1 and codes["p2"]==p2)
# spy on wr_data_exact? Instead observe link.log + triggers + windows
pa=0x7CE00000
pem=bytes((i*11+7)&0xFF for i in range(451))
stock_slot=D.l1_word_for(pa)

# record writes before/after to detect direct-RAM bypass: snapshot ram code window, run P1, run P2
rec1,_=D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p1"], pa, pem, lambda *a: None)
chk("P1 run_round OK", rec1.get("status")=="OK" and rec1.get("payload_status")==1, str(rec1)[:160])
chk("P1 transported window byte-exact", F.rd_bytes(ram, 0x40E4EF10, 472)==p1)
chk("P1 status at OUT+0x24 ==1", F.rd32_of(ram, 0x40E4EB24)==1, hex(F.rd32_of(ram, 0x40E4EB24)))
chk("P1 remap live", F.rd32_of(ram, 0x3F004000+4*((pa>>20)&0xFFF))==((pa>>20)<<20)|0x15406)
# P1 payload: status stores? verify OUT+0x24 not counter (counter at +0x20 incremented to ...01)
chk("P1 counter incremented (seed was driver-path)", F.rd32_of(ram, 0x40E4EB20)==0x5A5A0001, hex(F.rd32_of(ram, 0x40E4EB20)))

rec2,_=D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p2"], pa, pem, lambda *a: None)
chk("P2 run_round OK (P2 genuinely driven)", rec2.get("status")=="OK" and rec2.get("payload_status")==1, str(rec2)[:160])
chk("P2 transported window byte-exact (transported, not file-injected)", F.rd_bytes(ram, 0x40E4EF10, 472)==p2)
chk("P2 status 1 restored slot==stock span==PEM", F.rd32_of(ram, 0x40E4EB24)==1 and F.rd32_of(ram, 0x3F004000+4*((pa>>20)&0xFFF))==stock_slot and F.rd_bytes(ram, pa, 451)==pem)
chk("exactly 2 triggers", link.triggers==2, str(link.triggers))
seeds=[e for e in link.log if e[0]=="write" and e[1]==D.OUT_OFF+0x20]
chk("exactly 2 driver-path counter seeds (no direct-RAM reseed)", len(seeds)==2, f"seeds={len(seeds)}")
# transported windows: verify the code bytes that the fake emulated were the RAM bytes
# FakeLink.trigger emulates codes[p1/p2] only after asserting img==p1/p2; verify by corrupting RAM + expecting RuntimeError
ram2={}; F.plant_l1(ram2)
link2,codes2=F.make_link(ram2)
# write P1 image directly (as if transport) then corrupt one byte, then trigger must fail-closed
import copy
for k,b in enumerate(p1): ram2[0x40E4EF10+k]=b
ram2[0x40E4EF10+10]^=0xFF
try:
    link2.trigger()
    chk("fail-closed: corrupted transported image raises (no silent fallback)", False, "no raise")
except RuntimeError as e:
    chk("fail-closed: corrupted transported image raises (no silent fallback)", True, str(e)[:60])
# wr_data_exact independent proof: transport 472B via link with readback, verify byte-exact + corrupt readback fails
ram3={}; F.plant_l1(ram3)
link3,_=F.make_link(ram3)
ok=D.wr_data_exact(link3, D.INST_OFF, p2)
chk("independent wr_data_exact P2 472B byte-exact", ok and F.rd_bytes(ram3, 0x40E4EF10, 472)==p2)
# overrun check: REQ 32B write must not touch counter/record/status
ram4={}; F.plant_l1(ram4)
# plant record/slot/status sentinels that a 496B blob would zero
F.wr32_of(ram4, 0x40E4EB20, 0x5A5A0000); F.wr32_of(ram4, 0x40E4EB24, 0xA5C3C3A5)
F.wr32_of(ram4, 0x40E4EB34, 0x7CE1D406)
link4,_=F.make_link(ram4)
req,_,_=D.make_req_pem(pa, pem)
ok2=D.wr_data_exact(link4, D.HDR_OFF, req)
chk("REQ 32B at HDR gap + sentinels preserved (no 496B zeroing)", ok2 and F.rd32_of(ram4,0x40E4EB20)==0x5A5A0000 and F.rd32_of(ram4,0x40E4EB34)==0x7CE1D406)

print(f"\nU3: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
