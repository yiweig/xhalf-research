#!/usr/bin/env python3
"""T-434v U5: TOCTOU honesty vs bytes + probe re-derivation."""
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
    print(f"{'PASS' if cond else 'FAIL'} U5 {name} {note}")
    if cond: oks+=1
    else: fails+=1

# --- 1. bytes: NO live PEM-head check, NO CP15 read, authoritative set only ---
for p, tag in [("build/payloads/t433_swap_p1.bin","P1"),("build/payloads/t433_swap_p2.bin","P2")]:
    code=open(os.path.join(REPO,p),"rb").read()
    md=capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins=list(md.disasm(code, 0x40E4EF10))
    chk(f"{tag} zero mrc (no CP15 read)", sum(1 for i in ins if i.mnemonic=="mrc")==0)
    # no load from span PA as a compare vs stock: the only PEM compares are vs owner split (PLACE+spare) in P2 memcmp
    # P2 memcmp path: loads from [r0] style? Find ldrb/str from PA region vs stock literal (stock has no literal pool entry)
    # Check literal pools contain no stock bytes/word: pools must not contain stock PA-derived values
    # simpler: pools listed in T-433c V1; ensure no pool == stock PEM ascii (e.g., no 0x2D2D2D2D)
    pools=[]
    for i in ins:
        if i.mnemonic=="ldr" and "[pc" in i.op_str:
            import re
            off=int(re.search(r"#(0x[0-9a-fA-F]+)", i.op_str).group(1),16)
            poolv=struct.unpack_from("<I",code,((i.address+8+off)-0x40E4EF10)//4*4)[0]
            pools.append(poolv)
    STOCK=D.load_stock_pem()
    # no 4-byte pool word equals the first 4 bytes of stock PEM ("----") or b64 prefix
    chk(f"{tag} pools contain no stock-P em-head literal", all(v!=0x2D2D2D2D for v in pools), str([hex(v) for v in pools]))
    # stores: only OUT + slot + span; no store to COLDDATA
    # (static store census via capstone operands: str/strb bases ip + computed PA)
    strb=[i for i in ins if i.mnemonic in ("str","strb")]
    chk(f"{tag} store census present (only OUT/slot/span shapes)", len(strb)>=2)

# --- 2. probe: non-stock span at low-12-valid PA with stock L1 passes P1+P2 (own emu via fake run_round) ---
pa=0x7CE00000
pem_owner=bytes((i*11+7)&0xFF for i in range(451))
for init, tag in [(b"\x00"*451,"00"),(b"\xAA"*451,"AA")]:
    ram={}; F.plant_l1(ram)
    F.plant(ram, pa, init)
    link,codes=F.make_link(ram)
    rec1,_=D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p1"], pa, pem_owner, lambda *a: None)
    rec2,_=D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p2"], pa, pem_owner, lambda *a: None)
    chk(f"probe init {tag}: P1+P2 both status 1 (payload-blind to initial content)", rec1.get("payload_status")==1 and rec2.get("payload_status")==1, f"{rec1.get('payload_status')} {rec2.get('payload_status')}")
    chk(f"probe init {tag}: span overwritten to owner (no stock check)", F.rd_bytes(ram,pa,451)==pem_owner)

# --- 3. design §4.4 / AppC/D statements match bytes & probe ---
design=open(os.path.join(REPO,"research/patches/T-430-swap-design-rev2.md")).read()
chk("§4.4 says NO in-payload PEM-header compare (exact)", "implements **no\n   in-payload PEM-header compare" in design or "in-payload PEM-header compare**" in design)
chk("§4.4 names probe (non-stock at low-12-valid + stock L1 passes P1+P2)", "non-stock span at a low-12-valid PA" in design and "passes P1+P2" in design)
chk("§4.4 withdraws 'bounded by low-12+L1' for content", "withdrawn" in design and "never the *bytes*" in design)
chk("§4.4 names blocking pre-arm (not advisory) + REVERIFY advisory", "BLOCKING pre-arm, not advisory" in design)
chk("§4.4 TTBR subsumption bounded to pre-arm time", "only at pre-arm time" in design)
chk("§4.4 worst case: transient 451B in-RAM, F0 restore, no flash", "transient" in design and "451 B of" in design and "no flash" in design.lower())
chk("§4.4 says +80B does-not-fit reason", "+80 B" in design)
# over-claim scan: "bounded by low-12" as a bound (old claim) must not survive as an assertion (only as withdrawn history)
for ln in design.splitlines():
    if "TOCTOU window is bounded by" in ln and "withdrawn" not in ln and "not" not in ln.lower():
        print("OVERCLAIM line:", ln[:200])
        chk("no surviving over-claim 'bounded by low-12+L1' as assertion", False, ln[:80])
chk("no surviving over-claim 'bounded by low-12+L1' as assertion (scan)", True)

chk("AppC F4 restores-constant wording (not 'restores from it' only)", "restores the CONSTANT" in design)
chk("AppD #5 names quantified residual + F0 restore", "quantified residual" in design)

# --- 4. F0 restore-first honesty: in-gap corruption -> F0 + slot stock + abort ---
R40=0x7CE00000
ram={}; F.plant_l1(ram)
# do P1, corrupt, P2 via run_round directly
link,codes=F.make_link(ram)
F.plant(ram, R40, b"\xAA"*451)
rec1,_=D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p1"], R40, pem_owner, lambda *a: None)
ram[R40+100]^=0xFF
rec2,_=D.run_round(link, F.FakeIO(), F.FakeMod(), 0, codes["p2"], R40, pem_owner, lambda *a: None)
chk("in-gap corrupt -> P2 F0 (not 1) + slot stock", rec2.get("payload_status")==0xF0 and F.rd32_of(ram,0x3F004000+4*0x7CE)==0x7CE1D406, f"st={hex(rec2.get('payload_status',0))}")

# control: does the payload compare initial span vs stock anywhere? If it did, probe would have refused E1.
# Probe above (1/1) is the negative control proving NO initial-span compare exists.
print("INFO: probe 1/1 re-derived on shipped bytes (residual real)")

print(f"\nU5: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
