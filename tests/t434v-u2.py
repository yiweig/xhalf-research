#!/usr/bin/env python3
"""T-434v U2: stock-PEM wiring both directions + fail-closed loader."""
import os, sys, struct, hashlib
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D
import t434_fake as F
fails=0; oks=0
def chk(name, cond, note=""):
    global fails, oks
    print(f"{'PASS' if cond else 'FAIL'} U2 {name} {note}")
    if cond: oks+=1
    else: fails+=1

src=open(os.path.join(REPO,"scripts/patches/t433_session_driver.py")).read()
# placeholder: check for an actual assignment "stock_pem = owner_pem" as code (exclude comments/docstrings/def lines, exclude the historical-note mention)
assign_lines=[ln.strip() for ln in src.splitlines() if ln.strip().startswith("stock_pem = owner_pem") or ln.strip().startswith("stock_pem=owner_pem")]
chk("placeholder stock_pem=owner_pem deleted (no code assignment)", len(assign_lines)==0, str(assign_lines)[:120])
# historical mention remains only in the load_stock_pem docstring (expected, not an assignment)
chk("historical mention only in docstring line", "stock_pem = owner_pem" in src and "placeholder" in src.lower())
chk("real_run calls load_stock_pem", "load_stock_pem()" in src)
# ensure pre_arm contrast is stock (span_vs_stock compares to pem_stock param which real_run loads from stock)
chk("pre_arm compares span to pem_stock param", "span_vs_stock" in src and "pem_stock" in src)

STOCK=D.load_stock_pem()
chk("load_stock_pem returns stock 451B", STOCK is not None and len(STOCK)==451)
chk("stock sha 51527686...", STOCK is not None and D._sha(STOCK)==D.STOCK_PEM_SHA and D.STOCK_PEM_SHA.startswith("51527686"))
chk("stock file is the pinned etc/.bpub.pem bytes", open(os.path.join(REPO, D.STOCK_PEM_REL),"rb").read()==STOCK)

# fail-closed: wrong length / wrong hash must refuse (simulate by monkey patching open? directly test logic)
# load_stock_pem checks len+sha; verify the checks exist
chk("loader checks length 451 + sha pinned", "len(pem) != 451" in src and "_sha(pem) != STOCK_PEM_SHA" in src)
# verify real_run fail-closed on None
chk("real_run refuses rc6 if stock unpinnable", "stock PEM unpinnable" in src and "return 6" in src)

# BOTH directions via fake pre_arm (counter-blind fake: shows wiring, not live seeding)
OWNER=bytearray(STOCK); OWNER[200]^=0x01; OWNER=bytes(OWNER)
chk("mutated owner != stock", OWNER!=STOCK)

def fake_prearm(pa, span_bytes, stock_arg):
    ram={}; F.plant_l1(ram); F.plant(ram, pa, span_bytes)
    link,codes=F.make_link(ram)
    return D.pre_arm(F.FakeMod(), F.FakeIO(), link, 0, pa, stock_arg, lambda *a: None)

for pa, tag in [(0x7CE00000,"R40"),(0x7F60033E,"R60")]:
    r=fake_prearm(pa, STOCK, STOCK)
    chk(f"PREARM_PASS on stock span {tag}", r.get("status")=="PREARM_PASS", str(r)[:120])
    r2=fake_prearm(pa, OWNER, STOCK)
    chk(f"PREARM_REFUSE on non-stock span {tag}", r2.get("status")=="PREARM_REFUSE" and r2["checks"]["span_vs_stock"]==False, str(r2)[:150])
    # swapped-args control: if driver compared to owner (old bug), stock span would REFUSE
    r3=fake_prearm(pa, STOCK, OWNER)
    chk(f"control: stock span vs owner contrast REFUSEs {tag} (old bug direction)", r3.get("status")=="PREARM_REFUSE", str(r3)[:120])

# mutant/address gate: single-byte span corruption must flip PASS->REFUSE (compare bites on BASE not branch)
r4=fake_prearm(0x7CE00000, STOCK[:200]+bytes([STOCK[200]^0xFF])+STOCK[201:], STOCK)
chk("mutant: 1-byte span corruption -> PREARM_REFUSE (compare bites)", r4.get("status")=="PREARM_REFUSE", str(r4)[:120])

# slot mutant: corrupt slot word -> REFUSE via slot_vs_held (address/base, not branch)
ram={}; F.plant_l1(ram); F.plant(ram, 0x7CE00000, STOCK)
F.wr32_of(ram, 0x3F004000+4*0x7CE, 0x7CE1D407)  # stock+1
link,codes=F.make_link(ram)
r5=D.pre_arm(F.FakeMod(), F.FakeIO(), link, 0, 0x7CE00000, STOCK, lambda *a: None)
chk("mutant: held slot +1 -> PREARM_REFUSE (slot compare bites)", r5.get("status")=="PREARM_REFUSE" and r5["checks"]["slot_vs_held"]==False, str(r5)[:160])

print(f"\nU2: {oks} PASS, {fails} FAIL")
sys.exit(0 if fails==0 else 1)
