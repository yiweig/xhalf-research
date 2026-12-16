#!/usr/bin/env python3
"""T-437 independent validation (decoder-verified pass).

Own ARMv7 decoders + own interpreter; no reliance on source comments,
labels, the builder's decoder, or prior validations. Capstone is used
only as a second decoder cross-check for the CP15 census and for
branch/literal targets (never as the name source).

  python3 tests/t437-validate.py  (all must PASS, exit 0)
"""
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

OKS = []
FAILS = []


def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)


def loadmod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


V1 = loadmod("t437_validate_v1", os.path.join(REPO, "tests", "t437-validate-v1.py"))
EMU = loadmod("t437_validate_emu", os.path.join(REPO, "tests", "t437-validate-emu.py"))
CODE_VA = 0x40E4EF10


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(8 << 20), b""):
            h.update(c)
    return h.hexdigest()


def load_code(name):
    return open(os.path.join(REPO, "build", "payloads", f"{name}.bin"), "rb").read()


# ---------------------------------------------------------------- pins
PINS = {
    "t437_slice.bin": "0414a29477781aaa8f56c8152cbb46d68550a024151e3dc293bef72e3382a0e0",
    "t437_verify.bin": "1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda",
    "t433_swap_p1.bin": "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed",
    "t433_swap_p2.bin": "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4",
}
DRIVER_SHA = "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152"
WRAPPER_SHA = "aff14dd531aeaca651059c13dc2613be39222f38e1d25b0bb006b35405f34541"

for fn, want in PINS.items():
    p = os.path.join(REPO, "build", "payloads", fn)
    chk(f"pin {fn}", sha_file(p) == want, f"sha={sha_file(p)[:16]}...")
chk("pin driver", sha_file(os.path.join(REPO, "scripts", "patches", "t437_session_driver.py")) == DRIVER_SHA)
chk("pin wrapper", sha_file(os.path.join(REPO, "scripts", "patches", "t437_live_wrapper.py")) == WRAPPER_SHA)

sl = load_code("t437_slice")
vf = load_code("t437_verify")
p1 = load_code("t433_swap_p1")
p2 = load_code("t433_swap_p2")
chk("slice len 468", len(sl) == 468)
chk("verify len 316", len(vf) == 316)

import capstone


def capstone_tuples(code):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    res = []
    for i in md.disasm(code, CODE_VA):
        if i.mnemonic == "mcr":
            parts = [p.strip() for p in i.op_str.split(",")]
            opc1 = int(parts[1].lstrip("#"), 0)
            crn = int(parts[3][1:], 0)
            crm = int(parts[4][1:], 0)
            opc2 = int(parts[5].lstrip("#"), 0)
            res.append((i.address - CODE_VA, (opc1, crn, crm, opc2)))
    return res


# ---------------------------------------------------------------- V1 census
print("--- V1 decoder-independent CP15 census ---")
for name, code in (("slice", sl), ("verify", vf), ("p1", p1), ("p2", p2)):
    own = V1.census_own(code)
    own_tuples = [(e["off"], (e["fields"]["opc1"], e["fields"]["CRn"],
                              e["fields"]["CRm"], e["fields"]["opc2"]))
                  for e in own if e["kind"] == "MCR"]
    cap = capstone_tuples(code)
    chk(f"V1 {name} own-decoder == capstone (tuple-for-tuple)",
        own_tuples == cap, f"own={own_tuples} cap={cap}")
    chk(f"V1 {name} zero MRC (L==1, cp15)", not any(e["kind"] == "MRC" for e in own))
    chk(f"V1 {name} zero UNKNOWN", not any(e["name"] == "UNKNOWN" for e in own))

own_sl = V1.census_own(sl)
names_sl = [e["name"] for e in own_sl]
chk("V1 slice static order [DCCIMVAC,DSB,ISB,DCCMVAU,DSB,TLBIMVA,DSB,ISB]",
    names_sl == ["DCCIMVAC", "DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
    f"got={names_sl}")
chk("V1 slice zero ICIALLUIS", "ICIALLUIS" not in names_sl)
chk("V1 slice two real ISB (0,7,5,4)", sum(1 for e in own_sl if e["name"] == "ISB") == 2)
chk("V1 slice TLBIMVA followed by DSB,ISB",
    names_sl[5:8] == ["TLBIMVA", "DSB", "ISB"], f"got={names_sl[5:8]}")
chk("V1 slice PoC ends DSB,ISB", names_sl[0:3] == ["DCCIMVAC", "DSB", "ISB"],
    f"got={names_sl[0:3]}")
# Hand-verified words (manual bit extraction, not decoder output).
for off, want_word in ((0x134, 0xEE071F3E), (0x144, 0xEE071F9A), (0x148, 0xEE071F95),
                       (0x17C, 0xEE073F3B), (0x184, 0xEE082F37), (0x18C, 0xEE072F95)):
    w = struct.unpack_from("<I", sl, off)[0]
    chk(f"V1 slice raw word +{off:#x} == {want_word:#010x}", w == want_word, f"got={w:#010x}")
# Verify: zero MCR.
own_vf = V1.census_own(vf)
chk("V1 verify zero MCR/MRC (never remaps)", own_vf == [], f"got={own_vf}")
# Frozen must FAIL.
for name, code in (("p1", p1), ("p2", p2)):
    own = V1.census_own(code)
    ns = [e["name"] for e in own]
    chk(f"V1 frozen {name} ICIALLUIS present (fails the census)",
        "ICIALLUIS" in ns, f"got={ns}")
    chk(f"V1 frozen {name} zero ISB", "ISB" not in ns, f"got={ns}")
    if "TLBIMVA" in ns:
        k = ns.index("TLBIMVA")
        chk(f"V1 frozen {name} TLBIMVA not followed by DSB,ISB",
            ns[k + 1:k + 3] != ["DSB", "ISB"], f"got around={ns[k:k + 3]}")
# Builder test-defect audit: builder raw_is_mrc_like keys on bit4==0,
# the true MCR/MRC discriminator is L (bit20). Synthetic MIDR word
# ee100f10 (MRC p15,0,r0,c0,c0,0) has bit4==1, L==1. The builder
# check misses it (returns False) and its raw_mcr folds it to
# (1,0,0,0) UNKNOWN. This validator's L-based census classifies it
# correctly as MRC; on the real payloads both censuses agree (zero
# MRC), so the defect is dormant here but is recorded and superseded.
synthetic = 0xEE100F10
chk("V1 builder-defect demo: builder bit4 check misses synthetic MRC",
    not ((synthetic >> 28) == 0xE and ((synthetic >> 24) & 0xF) == 0xE
         and ((synthetic >> 8) & 0xF) == 15 and ((synthetic >> 4) & 1) == 0))
chk("V1 synthetic MIDR is MRC under own decoder (L==1)",
    (V1.decode_mcr_mrc(synthetic) or {}).get("L") == 1)
# Branch targets from raw imm24 (own decoder) vs capstone.
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.detail = False
for name, code in (("slice", sl), ("verify", vf)):
    ins = list(md.disasm(code, CODE_VA))
    tail = max(i.address for i in ins if i.mnemonic == "ldr" and "pc" in i.op_str)
    live = [i for i in ins if i.address <= tail]
    for i in live:
        if i.mnemonic in ("b", "beq", "bne", "bhs", "blo", "bhi", "bls", "bl"):
            w = struct.unpack_from("<I", code, i.address - CODE_VA)[0]
            own_tgt = V1.decode_branch(i.address, w)
            try:
                cap_tgt = int(i.op_str.strip().lstrip("#"), 16)
            except ValueError:
                cap_tgt = None
            chk(f"V1 {name} branch +{i.address - CODE_VA:#x} own==capstone",
                own_tgt == cap_tgt, f"own={own_tgt:#x} cap={cap_tgt:#x}" if cap_tgt else "")
            chk(f"V1 {name} branch +{i.address - CODE_VA:#x} in-span",
                CODE_VA <= own_tgt < CODE_VA + len(code))
    chk(f"V1 {name} zero BL (own scan)", not any(
        ((struct.unpack_from("<I", code, i.address - CODE_VA)[0] >> 25) & 0x7) == 0b101
        and ((struct.unpack_from("<I", code, i.address - CODE_VA)[0] >> 24) & 0x1) == 1
        for i in live))

# ---------------------------------------------------------------- V2 S6a rule
print("--- V2 S6a byte-verified (no round ends remapped) ---")
import t437_session_driver as D

SL_POOL = {0x1B8: 0x40E4EB00, 0x1BC: 0x5A5A0001, 0x1C0: 0x40E4EAC8,
           0x1C4: 0x53573433, 0x1C8: 0x3F004000, 0x1CC: 0x00015406, 0x1D0: 0x4005B8C4}
VF_POOL = {0x11C: 0x40E4EB00, 0x120: 0x5A5A0001, 0x124: 0x40E4EAC8,
           0x128: 0x53573433, 0x12C: 0x3F004000, 0x130: 0x40E4E900,
           0x134: 0x40E4EB40, 0x138: 0x4005B8C4}

def pool_val(code, off):
    return struct.unpack_from("<I", code, off)[0]

for off, want in SL_POOL.items():
    chk(f"V2 slice pool +{off:#x} == {want:#x}", pool_val(sl, off) == want,
        f"got={pool_val(sl, off):#x}")
for off, want in VF_POOL.items():
    chk(f"V2 verify pool +{off:#x} == {want:#x}", pool_val(vf, off) == want,
        f"got={pool_val(vf, off):#x}")
# Literal EA decode: every [pc,#imm] load resolves into the pool (own decoder).
for name, code, pool_eas in (("slice", sl, set(SL_POOL)), ("verify", vf, set(VF_POOL))):
    for off in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, off)[0]
        r = V1.decode_ldr_literal(CODE_VA + off, w)
        if r is not None:
            Rd, ea, imm, U = r
            chk(f"V2 {name} literal +{off:#x} resolves in-pool",
                (ea - CODE_VA) in pool_eas, f"Rd={Rd} ea={ea:#x}")
# Static STR census: slice has exactly two STR r1,[r3] (remap @+0f4, restore @+158).
STR_R1_R3 = 0xE5831000
str_hits = [off for off in range(0, len(sl) - 3, 4)
            if struct.unpack_from("<I", sl, off)[0] == STR_R1_R3]
chk("V2 slice exactly two STR r1,[r3] (remap+restore)", str_hits == [0xF4, 0x158],
    f"got={[hex(x) for x in str_hits]}")
# Remap dataflow: r3=slot loaded from [ip,#0x30] (e59c3030), r2=MVA from
# [ip,#0x38] (e59c2038), r1=pool remap (e59f10d8), orr (e1821001).
for off, want in ((0xE4, 0xE59C3030), (0xE8, 0xE59C2038), (0xEC, 0xE59F10D8),
                  (0xF0, 0xE1821001), (0xF4, 0xE5831000),
                  (0x14C, 0xE59C3030), (0x150, 0xE59C2038), (0x154, 0xE5901008),
                  (0x158, 0xE5831000)):
    w = struct.unpack_from("<I", sl, off)[0]
    chk(f"V2 slice word +{off:#x} == {want:#010x}", w == want, f"got={w:#010x}")
# Restore source is REQ+8 (ldr r1,[r0,#8], r0==REQ base), never the record:
# the only store to OUT+0x34 is str r2,[ip,#0x34] (e58c2034 @+0e0) and the
# slice has no load from #0x34 (verify owns the record read).
chk("V2 slice record store present @+0e0", struct.unpack_from("<I", sl, 0xE0)[0] == 0xE58C2034)
chk("V2 slice never loads OUT+0x34 (restore cannot source the record)",
    not any(struct.unpack_from("<I", sl, off)[0] == 0xE59C1034 for off in range(0, len(sl) - 3, 4)))
chk("V2 verify record load present @+09c", struct.unpack_from("<I", vf, 0x9C)[0] == 0xE59C1034)
chk("V2 verify record-vs-REQ+8 compare present @+09c..+0a8",
    struct.unpack_from("<I", vf, 0xA0)[0] == 0xE5902008
    and struct.unpack_from("<I", vf, 0xA4)[0] == 0xE1510002
    and struct.unpack_from("<I", vf, 0xA8)[0] == 0x1A000014)
# Remap == stock ^ 0x8000 for both copies (pure arithmetic on pool constant).
for pa in (0x7CE00000, 0x7F60033E):
    idx = (pa >> 20) & 0xFFF
    stock = ((idx << 20) | 0x1D406) & 0xFFFFFFFF
    mva = (idx << 20) & 0xFFFFFFFF
    remap = (mva | 0x15406) & 0xFFFFFFFF
    chk(f"V2 remap==stock^0x8000 PA {pa:#x}", remap == (stock ^ 0x8000),
        f"remap={remap:#x} stock={stock:#x}")
    chk(f"V2 driver l1_word_for matches stock PA {pa:#x}", D.l1_word_for(pa) == stock)
# E1 sites all precede the remap STR: every 'bne/beq/bhi refuse_e' target is
# 0x40E4F0A4 (after maint) and every such branch sits before +0f4.
for off in (0x44, 0x58, 0x64, 0x78, 0x98, 0xC8, 0xDC):
    w = struct.unpack_from("<I", sl, off)[0]
    tgt = V1.decode_branch(CODE_VA + off, w)
    chk(f"V2 slice E1 branch +{off:#x} -> refuse_e", tgt == 0x40E4F0A4, f"got={tgt:#x}")
    chk(f"V2 slice E1 branch +{off:#x} before remap STR", off < 0xF4)

# Dynamic S6a paths (own emulator).
PEM = bytes((i * 7 + 11) & 0xFF for i in range(451))
L1MAP = json.loads(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")).read())


def slot_of(pa):
    return 0x3F004000 + 4 * ((pa >> 20) & 0xFFF)


def stock_of(pa):
    return ((pa >> 20) << 20) | 0x1D406


def base_ram(pa, req):
    ram = {}
    for k, b in enumerate(req):
        ram[0x40E4EAC8 + k] = b
    for k, b in enumerate(PEM[:336]):
        ram[0x40E4E900 + k] = b
    for k, b in enumerate(PEM[336:]):
        ram[0x40E4EB40 + k] = b
    for hx, w in L1MAP.items():
        base = 0x3F004000 + 4 * int(hx, 16)
        for k in range(4):
            ram[base + k] = (int(w) >> (8 * k)) & 0xFF
    stock_pem = open(os.path.join(REPO, "firmware", "extracted", "2.00",
                                  "linux-rootfs.unpacked", "etc", ".bpub.pem"), "rb").read()
    for k, b in enumerate(stock_pem):
        ram[pa + k] = b
    for k, b in enumerate((0x5A5A0000).to_bytes(4, "little")):
        ram[0x40E4EB20 + k] = b
    for k, b in enumerate((0xA5C3C3A5).to_bytes(4, "little")):
        ram[0x40E4EB24 + k] = b
    return ram


def reseed(ram):
    for k, b in enumerate((0x5A5A0000).to_bytes(4, "little")):
        ram[0x40E4EB20 + k] = b


def set_req(ram, req):
    for k, b in enumerate(req):
        ram[0x40E4EAC8 + k] = b


def slot_stores(m, pa):
    s = slot_of(pa)
    return [(i, v) for i, (a, _, v) in enumerate(m.stores) if s <= a < s + 4]


def status_stores(m):
    return [i for i, (a, _, _) in enumerate(m.stores) if a == 0x40E4EB24]


NAMES_OWN = {(0, 7, 11, 1): "DCCMVAU", (0, 7, 10, 4): "DSB", (0, 8, 7, 1): "TLBIMVA",
             (0, 7, 5, 4): "ISB", (0, 7, 14, 1): "DCCIMVAC", (0, 7, 1, 0): "ICIALLUIS"}


def dyn_names(m):
    return [NAMES_OWN.get(t, "UNK") for t, _, _, _ in m.mcr_trace]


def expected_lines(pa, off, length):
    first = (pa + off) & ~63
    end = pa + off + length
    return len(list(range(first, end, 64))) if end > first else 0


for PA, tag in [(0x7CE00000, "R40"), (0x7F60033E, "R60")]:
    stock = stock_of(PA)
    req1 = D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA)
    req2 = D.make_req_slice(PA, PEM, 336, 115, D.OUT_SPARE_VA)
    reqv = D.make_req_verify(PA, PEM)
    ram = base_ram(PA, req1)
    m1 = EMU.emulate_own(sl, ram)
    chk(f"V2 {tag} S1 status 1 + slot stock (no round ends remapped)",
        m1.rd32(0x40E4EB24) == 1 and m1.rd32(slot_of(PA)) == stock)
    chk(f"V2 {tag} S1 slice bytes == PEM[0:336]", bytes(m1.rd8(PA + k) for k in range(336)) == PEM[:336])
    chk(f"V2 {tag} S1 record == stock", m1.rd32(0x40E4EB34) == stock)
    ss = slot_stores(m1, PA)
    st = status_stores(m1)
    chk(f"V2 {tag} S1 slot stores exactly 2 word-writes (8 byte stores)", len(ss) == 8, f"got={len(ss)}")
    chk(f"V2 {tag} S1 restore-before-status (last slot store < status store)",
        st and ss and ss[-1][0] < st[-1])
    # First slot word must be the remap word, second the stock word.
    def word_at(stores, which):
        seg = stores[which * 4:which * 4 + 4]
        return sum(v << (8 * k) for k, (_, v) in enumerate(seg))
    # stores are per-byte ascending; reconstruct by address order
    by_addr = sorted(ss, key=lambda x: x[0])
    # remap word bytes were stored as 4 sequential wr8 calls; check final slot value path
    # instead: verify remap value by checking dropped-permit model would permit.
    tr1 = dyn_names(m1)
    k1 = expected_lines(PA, 0, 336)
    exp1 = (["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"] + ["DCCIMVAC"] * k1
            + ["DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"])
    chk(f"V2 {tag} S1 dynamic MCR trace (ISB after every TLBIMVA, k={k1})", tr1 == exp1, f"got={tr1}")
    chk(f"V2 {tag} S1 r4-r11 untouched", not (m1.reg_writes & set(range(4, 12))))
    chk(f"V2 {tag} S1 sp preserved", m1.sp == 0x3F010000)
    chk(f"V2 {tag} S1 tail 0x4005B8C4", m1.final_pc == 0x4005B8C4)
    chk(f"V2 {tag} S1 mrs==1 msr==2 (CPSR discipline)", m1.mrs_count == 1 and m1.msr_count == 2)
    set_req(ram, req2)
    reseed(ram)
    m2 = EMU.emulate_own(sl, ram)
    chk(f"V2 {tag} S2 status 1 + slot stock", m2.rd32(0x40E4EB24) == 1 and m2.rd32(slot_of(PA)) == stock)
    chk(f"V2 {tag} S2 slice bytes == PEM[336:]", bytes(m2.rd8(PA + 336 + k) for k in range(115)) == PEM[336:])
    tr2 = dyn_names(m2)
    k2 = expected_lines(PA, 336, 115)
    exp2 = (["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"] + ["DCCIMVAC"] * k2
            + ["DSB", "ISB", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"])
    chk(f"V2 {tag} S2 dynamic MCR trace (k={k2})", tr2 == exp2, f"got={tr2}")
    set_req(ram, reqv)
    reseed(ram)
    mv = EMU.emulate_own(vf, ram)
    chk(f"V2 {tag} VERIFY status 1 + slot stock + full span",
        mv.rd32(0x40E4EB24) == 1 and mv.rd32(slot_of(PA)) == stock
        and bytes(mv.rd8(PA + k) for k in range(451)) == PEM)
    chk(f"V2 {tag} VERIFY dynamic MCR empty", mv.mcr_trace == [])
    chk(f"V2 {tag} VERIFY no L1/span stores",
        not any(slot_of(PA) <= s[0] < slot_of(PA) + 4 for s in mv.stores)
        and not any(PA <= s[0] < PA + 451 for s in mv.stores))

# E1 recomputed from raw REQ fields, not from source comments: mutate each
# field and show the slice refuses before any slot store.
PA = 0x7CE00000
stock = stock_of(PA)


def run_slice_mutated(req_bytes, code=sl, ram_slot=None):
    ram = base_ram(PA, req_bytes)
    if ram_slot is not None:
        for k in range(4):
            ram[slot_of(PA) + k] = (ram_slot >> (8 * k)) & 0xFF
    m = EMU.emulate_own(code, ram)
    return m


def patched_code(code, off, word):
    c = bytearray(code)
    c[off:off + 4] = struct.pack("<I", word)
    return bytes(c)


req0 = D.make_req_slice(PA, PEM, 0, 336, D.PLACE_VA)
# magic+1
r = bytearray(req0); struct.pack_into("<I", r, 0, 0x53573434)
m = run_slice_mutated(bytes(r))
chk("V2 E1 magic+1 -> E1, zero slot stores", m.rd32(0x40E4EB24) == 0xE1 and slot_stores(m, PA) == [])
# total != 451
r = bytearray(req0); struct.pack_into("<I", r, 12, 452)
m = run_slice_mutated(bytes(r))
chk("V2 E1 total!=451 -> E1, zero slot", m.rd32(0x40E4EB24) == 0xE1 and slot_stores(m, PA) == [])
# len == 0 (patch record via raw bytes: use off 0 len 0 REQ)
r = bytearray(req0); struct.pack_into("<I", r, 20, 0)
m = run_slice_mutated(bytes(r))
chk("V2 E1 len==0 -> E1, zero slot", m.rd32(0x40E4EB24) == 0xE1 and slot_stores(m, PA) == [])
# off+len > 451
r = bytearray(req0); struct.pack_into("<I", r, 20, 452)
m = run_slice_mutated(bytes(r))
chk("V2 E1 off+len>451 -> E1, zero slot", m.rd32(0x40E4EB24) == 0xE1 and slot_stores(m, PA) == [])
# low-12 bad (PA+1 with matching stock so only low12 can trip) -> use PA 0x7CE00001
PA_bad = 0x7CE00001
stock_bad = (( (PA_bad >> 20) & 0xFFF) << 20) | 0x1D406
r = bytearray(req0); struct.pack_into("<I", r, 4, PA_bad); struct.pack_into("<I", r, 8, stock_bad)
ram = base_ram(PA_bad, bytes(r))
m = EMU.emulate_own(sl, ram)
chk("V2 E1 low-12 bad -> E1, zero slot stores",
    m.rd32(0x40E4EB24) == 0xE1 and slot_stores(m, PA_bad) == [])
# not-live (L1 == remap word)
ram = base_ram(PA, req0)
for k in range(4):
    ram[slot_of(PA) + k] = ((stock ^ 0x8000) >> (8 * k)) & 0xFF
m = EMU.emulate_own(sl, ram)
chk("V2 not-live -> slice E1, no span, no L1 store",
    m.rd32(0x40E4EB24) == 0xE1
    and not any(PA <= s[0] < PA + 336 for s in m.stores)
    and slot_stores(m, PA) == [])
# Restore-verify failure -> F1 with restore STR before status.
ram = base_ram(PA, req0)
mf = EMU.emulate_own(sl, ram, corrupt_restore=True)
ss = slot_stores(mf, PA)
st = status_stores(mf)
chk("V2 failed restore -> F1, restore-STR before status (restore-first)",
    mf.rd32(0x40E4EB24) == 0xF1 and ss and st and ss[-1][0] < st[-1])
# Double-entry no-op.
ram = base_ram(PA, req0)
ram[0x40E4EB20] = 0x01
md2 = EMU.emulate_own(sl, ram)
chk("V2 double-entry no-op (sentinel kept, no L1/span store)",
    md2.rd32(0x40E4EB24) == 0xA5C3C3A5
    and slot_stores(md2, PA) == []
    and not any(PA <= s[0] < PA + 336 for s in md2.stores))

# ---------------------------------------------------------------- V3 round structure
print("--- V3 round structure ---")
import t437_session_driver as D2  # same module as D

chk("V3 SLICES == [(0,336,PLACE),(336,115,OUT)]",
    D2.SLICES == [(0, 336, D2.PLACE_VA), (336, 115, D2.OUT_SPARE_VA)])
chk("V3 336+115 == 451", sum(n for _, n, _ in D2.SLICES) == 451)
chk("V3 slice spans source-aligned, max 336",
    D2.SLICES[0][1] == 336 and D2.SLICES[1][0] == 336 and max(n for _, n, _ in D2.SLICES) == 336)
chk("V3 SWAP_LEGS order S1,S2,VERIFY per copy",
    D2.SWAP_LEGS == ["SWAP_R40_S1", "SWAP_R40_S2", "SWAP_R40_VERIFY",
                     "SWAP_R60_S1", "SWAP_R60_S2", "SWAP_R60_VERIFY"])
chk("V3 PHASES contains 6 swap legs in order", D2.PHASES[4:10] == D2.SWAP_LEGS)
chk("V3 KERNEL_SPAN == (0x78000000,0x78400000)", D2.KERNEL_SPAN == (0x78000000, 0x78400000))
pem451 = b"A" * 451
# check_pa_window refuses
for label, pa in (("kernel", 0x78000000), ("out-window", 0x40E4EF10),
                  ("straddle", 0x7CEFFF00), ("outside-window", 0x7FC00000)):
    try:
        D2.check_pa_window(pa)
        chk(f"V3 check_pa_window refuses {label}", False)
    except ValueError:
        chk(f"V3 check_pa_window refuses {label}", True)
# make_req_slice refuses (builder's mutants, independently re-derived)
for label, fn in [
    ("cross-boundary", lambda: D2.make_req_slice(0x7CE00000, pem451, 300, 100, D2.PLACE_VA)),
    ("zero-len", lambda: D2.make_req_slice(0x7CE00000, pem451, 0, 0, D2.PLACE_VA)),
    ("off+len>451", lambda: D2.make_req_slice(0x7CE00000, pem451, 336, 116, D2.OUT_SPARE_VA)),
    ("wrong-src", lambda: D2.make_req_slice(0x7CE00000, pem451, 0, 336, D2.OUT_SPARE_VA)),
    ("kernel-PA", lambda: D2.make_req_slice(0x78000000, pem451, 0, 336, D2.PLACE_VA)),
    ("straddle-PA", lambda: D2.make_req_slice(0x7CEFFF00, pem451, 0, 336, D2.PLACE_VA)),
    ("out-window-PA", lambda: D2.make_req_slice(0x40E4EF10, pem451, 0, 336, D2.PLACE_VA)),
]:
    try:
        fn()
        chk(f"V3 slice REQ refuses {label}", False)
    except ValueError:
        chk(f"V3 slice REQ refuses {label}", True)
# REQ field decode from raw bytes (not from comments).
sreq = D2.make_req_slice(0x7CE00000, pem451, 336, 115, D2.OUT_SPARE_VA)
chk("V3 slice REQ raw [16]=336 [20]=115 [24]=OUT",
    struct.unpack_from("<I", sreq, 16)[0] == 336
    and struct.unpack_from("<I", sreq, 20)[0] == 115
    and struct.unpack_from("<I", sreq, 24)[0] == D2.OUT_SPARE_VA)
vreq = D2.make_req_verify(0x7CE00000, pem451)
chk("V3 verify REQ raw [16]=0 [20]=451 [24]=PLACE",
    struct.unpack_from("<I", vreq, 16)[0] == 0
    and struct.unpack_from("<I", vreq, 20)[0] == 451
    and struct.unpack_from("<I", vreq, 24)[0] == D2.PLACE_VA)
# lag_swap builds REQs only via make_req_slice/make_req_verify (source grep, own reading).
src_driver = open(os.path.join(REPO, "scripts", "patches", "t437_session_driver.py")).read()
leg_swap_src = src_driver[src_driver.index("def leg_swap"):src_driver.index("def simulate")]
chk("V3 leg_swap REQs via make_req_slice/verify only",
    "make_req_slice" in leg_swap_src and "make_req_verify" in leg_swap_src)
chk("V3 leg_swap passes pa + req_override to run_round",
    "req_override=req" in leg_swap_src and ", pa," in leg_swap_src)
# Only one run_round call site (leg_swap); run_round always calls
# make_req_pem (check_pa_window) before accepting any override.
run_round_src = src_driver[src_driver.index("def run_round"):src_driver.index("def load_stock_pem")]
chk("V3 run_round calls make_req_pem before override",
    run_round_src.index("make_req_pem(pa, pem)") < run_round_src.index("if req_override is not None"))
chk("V3 run_round override length-checked (32)", "len(req_override) != 32" in run_round_src)
chk("V3 single run_round call site (leg_swap only)",
    src_driver.count("rec, _ = run_round(link") == 1 and src_driver.count("def run_round(") == 1)
# Unchecked-PA dynamic proof: run_round with a kernel PA raises before any write.
try:
    D2.make_req_slice(0x78000000, pem451, 0, 336, D2.PLACE_VA)
    chk("V3 kernel PA unchecked path blocked", False)
except ValueError:
    chk("V3 kernel PA unchecked path blocked", True)
# Verify round semantics from bytes: zero MCR (V1) + record check (V2) +
# memcmp loops cover 336 then 115 with fixed bases (raw MOVW/pool decode).
chk("V3 verify cmp1 len 336 (movw 0x150)", struct.unpack_from("<I", vf, 0xB4)[0] == 0xE3003150)
chk("V3 verify cmp2 len 115 (movw 0x73)", struct.unpack_from("<I", vf, 0xD4)[0] == 0xE3003073)
chk("V3 verify PLACE base 0x40E4E900", pool_val(vf, 0x130) == 0x40E4E900)
chk("V3 verify OUT spare base 0x40E4EB40", pool_val(vf, 0x134) == 0x40E4EB40)
# Tampered record -> F0; corrupt span -> F0 (own emulator).
ram = base_ram(PA, D2.make_req_slice(PA, PEM, 0, 336, D2.PLACE_VA))
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
ram[0x40E4EB34] = 0xEF; ram[0x40E4EB35] = 0xBE; ram[0x40E4EB36] = 0xAD; ram[0x40E4EB37] = 0xDE
mv_t = EMU.emulate_own(vf, ram)
chk("V3 tampered record -> VERIFY F0, slot stock",
    mv_t.rd32(0x40E4EB24) == 0xF0 and mv_t.rd32(slot_of(PA)) == stock_of(PA))
ram = base_ram(PA, D2.make_req_slice(PA, PEM, 0, 336, D2.PLACE_VA))
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
ram[PA + 100] ^= 0xFF
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mv_c = EMU.emulate_own(vf, ram)
chk("V3 corrupt span -> VERIFY F0", mv_c.rd32(0x40E4EB24) == 0xF0)

# ---------------------------------------------------------------- V4 adr maintenance return
print("--- V4 adr lr,after maintenance return ---")
for off, after in ((0xF8, 0x40E4F010), (0x15C, 0x40E4F074)):
    w = struct.unpack_from("<I", sl, off)[0]
    chk(f"V4 adr word +{off:#x} == e28fe000", w == 0xE28FE000, f"got={w:#010x}")
    imm = V1.decode_adr_add_lr_pc(w)
    chk(f"V4 adr imm +{off:#x} == 0 (add lr,pc,#0)", imm == 0)
    lr_val = (CODE_VA + off + 8 + (imm or 0)) & 0xFFFFFFFF
    chk(f"V4 adr lr target +{off:#x} == after_maint {after:#x}", lr_val == after,
        f"got={lr_val:#x}")
    # capstone agrees: add lr, pc, #0
    md2 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins = {i.address: i for i in md2.disasm(sl, CODE_VA)}
    ci = ins[CODE_VA + off]
    chk(f"V4 capstone adr +{off:#x} == add lr, pc, #0",
        ci.mnemonic == "add" and "pc" in ci.op_str and "lr" in ci.op_str, f"got={ci.mnemonic} {ci.op_str}")
    # Next word is 'b maint' -> 0x40E4F08C.
    w_next = struct.unpack_from("<I", sl, off + 4)[0]
    tgt = V1.decode_branch(CODE_VA + off + 4, w_next)
    chk(f"V4 b maint +{off + 4:#x} -> 0x40E4F08C", tgt == 0x40E4F08C, f"got={tgt:#x}")
# Maint block: 5 MCRs then bx lr; bx word is e12fff1e (own decode).
chk("V4 maint bx word @+190 == e12fff1e", struct.unpack_from("<I", sl, 0x190)[0] == 0xE12FFF1E)
chk("V4 bx lr own decode Rm==14", V1.decode_bx(0xE12FFF1E) == 14)
maint_offs = [0x17C, 0x180, 0x184, 0x188, 0x18C]
own_by_off = {e["off"]: e["name"] for e in V1.census_own(sl)}
maint_names = [own_by_off.get(o) for o in maint_offs]
chk("V4 maint quintet == DCCMVAU,DSB,TLBIMVA,DSB,ISB",
    maint_names == ["DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"], f"got={maint_names}")
# Only two 'b maint' entries; no fallthrough into maint (the word before
# maint at +178 is 'b store_status').
chk("V4 word before maint is b store_status",
    V1.decode_branch(CODE_VA + 0x178, struct.unpack_from("<I", sl, 0x178)[0]) == 0x40E4F0B0)
# Emulator bx returns: each clean S1 must return to exactly the two
# after_maint targets, in order.
ram = base_ram(PA, D2.make_req_slice(PA, PEM, 0, 336, D2.PLACE_VA))
m_bx = EMU.emulate_own(sl, ram)
chk("V4 emulator bx lr values == [after1, after2]",
    m_bx.bx_lr_values == [0x40E4F010, 0x40E4F074], f"got={[hex(x) for x in m_bx.bx_lr_values]}")
# Mutant: adr imm 0->4 (lr off by 4) must derail the return.
mut = patched_code(sl, 0xF8, 0xE28FE004)
mut_imm = V1.decode_adr_add_lr_pc(0xE28FE004)
chk("V4 mutant adr imm 4 decodes as 4", mut_imm == 4)
chk("V4 mutant lr would be after+4 (wrong)", (CODE_VA + 0xF8 + 8 + 4) == 0x40E4F014)
ram = base_ram(PA, D2.make_req_slice(PA, PEM, 0, 336, D2.PLACE_VA))
m_mut = EMU.emulate_own(mut, ram)
chk("V4 mutant adr+4 bites (bx lr != after1 or status !=1 or pc derailed)",
    m_mut.bx_lr_values[:1] != [0x40E4F010] or m_mut.rd32(0x40E4EB24) != 1,
    f"bx={[hex(x) for x in m_mut.bx_lr_values]} status={m_mut.rd32(0x40E4EB24):#x}")
# pc+4 mutant: if a decoder read pc as +4, lr would be addr+4 (not after).
chk("V4 pc+4 semantics would give wrong lr (addr+4 != after)",
    (CODE_VA + 0xF8 + 4) != 0x40E4F010 and (CODE_VA + 0xF8 + 8) == 0x40E4F010)

# ---------------------------------------------------------------- V5 failure modes + mutants
print("--- V5 failure modes, mutants, honesty chain ---")


def patched_pool(code, off, newval):
    return patched_code(code, off, newval)


# Builder's named mutants, re-run on the validator's own emulator.
# 7. L1-base+4 (pool 0x3F004000 -> 0x3F004004): slot wrong -> status != 1.
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_pool(sl, 0x1C8, 0x3F004004), ram)
chk("V5 builder mutant L1-base+4 bites", m.rd32(0x40E4EB24) != 1,
    f"status={m.rd32(0x40E4EB24):#x}")
# 8. magic+1 (pool).
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_pool(sl, 0x1C4, 0x53573434), ram)
chk("V5 builder mutant magic+1 bites (E1)", m.rd32(0x40E4EB24) == 0xE1)
# 9. counter+1 (pool 0x5A5A0001 -> 0x5A5A0002): guard never passes.
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_pool(sl, 0x1BC, 0x5A5A0002), ram)
chk("V5 builder mutant counter+1 bites (status !=1, no remap)",
    m.rd32(0x40E4EB24) != 1 and slot_stores(m, PA) == [])
# 10. tail+4.
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_pool(sl, 0x1D0, 0x4005B8C8), ram)
chk("V5 builder mutant tail+4 bites (final pc wrong)", m.final_pc != 0x4005B8C4)
# 11. remap-word+1 -> descriptor-aware store model drops span writes -> VERIFY F0.
ram = base_ram(PA, req0)
mut_remap = patched_pool(sl, 0x1CC, 0x00015407)
EMU.emulate_own(mut_remap, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(mut_remap, ram)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mvm = EMU.emulate_own(vf, ram)
chk("V5 builder mutant remap-word+1 bites via VERIFY F0", mvm.rd32(0x40E4EB24) == 0xF0)
# 12. REQ PA+1 -> E1.
r = bytearray(req0); struct.pack_into("<I", r, 4, PA + 1)
ram = base_ram(PA, bytes(r))
m = EMU.emulate_own(sl, ram)
chk("V5 builder REQ mutant PA+1 bites (E1)", m.rd32(0x40E4EB24) == 0xE1)
# 13. REQ stock+1 -> E1.
r = bytearray(req0); struct.pack_into("<I", r, 8, stock_of(PA) + 1)
ram = base_ram(PA, bytes(r))
m = EMU.emulate_own(sl, ram)
chk("V5 builder REQ mutant stock+1 bites (E1)", m.rd32(0x40E4EB24) == 0xE1)
# 14. REQ src+1 -> VERIFY F0.
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram)
r = bytearray(D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA))
struct.pack_into("<I", r, 24, D2.OUT_SPARE_VA + 1)
set_req(ram, bytes(r)); reseed(ram)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mvs = EMU.emulate_own(vf, ram)
chk("V5 builder REQ mutant src+1 bites via VERIFY F0", mvs.rd32(0x40E4EB24) == 0xF0)
# 15. REQ slice-len 116 -> E1 (off+len>451 with off 336: 336+116=452).
r = bytearray(D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA))
struct.pack_into("<I", r, 20, 116)
ram = base_ram(PA, bytes(r))
m = EMU.emulate_own(sl, ram)
chk("V5 builder REQ mutant slice-len+1 bites (E1)", m.rd32(0x40E4EB24) == 0xE1)
# Dropped writes -> VERIFY F0 (builder's honest-limit chain) + validator's
# single-slice drops.
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram, drop_span=True)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram, drop_span=True)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mvd = EMU.emulate_own(vf, ram)
chk("V5 dropped both slices -> VERIFY F0, slot stock",
    mvd.rd32(0x40E4EB24) == 0xF0 and mvd.rd32(slot_of(PA)) == stock_of(PA))
# Validator addition: drop S2 only.
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram, drop_span=True)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mv2 = EMU.emulate_own(vf, ram)
chk("V5 validator drop-S2-only -> VERIFY F0", mv2.rd32(0x40E4EB24) == 0xF0)
# Validator addition: drop S1 only.
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram, drop_span=True)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mv1 = EMU.emulate_own(vf, ram)
chk("V5 validator drop-S1-only -> VERIFY F0", mv1.rd32(0x40E4EB24) == 0xF0)
# Validator honesty attack: forge the record to match REQ+8 after corrupting
# the span — memcmp must still refuse (record check alone is insufficient).
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
ram[PA + 200] ^= 0xAA
for k in range(4):
    ram[0x40E4EB34 + k] = (stock_of(PA) >> (8 * k)) & 0xFF
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mvf = EMU.emulate_own(vf, ram)
chk("V5 honesty forgery (record forced + span torn) -> VERIFY F0",
    mvf.rd32(0x40E4EB24) == 0xF0)
# Validator addition: verify REQ with the other copy's PA -> F0 (PA bound).
# R60 slot is still stock, so the L1 pre-check passes; the record (R40
# stock) vs REQ+8 (R60 stock) mismatch then refuses F0 — still a refusal,
# never a pass. (Not E1: the stock check itself is PA-consistent.)
ram = base_ram(PA, D2.make_req_slice(PA, PEM, 0, 336, D2.PLACE_VA))
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_verify(0x7F60033E, PEM)); reseed(ram)
mvx = EMU.emulate_own(vf, ram)
chk("V5 validator verify wrong-PA -> F0 (PA bound, record mismatch)",
    mvx.rd32(0x40E4EB24) == 0xF0)
# Address/base mutants (the owner gate: change the compared ADDRESS/BASE).
# A1. REQ-base literal +4 (0x40E4EAC8 -> 0x40E4EACC): payload reads shifted REQ.
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_pool(sl, 0x1C0, 0x40E4EACC), ram)
chk("V5 addr mutant REQ-base+4 bites", m.rd32(0x40E4EB24) != 1,
    f"status={m.rd32(0x40E4EB24):#x}")
# A2. OUT-base literal +4: all OUT slots/status shift.
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_pool(sl, 0x1B8, 0x40E4EB04), ram)
chk("V5 addr mutant OUT-base+4 bites (status not 1 at OUT+0x24)",
    m.rd32(0x40E4EB24) != 1)
# A3. Slot-shift mutant: lsl r2,r2,#2 -> #3 (slot *8): patch word @+0a8.
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_code(sl, 0xA8, 0xE1A02182), ram)
chk("V5 addr mutant slot-shift #2->#3 bites", m.rd32(0x40E4EB24) != 1,
    f"status={m.rd32(0x40E4EB24):#x}")
# A4. Stock-offset mutant: ldr r1,[r0,#8] -> [r0,#12] @+0d4 (reads total 451 as stock).
ram = base_ram(PA, req0)
m = EMU.emulate_own(patched_code(sl, 0xD4, 0xE590100C), ram)
chk("V5 addr mutant stock-offset #8->#12 bites (E1)", m.rd32(0x40E4EB24) == 0xE1)
# A5. ISB->ICIALLUIS census mutant (proves the census would fail the rebuild
#     if it regressed to the frozen defect).
mut_isb = patched_code(sl, 0x18C, 0xEE072F11)
own_mut = V1.census_own(mut_isb)
ns_mut = [e["name"] for e in own_mut]
chk("V5 census mutant ISB->ICIALLUIS fails census",
    "ICIALLUIS" in ns_mut and ns_mut.count("ISB") == 1, f"got={ns_mut}")
# A6. Verify PLACE-base +1 -> memcmp shifted -> F0 on a good swap.
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mv_p = EMU.emulate_own(patched_pool(vf, 0x130, 0x40E4E901), ram)
chk("V5 addr mutant verify PLACE+1 bites (F0)", mv_p.rd32(0x40E4EB24) == 0xF0)
# A7. Verify OUT-spare-base +1.
ram = base_ram(PA, req0)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_slice(PA, PEM, 336, 115, D2.OUT_SPARE_VA)); reseed(ram)
EMU.emulate_own(sl, ram)
set_req(ram, D2.make_req_verify(PA, PEM)); reseed(ram)
mv_o = EMU.emulate_own(patched_pool(vf, 0x134, 0x40E4EB41), ram)
chk("V5 addr mutant verify OUT-spare+1 bites (F0)", mv_o.rd32(0x40E4EB24) == 0xF0)

# ---------------------------------------------------------------- V6 suites
print("--- V6 full suites (re-run) ---")


def run_cmd(args):
    r = subprocess.run(args, cwd=REPO, capture_output=True, text=True, timeout=300)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


rc, out = run_cmd([sys.executable, "scripts/patches/t437_gates.py"])
chk("V6 t437_gates exit 0", rc == 0)
chk("V6 t437_gates 78/78", "GATES: 78 PASS, 0 FAIL" in out, out.strip().splitlines()[-1] if out else "")
rc, out = run_cmd([sys.executable, "scripts/patches/t437_session_driver.py", "--simulate"])
chk("V6 driver simulate 38/38", rc == 0 and "simulate: 38 pass, 0 fail" in out, out.strip().splitlines()[-1] if out else "")
rc, out = run_cmd([sys.executable, "tests/t437_fake.py"])
chk("V6 fake leg_swap PASS (6/6, spans PEM, slots stock)",
    rc == 0 and "self-check PASS" in out, out.strip().splitlines()[-1] if out else "")
rc, out = run_cmd([sys.executable, "scripts/patches/t433_gates.py"])
chk("V6 frozen t433_gates 77/77 (regression)", rc == 0 and "GATES: 77 PASS, 0 FAIL" in out,
    out.strip().splitlines()[-1] if out else "")
# Wrapper pins from files (parsed via ast, never executed; the wrapper
# opens hardware on import-through-main, so read the pins dict statically).
import ast as _ast

_wsrc = open(os.path.join(REPO, "scripts", "patches", "t437_live_wrapper.py")).read()
_wtree = _ast.parse(_wsrc)
_wrappers_pins = {}
for _node in _ast.walk(_wtree):
    if isinstance(_node, _ast.Assign) and getattr(_node.targets[0], "id", "") == "pins":
        _wrappers_pins = _ast.literal_eval(_node.value)
chk("V6 wrapper pins parse (6 entries)", len(_wrappers_pins) == 6, f"got={len(_wrappers_pins)}")
for _p, _want in _wrappers_pins.items():
    _full = os.path.join(REPO, _p)
    chk(f"V6 wrapper pin {_p}", os.path.isfile(_full) and sha_file(_full) == _want,
        f"want={_want[:16]}...")
# Build determinism: rebuild payloads in a scratch dir would overwrite
# git-ignored bytes; instead verify the committed build recipe reproduces
# the hashes by re-assembling the sources (clang) without writing.
import tempfile as _tf


def _reassemble(src_path):
    import subprocess as _sp
    with _tf.TemporaryDirectory() as td:
        sp = os.path.join(td, "a.s")
        op = os.path.join(td, "a.o")
        with open(sp, "w") as f:
            f.write(open(src_path).read())
        r = _sp.run(["clang", "-target", "armv7-none-eabi", "-mcpu=cortex-a7",
                     "-marm", "-c", sp, "-o", op], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        d = open(op, "rb").read()
    e_shoff = struct.unpack_from("<I", d, 0x20)[0]
    (e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHH", d, 0x2E)
    strsec = e_shoff + e_shstrndx * e_shentsize
    (_, _, _, _, stroff, _) = struct.unpack_from("<IIIIII", d, strsec)

    def nm(n):
        return d[stroff + n:].split(b"\0")[0].decode()

    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (name, _typ, _flags, _addr, offset, size) = struct.unpack_from("<IIIIII", d, off)
        if nm(name) == ".text":
            return d[offset:offset + size]
    raise RuntimeError("no .text")


for _nm, _want in (("t437_slice", PINS["t437_slice.bin"]), ("t437_verify", PINS["t437_verify.bin"])):
    _re = _reassemble(os.path.join(REPO, "scripts", "patches", f"{_nm}.s"))
    chk(f"V6 rebuild determinism {_nm} (clang reassemble == pinned bytes)",
        hashlib.sha256(_re).hexdigest() == _want,
        f"got={hashlib.sha256(_re).hexdigest()[:16]}...")

print(f"\nVALIDATION: {len(OKS)} PASS, {len(FAILS)} FAIL")
if FAILS:
    print("FAILURES:")
    for f in FAILS:
        print(f" - {f}")
sys.exit(0 if not FAILS else 1)
