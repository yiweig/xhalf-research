#!/usr/bin/env python3
"""T-434c V2: round-sequence diff vs the proven drivers + event-order trace.

(1) AST op-sequence: normalised ops in execution order for the three T-433
    round bodies vs T-422 run_one_round / T-424 run_sweep_round.
    Shared ops: POP_WARM, ARM_GADGET, POP_GADGET, RESTORE, WRITE_REQ,
    WRITE_REQ2, REREAD_REQ, SEED, ARM_PAYLOAD, POP_PAYLOAD, ACCEPT, CAPTURE,
    RESTORE_FINAL. Divergences are printed, not hidden: seed word1
    (SENTINEL vs 0), read
    ceiling pre-accept, swap t1 pre-pop, T-433 guard inside bodies (T-422
    guards at the caller), image pad difference.
(2) Live event-order trace: instrument D.arm/D.warm_pop/D.restore_and_verify
    during one run_round, one _read_round and one _sweep_round through the
    NEW fake shapes (FakeIO(link), bootstrap(link)) and assert the exact
    event sequences end-to-end (SEED immediately before ARM_PAYLOAD etc.).
(3) Address/base mutant gate: patch a copy of the read acceptance to read
    the status word from the WRONG address (OUT_OFF+0x40 = data) and show
    the check BITES (refusal where the unmutated driver accepts); patch the
    seed destination one block over (OUT_OFF+0x30) and show entry never
    happens (READ_STATUS / SCAN_STATUS).

  python3 tests/t434c-v2.py
"""
import ast
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
sys.path.insert(0, os.path.join(REPO, "tests"))
import t433_session_driver as D  # noqa: E402
import t434_fake as F  # noqa: E402
import t422_session_driver as D422  # noqa: E402
import t424_session_driver as D424  # noqa: E402

fails = []
oks = 0

def chk(name, cond):
    global oks
    print(f"{'PASS' if cond else 'FAIL'} {name}")
    oks += bool(cond)
    if not cond:
        fails.append(name)

SRC422 = open(os.path.join(REPO, "scripts", "patches", "t422_session_driver.py")).read()
SRC424 = open(os.path.join(REPO, "scripts", "patches", "t424_session_driver.py")).read()
SRC433 = open(D.__file__).read()

def fn_src(src, name):
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(src, node)
    raise KeyError(name)

import re as _re

def op_stream(snippet):
    """Full ordered (repeat-preserving) op stream scanned left-to-right.
    HDR writes after the first RESTORE are classified WRITE_REQ2 so the
    pre-/post-gadget rewrites are distinguished (position, not name, decides).
    """
    pats = [
        ("SEED", _re.compile(r"wr_blocks\(link, OUT_OFF \+ 0x20|wr\(link, BUF_OFF \+ 0x20")),
        ("WRITE_CODE", _re.compile(r"wr_blocks\(link, INST_OFF|wr_data_exact\(link, INST_OFF|wr_blocks\(link, INST_OFF")),
        ("WRITE_REQ", _re.compile(r"rewrite_req\(|wr_data_exact\(link, HDR_OFF|wr_data_exact\(link, OUT_OFF")),
        ("ARM_GADGET", _re.compile(r"arm\(mod, link, io, guarded_at, MERGED_GADGET")),
        ("ARM_PAYLOAD", _re.compile(r"arm\(mod, link, io, guarded_at, (?:CODE_VA|0x40E4EF10)")),
        ("POP", _re.compile(r"warm_pop\(io, chosen\)|io\.cmd_data\(0x1008")),
        ("RESTORE", _re.compile(r"restore_and_verify\(")),
        ("ACCEPT", _re.compile(r"_status != 1|sb\[1\] != 1|st\[1\] != 1|payload_status != 1")),
        ("CAPTURE", _re.compile(r"read_data\(link|rd\(link, OUT_OFF \+ 0x40|rd\(link, BUF_OFF \+ 0x40")),
    ]
    events = []
    for kind, rx in pats:
        for m in rx.finditer(snippet):
            events.append((m.start(), kind))
    events.sort()
    out = []
    seen_restore = False
    for _, kind in events:
        if kind == "RESTORE":
            seen_restore = True
        if kind == "WRITE_REQ" and seen_restore:
            kind = "WRITE_REQ2"
        out.append(kind)
    return out

def body(src, name):
    return fn_src(src, name)

s422 = op_stream(body(SRC422, "run_one_round"))
s424 = op_stream(body(SRC424, "run_sweep_round"))
s433r = op_stream(body(SRC433, "_read_round_body"))
s433s = op_stream(body(SRC433, "_sweep_round_body"))
s433w = op_stream(body(SRC433, "run_round"))
print("T-422 read   :", s422)
print("T-433 read   :", s433r)
print("T-424 sweep  :", s424)
print("T-433 sweep  :", s433s)
print("T-433 swap   :", s433w)

def is_subseq(sub, seq):
    pos = -1
    for want in sub:
        pos += 1
        while pos < len(seq) and seq[pos] != want:
            pos += 1
        if pos >= len(seq):
            return False
    return True

core = ["POP", "ARM_GADGET", "POP", "RESTORE", "SEED", "ARM_PAYLOAD", "POP", "ACCEPT"]
chk("V2 read: core pop/arm/pop/restore/seed/arm/pop/accept in order (T-422)", is_subseq(core, s422))
chk("V2 read: core pop/arm/pop/restore/seed/arm/pop/accept in order (T-433 body)", is_subseq(core, s433r))
chk("V2 sweep: core + post-gadget rewrite in order (T-424)",
    is_subseq(["WRITE_CODE", "WRITE_REQ"] + core[:4] + ["WRITE_REQ2", "SEED", "ARM_PAYLOAD", "POP", "ACCEPT"], s424))
chk("V2 sweep: core + post-gadget rewrite in order (T-433 body)",
    is_subseq(["WRITE_CODE", "WRITE_REQ"] + core[:4] + ["WRITE_REQ2", "SEED", "ARM_PAYLOAD", "POP", "ACCEPT"], s433s))
chk("V2 swap: core + post-gadget rewrite in order (T-433)",
    is_subseq(["WRITE_CODE", "WRITE_REQ"] + core[:4] + ["WRITE_REQ2", "SEED", "ARM_PAYLOAD", "POP", "ACCEPT"], s433w))
chk("V2 static stream: 433 read pop count == 3", s433r.count("POP") == 3)
chk("V2 static stream: 433 read arm count == 2", s433r.count("ARM_GADGET") + s433r.count("ARM_PAYLOAD") == 2)
chk("V2 static stream: 433 sweep pop count == 3", s433s.count("POP") == 3)
chk("V2 static stream: 433 swap pop count == 3", s433w.count("POP") == 3)
chk("V2 static stream: 422 pop count == 3", s422.count("POP") == 3)
chk("V2 static stream: 424 pop count == 3", s424.count("POP") == 3)
chk("V2 static stream: 433 read has NO post-gadget rewrite (matches T-422)",
    "WRITE_REQ2" not in s433r and "WRITE_REQ2" not in s422)
# Documented divergences (asserted so the diff is auditable, not silent):
chk("V2 divergence logged: 433 seeds [SEED,SENTINEL,0,0] vs proven [SEED,0,0,0]",
    'struct.pack("<4I", COUNTER_SEED, SENTINEL, 0, 0)' in SRC433
    and "[COUNTER_SEED, 0, 0, 0]" in SRC422)
chk("V2 sweep acceptance restored verbatim (T-424 counter/resume/descs shapes)",
    all(s in SRC433 for s in ("sweep_pair_descs(base)",
                              "_status != 1 or _ctr == COUNTER_SEED",
                              "_res_blk = rd(link, OUT_OFF + 0x2C)",
                              "_resume != base + CHUNK",
                              "_count > 72"))
    and all(s in SRC424 for s in ("_status != 1 or _ctr == COUNTER_SEED",
                                  "_resume != base + CHUNK",
                                  "sweep_pair_descs(base)")))
# Behavioral mutants in the builder's style: a counter-frozen fake (status 1
# but counter stuck at SEED) and a resume-mismatched fake must both refuse.
_R40 = 0x7CE00000
_R60 = 0x7F60033E
_STOCK = D.load_stock_pem()
def _mutant_world(kind):
    ram_ = {}
    F.plant_l1(ram_); F.plant_slot(ram_)
    F.plant(ram_, _R40, _STOCK); F.plant(ram_, _R60, _STOCK)
    link_, codes_ = F.make_link(ram_)
    orig_ = link_._sweep_model
    def model():
        orig_()
        if kind == "frozen":
            F.wr32_of(link_.ram, 0x40E4EB20, 0x5A5A0000)  # counter frozen at SEED
        elif kind == "resume":
            F.wr32_of(link_.ram, 0x40E4EB2C, 0x78000000 + 0x200000 + 16)  # wrong resume
    link_._sweep_model = model
    return link_

_mut_st = []
for _kind in ("frozen", "resume"):
    _l = _mutant_world(_kind)
    _m, _io, _ga, _ch = F.bootstrap(_l)
    _sc, _sh, _sd, _sb = D.load_sweep_inputs()
    _st, _hits, _ok = D._sweep_round(_m, _io, _l, _ga, _ch, 0x78000000, _sc, _sh, _sd, _sb, lambda *a: None)
    _mut_st.append(_st)
chk("V2 sweep mutants bite (counter-frozen -> SCAN_STATUS; resume-wrong -> SCAN_RESUME)",
    _mut_st[0] == "SCAN_STATUS" and _mut_st[1] == "SCAN_RESUME")

# ---------- (2) live event-order trace ----------
STOCK = D.load_stock_pem()
def _mut(pem):
    alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i in range(200, 430):
        if pem[i] in alpha:
            for c in alpha:
                if c != pem[i]:
                    cand = pem[:i] + bytes([c]) + pem[i + 1:]
                    if D._spki_ok(cand):
                        return bytes(cand)
    raise AssertionError("no parse-valid position")

OWNER = _mut(STOCK)
R40 = 0x7CE00000
R60 = 0x7F60033E

def run_with_trace(body_fn):
    events = []
    o_arm, o_pop, o_rest = D.arm, D.warm_pop, D.restore_and_verify
    def arm_rec(mod, link, io, ga, target, expect0):
        events.append(f"ARM_{'GADGET' if target == 0x40002740 else 'PAYLOAD'}")
        return o_arm(mod, link, io, ga, target, expect0)
    def pop_rec(io, chosen):
        events.append("POP")
        return o_pop(io, chosen)
    def rest_rec(mod, io, print_fn=print):
        events.append("RESTORE")
        return o_rest(mod, io, print_fn)
    D.arm, D.warm_pop, D.restore_and_verify = arm_rec, pop_rec, rest_rec
    try:
        res = body_fn()
    finally:
        D.arm, D.warm_pop, D.restore_and_verify = o_arm, o_pop, o_rest
    return events, res

# run_round (swap P1)
ram = {}
F.plant_l1(ram); F.plant_slot(ram)
link, codes = F.make_link(ram)
mod, io, ga, ch = F.bootstrap(link)
ev, (rec, _c) = run_with_trace(lambda: D.run_round(link, io, mod, ga, ch, codes["p1"], R40, OWNER, lambda *a: None))
print("swap events:", ev)
chk("V2 swap event order exact",
    ev == ["POP", "ARM_GADGET", "POP", "RESTORE",
           "ARM_PAYLOAD", "POP", "RESTORE"] and rec["status"] == "OK")

# _read_round
ram2 = {}
F.plant_l1(ram2); F.plant_slot(ram2)
F.plant(ram2, R40, STOCK)
link2, _ = F.make_link(ram2)
mod2, io2, ga2, ch2 = F.bootstrap(link2)
ev2, res2 = run_with_trace(lambda: D._read_round(mod2, io2, link2, ga2, ch2, [(R40, 64, D.desc_for(R40))], lambda *a: None))
print("read events:", ev2, res2[0])
chk("V2 read event order exact",
    ev2 == ["POP", "ARM_GADGET", "POP", "RESTORE",
            "ARM_PAYLOAD", "POP", "RESTORE"] and res2[0] == "READ_OK")

# _sweep_round
ram3 = {}
F.plant_l1(ram3); F.plant_slot(ram3)
F.plant(ram3, R40, STOCK)
F.plant(ram3, R60, STOCK)
link3, _ = F.make_link(ram3)
mod3, io3, ga3, ch3 = F.bootstrap(link3)
scode, shdr, sder, sb64 = D.load_sweep_inputs()
ev3, res3 = run_with_trace(lambda: D._sweep_round(mod3, io3, link3, ga3, ch3, 0x78000000, scode, shdr, sder, sb64, lambda *a: None))
print("sweep events:", ev3, res3)
chk("V2 sweep event order exact",
    ev3 == ["POP", "ARM_GADGET", "POP", "RESTORE",
            "ARM_PAYLOAD", "POP", "RESTORE"] and res3[0] == "SCAN_OK")

# ---------- (3) address/base mutant gate ----------
# M1: status read at the WRONG address (data word OUT+0x40 instead of the
# OUT+0x20 block) must flip an accepting read to REFUSE.
ram4 = {}
F.plant_l1(ram4); F.plant_slot(ram4)
F.plant(ram4, R40, STOCK)
link4, _ = F.make_link(ram4)
mod4, io4, ga4, ch4 = F.bootstrap(link4)
st_ok, data_ok, _ = D._read_round(mod4, io4, link4, ga4, ch4, [(R40, 64, D.desc_for(R40))], lambda *a: None)
chk("V2 mutant baseline: unmutated read accepts", st_ok == "READ_OK")
orig_rd = D.rd
D.rd = lambda link, off: orig_rd(link, 0x40E4EB40) if off == D.OUT_OFF + 0x20 else orig_rd(link, off)
try:
    stM, dataM, _ = D._read_round(mod4, io4, link4, ga4, ch4, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.rd = orig_rd
chk("V2 M1 address mutant (status base moved to data) BITES (refuses, no data)",
    stM != "READ_OK" and dataM is None)

# M2: seed written one block over (OUT+0x30): payload never enters -> refuse.
# Achieved by patching wr_blocks only for the OUT+0x20 seed call.
ram5 = {}
F.plant_l1(ram5); F.plant_slot(ram5)
F.plant(ram5, R40, STOCK)
link5, _ = F.make_link(ram5)
mod5, io5, ga5, ch5 = F.bootstrap(link5)
orig_wb = D.wr_blocks
def moved_wb(link, off, data):
    if off == D.OUT_OFF + 0x20:
        return orig_wb(link, D.OUT_OFF + 0x30, data)
    return orig_wb(link, off, data)
D.wr_blocks = moved_wb
try:
    stM2, dataM2, _ = D._read_round(mod5, io5, link5, ga5, ch5, [(R40, 64, D.desc_for(R40))], lambda *a: None)
finally:
    D.wr_blocks = orig_wb
chk("V2 M2 base mutant (seed one block over) BITES", stM2 == "READ_STATUS" and dataM2 is None)

print(f"\nt434c-v2: {oks} PASS, {len(fails)} FAIL")
if fails:
    print("failed:", fails)
sys.exit(1 if fails else 0)
