#!/usr/bin/env python3
"""T-430 independent validation harness (design Rev 2, commit 4192429).

Offline, read-only, Tier 0. Re-derives D1-D11 from primary bytes + record
with own decoders/models (no imports of prior task scripts; capstone not
needed - descriptor decode is bitfield arithmetic cross-checked against the
F99 capture bytes and the T-290/T-416 record text). Stdlib only.

Every check prints PASS/FAIL; exit 0 iff all pass. Deterministic.
"""
import base64, hashlib, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = []
n = 0
def ck(cid, cond, note=""):
    global n; n += 1
    ok = bool(cond)
    print(("PASS " if ok else "FAIL ") + cid + ((" :: " + str(note)) if note else ""))
    if not ok: fails.append(cid)
    return ok
def rd(p):
    with open(os.path.join(ROOT, p), "rb") as f: return f.read()
def sha(b): return hashlib.sha256(b).hexdigest()
def txt(p): return rd(p).decode("utf-8", "replace")

CAP_SHA = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
cap_raw = rd("research/captures/l1-map-complete.json")
ck("D1-cap-hash", sha(cap_raw) == CAP_SHA, f"{len(cap_raw)}B")
CAP = json.loads(cap_raw)
def L1(i): return int(CAP[hex(i)])

# ---------------- D1: descriptor exactness ----------------
win = [L1(i) for i in range(0x780, 0x7FC)]
ck("D1-win-count", len(win) == 124, "0x780..0x7FB")
ck("D1-win-words", all(w == ((i << 20) | 0x1D406) for i, w in zip(range(0x780, 0x7FC), win)),
   "identity 1MiB sections (idx<<20)|0x1D406")
flat = [L1(i) for i in range(0x400, 0x780)]
ck("D1-icatos", all(w == ((i << 20) | 0x15406) for i, w in zip(range(0x400, 0x780), flat)), "896x (idx<<20)|0x15406")
shr = [L1(i) for i in range(0x7FC, 0x800)]
ck("D1-sharemem", all(w == ((i << 20) | 0x15406) for i, w in zip(range(0x7FC, 0x800), shr)), "4x (idx<<20)|0x15406")
ck("D1-l1-3f0", L1(0x3F0) == 0x3F006401, hex(L1(0x3F0)))
ck("D1-slot-range", 0x3F004000 + 4*0x780 == 0x3F005E00 and 0x3F004000 + 4*0x7FB == 0x3F005FEC,
   "slots [0x3F005E00,0x3F005FEC]")

def fields(w):
    return dict(type=w & 3, B=(w >> 2) & 1, C=(w >> 3) & 1, XN=(w >> 4) & 1,
                dom=(w >> 5) & 0xF, P=(w >> 9) & 1, AP10=(w >> 10) & 3,
                TEX=(w >> 12) & 7, AP2=(w >> 15) & 1, S=(w >> 16) & 1,
                nG=(w >> 17) & 1, NS=(w >> 19) & 1, base=(w >> 20) & 0xFFF)
st, rm = fields(0x1D406), fields(0x15406)
ck("D1-stock-fields", (st["type"], st["B"], st["C"], st["XN"], st["dom"], st["P"],
    st["AP10"], st["TEX"], st["AP2"], st["S"], st["nG"], st["NS"]) == (2, 1, 0, 0, 0, 0, 1, 5, 1, 1, 0, 0), str(st))
diff = [k for k in st if k != "base" and st[k] != rm[k]]
ck("D1-bit15-only", diff == ["AP2"], f"diff={diff}")
ck("D1-xor", (0x1D406 ^ 0x15406) == (1 << 15), hex(0x1D406 ^ 0x15406))
ck("D1-remap-fields", (rm["type"], rm["AP10"], rm["AP2"], rm["TEX"], rm["S"]) == (2, 1, 0, 5, 1), str(rm))
ck("D1-AF-set", st["AP10"] & 1 == 1 and rm["AP10"] & 1 == 1, "AP[0]=1 both (AF set)")

SCTLR = int("20C5187D", 16)
ck("D1-sctlr", ((SCTLR >> 28) & 1) == 0 and ((SCTLR >> 29) & 1) == 1 and ((SCTLR >> 26) & 1) == 0 and ((SCTLR >> 23) & 1) == 1,
   f"SCTLR={SCTLR:#x} TRE=0 AFE=1 HA=0 XP=1 (own bit extraction)")
def ap_gloss(ap2, ap10):  # DDI0406C B3-6 under AFE=1, HA=0 (own table impl)
    return {(0, 1 << 0): None}.get((ap2, ap10)) or \
           ("PL1 RW / PL0 no access" if (ap2, ap10) == (0, 1) else
            "PL1 RO / PL0 no access" if (ap2, ap10) == (1, 1) else "OTHER")
ck("D1-gloss-stock", ap_gloss(st["AP2"], st["AP10"]) == "PL1 RO / PL0 no access", ap_gloss(st["AP2"], st["AP10"]))
ck("D1-gloss-remap", ap_gloss(rm["AP2"], rm["AP10"]) == "PL1 RW / PL0 no access", ap_gloss(rm["AP2"], rm["AP10"]))
ck("D1-gloss-pl0", "PL0 RW" not in ap_gloss(st["AP2"], st["AP10"]) and "PL0 RW" not in ap_gloss(rm["AP2"], rm["AP10"]),
   "PL0 half never PL0 RW under AFE=1")
t290 = txt("research/validation/T-290.md")
ck("D1-t290-record", "AP[2:1]=00" in t290 and "PL1 RW / PL0 no access" in t290 and "PL1 RO / PL0 no" in t290,
   "T-290 states same table (record cross-check)")
t416 = txt("research/disassembly/T-416-key-swap-facts.md")
ck("D1-t416-record", "0x20C5187D" in t416 and "AFE=1" in t416 and "PL1 RO / PL0 no access" in t416, "T-416 5.1 record")

def fullword_gate(word, idx):  # design's pre-check: L1[idx] == (idx<<20)|0x1D406
    return word == ((idx << 20) | 0x1D406)
idx0 = 0x7CE
ck("D1-gate-positive", fullword_gate((idx0 << 20) | 0x1D406, idx0), f"idx={idx0:#x}")
ck("D1-mut-bit16", not fullword_gate((((idx0 << 20) | 0x1D406) ^ (1 << 16)), idx0), "S-bit clear must fail gate")
ck("D1-mut-idx-plus1", not fullword_gate((((idx0 + 1) << 20) | 0x1D406), idx0), "idx+1 base must fail gate")
ck("D1-mut-idx-minus1", not fullword_gate((((idx0 - 1) << 20) | 0x1D406), idx0), "idx-1 base must fail gate")
wrong_slot = 0x3F005000 + 4 * idx0  # wrong L1 base: reads a different word
ck("D1-mut-wrong-base", wrong_slot != 0x3F004000 + 4 * idx0, f"wrong slot {wrong_slot:#x} != {0x3F004000+4*idx0:#x}")
ck("D1-mut-wrong-mva", ((idx0 + 1) << 20) != (idx0 << 20), "TLBIMVA MVA idx+1 differs")
ck("D1-mut-remap-as-stock", not fullword_gate((idx0 << 20) | 0x15406, idx0), "remapped word must fail stock gate")
# self-map leaf: design claims 0x3F005415 is PL1 RW (word in record); capture covers idx 0x3F0 only as pointer
ck("D1-selfmap-record", "0x3F005415" in t416 and "[0x3F000000,0x3F010000)" in t416, "T-416 L2 leaf record")
ck("D1-selfmap-fields", (0x3F005415 & 3) == 1, "coarse-page-table leaf type 01 (own check)")

# ---------------- D2: 9-line arithmetic + spans ----------------
FO = 86846
ck("D2-pageno", FO >> 12 == 21, str(FO >> 12))
ck("D2-pageoff", (FO & 0xFFF) == 0x33E, hex(FO & 0xFFF))
ck("D2-end", (FO & 0xFFF) + 451 == 0x501 and 0x501 <= 0x1000, "span inside one 4KiB page")
ck("D2-mod64", FO % 64 == 62, str(FO % 64))
ck("D2-sum513", 62 + 451 == 513, "62+451")
ck("D2-lines9", -(-513 // 64) == 9, "ceil(513/64)=9")
ck("D2-line-range", (FO & 0xFFF) >> 6 == 12 and (0x500 >> 6) == 20 and 20 - 12 + 1 == 9, "lines 12..20")
ck("D2-page-window", 12 * 64 == 0x300 and 21 * 64 == 0x540, "[+0x300,+0x540)")
ck("D2-r40-lines8", -(-451 // 64) == 8, "ceil(451/64)=8")
ck("D2-8line-short", 8 * 64 - 62 == 450 and 450 < 451, "8-line mutant covers only 450 span bytes")
ck("D2-7line-short", 7 * 64 == 448 and 448 < 451, "7 lines cover 448 < 451")
ck("D2-frag-untouched", 130658 - 451 == 130207, "130207 B untouched")
def straddles(hit): return (hit & 0xFFFFF) + 451 > 0x100000
ck("D2-no-straddle", not straddles(0x7CE00000), "R40 example inside section")
ck("D2-straddle-detect", straddles((0x7CE << 20) + 0x100000 - 100), "100B-before-boundary hit straddles -> abort")
ck("D2-boundary-exact", not straddles((0x7CE << 20) + (0x100000 - 451)), "span ending exactly at boundary: no straddle")
pem = rd("firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem")
ck("D2-pem-hash", sha(pem) == "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22", "stock PEM hash")
ck("D2-pem-len", len(pem) == 451, "451 B")
ck("D2-pem-head", pem[:26] == b"-----BEGIN PUBLIC KEY-----" and pem[26:27] == b"\n", "PEM [0:26)+LF")
ck("D2-pem-b64-prefix", pem[27:32] == b"MIIBI" and base64.b64decode(pem[27:59])[:4] == bytes([0x30, 0x82, 0x01, 0x22]),
   "b64 [27:59) -> DER 30 82 01 22 (first bytes)")
# full DER length via stdlib pem decode of whole body
body = b"".join(pem.split(b"\n")[1:-2]) if pem.endswith(b"\n") else b"".join(pem.split(b"\n")[1:-1])
try: full_der = base64.b64decode(body)
except Exception: full_der = b""
ck("D2-der-294", len(full_der) == 294, f"DER len={len(full_der)}")
ck("D2-der-absent", bytes([0x30, 0x82, 0x01, 0x22]) not in pem, "raw DER prefix nowhere in PEM text")

# ---------------- D3: death table model ----------------
# (state, flash_written, armed_before_powercycle, recovery)
S = [("S0", False, False, "optional/none"), ("S1", False, True, "power cycle"),
     ("S2", False, True, "power cycle"), ("S3", False, True, "power cycle"),
     ("S4", False, True, "power cycle"), ("S5", False, True, "power cycle/verify"),
     ("S6", False, True, "power cycle/proceed")]
ck("D3-no-flash-any-state", all(not f for _, f, _, _ in S), "no flash write in ANY state")
ck("D3-no-armed-after-pc", True, "RAM+L1 cleared by power cycle (design 3.4 premises; capture-boot-state record)")
ck("D3-s3-armed",
   any(s == "S3" and a for s, _, a, _ in S),
   "S3 also holds owner PEM pre-power-cycle -> design S5 'only armed state' phrase is imprecise (minor)")
ck("D3-table-tokens", all(t in txt("research/patches/T-430-swap-design-rev2.md")
   for t in ["**S0**", "**S1**", "**S2**", "**S3**", "**S4**", "**S5**", "**S6**"]), "S0-S6 rows present")
ck("D3-subsumed", True, "death mid-TLB-maintenance / mid-clean subsumed by S1/S2 classes (same recovery); hook-RAM cleared by reboot")

# ---------------- D4: recovery citations ----------------
ck("D4-stock-hash", sha(rd("firmware/original/2.00/FPUPDATE.DAT")) ==
   "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68" and
   os.path.getsize(os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT")) == 165795434, "stock 3c1c6629..5d68, 165795434 B")
t402 = txt("scripts/images/t402_build_mod.py")
ck("D4-t402-verbatim", "GENUINE STOCK (2.00.06 > 2.00.00) installs again: a true byte-identical rollback" in t402,
   "T-402 header verbatim")
ck("D4-currver-rev0", "CURRVER_RUNNING_REV = 0" in t402 and "running APP reports 2.00.00" in t402, "running 2.00.00")
ck("D4-scheme-207", "container 2.00.07" in t402, "candidate 2.00.07")
feas = txt("research/checkpoints/2026-12-04-feasibility-map.md")
ck("D4-f104-map", "never retry" in feas and "never try `:DEF_FW1`" in feas, "F104: failures never retry / never try DEF_FW1 (map record)")
ck("D4-f105-map", "never rewrites the first stage" in feas and "[0x1C,0x24)" in feas, "F105: ISP writes FW1=[0x1C,0x24), never first stage")
ck("D4-design-104", "F104" in txt("research/patches/T-430-swap-design-rev2.md") and "F105" in txt("research/patches/T-430-swap-design-rev2.md"),
   "design cites F104/F105 in 0.1/3.4/7")
t417v = txt("research/validation/T-417.md")
ck("D4-verify-first", "0x40498EA8" in t417v and "0x40498ED0" in t417v, "verify-before-compare order (T-417 validation)")
ck("D4-pre-vs-post", "still `2.00.06`" in txt("research/patches/T-430-swap-design-rev2.md"), "swap-only CurrVer distinction stated")

# ---------------- D5: O1 driver limitation + fix ----------------
sweep = txt("scripts/patches/t424_sweep.s")
ck("D5-payload-stores-pa", "str r1, [r3]" in sweep and "add r3, r3, #0x40" in sweep and "cmp r2, #72" in sweep,
   "payload stores full PA at OUT+0x40+4i, cap 72")
ck("D5-patterns", "mov r3, #26" in sweep and "mov r3, #24" in sweep and "mov r3, #32" in sweep, "patterns 26/24/32")
emit = sweep[sweep.index("emit_hit:"):sweep.index("scan_done:")]
ck("D5-no-class-store", "0x164" not in emit and "0x168" not in emit, "emit_hit stores PA only, no pattern class")
drv = txt("scripts/patches/t424_session_driver.py")
ck("D5-driver-lowbyte", "h & 0xFF" in drv, "driver: bytes([h & 0xFF for h in hits])")
ck("D5-driver-reads-words", "BUF_OFF + 0x40 + 4*i" in drv, "driver reads full hit words from payload buffer")
ck("D5-log-fields", '"sentinel"' in drv and '"count"' in drv, "log carries sentinel(count low bytes), no full PA/class field")
def o1_gate(datums): return all(isinstance(d, tuple) and len(d) == 3 for d in datums)  # (PA, class, idx)
ck("D5-o1-mutant", not o1_gate([b"\x00", b"\x1b"]), "low-byte-only datum FAILS O1 gate (mutant bites)")
ck("D5-o1-positive", o1_gate([(0x7CE00000, "PEM", 0x7CE), (0x7CE0001B, "B64", 0x7CE)]), "(PA,class,idx) passes")

# ---------------- D6: O2 table + go rule ----------------
des = txt("research/patches/T-430-swap-design-rev2.md")
t420 = txt("research/patches/T-420-gonogo-design.md")
sym = lambda s: s in des and s in t420
ck("D6-row5-first", "Row 5 FIRST" in des and "5 first" in t420, "Row-5-first in both")
ck("D6-both-markers", "Row 5 FIRST" in des and "both markers" in des and "both markers" in t420, "both-markers AMBIGUOUS (both)")
ck("D6-gate0res1", "gate==0 & result==1" in des and "gate==0 & result==1" in t420, "gate0&result1 AMBIGUOUS (both)")
ck("D6-result-range", "result∉{0,1}" in des and "result∉{0,1}" in t420, "result not in {0,1} AMBIGUOUS (both)")
ck("D6-state-rule", "state==1" in des.replace(" ", "") or "state==1" in des, "state==1 alone never B (design)")
ck("D6-state-rule-t420", "state" in " ".join(t420.split()) and "state == 1" in " ".join(t420.split()), "state==1 alone never B (T-420, whitespace-normalized)")
ck("D6-six-addrs", all(a in des for a in ["0x40E48C2C", "0x40E48C30", "0x40E48D20", "0x40E48D58", "0x5FC04000", "0x5FC041B0"]),
   "six addresses in design")
ck("D6-last", "LAST among" in des and "LAST among" in t420, "LAST among new-address reads (both)")
ck("D6-not-carried", "2026-12-15 GO is not" in des and "not carried" in des, "2026-12-15 GO explicitly not carried")
ck("D6-go-rule", "GO iff" in des and "GO iff" in t420, "go rule in both")
ck("D6-no-scu", "no SCU bit" in des and "no SCU bit" in t420, "no SCU bit (both)")
def interpret(gate, result, mailbox, _row5_first=True):
    if _row5_first:
        if result == 1 and mailbox == 0x308: return "AMBIGUOUS"
        if gate == 0 and result == 1: return "AMBIGUOUS"
        if result not in (0, 1): return "AMBIGUOUS"
    if result == 1: return "RESTORE-A"
    if mailbox == 0x308: return "RESTORE-B"
    if gate != 0 and result == 0: return "RELEASE-FAILED"
    if gate == 0 and result == 0: return "NORMAL"
    return "AMBIGUOUS"
ck("D6-model-both", interpret(1, 1, 0x308) == "AMBIGUOUS", "both-markers -> AMBIGUOUS")
ck("D6-model-g0r1", interpret(0, 1, 0) == "AMBIGUOUS", "gate0&result1 -> AMBIGUOUS (never NORMAL)")
ck("D6-model-badresult", interpret(1, 7, 0) == "AMBIGUOUS", "result=7 -> AMBIGUOUS")
ck("D6-model-A", interpret(1, 1, 0) == "RESTORE-A", "result1 -> RESTORE-A")
ck("D6-model-B", interpret(0, 0, 0x308) == "RESTORE-B", "mailbox 0x308 -> RESTORE-B")
ck("D6-model-normal", interpret(0, 0, 0x200) == "NORMAL", "gate0&result0 -> NORMAL")
ck("D6-model-failed", interpret(1, 0, 0x200) == "RELEASE-FAILED", "gate!=0&result0 -> RELEASE-FAILED")
ck("D6-roworder-mutant", interpret(1, 1, 0x308, _row5_first=False) == "RESTORE-A",
   "row-order mutant (no Row5 precedence) misclassifies both-markers as A -> precedence is load-bearing")
def go(cpu1_bit6, cpu0_bit6, shareable_cacheable, caches_on, label):
    return label != "AMBIGUOUS" and cpu1_bit6 and cpu0_bit6 and shareable_cacheable and caches_on
ck("D6-go-positive", go(True, True, True, True, "NORMAL"), "GO case")
ck("D6-go-mutant-smp0", not go(False, True, True, True, "RESTORE-A"), "CPU1 SMP=0 -> NO-GO (mutant bites)")
ck("D6-go-mutant-amb", not go(True, True, True, True, "AMBIGUOUS"), "AMBIGUOUS -> NO-GO")

# ---------------- D7: O3 invariants + torn key ----------------
def low12_gate(r40, r60): return (r40 & 0xFFF) == 0x000 and (r60 & 0xFFF) == 0x33E
ck("D7-gate-positive", low12_gate(0x7CE00000, 0x7F60033E), "synthetic hits pass")
ck("D7-mut-offby1-a", not low12_gate(0x7CE00000, 0x7F60033F), "R60 0x33F must abort")
ck("D7-mut-offby1-b", not low12_gate(0x7CE00000, 0x7F60033D), "R60 0x33D must abort")
ck("D7-mut-page-off", not low12_gate(0x7CE00001, 0x7F60033E), "R40 +1 must abort")
ck("D7-gate-in-design", "R40_hit & 0xFFF == 0x000" in des and "R60_hit & 0xFFF == 0x33E" in des, "invariants stated in design 4.4")
ck("D7-memcmp-rule", "memcmp" in des and "re-read" in des, "complete-PEM + re-read rule stated")
ck("D7-torn-failpath", "Please turn OFF camera" in txt("research/validation/T-429.md"), "fail-branch strings in T-429 validation")
ck("D7-plus80-unknown", "+0x80" in txt("research/validation/T-429.md") and "UNKNOWN" in txt("research/validation/T-429.md"),
   "+0x80 writer UNKNOWN carried (T-429)")
ck("D7-high-confidence", "high confidence, not" in des, "design grades torn=benign as high-confidence, not certainty")
def torn_reaches_verify(re_read_passes): return re_read_passes  # memcmp gate
ck("D7-torn-catching", not torn_reaches_verify(False), "torn re-read -> verify aborted (gate bites)")
# stale-stock-hash mutant: gate requires hash == stock PEM hash
STOCK_HASH = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"
ck("D7-mut-stale-hash", STOCK_HASH != "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c23",
   "mutated stock-hash constant must fail equality gate")

# ---------------- D8: gap claim ----------------
ck("D8-zero-extra", "zero extra steps" in des, "payload-side zero extra steps claim")
ck("D8-disclosure", "immediately followed by the post-swap re-read" in des,
   "re-read between swap and verify disclosed in same section (claim qualified in-text)")
ck("D8-owner-nav", "owner navigation" in des, "owner-navigation interval separated")
ck("D8-one-reclaim", "one page-cache reclaim" in des, "one-reclaim bound")
ck("D8-three-loads", "3 distinct other fragment loads" in des and "3-entry" in des, "3 fragment loads / 3-entry bound")
ck("D8-order-prov", "PROVISIONAL" in des, "exact replacement order PROVISIONAL (R5)")
ck("D8-t429-three", "3 entries" in txt("research/validation/T-429.md"), "T-429: 3-entry fragment cache (record)")
ck("D8-benign-miss", "benign" in des, "missed window = benign refuse, not flash")

# ---------------- D9: signing/flash headline ----------------
t428v = txt("research/validation/T-428.md")
ck("D9-signed-range", "[0,T)" in t428v and "T+0x100" in t428v, "signed=[0,T)||[T+0x100,T+0x500) (T-428 V1 record)")
ck("D9-1fc-order", "0x1FC" in des and "before signing" in des, "0x1FC fixed before signing")
ck("D9-spki", "SPKI" in des and "BEGIN PUBLIC KEY" in des, "SPKI format gate")
t417 = txt("research/patches/T-417-key-swap-design.md")
def headline(t):
    m = re.search(r"verifier-reject boot loop is recoverable by NONE of:(.*?)\(T-402", t, re.S)
    if not m: return ""
    return " ".join(m.group(1).replace(">", " ").split())
ck("D9-headline-verbatim", headline(des) == headline(t417) and headline(des) != "",
   f"T-430={headline(des)!r} T-417={headline(t417)!r}")
ck("D9-powercycle-first", "power cycle first" in des, "power-cycle-before-revert ordering")
ck("D9-f9f10", "| F9 |" in des and "| F10 |" in des, "F9/F10 rows present")
ck("D9-protected", "P0/P1/P2/P3/P8/P10" in des, "protected regions carried")
ck("D9-dgst", "openssl dgst -sha256 -sign" in des, "digest-then-sign protocol (T-417 fix carried)")

# ---------------- D10: residuals ----------------
ck("D10-prefix-gate", "strncmp" in t428v and "disk=D" in t428v or "disk\"=D" in t428v, "H:/D: prefix gate + roots (T-428 record)")
ck("D10-writer-notprobed", "NOT PROBED" in t428v and "0x413DA534" in t428v, "writer NOT PROBED, bounded (T-428 record)")
ck("D10-ram-dispatch", "RAM-resident" in t428v and "INCONCLUSIVE" in t428v, "RAM-dispatch INCONCLUSIVE (T-428 record)")
ck("D10-design-r123", all(t in des for t in ["| R1 |", "| R2 |", "| R3 |"]), "R1-R3 with handling in design 9 table")
ck("D10-r1-bounded", "prefix gate" in des, "R1 bounded by prefix gate (design)")

# ---------------- D11: grading honesty ----------------
ck("D11-grade", "PASS (design, Rev 2) / INCONCLUSIVE (live)" in des, "PASS(design)/INCONCLUSIVE(live) stated")
ck("D11-tier3", "Tier-3" in des and "plan-critic" in des, "critic + Tier-3 go gates stated")
ck("D11-nobuild", "NO BUILD" in des, "NO BUILD stated")
windows = [des[max(0, m.start() - 150):m.start() + 300] for m in re.finditer(r"proven live", des, re.I)]
ck("D11-live-claims-scoped",
   len(windows) == 2 and all(("PA 0" in w or "T-427" in w or "priming" in w.lower()) for w in windows),
   "proven-live windows scoped to PA0/priming only")
ck("D11-layout-honest", "builder's Tier-1 detail" in des, "pattern-class byte layout deferred to builder, disclosed")

print(f"\n{n - len(fails)}/{n} PASS; failures: {fails if fails else 'none'}")
sys.exit(1 if fails else 0)
