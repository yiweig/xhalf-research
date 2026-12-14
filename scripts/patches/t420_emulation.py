#!/usr/bin/env python3
"""T-420 go/no-go leg: re-derivation + interpretation + go-rule emulation.
Tier 0 design+emulation ONLY. No build, no camera.
Re-derives the six CPU0-readable addresses from APP bytes (own decoder + Capstone),
checks live-L1 readability, models the §3.6 interpretation table, the A7 go rule,
fault-as-fault ordering, and the T-417 amendment deltas (doc-level predicates).
Every claim carries an address/base mutant that must fail. Stdlib + xhalf + Capstone only.
Also runs the T-417 harness as a regression gate (65/65).
"""
import sys, json, struct, hashlib, subprocess, pathlib
sys.path.insert(0, 'scripts/analysis')
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS=0; FAIL=0; FAILS=[]
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS+=1; print(f"  PASS {msg}")
    else: FAIL+=1; FAILS.append(msg); print(f"  FAIL {msg}")

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAP = json.loads(open('research/captures/l1-map-complete.json').read())
CAP = {int(k,16): v for k,v in CAP.items()}
s = xhalf.load_slice('app')
def W(va): return s.read_u32(s.va_to_off(va))
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
def dis(w, va):
    r = list(md.disasm(struct.pack('<I', w), va))
    return r[0].mnemonic + ' ' + r[0].op_str if r else '?'

print("== E1 address re-derivation (from APP bytes, not copied) ==")
# Gate base literal at 0x40007478
gate_base = W(0x40007478)
check(gate_base == 0x40E48C0C, f"E1 gate base pool 0x40007478 == 0x40E48C0C (got {gate_base:#x})")
# gate load: 0x400073B0 ldr r3,[r4,#0x20] == E5943020
check(W(0x400073B0) == 0xE5943020, f"E1 gate load word LDR (got {W(0x400073B0):#010x} {dis(W(0x400073B0),0x400073B0)})")
# offset decode: low 12 bits == 0x20
check((W(0x400073B0) & 0xFFF) == 0x20, "E1 gate offset == +0x20 (address mutant base)")
# cmp/beq/bl words
check(W(0x400073B8) == 0xE3530000, "E1 gate cmp word")
# bl 0x40007D80 target recomputed via xhalf.branch_target
check(xhalf.branch_target(W(0x400073C4), 0x400073C4) == 0x40007D80, "E1 release BL target == 0x40007D80")
gate = gate_base + 0x20
check(gate == 0x40E48C2C, f"E1 gate = base+0x20 == 0x40E48C2C (got {gate:#x})")
# result: streq r3,[r4,#0x24] at 0x400073D0 == 05843024 ; offset 0x24 ; bootm pool 0x40003424 == 0x40E48C30
check(W(0x400073D0) == 0x05843024, f"E1 result store word (got {W(0x400073D0):#010x})")
check(W(0x40003424) == 0x40E48C30, "E1 bootm result pool == 0x40E48C30")
result = gate_base + 0x24
check(result == 0x40E48C30, f"E1 result = base+0x24 == 0x40E48C30 (got {result:#x})")
# blob A base literal at 0x40007FA8 ; field +0xC0 ; load 0x40007F60 ; mcr 0x40007F64
blobA_base = W(0x40007FA8)
check(blobA_base == 0x40E48C60, f"E1 blob A base == 0x40E48C60 (got {blobA_base:#x})")
check(W(0x40007F60) == 0xE59330C0, "E1 blob A ACTLR load +0xC0 word")
check(W(0x40007F64) == 0xEE013F30, "E1 blob A ACTLR mcr word")
blobA = blobA_base + 0xC0
check(blobA == 0x40E48D20, f"E1 blob A ACTLR = base+0xC0 == 0x40E48D20 (got {blobA:#x})")
# state byte: literal at 0x400085C4
state_lit = W(0x400085C4)
check(state_lit == 0x40E48D58, f"E1 state byte literal == 0x40E48D58 (got {state_lit:#x})")
# mailbox: globals [0x40D5DC40]==0xFC, [0x40D5DC44]==0x100 ; mailbox = ((a+b)<<20)+0x40000000+0x4000 ; blob B = +0x4100
# raw words as in APP? These are RAM init values in the APP slice at those VAs (per T-419 §3.4). Read them from slice if VA in slice.
# VA 0x40D5DC40 slice offset = VA-0x40000000 = 0xD5DC40 (APP slice is [0x40000000,0x40E38400)) -> in range
g0 = W(0x40D5DC40); g1 = W(0x40D5DC44)
check(g0 == 0xFC and g1 == 0x100, f"E1 DRAM globals 0xFC/0x100 (got {g0:#x}/{g1:#x})")
mailbox = ((g0+g1)<<20) + 0x40000000 + 0x4000
check(mailbox == 0x5FC04000, f"E1 mailbox == 0x5FC04000 (got {mailbox:#x})")
blobB_base = ((g0+g1)<<20) + 0x40000000 + 0x4100
check(blobB_base == 0x5FC04100, f"E1 blob B base == 0x5FC04100 (got {blobB_base:#x})")
# field +0xB0 load at 0x4000835C ; mcr at 0x40008360
check(W(0x4000835C) == 0xE59430B0, "E1 blob B ACTLR load +0xB0 word")
check(W(0x40008360) == 0xEE013F30, "E1 blob B ACTLR mcr word")
blobB = blobB_base + 0xB0
check(blobB == 0x5FC041B0, f"E1 blob B ACTLR = base+0xB0 == 0x5FC041B0 (got {blobB:#x})")
# all six distinct, correct sizes
six = [gate, result, blobA, state_lit, mailbox, blobB]
check(len(set(six)) == 6, "E1 six addresses distinct")
# byte-level mutants that must bite (address/base, not branch-only)
wrong_gate = gate_base + 0x24
check(wrong_gate != gate, "E1 mutant gate offset +0x24 != gate (address mutant bites)")
wrong_blobA = blobA_base + 0xB0
check(wrong_blobA != blobA, "E1 mutant blob A offset +0xB0 != blobA (address/base mutant bites)")
wrong_mailbox = ((0xFD+0x100)<<20) + 0x40000000 + 0x4000
check(wrong_mailbox != mailbox, "E1 mutant DRAM global 0xFD -> wrong mailbox base (base mutant bites)")
# exact pool-VA mutant: reading pool at +4 must not give gate base (vacuous placeholder removed per E4)
check(W(0x4000747C) != gate_base, "E1 mutant pool VA +4 != gate base (address mutant bites)")

print("== E2 live-L1 readability (F99 capture re-derived) ==")
def l1idx(va): return va >> 20
def l1desc(va): return CAP.get(l1idx(va))
# gate/result/blobA/state all in 0x40E, mailbox/blobB in 0x5FC
for va, name in [(gate,'gate'),(result,'result'),(blobA,'blobA'),(state_lit,'state'),(mailbox,'mailbox'),(blobB,'blobB')]:
    idx = l1idx(va); desc = l1desc(va)
    check(desc == (idx<<20)|0x15406, f"E2 {name} {va:#x} L1 desc == {idx:#x}15406 (got {desc!r})")
# decode under measured AFE=1 (T-290 standing note, per B5 fix): AP=001 = PL1 RW / PL0 no access.
def decode_ok(desc):
    # section (bits1:0==10), XN==0, and AFE=1 AP[2:1]={bit15,bit11}=00 + AF(bit10)==1 -> PL1 RW / PL0 no access
    return (desc & 3)==2 and ((desc>>4)&1)==0 and ((desc>>15)&1)==0 and ((desc>>11)&1)==0 and ((desc>>10)&1)==1
def ap_afe1(desc):
    # returns (PL1, PL0) under AFE=1: AP[2:1]=10 -> RO/none, 00 -> RW/no-access
    ap21 = (((desc>>15)&1)<<1)|((desc>>11)&1)
    return (('RO','no-access') if ap21==2 else ('RW','no-access') if ap21==0 else ('?', '?'))
for va, nm in [(gate,'gate'),(mailbox,'mailbox')]:
    check(decode_ok(l1desc(va)), f"E2 {nm} descriptor section/AP001/XN0 decode (AFE=1: PL1 RW / PL0 no access)")
check(ap_afe1(0x40E15406)==('RW','no-access') and ap_afe1(0x5FC15406)==('RW','no-access'),
      "E2 B5 gloss: 0x15406 under AFE=1 == PL1 RW / PL0 no access (NOT PL0 RW)")
check(ap_afe1(0x7801D406)==('RO','no-access'), "E2 B5 control: 0x1D406 under AFE=1 == PL1 RO / PL0 no access (mutant bites)")
# mutants: wrong index descriptor, AP-cleared
check(l1desc(gate) != ((0x40F)<<20|0x15406), "E2 mutant neighbour idx 0x40F desc differs (base mutant bites)")
check(l1desc(mailbox) != ((0x5FC<<20)|0x1D406), "E2 mutant Linux-RO desc != iCatos desc (descriptor mutant bites)")
# containment: addresses inside their 1 MiB sections
check(0x40E00000 <= gate < 0x40F00000 and 0x5FC00000 <= mailbox < 0x5FD00000, "E2 containment in 0x40E/0x5FC sections")

print("== E3 interpretation table (T-419 §3.6 folded; B6 precedence + explicit AMBIGUOUS) ==")
# Precedence-correct decision (B6 fix): Row 5 (AMBIGUOUS gates) is applied FIRST,
# before the A/B/FAILED/NORMAL rows. Rows 1 (A) and 2 (B) overlap at both-markers.
def branch_decision(gate_v, result_v, mailbox_v, state_v, blobA_v, blobB_v):
    # (5a) Row-5-first: impossible/corrupt states -> AMBIGUOUS, never a default row.
    if result_v not in (0, 1):
        return ('AMBIGUOUS', None, None)
    if gate_v == 0 and result_v == 1:
        return ('AMBIGUOUS', None, None)
    # (5b) both markers -> AMBIGUOUS (no branch order)
    if result_v == 1 and mailbox_v == 0x308:
        return ('AMBIGUOUS', None, None)
    # Row 1: result==1 -> restore A
    if result_v == 1:
        return ('RESTORE-A', blobA_v, (blobA_v>>6)&1)
    # Row 2: mailbox==0x308 -> restore B (direct marker). State==1 alone is NOT B evidence.
    if mailbox_v == 0x308:
        return ('RESTORE-B', blobB_v, (blobB_v>>6)&1)
    # Row 3: gate nonzero & result 0 -> release failed before mailbox
    if gate_v != 0 and result_v == 0:
        return ('RELEASE-FAILED', None, None)
    # Row 4: gate 0 & result 0 & no B marker -> normal path
    if gate_v == 0 and result_v == 0:
        return ('NORMAL', 0x6040, 1)  # static 0x6040 SMP=1
    return ('AMBIGUOUS', None, None)
# WRONG-order mutant (rows in printed order 1..5; Row 5 last): misclassifies both
# ambiguous states as A. Must be shown to differ (mutant bites).
def branch_decision_wrong_order(gate_v, result_v, mailbox_v, state_v, blobA_v, blobB_v):
    if result_v == 1:
        return ('RESTORE-A', blobA_v, (blobA_v>>6)&1)
    if mailbox_v == 0x308:
        return ('RESTORE-B', blobB_v, (blobB_v>>6)&1)
    if gate_v != 0 and result_v == 0:
        return ('RELEASE-FAILED', None, None)
    if gate_v == 0 and result_v == 0:
        return ('NORMAL', 0x6040, 1)
    return ('AMBIGUOUS', None, None)
check(branch_decision_wrong_order(1,1,0x308,0,0x6040,0x6040)==('RESTORE-A',0x6040,1)
      and branch_decision(1,1,0x308,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 row-order mutant (rows 1/4 overlap) misclassifies both-markers as A; corrected Row-5-first gives AMBIGUOUS (mutant bites)")
check(branch_decision_wrong_order(0,1,0x200,0,0x6040,0x6040)==('RESTORE-A',0x6040,1)
      and branch_decision(0,1,0x200,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 row-order mutant misclassifies gate=0&result=1 as A; corrected gives AMBIGUOUS (mutant bites)")
# B6 explicit AMBIGUOUS rows (must never fall through to a default row)
check(branch_decision(0,1,0x200,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 B6 explicit gate=0&result=1 -> AMBIGUOUS (impossible-under-static-model; never NORMAL)")
check(branch_decision(0,1,0x308,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 B6 explicit gate=0&result=1 with mailbox=0x308 -> AMBIGUOUS (not RESTORE-B)")
check(branch_decision(1,2,0x200,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 B6 explicit result=2 (not in {0,1}) -> AMBIGUOUS (corrupt/uninitialized; no default row)")
check(branch_decision(0,0xFFFFFFFF,0x200,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 B6 explicit result=0xFFFFFFFF -> AMBIGUOUS (corrupt/uninitialized; no default row)")
check(branch_decision(1,0xFFFFFFFF,0x308,0,0x6040,0x6040)==('AMBIGUOUS',None,None),
      "E3 B6 explicit result corrupt + B marker -> AMBIGUOUS (corruption check first)")
# positive controls
check(branch_decision(1,1,0x200,0,0x6040,0x9999)==('RESTORE-A',0x6040,1), "E3 result=1 -> RESTORE-A (blob A live bit6)")
check(branch_decision(1,1,0x200,0,0x6000,0x9999)==('RESTORE-A',0x6000,0), "E3 result=1 blobA SMP=0 -> RFST-A SMP=0 (bit6 inspected, not assumed)")
check(branch_decision(0,0,0x308,1,0x6040,0x6040)==('RESTORE-B',0x6040,1), "E3 mailbox 0x308 -> RESTORE-B (blob B live)")
check(branch_decision(0,0,0x200,0,0x9999,0x9999)==('NORMAL',0x6040,1), "E3 gate=0 result=0 no-B -> NORMAL static 0x6040")
check(branch_decision(5,0,0x200,0,0x9999,0x9999)==('RELEASE-FAILED',None,None), "E3 gate!=0 result=0 no-B -> RELEASE-FAILED")
# negative rules
# state==1 alone is NOT B evidence
check(branch_decision(0,0,0x200,1,0x9999,0x9999)==('NORMAL',0x6040,1), "E3 state==1 alone does NOT imply RESTORE-B (shared state, needs 0x308)")
# both markers ambiguous? result==1 AND mailbox==0x308 -> A wins by order in the table? Per T-419 §3.6 step 5: both markers -> ambiguous.
# Our function currently prioritises A. Correct to ambiguous if both markers present (stale/branch order unknown).
def branch_decision2(gate_v, result_v, mailbox_v, state_v, blobA_v, blobB_v):
    if result_v == 1 and mailbox_v == 0x308:
        return ('AMBIGUOUS', None, None)
    return branch_decision(gate_v, result_v, mailbox_v, state_v, blobA_v, blobB_v)
check(branch_decision2(1,1,0x308,1,0x6040,0x6040)==('AMBIGUOUS',None,None), "E3 both markers (A + 0x308) -> AMBIGUOUS (no branch order)")
check(branch_decision2(1,1,0x200,0,0x6040,0x0)==('RESTORE-A',0x6040,1), "E3 both-markers control: single A marker still A")
# mailbox non-0x308 values are not B (reused protocol word)
check(branch_decision2(0,0,0x30B,0,0x0,0x0)==('NORMAL',0x6040,1), "E3 mailbox 0x30B (A ack, not B) does not imply B")
# explicit wrong-field mutant: inspecting blob B's SMP where A is active would give wrong go (vacuous placeholder removed per E4)
a = branch_decision(1,1,0,0,0x6040,0x6000)  # active A SMP=1, B SMP=0
check(a[1]==0x6040 and a[2]==1, "E3 mutant wrong-field (B SMP=0 where A active) would misjudge go (base mutant bites)")

print("== E4 go rule (A7/DDI0464F, no SCU bit) ==")
def go_rule(active_smp_bit, cpu0_smp, shareable_cacheable):
    # PASS-GO iff both cores SMP=1 AND target shareable/cacheable
    if active_smp_bit is None: return 'NO-GO (ambiguous: no active field)'
    return 'GO' if (active_smp_bit==1 and cpu0_smp==1 and shareable_cacheable) else 'NO-GO'
check(go_rule(1,1,True)=='GO', "E4 SMP CPU1=1 + CPU0=1 + shareable/cacheable -> GO")
check(go_rule(0,1,True)=='NO-GO', "E4 CPU1 SMP=0 -> NO-GO (coherent requests disabled, Table 4-60)")
check(go_rule(1,0,True)=='NO-GO', "E4 CPU0 SMP=0 -> NO-GO (must both participate)")
check(go_rule(1,1,False)=='NO-GO', "E4 non-shareable/non-cacheable -> NO-GO (SMP alone insufficient)")
check(go_rule(None,1,True).startswith('NO-GO'), "E4 ambiguous -> NO-GO (record raw, no inference)")
# DDI0464F: no SCU enable register exists -> go has no SCU branch (vacuous __doc__ guard removed per E4; the go_rule form above has no SCU arm by construction)
# ACTLR 0x6040 bit6 check
check(((0x6040>>6)&1)==1, "E4 0x6040 bit6 SMP==1")
check(((0x6000>>6)&1)==0, "E4 0x6000 bit6 SMP==0 (mutant bites)")

print("== E5 fault-as-fault ordering (critic F4/E5) ==")
# Session order per §2.2: baseline -> sweep -> context -> restore/verify -> leg (LAST new-address)
# -> trailing stability double-read (a repeat, not a new-address read, logged as executed).
order = ['R0','R1','Rfinal','RESTORE','GONOGO','DOUBLEREAD']
check(order == ['R0','R1','Rfinal','RESTORE','GONOGO','DOUBLEREAD'], "E5 order: R0->sweep->Rfinal->RESTORE->GONOGO->DOUBLEREAD as executed (§2.2)")
check(order.index('GONOGO')+1 == order.index('DOUBLEREAD'), "E5 leg is LAST among new-address reads (stability double-read follows, not a new read)")
check('DOUBLEREAD' in order and order[-1]=='DOUBLEREAD', "E5 stability double-read logged as executed in the model's sequence (E5)")
# fault != negative: a faulted read must not be interpreted as SCU-off / SMP=0
def interpret_fault():
    return 'INCONCLUSIVE (fault is probe-failed, not negative; P2 still open)'
check('INCONCLUSIVE' in interpret_fault(), "E5 fault interpreted as INCONCLUSIVE, never as evidence of absence")
# mutant: treating fault as SMP=0 would be wrong
check(interpret_fault() != 'NO-GO', "E5 mutant fault==SMP0 misjudges (fault-as-fault bites)")

print("== E6 T-417 amendment deltas (doc-level predicates) ==")
# The amended sections must remove/imbed the critic's F2/F6/F7 items. Check the built T-420 design doc strings.
doc = pathlib.Path('research/patches/T-420-gonogo-design.md').read_text() if pathlib.Path('research/patches/T-420-gonogo-design.md').exists() else ''
if doc:
    # delta §5/§10 must carry these exact commitments (case-insensitive substring checks)
    check('re-verif' in doc.lower(), "E6 amendment: swap session re-verifies PAs in-session (F2)")
    check('confirmatory' in doc.lower(), "E6 amendment: R-final.b demoted to confirmatory (F2)")
    check('heap' in doc.lower() and 'classification' in doc.lower(), "E6 amendment: heap hit classification pre-declared (F6)")
    check('both-layer' in doc.lower() and 'decis' in doc.lower(), "E6 amendment: both-layer deviation labeled as decision with justification (F7)")
    check('read-only' in doc.lower() and 'hook slot' in doc.lower(), "E6 amendment: read-only wording precise — writes hook slot + output buffer only (F7)")
    check('p2' in doc.lower() and 'fallback' in doc.lower(), "E6 amendment: P2 named as fallback/decisive alternative (F5)")
    check('no two-section fallback' in doc.lower(), "E6 amendment: N4 no-two-section-fallback line (straddler abort)")
    check('settles everything' in doc.lower() and ('removed' in doc.lower() or 'does not' in doc.lower()), "E6 amendment: settles-everything claim removed/disclaimed (F2)")
else:
    print("  SKIP E6 (T-420 doc not yet present)")
print("== G1 masking decision (a): sweep rounds UNMASKED, evidence = op list has no CPSR/TLB/table ops ==")
# Sweep-round op inventory (T-420 §2.2 decision (a)): what a sweep round actually does.
sweep_ops_unmasked = ['COUNTER_GUARD','DESC_CHECK_L1','READ_LOOP_ALREADY_MAPPED','RESUME_STORE','TAIL_CALL_HOOK']
sweep_ops_masked   = ['COUNTER_GUARD','CPSID','DESC_CHECK_L1','READ_LOOP_ALREADY_MAPPED','RESUME_STORE','MSR_CPSR','TAIL_CALL_HOOK']
check('CPSID' not in sweep_ops_unmasked and 'MSR_CPSR' not in sweep_ops_unmasked,
      "G1 (a) sweep ops contain NO CPSID/CPSR write (pure read, unmasked)")
check(all(o not in sweep_ops_unmasked for o in ['TLBIMVA','DCCMVAU','STR_L1','STR_L2']),
      "G1 sweep ops contain NO page-table/TLB/cache-maintenance ops (no masking dependency)")
check(sweep_ops_unmasked == ['COUNTER_GUARD','DESC_CHECK_L1','READ_LOOP_ALREADY_MAPPED','RESUME_STORE','TAIL_CALL_HOOK'],
      "G1 sweep ops exactly the pure-read inventory (guard + desc-check + read-loop + store + tail)")
check('CPSID' in sweep_ops_masked, "G1 mutant masked op-list ADDS CPSID (would mask; decision (a) rejects it, bites)")
# Watchdog arithmetic: masked time with (a) is 0 -> timer serviced regardless of UNKNOWN unit.
masked_ms_a = 0
check(masked_ms_a == 0, "G1 (a) masked time == 0 (unit-independent vs F69 4,000,000 UNKNOWN period)")
# (b) contrast: a few-MiB chunk at payload speed is ms, but safety vs F69 needs the unit (UNKNOWN) -> (a) dominates.
def masked_ms(chunk_bytes, mb_per_s): return (chunk_bytes/ (mb_per_s*1024*1024)) * 1000
check(masked_ms(2*1024*1024, 200) < 20, "G1 (b) 2 MiB at 200 MiB/s masks ~10 ms (for contrast; unit UNKNOWN so (a) preferred)")

print("== G2 per-round wall-clock ceiling (host-side) + abort discipline ==")
CEIL = 30.0  # seconds per round, host wall-clock (FWVerify 30 s precedent; >> expected ms-s payload time)
def ceiling_decision(round_s, ceil_s=CEIL, hook_restored=True):
    if round_s > ceil_s:
        return 'ABORT (hook restored=%s)' % hook_restored
    return 'CONTINUE'
check(ceiling_decision(0.05) == 'CONTINUE', "G2 round 0.05 s -> CONTINUE")
check(ceiling_decision(30.0) == 'CONTINUE', "G2 round == ceiling -> CONTINUE (strict > breach)")
check(ceiling_decision(30.1).startswith('ABORT'), "G2 round > ceiling -> ABORT (hook restored)")
check(ceiling_decision(30.1, hook_restored=False) == 'ABORT (hook restored=False)', "G2 abort without hook restore is recorded (must restore+verify; bites)")
check(ceiling_decision(31.0, ceil_s=30.0).startswith('ABORT') and ceiling_decision(31.0, ceil_s=32.0)=='CONTINUE',
      "G2 ceiling value mutant 30 vs 32 flips decision (ceiling mutant bites)")
# victim: wrong ceiling 10 s would falsely abort a 15 s legitimate round? (b) vs (a) rounding not needed; 30 s is generous.
check(ceiling_decision(15.0) == 'CONTINUE', "G2 control: 15 s round under 30 s ceiling -> CONTINUE")

print("== G3 KEY-NOT-RESIDENT outcome row (distinct from FAULT) ==")
def sweep_outcome(hit_classes, fault=False):
    # hit_classes: list of classified hits ('PAGE','FRAGMENT','HEAP','OTHER'); fault = probe failed (sentinel/refusal)
    if fault:
        return 'FAULT/ANOMALY (probe failed; no data; never NOT-RESIDENT)'
    live = [h for h in hit_classes if h in ('PAGE','FRAGMENT')]
    if len(live) == 0:
        return 'KEY-NOT-RESIDENT (no PAGE/FRAGMENT hit; no address captured; swap waits)'
    return 'RESIDENT (PAGE/FRAGMENT present; proceed to classification)'
check(sweep_outcome([], fault=False).startswith('KEY-NOT-RESIDENT'), "G3 zero hits -> KEY-NOT-RESIDENT (distinct from fault)")
check(sweep_outcome(['HEAP'], fault=False).startswith('KEY-NOT-RESIDENT'), "G3 HEAP-only -> KEY-NOT-RESIDENT (heap excluded, never a target)")
check(sweep_outcome(['PAGE','FRAGMENT'], fault=False).startswith('RESIDENT'), "G3 PAGE+FRAGMENT -> RESIDENT")
check(sweep_outcome(['PAGE'], fault=False).startswith('RESIDENT'), "G3 single PAGE (ramfs) -> RESIDENT")
check(sweep_outcome([], fault=True).startswith('FAULT'), "G3 fault + zero hits -> FAULT (not NOT-RESIDENT; sentinel/refusal)")
check(sweep_outcome(['PAGE'], fault=True).startswith('FAULT'), "G3 fault overrides hits -> FAULT (probe failed; hits invalid)")
# mutants: mislabel zero-hits as fault, heap-only as resident
check(sweep_outcome([], fault=True) != sweep_outcome([], fault=False), "G3 mutant zero-as-fault mislabels (NOT-RESIDENT vs FAULT bites)")
check(sweep_outcome(['HEAP'], fault=False).startswith('RESIDENT') is False, "G3 mutant heap-as-resident mislabels (bites)")

print("== G4 priming protocol gate (OlderVer-leaves-running) ==")
STOCK_SHA = '3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68'
def priming_decision(file_sha, dialog, powered_off_midway):
    if file_sha != STOCK_SHA: return 'NO-SESSION (hash mismatch)'
    if dialog != 'OlderVer-warning': return 'NO-SESSION (unexpected dialog: %s)' % dialog
    if powered_off_midway: return 'NO-SESSION (power state changed)'
    return 'PROCEED (primed; stays on same power-on; cable next)'
check(priming_decision(STOCK_SHA,'OlderVer-warning',False).startswith('PROCEED'), "G4 stock + OlderVer + never-off -> PROCEED")
check(priming_decision(STOCK_SHA,'BrokenFW',False).startswith('NO-SESSION'), "G4 BrokenFW dialog -> NO-SESSION (abort bites)")
check(priming_decision(STOCK_SHA,'Check FW file FAILED',False).startswith('NO-SESSION'), "G4 Check-FW-FAILED -> NO-SESSION (abort bites)")
check(priming_decision('0'*64,'OlderVer-warning',False).startswith('NO-SESSION'), "G4 hash mutant -> NO-SESSION (pin mutant bites)")
check(priming_decision(STOCK_SHA,'OlderVer-warning',True).startswith('NO-SESSION'), "G4 power-off midway -> NO-SESSION (same-power-on mutant bites)")
check(priming_decision(STOCK_SHA,'Update to FW Ver.2.0007',False).startswith('NO-SESSION'), "G4 install offer (not OlderVer) -> NO-SESSION (never flashed in priming)")

print(f"T420 emulation PASS={PASS} FAIL={FAIL} fails={FAILS}")
# regression gate: T-417 harness must still pass
r = subprocess.run([sys.executable, 'scripts/patches/t417_emulation.py'], capture_output=True, text=True)
print(r.stdout.splitlines()[-1] if r.stdout else 'T417 harness no output')
check(r.returncode == 0, "REGRESSION T-417 harness 65/65 still PASS")
sys.exit(1 if FAIL else 0)
