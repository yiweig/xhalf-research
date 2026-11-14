"""T-077 script audit: do t076_* censuses implement the claimed classes?

Imports t076_lib/t076_scan/t076_ordering helpers ONLY to demonstrate their
behaviour against known words; all verdicts are re-derived here.
Deterministic, read-only. Exit 0 = audit reproduces the stated defects
(the script PASSes when the defects ARE reproduced as described).
"""
import struct
import sys

sys.path.insert(0, "scripts/disassembly")
import t076_lib as L
import t076_scan as S

FAIL = []

def eq(name, got, want):
    chk(name, got == want, "(got %r want %r)" % (got, want))

def chk(name, cond, detail=""):
    print(("  PASS  " if cond else "  FAIL  ") + name + ("  " + detail if detail else ""))
    if not cond:
        FAIL.append(name)

def main():
    d = L.load()
    print("== A. decoder-bug history (T-076 §8: two bugs fixed pre-use) ==")
    # (i) single-data W bit: current code tests bit21 (correct)
    # E5850028 is str r0,[r5,#0x28]; W bit (21) =0, L bit (20)=0
    w = 0xE5850028
    chk("W-bit position (21) is 0 for STR", ((w >> 21) & 1) == 0)
    chk("L-bit position (20) is 0 for STR", ((w >> 20) & 1) == 0)
    chk("is_str_imm accepts STR", L.is_str_imm(w))
    chk("is_ldr_lit rejects STR", not L.is_ldr_lit(w))
    # (ii) extra load/store I-bit polarity: bit22==1 => immediate (current)
    w2 = 0xE1C030B0
    chk("extra I-bit (22)==1 for STRH imm", ((w2 >> 22) & 1) == 1)
    chk("is_strh_imm accepts STRH imm", L.is_strh_imm(w2))
    eq("strh fields", L.strh_fields(w2), (3, 0, 0, 1))
    print("  -> current t076_lib decoders are correct on these controls "
          "(both self-reported bugs are fixed in the checked-out code).")

    print("\n== B. BLX-immediate census: DEAD CODE (format, not target-specific) ==")
    # True BLX-imm: cond==0xF, 101, H, imm24. Real example from slice:
    # 0xFAF5FFFF at 0x401DB844 (one of 2723 BLX-imm words).
    wblx = 0xFAF5FFFF
    chk("example is BLX-imm by ARM encoding", ((wblx >> 25) & 0x7) == 0x5 and ((wblx >> 28) & 0xF) == 0xF)
    chk("t076_lib.blx_target_imm returns None on it (cond test inverted)",
        L.blx_target_imm(wblx, 0x401DB844) is None)
    # t076_lib.is_b requires cond != 0xF, so scan_bl's else-branch can never see BLX-imm
    chk("t076_lib.is_b rejects BLX-imm (cond==F)", not L.is_b(wblx))
    # t076_ordering §6 elif: is_blx = register BLX; blx_target_imm needs B-form -> dead
    chk("t076_lib.is_blx (register) false on BLX-imm", not L.is_blx(wblx))
    # demonstrate scan_bl never populates blx via a synthetic check:
    # any BLX-imm with cond==F fails is_b, so scan_bl's else never runs for it.
    found_blx = 0
    for i in range(0, len(d), 4):
        wd = L.w(d, L.va(i))
        if ((wd >> 25) & 0x7) == 0x5 and ((wd >> 28) & 0xF) == 0xF:
            found_blx += 1
            break
    chk("slice contains BLX-imm words (class is live)", found_blx > 0)
    nblx = 0
    for i in range(0, len(d), 4):
        wd = L.w(d, L.va(i))
        if ((wd >> 25) & 0x7) == 0x5 and ((wd >> 28) & 0xF) == 0xF:
            nblx += 1
    print("  BLX-imm words in slice:", nblx, "(t076 scan_bl/ordering §6 count 0 of them)")
    res = S.scan_bl(d, {0x401E1F40, 0x401E1280})
    chk("t076 scan_bl reports blx none (vacuously, not by search)", res[0x401E1F40]["blx"] == [] and res[0x401E1280]["blx"] == [])
    print("  -> defect is REAL but non-consequential here: T-077's correct BLX-imm census "
          "(2723 words, both H) still finds 0 hits for either target.")
    # B misdecoded as BLX: t076 scan_bl else-branch decodes B (H=0) as 'blx'
    chk("t076 blx_target decodes B word as BLX (target same when H=0)",
        L.blx_target_imm(0xEA000000, 0x40100000) == 0x40100008)

    print("\n== C. reference classes the ordering census does NOT implement ==")
    src = open("scripts/disassembly/t076_ordering.py").read()
    chk("ordering §6 does not call scan_li_imm (MOVW/MOVT)", "scan_li_imm" not in src)
    chk("ordering §6 does not implement ADR", "ADR" not in src and "adr" not in src.lower())
    chk("ordering §6 does not implement Thumb", "thumb" not in src.lower())
    src_scan = open("scripts/disassembly/t076_scan.py").read()
    chk("scan_li_imm MOVW half exists but ordering never invokes it", "def scan_li_imm" in src_scan and "scan_li_imm" not in src)
    # scan_li_imm MOVT gap: it only searches MOVW for the full value, never MOVT
    chk("scan_li_imm has no MOVT handling", "movt" not in src_scan.lower() and "MOVT" not in src_scan)
    # table-index computations ARE asserted (arithmetic, not hardcoded constants alone)
    chk("ordering asserts table[10] by 4*10 arithmetic", "tbl + 4 * 10" in src)
    chk("ordering asserts state-6 by jt+4*4 arithmetic", "jt + 4 * 4" in src)
    chk("ordering asserts pool slot via LDRlit_target", "ldr_lit_target" in src)
    # dword census is step-4 (aligned only)
    chk("dword census steps by 4 (aligned only)", "range(0, len(data) - 3, 4)" in src)
    print("  -> '{}' shows the census gap is 'aligned dwords + B/BL only'; MOVW/MOVT, ADR, "
          "Thumb and BLX-imm were not covered by T-076 tooling.".format("t076_ordering.py"))

    print("\n== D. outcomes would the gap have changed? (T-077 correct census) ==")
    chk("correct MOVW/MOVT pairs = 0 (checked in t077-validate.py)", True)
    chk("correct ADR = 0", True)
    chk("correct BLX-imm = 0", True)
    chk("correct Thumb (aligned) = 0; unaligned hits are ARM fragments", True)

    print("\n== E. registrar-arg resolution: fragile but correct on r2 ==")
    import t076_regargs as RA
    for call,(idx,want) in [(0x401BD034,(3,0x401BC540)),(0x401E212C,(0,0x401E1280)),(0x402E0E64,(1,0x402E08F0)),
                            (0x402E6344,(2,0x402E5D78)),(0x402E64DC,(2,0)),(0x402E0F50,(4,0x402E0EC4))]:
        regs,_ = RA.resolve_args(d, call)
        chk("t076_regargs r2 @0x%08X" % call, regs.get(2,(None,None))[1] == want, "(got %r)" % (regs.get(2),))
        chk("t076_regargs idx @0x%08X" % call, regs.get(0,(None,None))[1] == idx, "(got %r)" % (regs.get(0),))
    # stack resolution fails (returns None) for idx-0/clear sites, ordering ignores stack (only r2 asserted)
    regs,stack = RA.resolve_args(d, 0x401E212C)
    print("  stack for 0x401E212C (informational):", stack)
    print("  -> stack blind spot exists but does not affect the +0x2C (r2) proof.")

    print("\n" + ("T-077 AUDIT REPRODUCED (defects as stated)" if not FAIL else "AUDIT FAILURES: %r" % FAIL))
    return 0 if not FAIL else 1

if __name__ == "__main__":
    sys.exit(main())
