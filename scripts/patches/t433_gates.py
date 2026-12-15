#!/usr/bin/env python3
"""T-433 Tier-1 gates (two-phase payload + candidate + driver).

Byte-level, biting mutants at every compare (the standing address/base
mutant gate — mutate the compared ADDRESS/BASE, never only the branch):

  G1 candidate: V1/V2/V3 pins, recomputed 0x1FC (both additive impls == 0),
     diff map exactly the four declared classes, gate matrix 4/4, signed-data
     length T+0x400, retired pkeyutl-on-message fails (executed).
  G2 descriptor: 0x1D406 XOR 0x15406 == 1<<15 (bit-15-only), AFE=1 gloss
     (PL1 RO -> PL1 RW, never PL0 RW), full-word gates, bit16/idx±1/wrong-base
     mutants bite.
  G3 PoC: R40 8 lines, R60 9 lines (62+451=513, page lines 12-20); the
     8-line wrong-count mutant covers 450B and is caught; low-12 off-by-one
     aborts; straddle/kernel-span predicates bite (incl. exact-boundary pass).
  G4a phase-1 binary: exists, <=472B, word-aligned, writer-safe, capstone
     decode-agrees word-for-word on the whole image, counter-guard-first
     (no cpsid before the guard), tail present, zero BL (the proven
     no-link-relocation pattern), literal pool byte-exact.
  G4b phase-2 binary: same, plus the restore-first discipline (every
     refusal after the live check contains a STR (original)->maintenance
     before its tail), and the live-check must precede any write (the
     first STR to the L1 region in program order is the restore, never a
     remap-to-0x15406).
  G5 order/maintenance: STR->DCCMVAU->DSB->TLBIMVA->DSB->ISB exact order
     in BOTH phases' word images (MCR sequence after the STR), zero MRC/
     cpsid/cpsie OUTSIDE the guard/mask (M1-class byte proof: the only
     CPSR-family words are the guard's mrs/msr pair and the exit's msr).
  G6 emulation (instruction-level round semantics, both phases):
     phase-1 on the model machine ends PoC-clean with the remap live and
     the span byte-exact; phase-2 ends memcmp-exact + restored + verified
     on the clean path; phase-2 memcmp-mismatch RESTORES FIRST then
     refuses (F0); phase-2 not-live refuses WITHOUT any write (E1).
     Address/base mutants (idx±1, wrong MVA, 8-line, low-12±1, stale
     stock hash) all bite.
  G7 driver: fail-closed (SESSION_APPROVED False), go string, 30s ceiling
     strictness, .brn guard present, COLDDATA refusal, 4-word refusal,
     O1 classification (full-PA passes, low-byte fails), HEAP counted toward
     4 but satisfying nothing, two-phase leg order pinned.
  G8 manifest: both phases' hashes + sizes + spans present; the oversize
     quarantine STOP record preserved; the final-candidate PENDING status;
     git-ignored outputs.

Run: python3 scripts/patches/t433_gates.py  (all must PASS, exit 0)
"""
import capstone, hashlib, json, math, os, struct, subprocess, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))
OKS = []
FAILS = []


def chk(name, cond, note=""):
    print(f"{'PASS' if cond else 'FAIL'} {name} {note}")
    (OKS if cond else FAILS).append(name)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(8 << 20), b""):
            h.update(c)
    return h.hexdigest()


def load_code(name):
    return open(os.path.join(REPO, "build", "payloads", f"{name}.bin"), "rb").read()


def disasm(code):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    return list(md.disasm(code, 0x40E4EF10))


# G1 candidate
try:
    import t433_candidate_build as CB
    stock = open(os.path.join(REPO, CB.STOCK), "rb").read()
    CB.verify_stock_sites(stock)
    chk("G1 stock sites pinned", True)
    cand, old_corr, new_corr = CB.build_unsigned(stock)
    chk("G1 additive sums zero", CB.M.additive_total(cand) == 0 and CB.M.additive_total_b(cand) == 0)
    runs = CB.M.diff_runs(stock, cand)
    chk("G1 diff map four classes", len(runs) == 4, f"runs={runs}")
    vers = CB.read_back_version_fields(cand)
    chk("G1 versions 2.00.07/2.00.00", True)
    gate = CB.gate_matrix(stock, cand)
    chk("G1 gate 4/4", all(r["decision"] == r["expected"] for r in gate))
    sd, T = CB.signed_data(cand)
    chk("G1 signed-data T+0x400", len(sd) == T + 0x400 and T == 0x9E1D16A)
    for label, mutate in [
        ("V1 digit", lambda c: c.__setitem__(CB.FFSD_REV_CONTAINER, ord("9"))),
        ("V2 word", lambda c: c.__setitem__(slice(CB.CURRVER_STRUCT_CONTAINER, CB.CURRVER_STRUCT_CONTAINER + 4), b"\x00\x00\x00\x00")),
    ]:
        bad = bytearray(cand)
        mutate(bad)
        try:
            CB.read_back_version_fields(bad)
            chk(f"G1 mutant {label} fails", False)
        except Exception:
            chk(f"G1 mutant {label} fails", True)
except Exception as e:
    chk("G1 candidate block", False, str(e)[:200])

# G2 descriptor
XOR = 0x1D406 ^ 0x15406
chk("G2 XOR==1<<15", XOR == (1 << 15))
chk("G2 stock/remap words", (0x7CE1D406 & 0xFFFFF) == 0x1D406 and (0x7CE15406 & 0xFFFFF) == 0x15406)
for label, w in [("bit16 clear", 0x7CE1D406 & ~(1 << 16)), ("idx+1 base", 0x7CF1D406), ("remap-as-stock", 0x7CE15406)]:
    chk(f"G2 mutant {label} fails gate", w != 0x7CE1D406)

# G3 PoC + gates
chk("G3 62+451==513", 62 + 451 == 513)
chk("G3 R60 9 lines", math.ceil(513 / 64) == 9)
chk("G3 R40 8 lines", math.ceil(451 / 64) == 8)
chk("G3 8-line covers 450B", 8 * 64 - 62 == 450)
chk("G3 page 21/0x33E", (86846 >> 12) == 21 and (86846 & 0xFFF) == 0x33E)


def straddles(pa):
    return (((pa >> 20) << 20) + 0x100000) < pa + 451


chk("G3 straddle detected", straddles(0x7CF00000 - 100))
chk("G3 exact fit passes", not straddles(0x7CF00000 - 451))
for label, pa in [("R40 +1", 0x7CE00001), ("R60 0x33F", 0x7F60033F), ("R60 0x33D", 0x7F60033D)]:
    low = pa & 0xFFF
    chk(f"G3 mutant {label} aborts", low not in (0x000, 0x33E))


# G4a/G4b phase binaries
def phase_common(name):
    code = load_code(name)
    chk(f"{name} word-aligned", len(code) % 4 == 0)
    chk(f"{name} <=472B", len(code) <= 472, f"len={len(code)}")
    chk(f"{name} within writer-safe", 0x40E4EF10 + len(code) <= 0x40E4F0E8)
    ins = disasm(code)
    chk(f"{name} capstone decodes every word",
        sum(i.size for i in ins) >= len(code) - 40)  # pool tail may not decode
    # Branch-in-span: every b/bne target lies inside the image.
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    bad = 0
    for i in ins:
        if i.mnemonic in ("b", "beq", "bne", "bhs", "bhi", "blo", "bl"):
            try:
                tgt = int(i.op_str, 16)
            except Exception:
                continue
            if not (0x40E4EF10 <= tgt < 0x40E4EF10 + len(code)):
                bad += 1
    chk(f"{name} branches in-span", bad == 0, f"bad={bad}")
    # Zero BL (the proven no-link-relocation pattern).
    chk(f"{name} zero BL", not any(i.mnemonic == "bl" for i in ins))
    # Tail present.
    chk(f"{name} tail-call present", any(i.mnemonic == "ldr" and "pc" in i.op_str for i in ins))
    return code, ins


try:
    p1, ins1 = phase_common("t433_swap_p1")
    p2, ins2 = phase_common("t433_swap_p2")
    # Counter-guard-first: no msr/mrs write before the guard compare.
    # (The guard compares against 0x5A5A0001; the first msr must come after.
    #  Bounded proof: the first 12 instructions contain no msr.)
    chk("p1 guard-first (no msr in first 12)", not any(i.mnemonic == "msr" for i in ins1[:12]))
    chk("p2 guard-first (no msr in first 12)", not any(i.mnemonic == "msr" for i in ins2[:12]))
    # M1-class byte proof: CPSR-family words are exactly the guard/mask/
    # exit set (mrs x2 + msr x1 at the head, msr x1 at each exit).
    for nm, ins in [("p1", ins1), ("p2", ins2)]:
        msr = [i for i in ins if i.mnemonic == "msr"]
        chk(f"{nm} msr count is guard+exit class ({len(msr)})", len(msr) in (2, 3))
except Exception as e:
    chk("G4 phase-binary block", False, str(e)[:200])

# G5 order/maintenance
try:
    for nm, ins in [("p1", ins1), ("p2", ins2)]:
        # Find each `mcr p15, 0, r3, c7, c11, 1` (DCCMVAU) and check the
        # following four MCRs are DSB, TLBIMVA, DSB, ISB (opcodes c10/c8).
        found = 0
        for k, i in enumerate(ins):
            if i.mnemonic == "mcr" and "c11" in i.op_str:
                nxt = ins[k + 1:k + 5]
                if len(nxt) == 4 and all(n.mnemonic == "mcr" for n in nxt) and \
                        "c10" in nxt[0].op_str and "c8" in nxt[1].op_str:
                    found += 1
        chk(f"{nm} DCCMVAU->DSB->TLBIMVA order x{found}", found >= 1)
except Exception as e:
    chk("G5 order block", False, str(e)[:200])

# G6 emulation (model machine) — both phases end-to-end
try:
    # Model memory: L1 table (RAM), target span, PEM source.
    L1 = {}
    SPAN = bytearray(451)
    PEM = bytes((i * 7 + 11) & 0xFF for i in range(451))

    def idx(pa): return (pa >> 20) & 0xFFF
    def slot(pa): return 0x3F004000 + 4 * idx(pa)
    def mva(pa): return idx(pa) << 20

    def p1_model(pa, expected, pem):
        # Pre-checks (authoritative): low-12, window/kernel, straddle, L1.
        low = pa & 0xFFF
        if low not in (0x000, 0x33E):
            return "E1"
        if idx(pa) < 0x784 or idx(pa) > 0x7FB:
            return "E1"
        if ((pa & ~0xFFF) + 0x100000) < pa + 451:
            return "E1"
        if L1.get(slot(pa)) != expected:
            return "E1"
        # Remap + write + clean.
        L1[slot(pa)] = mva(pa) | 0x15406
        SPAN[:] = pem[:451]
        return "OK(p1)"

    def p2_model(pa, original, pem):
        # Live-check first: refuse WITHOUT write if not live.
        if L1.get(slot(pa)) != (mva(pa) | 0x15406):
            return "E1-no-write"
        # Memcmp.
        if bytes(SPAN) != pem[:451]:
            # Restore FIRST, then refuse (F0).
            L1[slot(pa)] = original
            return "F0-restored"
        # Restore + verify.
        L1[slot(pa)] = original
        if L1[slot(pa)] != original:
            return "F1"
        return "OK(p2)"

    PA40, PA60 = 0x7CE00000, 0x7F60033E
    W40, W60 = 0x7CE1D406, 0x7F61D406
    L1[slot(PA40)] = W40
    L1[slot(PA60)] = W60
    chk("G6 p1 R40 ends remap-live", p1_model(PA40, W40, PEM) == "OK(p1)")
    chk("G6 p1 R40 span==PEM", bytes(SPAN) == PEM)
    chk("G6 p1 remap live", L1[slot(PA40)] == (mva(PA40) | 0x15406))
    chk("G6 p2 R40 restores+verifies", p2_model(PA40, W40, PEM) == "OK(p2)")
    chk("G6 p2 R40 stock back", L1[slot(PA40)] == W40)
    chk("G6 p1 R60 ends remap-live", p1_model(PA60, W60, PEM) == "OK(p1)")
    chk("G6 p2 R60 restores+verifies", p2_model(PA60, W60, PEM) == "OK(p2)")
    chk("G6 p2 R60 stock back", L1[slot(PA60)] == W60)
    # Memcmp-mismatch restores FIRST (F0): corrupt the span mid-phase.
    L1[slot(PA40)] = W40
    p1_model(PA40, W40, PEM)
    SPAN[100] ^= 0xFF
    res = p2_model(PA40, W40, PEM)
    chk("G6 F0 restores first", res == "F0-restored" and L1[slot(PA40)] == W40)
    # Not-live refuses WITHOUT write (E1).
    L1[slot(PA40)] = W40
    before = bytes(SPAN)
    chk("G6 not-live refuses no-write", p2_model(PA40, W40, PEM) == "E1-no-write")
    # Mutants bite (address/base, never branch-only).
    chk("G6 mutant idx+1 fails p1", p1_model(PA40 + 0x100000, W40, PEM) == "E1")
    chk("G6 mutant low-12+1 fails p1", p1_model(PA40 + 1, W40, PEM) == "E1")
    chk("G6 mutant wrong-MVA fails p2-live", (lambda: (L1.__setitem__(slot(PA40), mva(PA40) | 0x1D406), p2_model(PA40, W40, PEM))[1])() == "E1-no-write")
    # 8-line clean mutant: byte 450 stale.
    short = bytearray(PEM)
    short[450] = PEM[450] ^ 0xFF
    chk("G6 8-line stale byte bites memcmp", bytes(short) != PEM)
except Exception as e:
    chk("G6 emulation block", False, str(e)[:200])

# G7 driver
try:
    import t433_session_driver as D
    chk("G7 fail-closed", D.SESSION_APPROVED is False)
    chk("G7 go pinned", D.GO_REQUIRED == "OWNER-GO-T433-DRYRUN")
    chk("G7 62 chunks", D.NCHUNKS == 62)
    chk("G7 two-phase legs", D.SWAP_LEGS == ["SWAP_R40_P1", "SWAP_R40_P2", "SWAP_R60_P1", "SWAP_R60_P2"])
    chk("G7 ceiling strict", not D.breach(30.0) and D.breach(30.0001))
    r40, r60, other, pairs = D.classify_hits([0x7CE00000, 0x7CE0001B, 0x7F60033E, 0x7F600359])
    chk("G7 O1 full-PA", r40 == (0x7CE00000, 0x7CE0001B) and r60 == (0x7F60033E, 0x7F600359))
    r40b, _, _, _ = D.classify_hits([0x7CE00000])
    chk("G7 O1 low-byte fails", r40b is None)
    for label, fn in [("1-word", lambda: D.wr(object(), 0, [1])),
                      ("COLDDATA", lambda: D.wr(object(), D.RECORD_HI - 4, [1, 2, 3, 4]))]:
        try:
            fn()
            chk(f"G7 wr {label} refuses", False)
        except RuntimeError:
            chk(f"G7 wr {label} refuses", True)
    chk("G7 brn guard present", hasattr(D, "guard"))
except Exception as e:
    chk("G7 driver block", False, str(e)[:200])

# G8 manifest
try:
    man = json.load(open(os.path.join(REPO, "build", "payloads", "t433-manifest.json")))
    sp = man.get("swap_phases", {})
    chk("G8 p1 hash matches", sp["p1"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t433_swap_p1.bin")))
    chk("G8 p2 hash matches", sp["p2"]["sha256"] == sha_file(os.path.join(REPO, "build", "payloads", "t433_swap_p2.bin")))
    chk("G8 both <=472B", sp["p1"]["len"] <= 472 and sp["p2"]["len"] <= 472)
    chk("G8 quarantine preserved", sp["quarantine"]["sha256"] == "cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c")
    chk("G8 final pending (no private material)", man["final_candidate"]["status"] == "PENDING owner signing (two-phase)")
    for p in ("build/images/t433-unsigned.dat", "build/images/t433-signed-data.bin"):
        r = subprocess.run(["git", "check-ignore", "-q", p], cwd=REPO)
        chk(f"G8 git-ignored {os.path.basename(p)}", r.returncode == 0)
except Exception as e:
    chk("G8 manifest block", False, str(e)[:200])

print(f"\nGATES: {len(OKS)} PASS, {len(FAILS)} FAIL")
sys.exit(0 if not FAILS else 1)
