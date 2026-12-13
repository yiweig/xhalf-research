# Plan-critic sign-off review — T-377 flash plan Rev 3 addition (the ROM-leg bound's evidence)

**Assignment:** scoped review, per the owner's 2026-12-12 requirement — *"If T-399
passes with no image change: bring the flash request back with the unchanged hashes,
the T-399 result attached, and the critic's sign-off on the addition."* This review
covers the **Rev 3 addition alone** (`research/plans/2026-12-11-t377-flash-plan.md`
@ `b5c81e4`, the 12-line appended block at lines 59–67). The Rev 2 body (lines 1–55)
was critiqued @ `492eea8` (PROCEED WITH CHANGES) and applied @ `cfa16c3`; it is
checked here only for disturbance by the addition, not re-litigated.

**Reviewed record (read in full, read-only):**

- `research/plans/2026-12-11-t377-flash-plan.md` @ `b5c81e4` (the addition) and the
  Rev 2→Rev 3 diff (`cfa16c3..b5c81e4`)
- `research/version-diff/T-399-cross-version-header-diff.md` @ `821c873` (T-399)
- `research/validation/T-399.md` @ `0641e06` (T-399 validation, 46/46)
- `research/disassembly/T-401-trailer-v-census.md` @ `cbc111c` (T-401)
- `research/validation/T-401.md` @ `9cd0c5e` (T-401 validation, 34/34)
- `research/validation/T-391-rom-leg.md` @ `47cc054` (the ROM-leg feasibility),
  `research/validation/T-396-flash-readiness.md` @ `fdb0801` (READY WITH CONDITIONS),
  `research/critiques/2026-12-11-t377-flash-plan-critique.md` @ `492eea8` (Rev 2 review)
- Linear XHF-635 (T-399, incl. the decision rule), XHF-637 (T-401, incl. the
  pre-declared outcomes), XHF-612 (T-377, original proposal)

**Mode:** read-only (repository + Linear reads). No camera, no live run, no Linear
write, no re-validation suite. The critic did independent read-only recomputations
of the load-bearing arithmetic from the held containers (sums, HDR3 gaps, part
hashes, trailer identities — §Q2 below); the full T-399/T-401 suites were not
re-executed (that is the validator's work, and both validators passed them).

---

## Verdict: PROCEED WITH CHANGES — sign-off conditional on one Tier-0 clarity edit (F1), hashes unchanged, no new evidence

The addition **delivers the owner's requirement in substance**: it attaches both
validated halves (T-399's header/part-descriptor diff + T-401's trailer-V census),
states the dated rationale correction (the bound concerns the APP verifier's ROM
block-read services, not the ROM's first-stage check), states the bounded residual,
and leaves the two image hashes byte-identical. It **satisfies the owner's decision
rule by evidence, not by evasion** (Q1), its evidence chain is sound and correctly
scoped (Q2), it disturbs **nothing** the Rev 2 review settled (Q3), and its residual
framing is honest with acceptable weight for the flash route (Q4).

It does **not** yet get an unconditional sign-off, for one reason: the T-399 bullet
mis-states its own field counts in a way that obscures the two-step history the owner
must see — that T-399 returned **STOP with a named candidate (`V`)**, closed by the
pre-declared T-401 census, rather than a clean pass. The missing fact is present
in the next bullet, so this is a Tier-0 text fix, not a substance defect — but a
Tier-3 go document must not make the owner reconstruct the STOP from a parenthetical
that sums to 14 against a stated 15. Fix F1 (and F2's same-pass hygiene labels), and
the flash request may return to the owner with the unchanged hashes
(`55528d6f…8bca` / `2e6e6d6c…f469`) without further critique of this addition.

**The single most important edit (F1):** split the field counts by scope and name
the STOP → census closure explicitly — exact replacement text in F1 below.

---

## Findings ordered by severity

### F1 (P1, required before the go — Tier-0 text only) — The T-399 bullet's counts mis-scope the 15 fields and bury the STOP history

**Evidence.**

- The addition (`research/plans/2026-12-11-t377-flash-plan.md:63` @ `b5c81e4`)
  reads: *"the P0 header and all 11 part descriptors are fully classified with NO
  unexplained field (15 differing fields: 10 size/offset — the arithmetic verified
  4/4; 3 version; 1 the 0x1FC correction word — verified per container with
  sum[0,T)=0)"*. The parenthetical sums to **14** (10+3+1), not the stated 15, and
  scopes all 15 to the header/descriptors. The record's split
  (T-399 §9.2 @ `821c873`, validated T-399 Check 1 @ `0641e06`) is:
  header **5** (4 SIZE + 1 CORRECTION) + part descriptors **7** (4 SIZE + 3 VERSION)
  = **12** header/descriptor fields (8 SIZE + 3 VERSION + 1 CORRECTION), plus
  trailer **3** (2 SIZE + 1 UNEXPLAINED `V`) = **15** whole-container fields
  (10 SIZE / 3 VERSION / 1 CORRECTION / 1 UNEXPLAINED). Two of the "10 SIZE" are the
  trailer's `T` slots, not header/descriptor fields.
- T-399's verdict was explicitly **STOP with one named candidate** (T-399 §0 table,
  §9.4, §9.5 @ `821c873`): *"STOP, with one named candidate: the trailer value V…
  If a verifier reads V and checks it against the modified content, the two images
  would fail."* The addition's next bullet does disclose `V` and its disposition,
  so the STOP is recoverable — but F1's sentence invites the misreading that T-399
  classified all 15 fields cleanly. For the owner's decision ("did the rule fire,
  and what closed it?") that distinction is the whole ballgame (Q1).

**Suggested change (required).** Replace the parenthetical with the scoped split and
one closure sentence:

> *the P0 header and all 11 part descriptors are **fully classified with NO
> unexplained field** (header/descriptors: 12 differing fields — 8 size/offset,
> 3 version, 1 the `0x1FC` correction word verified per container with
> `sum[0,T)=0`; whole container: 15 differing fields, the remaining 3 in the
> trailer — 2 size, 1 the unexplained `V` below. T-399's verdict on `V` was
> STOP-as-named-candidate; T-401 is the pre-declared census that closes it.)*

No hash, evidence, or verdict change follows from this edit; the lead confirms the
edit in writing and the sign-off takes effect.

### F2 (P3, same pass — hygiene, no consequence) — Carried labels and unscoped shorthands inherited from T-401

**Evidence.**

- **Sum label.** The addition writes *"`sum[T,EOF) ≠ 0`"* (plan `:64`). The
  inequality is true, but the label it inherits is the one T-401's validator
  corrected: T-401 §6 gives `sum[T,EOF) = 0x9CE73B94` for 2.00, which is actually
  `sum[0,EOF)`; the corrected values are `sum[0,EOF) = 0x9CE73B94`,
  `sum[T,EOF) = 0x3BB49CC9` — both non-zero, conclusion unaffected
  (`research/validation/T-401.md` lines 38–42 @ `9cd0c5e`). The critic
  independently recomputed all four containers (Q2): `sum[0,T)=0` 4/4,
  `sum[0,EOF) ≠ 0` for all trailered builds (1.20 `0x0BBEB062`, 1.30 `0x2215EA88`,
  2.00 `0x9CE73B94`), `sum[T,EOF) ≠ 0` likewise. A re-implementer checking the
  plan's label against the bytes will "disprove" it and waste a cycle on a
  corrected non-issue.
- **"Sole whole-file reader."** The addition's *"the sole whole-file reader
  (CheckFirmwareUpgradeCheckSum)"* means, in T-401's terms, the sole whole-file
  reader **among the APP's update-file consumers** (§7 @ `cbc111c`); the updater
  also fetches whole-file chunks mechanically (C3, T-401 §2/§6). Unqualified, it
  contradicts the census's own C3 class.
- **"Gate bit clear at every caller."** The bit (`0x10` in the gate's flags arg)
  is clear at the gate's **three direct** callers (`0x2B`/`0x2F`, T-401 §7 @
  `cbc111c`, re-derived T-401 Check 3 @ `9cd0c5e`); computed/indirect dispatch to
  the gate is a named blind spot (T-401 §11.2), which the addition's residual
  bullet covers but this sentence does not say "direct."
- **"V is dispositioned non-verifier"** (unscoped) and *"beyond the recomputed
  fields our images already carry."* T-401's disposition is *in the held code*
  (UPD/APP/PA-0 window); `V`'s purpose (signature vs ciphertext vs keyed digest
  vs build ID) remains **UNKNOWN** from bytes (T-117 §8.4, T-399 §5.2/§10).
  And the images carry the `0x1FC` **CORRECTION** word (builder-recomputed,
  updater-checked), not a RECOMPUTED-class field — the class has 0 container
  members, installed-side (T-399 §8, validated T-399 Check 5).

**Suggested change (same pass as F1).** Qualify in place: *"`V` is dispositioned
non-verifier in the held code"*; *"the sole whole-file reader among the APP's
update-file consumers"*; *"its gate bit clear at every direct caller"*; the sum
parenthetical as *"`sum[0,EOF) ≠ 0` for every trailered official (2.00
`0x9CE73B94`; corrected label per the T-401 validation)"*; and the T-399 bullet's
last sentence as *"beyond the `0x1FC` correction word (builder-recomputed,
updater-checked) and the version fields our images already carry."* None of these
changes a claim; all prevent a future reader from misre-deriving a corrected
label as an error.

---

## Per-question verdicts (the assignment's Q1–Q5)

### Q1 — Does the addition deliver the owner's requirement? Is the rule satisfied by evidence or evaded? **SATISFIED BY EVIDENCE — no-rebuild is sound**

**Judgment, plainly:** T-399 found one unexplained field (`V`); T-401's census
closed it as non-verifier; **the rule is satisfied by evidence.** The rule's
letter was not evaded, because the rule as written (XHF-635) was never "any
unexplained field ⇒ automatic rebuild." Its text (Linear XHF-635 @ read
2026-12-12): *"any unexplained field that CHANGES WITH APP CONTENT across the
versions (the correlation test: does the field track the APP part's changes?) is a
**candidate stored checksum** — **STOP: the mod must update it; the two images are
rebuilt and re-reviewed.** If NONE: record that the argument has no
stored-checksum hole…"* The STOP branch is conditional on the candidate **being a
stored checksum** — a field a verifier maintains and checks. Two pre-declared steps
separated naming from disposition:

1. **T-399 named the candidate and recorded the STOP** (§9.4–§9.5 @ `821c873`):
   header/descriptor class CLOSED (no unexplained field), trailer class OPEN,
   *"do not rebuild the two images on V alone yet, and do not record a positive
   'no hole' finding for the trailer either. Rebuild only if the consumer census
   finds a reader; otherwise close the trailer class as non-verifier…"* The
   correlation test itself returned **UNDETERMINED** (T-399 §9.3: the APP changes
   at every transition, so no identical-APP negative control exists; `V`'s ~50%
   bit distance is expected of a whole-content signature *and* of a nonce) — the
   conservative resolution to "candidate" was the honest nil-determination, not a
   finding that `V` tracks APP content.
2. **T-401 was the pre-declared decisive test** (XHF-637 title/outcomes: *"(i) a
   reader found ⇒ V is a real dependency… a content-binding verification: the
   flashed-mod route needs a rethink — a signature cannot be recomputed without
   the key; (ii) no reader ⇒ the trailer class closes, V is dispositioned as
   non-verifier… and T-399's no-hole evidence completes for the whole
   container"*). Outcome **(ii)** obtained and validated (T-401 §10 @ `cbc111c`,
   Check 6 @ `9cd0c5e`).

With (ii), there is no stored checksum to update: no held code reads `V` for any
value, log, ID, or check (T-401 §0–§2), so carrying the byte-identical stock `V`
is exactly the consequence XHF-637 pre-declared. A rebuild "on `V`'s account"
would be not merely unnecessary but **impossible** without `V`'s unknown function
or key — which is why XHF-637 correctly routes the content-binding case to a
*route rethink*, not a rebuild. The addition follows the pre-declared branch
faithfully. The only defect is presentational: F1's counts must name the STOP →
census closure so the owner sees the two steps rather than a clean T-399 pass.

### Q2 — Is the evidence chain sound? **SOUND — spot-checks confirm; validation scope matches the addition's claims**

The critic independently recomputed the load-bearing arithmetic from the held
containers (read-only, own implementation, zero-padded-tail sums):

| Claim | Spot-check (critic) | Record |
|---|---|---|
| `sum[0,T)=0` per container | **0x0 4/4** (1.01/1.20/1.30/2.00) | T-399 §7, T-401 Check 1 — PASS |
| `sum[0,EOF) ≠ 0` (trailered) | 1.20 `0x0BBEB062`, 1.30 `0x2215EA88`, 2.00 `0x9CE73B94`; 1.01 `0` (T==size, no trailer) | T-399 §7 — PASS |
| `sum[T,EOF) ≠ 0` (corrected label) | 2.00 `0x3BB49CC9` (≠0) — confirms validator's minor correction (a) | T-401 validation lines 38–42 — inequality holds |
| Summed range exactly `[0,T)` | `0x10=T` (`0x9E1D16A` 2.00), `size−T=0x500` 3/3; `V` starts at `T` | T-401 §3/§6, Check 1 — PASS |
| HDR3 over-read before trailer | `T−read_end` = **0x5CA** (1.20), **0x5AA** (1.30/2.00), read ends inside DRAM; over-read `count×0x10` (0x130/0x150) — confirms correction (b) | T-401 §6, Check 2 — PASS (addition gives gaps, unaffected) |
| No-op stub | **not re-decoded by critic** (see below); `r5=0` log, `return 0`, no loop/hash/compare | T-401 §7, Check 3 — PASS (validator's own decode) |
| 0 unclassified bytes; P1/HDR1/HDR2 identical | critic hashes: P1 `4bdcdb06…`, HDR1 `561cf769…`, HDR2 `69edc523…` **4/4 identical**; full 15-field/0-unclassified result via validator Check 1 + committed run | T-399 §§3–4/§6, Check 1 — PASS |
| `V` per-build, trailer `T` slots | `V` SHA prefixes `65ec6a7c…`/`0911f72c…`/`035fbbd0…` match; `+0x134==T` 3/3 | T-399 §5, Check 4 — PASS |

**Scope match.** T-399's validation attaches exactly the header/part-descriptor
half (14 of 15 fields) and explicitly leaves the trailer to T-401 (T-399
validation §6). T-401's validation attaches exactly the trailer half and the
whole-container closure (T-401 validation §6). The addition claims exactly those
scopes — no more (every negative is held-code scoped, the residual is stated) and
no less (both halves present, both validated). The two validators' minor
corrections (sum label; HDR3 `count×0x10`) do not touch any value or gap the
addition asserts. The RECOMPUTED 0-members correction was validated on the
devices' own evidence (T-399 Check 5): the cited ops write installed-side state
(T-339 op-3 PROVISIONAL), and no op writes a container field — the grade caveat
does not affect the 0-members conclusion (T-399 §8).

### Q3 — Does the addition weaken anything the Rev 2 review settled? **NO — mechanically undisturbed; rationale correction changes no coverage**

**Mechanical proof.** `git diff cfa16c3..b5c81e4` is a **pure 12-line append** to
one file (`research/plans/2026-12-11-t377-flash-plan.md` lines 59–67); the Rev 2
body (lines 1–55) is byte-unchanged. The five Rev 2 fixes stand verbatim: the
PLAY gate's stock-file binding (full SHA `3c1c6629…5d68`, source path, offer
2.0006 check, lines 28–31), the narrowed OlderVer-only PASS predicate (lines
32–35), the failure-mode split with per-outcome recoveries (lines 44–49, 55),
the ladder pre-declaration (this go = mod 2.00.07 then revert 2.00.08; next
2.00.09/2.00.10; re-copy refuses by design, line 26), and the risk headline
(verifier-reject boot loop recoverable by none of the four routes, lines 5–7).
The addition's hash strings match the Rev 2 table character-for-character (both
full hashes re-checked in the addition's consequence line).

**Rationale correction — no quiet change of coverage.** The correction (the bound
concerns the APP verifier's ROM block-read services `0x4E34`, *not* the ROM's
first-stage check) is **accurate against T-391**: the APP verifier's
`blx ip = 0x4E34` return feeds the `cmp r0,r1`-ward path toward the
`0x88888888`/`0x8E05` compares; the service reads device-RAM descriptors
(`0x3F00C514` struct), not image bytes (T-391 §2 @ `47cc054`); modelling dead-ends
at those descriptors, leaving the verdict INCONCLUSIVE on exactly that leg
(T-391 §§3–4). The executed-verifier review (T-377/T-396) **never claimed to
execute the ROM descriptors** — it emulated the APP's own `0x40000338` code over
a captured NAND header, trapped the ROM leg, and proved stock == mod == revert on
every image-driven leg with a biting in-range control (T-396 §2 @ `fdb0801`,
ROM-entry `r7=0xDEFaf5`). The correction relabels the bounded thing; it does not
shrink what was executed. The addition's T-399/T-401 evidence is **complementary,
not substitutive**: it closes the *container/updater* side (no stored-checksum
hole for the updater to check during install), while the APP-boot-verifier side
remains exactly as bounded as Rev 2 left it — same stake, same headline, same
owner acceptance. The one precision the correction adds — the updater *checks*
the container `0x1FC` while *recomputing* only installed-side state (T-399 §8) —
refines Rev 2's headline shorthand ("the updater maintains the header checksum")
without contradicting it: the images carry the builder-recomputed `0x1FC`
(T-396 §1d: sums zero on all three images), so the checked value is present.

### Q4 — The bounded residual's weight: honest framing? Acceptable for the flash route? **HONEST; WEIGHT LOW FOR THIS ROUTE — accept**

**Honesty.** The addition states the residual immediately after the negatives
(plan `:65`): computed/indirect handle paths; ROM beyond the held `0x10000`;
49.65% unindexed APP. That is T-401's blind-spot list (§11, with the indexed
fraction updated to 50.35% covered) without softening — every "NO reader" in the
addition is held-code scoped ("in the held UPD, APP, or PA-0 boot window";
"in the UPD or the held ROM"). The T-399 correlation-test's missing negative
control is likewise not hidden (T-399 §9.3/§10, carried by reference).

**Weight for the flash route specifically.** The flash consumes the container
through exactly one path: the updater's load chain. That chain is enumerated
**by intervals and instruction scans, not by the function index** — the parser
field reads, all 35 `ldr rX,[rN,#0x10]` T-word consumers, the checksum/HDR3/FW1/
rawC/DRAM/volume intervals, and the whole-file UPD immediate/displacement scan
(T-401 §§5–6). The unindexed-APP blind spot therefore does not reach it: a
hypothetical reader in unindexed APP bytes could at worst **refuse** the update
pre-write (camera stays bootable on the old APP — a safe, detectable, Rev 2
outcome-(ii) state), because *"at boot the camera reads the installed stages
and the on-device header, not the SD-card container — a container trailer field
cannot affect the mod's boot unless the updater reads it first"* (T-399 §9.4,
point 6). The ROM beyond the held window is the NAND-side loader
(`"hdr%d signature ng"`, `"FW%d chksum1 fail"` — T-401 §9), not a container
verifier. One wording caution (not a finding): *"fully-enumerated"* should be
understood as interval-enumerated — the engine itself is reached via
`BLX`-register routes (T-401 §7 index: 0 direct callers), and a computed
`T+rX` read remains the named residual (T-401 §11.1). That residual is already
inside the owner-accepted bound whose stake sits at the top of the plan
(boot-loop recoverable by none); the addition neither enlarges nor shrinks it.

### Q5 — Sign-off verdict. **PROCEED WITH CHANGES — sign-off on the F1 edit (hashes unchanged)**

The Rev 3 addition gets the critic's sign-off **conditional on F1** (with F2 in
the same pass): the flash request may then return to the owner with the unchanged
hashes (mod `55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca`,
revert `2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469`) and
with the T-399 + T-401 evidence attached as Rev 3 states it. No new evidence, no
rebuild, no re-review of the images is needed; the lead answers F1/F2 in writing
(accepted text, or rejected with reason) per the plan-critic gate.

---

## Checklist (plan-critic, items 1–10 — applied to the addition)

1. **Premises against the record — PASS with F1.** Every load-bearing premise was
   re-checked above (Q2) and holds, including the owner's dated rationale
   correction (Q3) and the pre-declared XHF-635/XHF-637 structure (Q1). Nothing
   re-asks an answered question: T-399/T-401 were the decisive tests the owner
   ordered, not revalidation. F1 is grading/wording (counts + STOP history), not
   fact.
2. **The state the experiment runs in — PASS.** The addition is offline evidence
   about the flash route's state (update menu; updater holds the container
   buffer). T-401 §6's interval walk proves the trigger (PLAY → parser → engine)
   exists in that state and stops at `T`; per-view structures are not at issue
   for a menu-path flash. No live claim is made.
3. **Conclusions vs evidence — PASS with F1/F2.** The no-rebuild conclusion
   follows from outcome (ii) (no reader ⇒ no stored checksum to update); the
   live alternative (`V` as an externally-verified signature) is correctly not
   claimed as disproven — `V`'s purpose stays UNKNOWN, its *camera* disposition
   is what closes (F2's scope fix makes this explicit). The correlation
   alternative (signature vs nonce) is named undetermined, not decided (T-399
   §9.3).
4. **Controls and observation windows — PASS.** The missing identical-APP
   negative control is stated, and the census is the pre-declared substitute
   control (a reader-existence test does not need the correlation control). No
   "clean" flash claim rests on a short window; the boot observation remains
   Rev 2's (verifier at every handoff).
5. **Misreadable outcomes — FINDING (F1).** The counts/STOP wording is the one
   new misread risk the addition introduces (clean-pass reading of a STOP). All
   Rev 2 misread risks (stale/wrong file, any-refusal, boot-loop-as-mid-flash)
   are untouched and still pre-declared (Q3).
6. **Harness and emulator assumptions — N/A.** The addition makes no emulator
   claim; the executed verifier (the Failure X114 discipline case — no
   synthesized values, biting control) is unchanged by the append.
7. **Hidden callers and runtime dispatch — PASS (scoped).** No "cold / 0 callers"
   claim rests on the index alone: the census uses whole-file immediate scans,
   double-decoded instructions, T-consumer instruction enumeration, and
   string-anchored path enumeration, with BLX/indirect/prompt-hook blindness
   named (T-401 §11) and carried into the addition's residual.
8. **Tier and rules — PASS.** Tier-0 text append; no new risk class, nothing
   armed, go-pinning preserved (hashes identical, any image change still voids
   the request), protected regions and first stage untouched (additionally
   corroborated: P1 byte-identical 4/4), CodeSentry N/A to flashed bytes by the
   boot-ordering correction, no vendor ops, no opening the camera.
9. **Failure modes and recovery — PASS.** No failure mode is added, removed, or
   reclassified. The recoverable-by-none boot loop remains at the top of the
   plan; a missed APP-side reader's worst case is a bootable refusal (Q4), which
   Rev 2 already covers.
10. **Cost — PASS.** The census was the cheapest decisive offline test; the
    alternative (rebuild `V` blind) is both impossible without the function/key
    and purposeless with no reader. No cheaper route to the same answer exists.

---

## Anything the critic could not check, and why

- **The camera's live behaviour** (PLAY screen text, offer ordering, actual
  install/boot). No camera access per role; the addition makes no live claim, so
  this gap does not reach the sign-off — it is Rev 2's PLAY gate's work.
- **The owner's verbatim 2026-12-12 routing comment** beyond the assignment
  wording. XHF-612's description (read) is the 2026-12-11 proposal; the 12-12
  requirement is taken as given in the assignment and corroborated by the
  XHF-635/XHF-637 titles and pre-declared outcomes (read). The lead owns the
  canonical record.
- **Full re-execution of the T-399/T-401 suites** (`tests/t399_*.py`,
  `tests/t401_*.py`). By role the critic does not re-validate; the critic's own
  recomputations cover the load-bearing arithmetic, and the validators' 46/46 +
  34/34 stand. `FUN_405AE61C`'s no-op decode is taken from the validator's own
  decode (T-401 Check 3), not re-derived word-by-word here.
- **The named residuals** (computed PIMA-handle paths, ROM pages beyond
  `0x10000`, Linux/SquashFS side, AMP partitioning). Not checkable offline
  without new extraction/measurement beyond this review's remit; they are carried
  as the owner-accepted bound's stated scope (Q4), not hidden gaps.

---

*Offline, read-only. The critic does not fix the plan; the lead answers each
point in writing (accepted and fixed, or rejected with the reason). Unresolved
points go to the owner with the plan.*
