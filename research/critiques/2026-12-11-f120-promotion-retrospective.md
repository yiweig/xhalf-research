# Retrospective plan-critic critique — Finding F120 promotion (XHF-614)

**Assignment:** the owner 2026-12-11 retrospective critique — evaluate the Finding F120 promotion *as if* the plan-critic gate (AGENTS.md "Plan-critic gate": every finding promotion gets a critique) had applied. The lead answers each point in writing (accepted and fixed, or rejected with the reason); unresolved points go to the owner.

**Reviewed record (read in full):**

- Linear XHF-614 (F120 promotion + cross-task consistency check, created 2026-12-11T18:49:04Z)
- Linear XHF-579 (Finding F118 — claim set, dated notes, P7 patch conditions, owner corrections)
- Linear XHF-572 (T-340 — the 2026-12-06/07 owner observations, the 2026-12-07 Classic-Negative discriminator)
- `research/disassembly/T-376-review-registration.md` (§§0–6, incl. the follow-up candidate table §6.3)
- `research/validation/T-378.md` (§§0–2 as committed; §§3–9 missing — see F2) + `tests/t378_candidateA.py` (64), `tests/t378_q2_index.py` (43), `tests/t378_snap2_diff_inference.py` (40)
- `research/disassembly/T-342-lever-event-consumer.md` (§2.3 SNAP2 lean, §4 slot split)
- Linear XHF-613 (T-378 result comment), XHF-611 (T-376 closure + follow-up), XHF-615 (T-379 conditional fix design)
- Linear XHF-604 (T-370) + its 2026-12-11 owner correction ("discriminator is NOT NEW"); XHF-610 (T-375) + its 2026-12-11 dated note; XHF-608 (Finding F119) + its 2026-12-11 ordering correction
- Checkpoint 4 (`research/checkpoints/2026-12-11-checkpoint-4.md`), Research state document (2026-12-11 header)
- T-370/T-373/T-363 reports sampled for the consistency scope

**Mode:** read-only (Linear reads + repository reads). No camera, no live run, no Linear write. This document is the only output.

---

## Verdict: PROCEED WITH CHANGES

The core of F120 is sound — and unusually well-validated for a static claim — but the promotion as written should not have passed the gate without edits. One defect is evidential and blocking (the committed T-378 validation report is truncated mid-§3; the checks the promotion cites for the conditional exclusion cannot be read in GitHub, the authoritative archive). Three defects are bounded-inference defects: the B/C/D exclusion is stated with only one of its two conditions, the candidate-set completeness is presented as validated when the discovery report grades it PROVISIONAL and one Provia-capable row is missing, and the promotion's "never runs at boot or on the update menu" overstates an index-only observation as a firmware fact. One defect is a missed cross-task point: the PB-slot identity tension (T-342 §4) is glossed, not reconciled, and the prior SNAP2 lean (T-342 §2.3 + the T-374/T-375 design focus) is not carried, so a reader can mistake L2 for a symmetric 50/50.

With those edits made — restore the full T-378 text in GitHub, state both inference conditions wherever the exclusion is used, restore the PROVISIONAL grades and disclose the missing row, reconcile the slot, and carry the SNAP2 lean explicitly — the promotion would proceed. It is **not REWORK**: the byte mechanism (direct call, zeroed buffer, failed gate, index 0 = Provia) is genuinely CONFIRMED and the surviving unknown (L2 vs SNAP2) is honestly named; T-379's conditional design is the correct use of the candidate. The issues are claims about *what the validation proves*, not about the bytes.

**The single most important fix the lead should make:** restore the complete T-378 report to GitHub and re-read the promotion against it — because today "validated by T-378, 147/147" points to a 231-line file whose §§4–6 (§5 = the conditional inference) and §§8–9 (defect logs) do not exist, and the B/C/D exclusion's second condition and the candidate-table bounds live only in test code and a truncated summary. Until the prose exists in the archive, the promotion's most load-bearing qualifier is unverifiable.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. "P0" = would have blocked the gate.

### F1 (P0) — The GitHub validation record does not contain the validation the promotion cites (T-378 truncated)

**Evidence.**

- `git show d15529a:research/validation/T-378.md` is 15,005 bytes / 231 lines. It ends mid-sentence in §3:

  > `## 3. Check 3 — Index fix + sweep — PASS`
  > `- Every record's ranges list is sorted, non-overlapping, and contains its`
  > `  entry (3`
  > `...[truncated 11041 chars]`

  The literal truncation marker is *in the committed file* (verified by `git show d15529a` + byte search; only one commit touches the file, `git log --all -- research/validation/T-378.md` = `d15529a` alone). A search of the committed bytes for `## 4`, `## 5`, `## 6`, `## 7`, `## 8`, `## 9`, `Check 4`, `Check 5`, `Check 6` returns zero hits.
- Yet §0 of the same file announces verdicts for checks 4, 5 and 6 and points to "§8" (validator defects) and "§9" (T-376 defects) as if they exist:

  > `| **4. SNAP2 BFS negative + candidate table** | **PASS (scoped)** ... |`
  > `| **5. Lead's integration inference** | **PASS as a conditional inference** ... |`
  > `| **6. Diff honesty** | **PASS** ... |`
  > `**Validator-side defects (§8):** 7 test-harness defects ... fixed and re-run to 147/147 ...`
  > `**T-376 defects (minor, §9):** ...`

  None of that prose exists in the archive.
- XHF-614's body and its evidence line cite exactly the missing text: "confirmed, T-378 check 5", "the three T-378 tests (147/147) @ `d15529a`". The XHF-613 result comment (2026-12-11T18:49:01Z) likewise tabulates checks 4–6 as PASS. A reader following the promotion to GitHub cannot read the §5 reasoning that bounds the conditional inference, the §4 scoped-negative statement, the §6 diff honesty argument, or the §§8–9 defect accounting the report itself promises.
- The tests do encode checks 4–6 (`tests/t378_snap2_diff_inference.py` header: Checks 4+5+6; the BFS zero-hit loop, the selector/drawer CNEG-vs-PRO checks, the INFO line stating the two conditions, the FPUPDATE hashing). The tests are therefore the *only* committed evidence for the exclusion's byte premises — but tests state intent in docstrings and PASS/FAIL lines, not the report's grades, scope sentences, and blind-spot caveats. For a promotion whose most delicate move is a *conditional* inference, that substitution is not equivalent.

**Why it matters.** GitHub is the authoritative evidence archive (AGENTS.md; `docs/linear-mcp-workflow.md`; Research state header). A promotion that says "validated" while its validation file is truncated is a provenance break: the canonical grade rests partly on text no future agent can retrieve. It also hides the validator's own defect log — the §0 summary claims seven harness defects "all fixed", but the fixes and the one genuine T-376-vs-validator disagreement (§8 per §0: the `+0x18` pool address) cannot be inspected in the report. The one piece that *is* inspectable is the test code, which is good — but the promotion does not cite the tests as the authority for checks 4–6; it cites "T-378 check 5".

**Suggested change (required for the gate).** Re-commit the complete T-378 report (the full §§3–6, §§8–9 as written by the validator, or a clearly-dated validator addendum that reproduces them verbatim from the pre-truncation draft with the truncation disclosed). Until then, amend XHF-614's evidence line to state the limitation plainly ("the committed T-378.md is truncated at §3; checks 4–6 are evidenced by the three test files only"). Do not let the "147/147" citation stand in for readable prose.

### F2 (P1) — The B/C/D exclusion is correct as a conditional inference but is stated with only one condition

**Evidence.**

- XHF-614: "The B/C/D family ... is **excluded for the review symptom given the owner's 2026-12-07 discriminator** (Classic Negative as the current config → the review showed Provia; the live-config paths would have drawn Classic Negative's index 5 — the conditional inference's premises confirmed, T-378 check 5)."
- T-378 §0 (the one place the report states both conditions): "B/C/D cannot be the review's draw *given* the Classic-Negative discriminator (conditional, §5)". The condition is split across the record:
  - (i) the owner observation as stated (2026-12-07: current = CNEG, shoot, lever → Provia; normal playback correct — XHF-572 2026-12-07 comments; F118 2026-12-07 note), **and**
  - (ii) **psViewEffect stability** — the live config is *not* reset to 0 on the review path before the B/C/D draw reads it. The test states this only as an INFO print (`tests/t378_snap2_diff_inference.py`, Check 5 tail): "Inference is valid CONDITIONAL on: (i) the 2026-12-07 owner observation ..., (ii) psViewEffect not being reset to 0 on the review path (no contrary bytes found; L2 arm writes no psViewEffect field in the inventoried stores)." XHF-613's result comment also states both: "conditional on the owner observation + psViewEffect stability".
- The promotion body states (i) and omits (ii). T-376 §6.3 states the live-config=0 dependency ("they would show Provia only if the live config is 0 (the owner's T-344 discriminator...)") but does not state that stability itself is assumed.
- The logical gap is real, not notational: if entering the review resets `psViewEffect[+6]` (or the `[+9]` selector) to 0, B/C/D would draw Provia *despite* the CNEG current config, and the observation would be consistent with B/C/D as well as with A. The discriminator distinguishes A-from-B/C/D only on the joint premise (observation ∧ stability). A single-photo observation also adds fragility: one photo, one session, one current-config setting — adequate as owner-reported evidence, but not replicated, and the promotion does not say so.

**Suggested change.** Wherever "excluded" is used (XHF-614 body, its title's scope paragraph, and any reuse in T-379's premise line), write the joint condition: "excluded *given* the 2026-12-07 CNEG observation *and* psViewEffect stability on the review path (no contrary bytes found; not directly observed)". Add the one-photograph caveat. If stability is later found to fail, the exclusion fails with it — the promotion should say that.

### F3 (P1) — "Never runs at boot or on the update menu" overstates an index-only observation

**Evidence.**

- XHF-614 scope: "a patch ... on a message-handler path that never runs at boot or on the update menu — the owner's fix requirement (i) ... the delivery is the F117 pipeline with the backdoor verifier recomputed (requirement (ii))".
- T-376 §6.3, row A: "boot: PASS (message-triggered arm; no boot caller of the dispatcher was found). **update: no link found (PROVISIONAL — the APP update-menu path was not traced).** review-only: UNKNOWN (depends on L2=review)". The PROVISIONAL qualifier is in the table and absent from the promotion body.
- The validator's boot check is index-only: `tests/t378_snap2_diff_inference.py` ("dispatcher boot column: no caller is the first stage (unindexed/update slice)" — it asserts every indexed caller VA lies in `[0x40000000, 0x40E38400)`). That is a statement about the *indexed* callers of `FUN_4041AB6C`, not a whole-slice proof that no boot/update code can produce `MSG_KEY_L2`. The fixed index still leaves 49.65% of slice bytes outside every record (T-376 §1.4), and D1's whole lesson is that "outside the index" ≠ "not code". The update-menu path was explicitly not traced.

**Suggested change.** Restore the PROVISIONAL in the promotion's scope sentence: "no boot caller found in the indexed graph (T-376 §6.3); the update-menu path was not traced and remains PROVISIONAL — T-379 must trace it before claiming requirement (i)". Do not let the owner read (i) as closed for the L2 site on the current evidence.

### F4 (P1) — Candidate-set completeness is presented as validated; the set is PROVISIONAL and one row is missing

**Evidence.**

- XHF-614: "The candidate-set context (T-376 §6.3, validated): five Provia-capable paths exist; **only this one is evidenced on a review-style path**."
- T-376 §6.4 handoff: "C376-14 (the complete candidate set, §6.3) **PROVISIONAL** as a set (each row's bytes are graded in the table)." The per-row grades are CONFIRMED for bytes/installations, but completeness is explicitly PROVISIONAL.
- T-378 §0: "table rows spot-check, **with one completeness note (`FUN_4066C888` FSIM call omitted)**"; the XHF-613 closing comment records it: "the §6.3 table omitted `FUN_4066C888`'s FSIM call @ `0x4066D990`" (T-376 §1.5 + §6.2.4 place the `ViewOsdSubDrawFilmSimulatio` path through `FUN_4066C888`'s `dosd` case; the raw `0x402294D4` BL census in the test header counts it separately from the E callers). A Provia-capable FSIM call is missing from the "complete" table that the promotion calls validated.
- The BFS negatives that bound the SNAP2 side are depth-8 direct-edge closures: T-376 §6.1 ("CONFIRMED-scoped (direct B/BL/BLX-imm/Bcond to exact entries, depth 8; **indirect/computed/data-installed callbacks are blind spots**)") and T-378 §0 check 4 ("PASS (scoped)"). T-376 itself explains why: the L2 arm reaches `PB_Draw` only by a *direct* `BL` inside the arm; a BFS from roots misses exactly that class. The SNAP2 view could therefore hold a data-installed drawer the BFS cannot see — the very mechanism §6.2 proves exists for the menu nodes. "Only this one is evidenced" is true only under the scoped reading.

**Suggested change.** Quote the set grade: "the candidate set is PROVISIONAL as a set (T-376 C376-14); validated per-row for bytes" and disclose the `FUN_4066C888` omission inline (not only on XHF-613) wherever "five" or "complete" appears. Replace "only this one is evidenced on a review-style path" with its scoped meaning: "the only candidate with a direct-call draw proven in the held bytes, on a lever-adjacent path whose lever identity is UNKNOWN; a data-installed SNAP2 drawer is the stated blind spot".

### F5 (P2) — The prior SNAP2 lean is not carried; the promotion frames L2-vs-SNAP2 symmetrically

**Evidence.**

- T-342 §2.3 (XHF-574): in `FUN_4041F930`, "the `MSG_KEY_SNAP2` branch logs `">>>> SNAP2 S"` and `"UIMode_ViewSnapOneHold"` ... `UIMode_ViewSnapOneHold` is the best textual match for the owner's 'press the film lever to show the most recently taken photo' (a transient hold-to-review state), and `SnapOneHold_Create` ... is its view constructor. **But this identification is textual, not traced from a specific lever source** (see §2.4)." T-342 §2.4 and §7 repeat the caution, but the *lean* is on the record: the SNAP2/ViewSnapOneHold chain is the only UI state in the APP that textually matches the lever-review description, and T-374's design + T-375's validation both targeted the SNAP2 arm (`0x40420460`) as the review candidate. The Silego→key map is a device property (T-342 §2.2/§2.4: the same queue `0xF40000C4` feeds both `FUN_4041F930`'s SNAP2 arm and `FUN_4041AB6C`'s L2 arm).
- XHF-614 presents "the decisive remaining unknown ... whether the physical film lever produces `MSG_KEY_L2` or `MSG_KEY_SNAP2`" with no mention that the record leans (textually) toward SNAP2. It also does not cite T-375's finding that the SNAP2 arm "opens no file at all" in the depth-8 indexed graph (T-375 Priority 1) — the very reason the FS-hook instrument was declined — nor that T-376's Q1 closure (SNAP2 roots → no film draw at depth 8) cuts *against* SNAP2 reaching the same drawer, which is the evidence that makes L2 the *only* direct-call candidate. Both directions are in the record; the promotion keeps only the UNKNOWN.

**Why it matters.** Framing the unknown symmetrically is fair to the bytes but unfair to the record: a future agent or a fix designer reading F120 alone will weight L2 and SNAP2 50/50, when the filed record leans SNAP2 on textual grounds and leans L2 on direct-call grounds. T-379 is named "CONDITIONAL ON L2" and its design already assumes the L2 site; without the lean stated, momentum can mistake a conditional design for the evidenced direction.

**Suggested change.** Add one sentence to XHF-614's scope: "the record is not symmetric: T-342 §2.3 textually leans SNAP2/ViewSnapOneHold (the only textual lever-review match), while T-376/T-378 find a direct film-sim draw only on the L2 arm — the identity remains UNKNOWN (device property) and decides the fix site". Cite XHF-610's SNAP2-opens-no-file result alongside.

### F6 (P2) — PB-slot identity is glossed, not reconciled (T-342 §4 vs the converter's source)

**Evidence.**

- XHF-614's claim: "The converter `FUN_40561F64`'s gate ... so the draw defaults ..." and T-376 §2.2: `FUN_40561F64` reads "the PB info through `*(0x40E0F514+8) = *(0x40E0F51C)`" (pool `0x405621C8 = 0x40E0F514`). T-376 §2.2 alternative (4): "`FUN_40561F64` reads `*(0x40E0F51C)`; T-342 §4 calls that the video parser slot and `0x40E0F520` the still dump slot. F118/T-343 place the still photo's functional `usFilmSimulationMode` at `*(0x40E0F51C)+0x5E`, so the converter's source is the one F118 located; the still-vs-video naming tension is T-342's, not this report's."
- T-342 §4 proves those slots are *distinct, not aliases*: "the PB dump `FUN_4068302C` loads ... `0x40E0F520` ... reads `ldrb ... [r3,#0x5C]` / `ldrh ... [r3,#0x5E]` — i.e. the `usFilmSimulationMode` reads use the **still-image** slot `0x40E0F520`. ... The parser `PB_VideoParse` writes `*(0x40E0F51C)+0x5E`". T-342's grade: CONFIRMED. The §4 summary: "`0x40E0F51C` is the video-parser/editor slot; `0x40E0F520` is the still-image PB info". T-343's still-parser claim (functional still slot = `*(0x40E0F514+8)`) was written *before* T-342's three-slot split and uses the dereferenced form, which blurs the distinction the split was drawn to keep (whether F118's "+0x5E" is T-342's 0x51C or 0x520 slot is then a grep-able question the record leaves in two vocabularies).
- XHF-614 does not address the tension at all: it says the BFS/premises/mutants hold, and points to the F118 dated note, which corrects claim 4 but not the slot vocabulary. The promotion's "photo-derived" / "supply the photo's value from the PB record `+0x5E`" (and T-379's premise "read `pb = *(0x40E0F51C)`") therefore rest on an unreconciled slot identification.

**Why it matters.** If the converter reads the video-parser slot while the still photo populates the still slot, the "photo's film sim" input to the L2 arm is misidentified — the same failure class as T-340's `FilmFilterSubLcdDrawer` misattribution (FT1 vs FSIM), corrected on XHF-572. The T-376 L2 mechanism itself (zeroed buffer → gate fails → Provia) is unaffected — the buffer's unset gate already decides the draw — but the *fix* (copy the photo's value from `+0x5E` of *that* slot) is not. A promotion that names the fix-site candidate without settling its input slot invites the fix designer to copy from the wrong slot.

**Suggested change.** Add a slot-reconciliation note to F120 (and require T-379 to cite it): either (a) show from the bytes which physical slot `*(0x40E0F51C)` and `*(0x40E0F514+8)` resolve to at runtime and why the still photo populates it, reconciling T-342 §4's dump evidence; or (b) downgrade "the photo's value from the PB record `+0x5E`" to PROVISIONAL pending that reconciliation, keeping the gate-failure mechanism CONFIRMED.

### F7 (P2) — Wording: "the fix-site candidate" and "review-style path" can be detached from their conditions

Checked title, Linear body, F118 dated note, and T-376 §6.3:

- **Title** (XHF-614): "... — the fix-site candidate; the physical lever's message identity is the decisive remaining unknown" — carries the condition in the same title. **PASS.**
- **T-378 §0's one-sentence verdict**: "Candidate **A is validated as the fix-site candidate** — the L2 arm's direct `PB_DrawFilmSimuFilter` call ... is byte-proven ...; B/C/D cannot be the review's draw *given* the Classic-Negative discriminator (conditional, §5); what remains unknown is only whether the physical lever produces the L2 message — **the single best remaining unknown**." The condition is present in the "; " clause but the headline noun phrase "validated as the fix-site candidate" reads as a grade on the *candidacy*, not on the bytes. Downstream, XHF-613's comment shortens it to "Candidate A is VALIDATED as the fix-site candidate" and names the unknown in the next sentence. **FINDING (minor).**
- **XHF-614 body**: "only this one is evidenced on a review-style path" + "If L2, this arm is the fix site ... If SNAP2, ... the hunt continues." The body does carry both branches, but "review-style" is undefined and does heavy lifting: the L2 arm's own log strings are `"MSG_KEY_L2 "`, `"** enter L2 when storing"` (T-376 §2.1) — a *storing* context on its face, and the arm ends with a draw-state byte set to 5 gated inside `PB_DrawFilmSimuFilter` (T-378 §1.1) suggesting a capture-time draw, not obviously a review draw. T-376 §6.3's "review-style" means only "direct-call draw on a lever-adjacent arm" — not "shown to be the review's draw". **FINDING.**
- **F118 dated note (2026-12-11, validated)**: "the draw is reachable by both mechanisms; which one the physical lever's review uses is UNKNOWN (the message identity — the decisive remaining question)". **PASS** — this is the model wording.
- **F118 stale surface**: F118's canonical title still reads "... while the lever-review sub-LCD FSIM draw is runtime-registered with no static call-site ..." (XHF-579) and claim 4 still reads "runtime-registered — no static call-site in the held bytes". The dated note corrects claim 4 "for the L2 chain" but the title and claim text are superseded in part and are what a reader sees first. XHF-614's consistency check says the framing "is CORRECTED for the L2 chain (the dated note follows)" — accurate about the note, silent about the title/claim text that now contradict F120. **FINDING.**
- **T-376 §6.3, row A**: "review-only: UNKNOWN (depends on L2=review)" + §6.4 "the decisive unknown ... decides whether candidate A ... is the review's draw". **PASS** — the table is honest; the risk is in the promotion's compression of it.

**Suggested change.** Keep the F118 dated-note sentence as the canonical phrasing and require it (or its equivalent) wherever "fix-site candidate" appears without the L2 condition: "F120's L2-arm direct draw is CONFIRMED; its status as the review's fix site is conditional on L2=review (UNKNOWN)". Rename "review-style path" to "the only direct-call draw proven in the held bytes (lever identity UNKNOWN)" and discuss the "when storing" log. Add a dated pointer on F118 from the title/claim-4 surface ("claim 4 corrected for the L2 chain by Finding F120/XHF-614; the runtime-registration boundary stands for the SNAP2 chain").

### F8 (P3) — Validator-scope details a reader can over-read

- **BFS breadth.** T-378 check 4's PASS (scoped) matches T-376's visited counts exactly and adds positive controls (T-376 §6.1; `tests/t378_snap2_diff_inference.py` BFS header) — good. But the BFS uses `xhalf.branch_target` to exact entries over the *indexed* graph (test code: `if t not in entries: continue; owner = idx.by_addr(a)` — unindexed owners are dropped). With 49.65% of bytes unindexed, the negative is "no direct path through indexed functions at depth ≤8", which the promotion reports without the "indexed" qualifier (F4). The T-370 slot census documents the same blindness (7 of 8 formerly-unindexed `0x413B5B94` sites remain unindexed after the fix; nodes 0x413CB274/0x413CAEAC are shared across views, T-376 §3.A). **Suggested change:** carry the "indexed, depth-8, direct-edge" qualifier into the promotion sentence.
- **Node-layout mapping.** The B/C/D registrations rest on the `+0x5BC = node+0` mapping, which T-376 §6.2.2 grades PROVISIONAL ("The node-layout mapping ... is **PROVISIONAL**; the store addresses and values are **CONFIRMED**"). XHF-614 says "the registration mechanism found in concrete form" without the split. **Suggested change:** "the store addresses/values are CONFIRMED; the node-layout reading is PROVISIONAL (T-376 §6.2.2)".
- **"+0x18 = self" correction.** Present in the test body (pool `0x4020F15C` → `0x412C3708`) and in T-378 §2.2, but the test *header* comment says "(stored value is 0x4021C958 ...)" — a stale draft line that contradicts both. Cosmetic, but it is exactly the field §0 says the validator initially got wrong; the header should not carry the wrong value forward. **Suggested change:** fix the header comment in the re-committed test.
- **"Five Provia-capable paths".** T-376 §6.3 actually tables eight rows (A–H) and the text says "Five candidates can produce a Provia sub-LCD icon on some path" (§6.0 Q3) while the table adds BT (F, fixed PRO), debug (G), OSD-menu (H) as Provia-capable/adjacent. The promotion's "five" silently drops F–H's Provia capacity in its first sentence and then says "E–H ruled out" in the next — correct in substance, but the count should be spelled out so a reader does not reconcile "five" against an eight-row table. **Suggested change:** "five photo/live-config Provia-capable paths (A–E); F–H are Provia-adjacent but not review paths".

### F9 (P3) — Owner-correction carriage (minor)

- The 2026-12-11 owner correction that the manual discriminator "is NOT NEW — performed 2026-12-07" (XHF-604 2026-12-11; XHF-610's "record-straightening note" blaming the lead's T-375 prompt) is not needed to validate F120, and F120 correctly treats the 2026-12-07 observation as its premise rather than a new experiment. But F120 does not note that the observation *already set the fix shape* ("supply the missing value", F118 2026-12-11 note; XHF-572 2026-12-07 comment) — a reader could mistake the discriminator's role in F120 as fresh discovery rather than the joint premise it is. **Suggested change:** one clause: "the 2026-12-07 discriminator (not new; recorded XHF-572/F118; already set the fix shape)".
- The USB-mode-NULL interpretation (owner 2026-12-11 on XHF-604: R1's NULL = "no active view in USB mode", not a refutation of Rank 1) does not intersect F120's static claim — the promotion correctly makes no USB-mode inference. **PASS.**
- The fix requirements (F118 2026-12-11: (i) lever-review-path-only execution, (ii) backdoor verifier valid) are carried into XHF-614's scope, subject to F3's PROVISIONAL caveat. **PASS with F3.**
- F119 interaction: XHF-614 says "no interaction — this is a flashed-fix candidate, unaffected by the monitor (the boot-ordering explanation)". F119's own 2026-12-11 correction replaced the "exempt master 15" explanation with the boot-ordering one (loader copies APP, *then* programs CodeSentry, T-364). The promotion uses the corrected explanation. **PASS.**

### F10 (P3) — Timeline: the sealed-test updates postdate the promotion

XHF-614 was created 2026-12-11T18:49:04Z; the sealed-test re-pinning it mentions as "stated, not applied" in T-378 §3 (t110/t273/t373) was executed in `413aa4d` and recorded on XHF-613 at 2026-12-11T19:06:34Z — *after* the promotion. At promotion time the three sealed tests still failed by construction against the rebuilt index (T-376 §1.7: t110 × 5, t373 × 2, t273 × 1; T-378 corrects t273 to 2 — itself recorded only in the truncated §9 / XHF-613 comment). The promotion is not wrong to promote before the re-pinning (the pins are tool-output, not firmware claims, and the re-pinning is now done), but the promotion's evidence line ("147/147" for T-378; the sealed tests "fail only by construction") should date the reader: the T-378 count and the sealed-test status changed *after* the promotion. **Suggested change:** a one-line dated note on XHF-614 pointing to `413aa4d` (or accept as retrospective bookkeeping — no edit to the graded claim).

---

## Per-question verdicts

**Q1 — Does the promotion rest on CHECKED premises? Verdict: PARTLY PASS, with F1/F2/F6.**
The load-bearing bytes are checked: BL/args/frame/memset/memcpy geometry, the gate encoding (field-decoded + capstone), the table selection and drawer string re-derived (not T-370's assertion), the five-pattern no-0x29 negative with positive controls, the callee-pointer audit and branch-into-block scan, value + address mutants (T-378 check 1, §§1.1–1.4; `tests/t378_candidateA.py`). The UNKNOWN is honestly graded (lever identity; T-376 C376-8; XHF-614 scope "stated plainly"). The Q2/registrations/selector premises are likewise re-derived with mutants (check 2). Three premises are *not* checked to the standard the promotion claims: (a) psViewEffect stability (only "no contrary bytes found" — honest, but it is an absence, not a check, and the promotion omits it: F2); (b) PB-slot identity (T-342 §4 vs T-343's dereferenced label, unreconciled: F6); (c) full-validator-prose presence (F1). The B/C/D "premises confirmed" sentence is therefore true of the *byte* premises (live-config source; CNEG ≠ index 0) and misleading about the *joint* premise that carries the exclusion.

**Q2 — Can the WORDING be misread (L2-vs-SNAP2)? Verdict: FINDING (F7).**
The title carries the condition; the F118 dated note is exemplary; T-376 §6.3 is honest. But "the fix-site candidate" as a headline, "review-style path" as an undefined place-holder, the L2 arm's "when storing" log left undiscussed, and F118's superseded title/claim-4 surface together allow the condition to be lost downstream — already visible in XHF-613's shortened "VALIDATED as the fix-site candidate" and in T-379 ("CONDITIONAL ON L2" — engaged correctly, but engaged at all). The promotion's own body keeps both branches (If L2 … If SNAP2), so the misreading risk is in the *compression*, not the body.

**Q3 — Is the conditional inference correctly bounded everywhere it is used? Verdict: FINDING (F2 + F3).**
The inference is correctly bounded as a *joint* conditional in the validator's summary and the lead's XHF-613 comment, and incorrectly bounded (single-condition) in the promotion itself. Its two conditions are (i) the 2026-12-07 observation as stated and (ii) psViewEffect stability. A second, downstream bound (update-menu PROVISIONAL) is dropped in the promotion's "never runs" sentence (F3). The "given" in "excluded ... given the discriminator" needs the full joint clause at every use.

**Q4 — Was the cross-task consistency check complete? Verdict: FINDING (F4/F5/F6/F10).**
The check records five comparisons and is directionally right on F118 (claim-4 correction), T-370/T-373 (additive), T-375 (significance superseded), the discriminator, and F119 (no interaction). It misses:
- T-342's SNAP2 lean + T-375's SNAP2-opens-no-file context (F5);
- T-342 §4's slot split and the converter-source tension (F6);
- the candidate table's PROVISIONAL set grade and the `FUN_4066C888` omission (F4);
- F118's title/claim-4 surface contradiction (F7);
- the post-promotion timing of the sealed-test re-pinning and the t273 1-vs-2 count (F10).
It does not need to have covered T-363's dispatch mechanics more deeply (the `FUN_404E3BAC` dispatcher is consistent, and T-376 §3.C's one-hop negative stands), nor T-373's three wording corrections (byte census unchanged) — but the five misses above are within the promotion's scope.

**Q5 — Is any checked claim over-read beyond its scope? Verdict: FINDING (F4/F8).**
Yes, in three places: the candidate set's completeness (PROVISIONAL presented as validated), the BFS negative (indexed depth-8 direct-edge presented without its qualifiers), and the boot/update claim (indexed callers presented as a firmware-wide never). The validator's scoped grades (PASS (scoped) for check 4; CONFIRMED-scoped for the negatives; PROVISIONAL for the set) are the correct scopes; the promotion compresses them away. The validator's *headline* checks 1–3 are not over-read — they are re-derived and correctly scoped in §§1–2 as committed.

**Q6 — Gate verdict (as if the gate had existed). Verdict: PROCEED WITH CHANGES — would not have let it through as-is; would have blocked until the F1–F4 edits, then proceeded.**
Named edits (all required):
1. Restore the full T-378 report in GitHub (or down-grade XHF-614's evidence line to name the truncation) — F1.
2. State both inference conditions at every "excluded" use; add the one-photograph caveat — F2.
3. Restore "update: PROVISIONAL (not traced)" to the scope sentence; stop claiming the update menu — F3.
4. Restore C376-14 PROVISIONAL + disclose FUN_4066C888; replace "review-style path" with its scoped meaning — F4/F7.
5. Reconcile or PROVISIONAL-downgrade the `+0x5E` slot ("which slot, which evidence") — F6.
6. Carry the SNAP2 lean in one sentence; annotate F118's title/claim-4 surface — F5/F7.
Not a block on the claim itself: the bytes stand and the UNKNOWN is named; with these edits the promotion would proceed without REWORK.

---

## Checklist (plan-critic, items 1–10)

1. **Premises against the record — FINDING.** Bytes/value-flow/mutants checked (PASS); owner observations carried; but slot identity (T-342 §4) unreconciled, psViewEffect stability unchecked-and-omitted, T-378 §§4–6/8–9 absent (see F1/F2/F6). No part of the question was already answered elsewhere in a way that contradicts F120 (T-375's IMPOSSIBLE-LEANING is about a different instrument and is correctly noted as superseded in significance; T-344's C344-5 is correctly narrowed for the L2 chain).
2. **The state the experiment runs in — FINDING (narrow).** For a static promotion there is no "experiment", but the fix-site claim implies a runtime state (L2 arm reached by the physical lever in the review view). That mapping is correctly UNKNOWN; the sub-claim "never at boot / never on the update menu" is over-read (F3). The arm's boot/update reachability is not established to the standard the owner's fix requirement (i) needs.
3. **Conclusions vs evidence — FINDING.** The gate-failure→Provia conclusion follows from the value flow. The "excluded B/C/D", "five paths exist / complete set", and "never on the update menu" conclusions claim more than the scoped evidence supports (F2/F3/F4). The promotion correctly names the alternative (SNAP2 data-installed drawer) but does not bind its "only this one" sentence to the scoped negative.
4. **Controls and observation windows — PASS (with note).** The static checks carry positive controls (synthetic `mov #0x29`, synthetic `strb [sp,#0x2EC]`, BFS positive controls reaching `PB_Draw`/FSIM, index D1 gate); the discriminator's control is the same photo's correct normal-playback display. Note: the control observation is one photo — adequate, but should be described as one, not as a class (F2).
5. **Misreadable outcomes — FINDING.** The outcomes that can be produced by another cause are named (reset-to-0 vs live-config vs data-installed drawer) but the pre-declared readings are not always bound to the wording: "fix-site candidate" (§F7), "review-style path" (F7), F118's stale title (F7). The INCONCLUSIVE reading for the SNAP2 branch ("the hunt continues") is present in the body and should be present in the headline wherever the headline is quoted.
6. **Harness and emulator assumptions — PASS.** No emulator or *Failure X114*-class harness claim is made for F120's bytes; the negative scans use synthetic positive controls and the BFS uses positive controls — the discipline is visible (T-378 §§1–2 + test docstrings). The one harness-adjacent assumption is the indexed-graph BFS, flagged under item 7.
7. **Hidden callers and runtime dispatch — FINDING.** Candidate A's direct-call claim *respects* the blind spot (that is its strength: a `BL` inside the arm, with the entry/exit branch checks and the branch-into-block scan). The promotion over-reads the technique where it says "complete set", "five exist", and "never on the update menu" — all of which rely on indexed/direct-edge evidence of multi-range/unindexed code (49.65% unindexed; T-376 §1.4) without the qualifier (F3/F4). The SNAP2-side BFS negative is correctly scoped in the tests and incorrectly unscoped in the promotion sentence.
8. **Tier and rules — PASS.** The promotion is Tier-0 offline work (no live session, no payload class, no CodeSentry interaction); the cross-task check was recorded per the 2026-12-06 rule; no protected region is touched; nothing stays armed. The grade label CONFIRMED is correct for the *mechanism* and too strong for the *candidacy* (see F7) — record as wording, not a tier breach.
9. **Failure modes and recovery — N/A for this promotion (deferred correctly).** F120 names no payload or patch (the failure-mode table belongs to T-379's design, which does name recovery: reflash stock `FPUPDATE.DAT` from the menu; H13 backup). The promotion's contribution — the gate-failure mechanism argument — correctly implies the stock fallback (unset gate → index 0 → today's behaviour; F118 P7 (c)), but F120 should say so explicitly so a reader does not infer the fix's fallback from F118 alone.
10. **Cost — N/A.** The retrospective adds no new analysis; the cheapest correct course was the one taken (static, offline). The one economic note: the FREE tethered discriminator already proposed on XHF-611 (press lever on battery, plug in, read the persisted key byte `*[*(0x40D65428)+0x6C]` through the proven read instrument) would decide the UNKNOWN without a new payload class — worth the lead keeping it visible alongside the Silego-map resolver, rather than treating the identity as only a Silego-datasheet question.

---

## What the promotion gets right (stress the strengths)

- The direct-call discovery is real and was *hidden for the right reason* (D1 multi-range blind spot, T-375; the arm is in the second range). The fix of the tool, the 39-query sweep with 18-changed reconciliation, and the D1 gate are the kind of correction that makes the subsequent finding trustworthy — and the promotion records it.
- Check 1's validation discipline is exemplary: field-decoded gate (not word-equality), independent re-derivation with manual arithmetic + capstone agreement, a five-pattern negative with a positive control per class, callee-pointer audit, branch-into-block scan, and *both* value and address/base mutants that flip the outcome (satisfying the 2026-12-04 mutant gate the project mandates for branch-selecting compares).
- The Q2 correction (literal pool, not table — the T-370 §3.1 pattern) and the concrete `[node+0x20]` constructor registrations are the "registration mechanism in concrete form" half of the story, and the promotion is right that they belong to the menu paths, not the L2 path.
- The UNKNOWN is carried in the title, the body, the T-376 tables, and the F118 dated note — the conditional chain to T-379 is explicitly gated ("NO BUILD until the lever-identity question closes", XHF-615). This is the correct conservative use of a candidate finding.
- The owner-correction carriage is mostly right: the discriminator as premise (not as new discovery), the fix requirements (i)+(ii) quoted, the F119 ordering correction used, the USB-mode-NULL not over-read.

## Anything the critic could not check, and why

- **Whether the truncated T-378 text, if restored from the validator's draft, would change a verdict.** I verified the truncation in the archive and cross-checked the three test files' headers/bodies against §0's summary — the tests are consistent with §0's PASS claims — but I did not re-run the 147 tests (critic role is read-only review, not validation; the lead already reproduced them per XHF-613). If the restored §§4–6 differ in scope language from what the tests encode, F2/F4/F8 should be re-read against the restored prose.
- **Runtime facts I have no instrument for as a static reviewer:** Silego interrupt-source→key mapping; whether the physical lever produces `MSG_KEY_L2` or `MSG_KEY_SNAP2`; whether `psViewEffect` is reset on the review path; which physical PB slot the still photo populates at capture. Each is named as UNKNOWN in the record; I treat them as open, not as hidden premises.
- **The T-376 STEP-3 diff report** (`research/disassembly/T-376-diff-side-angle.md` @ `131ed42`) was used only via T-376 §6.2/T-378 check 6 citations (literal-pool correction, version-specific slot, `FUN_40561F64` rewrite). Its coarse-map honesty (check 6) is accepted via the validator's re-hashing description; I did not independently re-hash the containers.
- **Other Linear documents beyond Research state** were not dumped (per `docs/linear-mcp-workflow.md` orientation discipline). Filtered sets (issues named above) were the scope.

---

*Plan-critic, read-only. Report committed by the critic; the lead answers each finding in writing (accepted and fixed, or rejected with the reason); unresolved points go to the owner.*
