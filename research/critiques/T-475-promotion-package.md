# T-475 plan-critic — the 2026-12-30 promotion package and checkpoint framing

**Assignment:** adversarial review of the intended Finding F124/F125/F126 texts and the checkpoint framing supplied for T-475 = XHF-724. Linear was read-only. No camera, firmware, payload, tool, test, or other-agent file was run or modified; this critique is the only output.

**Record horizon:** GitHub through `c4d117f`; Linear records available through the XHF-724 review request and the T-474 tranche-2 handoff. The uncommitted `scripts/disassembly/t471_region_reader_bounds.py` seen in the shared worktree is another agent's in-flight work and was not read, run, or counted as evidence.

## Verdicts

- **Finding F124 — PROCEED WITH CHANGES.** The static zero-fill claim is CONFIRMED within its stated direct-CFG scope, but the claimed live cave readback is geographically impossible as written and must be removed.
- **Finding F125 — PROCEED WITH CHANGES.** The end-to-end UART recovery is CONFIRMED live on one unit and in the documented state, but the bricked-first-stage/H13 scope sentence is wrong and must be corrected.
- **Finding F126 — PROCEED WITH CHANGES.** The six-word/compare/`+0x44` mechanism is promotable, but the LIVE evidence and the unqualified “3-word rescue card” wording overstate what happened; the blind-audit attribution also needs correction.
- **Checkpoint framing — PROCEED WITH CHANGES.** The INCONCLUSIVE/PAUSED grades and the decision to stop are correct. Option B is not actionable under the owner's current HOLD and gates, and the “What was NOT emulated or tested” block needs the omissions identified below. A/C are faithful options; A must not equate installing Unicorn with validation.

**Recovery boundary to keep at the top of any owner digest:** a bricked UPD/first stage is outside both the demonstrated UART rescue sequence and H13's evidenced recovery scope. H13 depends on the first stage loading the raw APP and on an intact NAND header; it is not a demonstrated recovery from a bricked first stage (`research/checkpoints/2026-12-06-checkpoint-3.md` §3.3, especially S1/S2; H13 = XHF-27). No new payload or image is approved by this review.

## Findings, ordered by severity

### C1 — BLOCKING (checkpoint): Option B asks to bypass the owner's stated stopping point and has no demonstrated delivery route

**Evidence.**

- The current owner direction on T-469 is explicit: “offline, Tier 0–1 only — no deployable/signed image, no live camera time” (XHF-718). The checkpoint instruction supplied with this review puts the tiny proving-flash decision **after** Workstreams 1 and 2 pass independent validation and blind audit. T-470 and T-473 are both INCONCLUSIVE, and T-474 Card 4 is INCONCLUSIVE overall (`research/validation/T-470.md:3-4,47-64`; `research/validation/T-473.md:3-6,42-62`; `research/audits/T-474-text-cave.md:17-25` @ `c4d117f`).
- Calling Option B “not validated” does not make proceeding on present evidence consistent with that direction. It remains a Tier-3 flash option before the owner's named preconditions have closed.
- The upgraded builder does not itself supply a flashable route. Its only emitted candidate is explicitly **unsigned, NOT FOR FLASH** (`research/images/T-469-6stage-bss-gate-builder.md:18-20,227-239` @ `50a3a00`). It does not sign/splice, and it flags the signed Sitting-2 trailer as a protected-region difference (`:174-185`).
- Finding F122 = XHF-647 confirms the normal staging gate is an RSA-2048 signature pre-check; no private key is held, and the final T-410 update closes the investigated host-write window as a modification bypass. A data-only change still changes signed content. “Use the T-469 builder” therefore does not answer how a modified candidate reaches flash time.
- There is no exact data-only change specification, exact final image hash, signing/delivery design, exact-hash flash-readiness report, or live-session/Tier-3 plan to critique. Its failure and recovery outcome cannot be assessed.

**Suggested change.** Remove B from tonight's actionable options; present A and C. Record the tiny proving flash only as a future option **after** the owner's validation/audit precondition, not as something to proceed with now. If the lead wants the owner to relax that precondition, label that as a strategy-change question with **no build, card action, flash, or go request now**; any later flash still needs a named staging/delivery route, exact artifact and hash, fresh-code flash-readiness review, design/validation/plan-critic gate, and a separately pinned owner go.

### C2 — BLOCKING (F126): the three words were not a sufficient rescue by themselves, and the claimed LIVE stage-28/29 failure is not in the live record

**Evidence.**

- Boot 1 used the three stage-sum words without the six-word post-`.bss` bypass and crashed at the first preview draw (`research/recovery/2026-12-30-uart-rescue-execution-and-findings.md:59-85` @ `4174599`; Failure X127 = XHF-717).
- Boot 2 used **both** the three stage-sum words and six additional volatile instructions, followed by `cachef` and `j 0x40000200` (`research/captures/2026-12-30-uart-boot2-6word-bypass-rescue.log:65-104` @ `0190e75`). Its `stg29 OK` and `stg32 OK` therefore prove that the **3+6-word sequence** cleared the checks and booted, not that the three words alone were a complete rescue (`:122,883`).
- The proposed LIVE evidence says “the hang at stage 28/29 with only the entry word patched.” Neither committed UART transcript contains an entry-word-only run or a `stg28 chksum err`/`stg29 chksum err` observation. T-468's statement is a static decode of the counterfactual (`research/recovery/T-468-3word-rescue-validation.md:24-36` @ `e1e7249`). With only the entry word patched, stage 28 is the first failing stage; stage 29 cannot also be an observed hang in that same run.
- The exact live facts are instead the initial `cksum: da0e != 8e05`, the four readbacks, the three patched-word readbacks, and the clean boot after the additional six-word bypass (`2026-12-30-uart-boot2-6word-bypass-rescue.log:39-104`).

**Suggested change.** Scope the headline to a **“3-word stage-sum card live-proven for the integrity gates on signed image `1ae11809…`, as part of Boot 2's 3+6-word sequence”**, not an unqualified “rescue card.” Add an explicit scope limit that the three words alone reached the Boot-1 preview crash and are not sufficient for a successful APP boot. Move the entry-word-only stage-28 hang to STATIC; describe stage 29 as a decoded subsequent mismatch, not a second observed hang. Keep the live clean-boot claim attached to the six-word bypass.

### C3 — BLOCKING (F124): the cited dump does not contain any byte of the old cave

**Evidence.**

- The old cave is `[0x40E38274, 0x40E38348)`.
- The proposed LIVE evidence says that cave “read back as zeros in the dump `[0x40E38384, +0x400)`.” The dump starts `0x3C` bytes **after the cave ends**, so the two ranges are disjoint.
- The transcript indeed starts that dump at `..dump[40e38384]sz0x400` and shows zeros from there through `0x40E3855C`, followed by live stack/control data (`research/captures/2026-12-30-uart-boot1-3word-bss-crash.log:463-502` @ `0190e75`). The rescue report says the same (`research/recovery/2026-12-30-uart-rescue-execution-and-findings.md:73-82`). It does not show a readback of `[0x40E38274,0x40E38348)`.

**Suggested change.** Delete the claim that the flashed cave was directly read back as zeros. Describe the live evidence accurately: the later-region dump, the preview-time UNDEF, and the Boot-1/Boot-2 differential in which adding a post-fill branch at the old cave produced a clean boot. The exact zero-fill and old-cave containment are already CONFIRMED statically by T-474 Cards 1 and 2 (`research/audits/T-474-boot-gate.md:8-16,64-188` @ `3766e23`), so this correction does **not** require downgrading F124's scoped static claim or waiting for T-470/T-473. Do not use the dump as direct live proof of a fact it cannot observe.

### C4 — HIGH (F126): T-474 Card 3 was FAIL as worded, not blind confirmation of the table-to-compare linkage

**Evidence.**

- The sealed blind audit gives Card 3 **FAIL**. It confirms the six stored halfwords and that the hook compares against incoming `r0`, but explicitly says `0x4002A174` does not select among the six table words (`research/audits/T-474-boot-gate.md:14,190-269`).
- The auditor identifies caller/data-flow analysis as the missing evidence and recommends tracing the callback consumer next (`:267-269,570-577`). It did not blind-confirm that the expected table value reaches `r0` from `thrMboot`.
- The expected-word selection comes from the lead's **NON-BLIND** reconciliation of the caller, with prior static support from T-468/T-469/T-471 (XHF-723 tranche-1 comment; `research/recovery/T-468-3word-rescue-validation.md:28-36`; `research/images/T-469-6stage-bss-gate-builder.md:78-93`).

**Suggested change.** State the verdict and division of evidence explicitly: “Card 3 FAIL as worded; blind confirmation covers the six stored values and the incoming-`r0` compare only. The caller-side table selection is established by the non-blind reconciliation and prior static decodes.” Do not cite Card 3 as blind validation of the complete mechanism. This does not block promotion on its own because T-468 independently decoded the mechanism; it blocks the misleading attribution.

### C5 — HIGH (F125): “a bricked first stage remains H13's class” contradicts H13's actual dependency and coverage

**Evidence.**

- H13 is a static model in which the **first stage** loads a raw APP from the card after a failed main boot; it requires the NAND reserved-block header and is not live-demonstrated (`research/checkpoints/2026-12-06-checkpoint-3.md:149-188`; XHF-27).
- S2 covers a first-stage **LOAD failure of the main image**, not corruption of the first stage itself. A bricked UPD cannot be assigned to H13 as though H13 supplied an independent fallback.
- The demonstrated `SPBoot>` recovery is strong direct live evidence for the exact Sitting-2 state, with UPD and header stock. It is not evidence for a bricked UPD.

**Suggested change.** Replace that clause with an explicit boundary: recovery from a bricked UPD is UNKNOWN/not evidenced here; it is outside H13's scoped static model too, and H13 itself is not live-demonstrated. Scope F125's “needs UPD and NAND header intact” to the **demonstrated end-to-end `j`/boot/menu-reflash sequence**, rather than implying that every possible future use of the BootROM console has been fully mapped. Keep n=1 and physical-access/Tier-3 limits.

### C6 — HIGH (checkpoint): the “What was NOT emulated or tested” block is incomplete for a decision involving a future flash

The framing honestly names the two stopped validations and the open cave question, but the owner's rule requires the unmodeled assumptions to be explicit, not merely inferable from task reports. Add the following items, with their grades:

1. **Builder gates not freshly validated by T-470 against the upgraded builder:** all six stage words and B/C chaining, the `0xADA200` hole boundary, T-469's implementation of the three live replacement words, `checksum1/2` and `+0x44`, `0x1FC`, `.bss` refusal and boundary mutants, every other mutant, the builder self-test audit, and the synthetic artifact diff. T-470 did not reach these and did not run the builder's own roundtrip mode (`research/validation/T-470.md:47-64`). This does not erase T-468's earlier fresh validation of the Sitting-2 deltas; it leaves T-469's new builder/chained-band claims unvalidated. The six-stock-word absolute reproduction and zero D-band contribution remain PROVISIONAL; D-band bytes are unobserved, and the stage-9 accumulator delivery path is not fully traced (`research/images/T-469-6stage-bss-gate-builder.md:220-229`).
2. **Re-sited C1 behavior not freshly validated:** the post-zeroing boot/active/refusal emulations and write log, stock-block NZCV invariance, four-caller flags, every mutant, and integrity attribution (`research/validation/T-473.md:42-48`). The premise “Boot-1 crash registers equal site-handover state” was not independently reconstructed (`:47`). The lead's four-caller decode corrects the validator's `cmp` wording but is not a substitute for the paused independent check (XHF-722/XHF-721 comments).
3. **Runtime behavior not emulated or observed:** real PB-block contents and `pb` freshness, layer visibility R1, actual stack depth, interrupts/timing, the leaf drawer, indirect dispatcher reachers, and on-camera behavior (`research/patches/T-472-c1-resite.md:254-283`). The three recorded harness defects remain test-quality work, not evidence against the candidate.
4. **Cave residual:** Card 4(e)'s table-consumer/index bounds remain open; computed/register-derived references, runtime writers, another core, and DMA are not excluded, and there is no runtime cave observation (`research/audits/T-474-text-cave.md:306-318,397-417`). The cave must stay PROVISIONAL-static and unpromoted.
5. **No exact candidate delivery proof:** no re-sited image has been built, no final byte-diff/protected-region review or exact-hash flash-readiness review exists, no signing/splicing or staging verification has been performed, no updater op-3 write or full boot/ROM path was emulated, and CodeSentry runtime interaction was not re-verified. A successful future data-only flash would not retrospectively validate these C1/cave questions or the general builder model.

**Suggested change.** Put this block near the top of the digest, before options. Distinguish “self-test passed” from “independently validated,” and “not tested” from “tested and failed.”

### C7 — MEDIUM (checkpoint): Unicorn is a tooling remedy, not evidence of coverage

**Evidence.** Both stopped reports show that incomplete hand-written code produced the immediate tooling failures (`research/validation/T-470.md:39-64`; `research/validation/T-473.md:23-28,54-64`). That supports considering a real CPU library. It does not supply the missing memory initialization, ROM/NAND/updater behavior, CodeSentry, caches, interrupts, other cores, timing, or test oracles. T-470 also had a lead-supplied digest failure, and T-473 has harness-quality issues that a CPU library does not fix.

**Suggested change.** Keep A1, but state that it only reduces decoder/interpreter implementation risk. Fresh code, primary-input hash gates, post-`.bss` initialization, address/base mutants, and every owner-required flash check remain mandatory; Unicorn must not become a new unexamined shared harness. A2 is also valid, provided a final exact-artifact integration still produces one complete flash-readiness result rather than an aggregation of partial component passes. Release the stops as **new work with a changed method**, preserving the stopped reports and incomplete scripts as non-passing records.

### C8 — MEDIUM (cross-task consistency): do not revive the withdrawn CodeSentry/no-runtime-writer inference

**Evidence.** T-474 found a stock IRQ/FIQ counter writer at `0x40D5DC58`, inside Finding F119's nominal region 0 (`research/audits/T-474-boot-gate.md:421-462`). The lead withdrew T-471 §7's supporting inference “stock runs cleanly, therefore no stock runtime writer into region 0” on XHF-720. How that stock write coexists with the live fence configuration is unresolved. Finding F119's live register values and the owner's copy-before-arming correction remain the record (XHF-608 and its dated comment); the hit→hang delivery was already UNKNOWN.

**Suggested change.** Include this unresolved observation in the checkpoint's not-tested/unknown list and do not use stock's clean operation as proof that a `.text` cave cannot be overwritten. The three proposed findings do not depend on that withdrawn inference, so this is not a promotion blocker. A flashed `.text` delivery may rely only on the separately evidenced copy-before-arming ordering, not on a blanket runtime-safety claim.

### C9 — NOTE (all three promotions): carry the HOLD and exact evidence scope into the canonical texts

**Suggested change.** End each finding with a short firewall: it licenses no live work, opening the camera, UART connection, image build, signing, card operation, or flash; the owner's HOLD and Tier-3 gates stand. For F126, include the exact signed-image hash next to the live card values. For F125, retain the stock-recovery functionality check and n=1 unit scope. Filtered Linear searches found no existing `Finding F124:`, `Finding F125:`, or `Finding F126:` title at review time; the lead still must perform its normal pre-create dedupe and cross-task consistency record.

## Direct answers to the review questions

### (i) Is any claim graded above its evidence?

- **F124:** the scoped static zero-fill/containment claim is CONFIRMED and appropriately blind-audited. The words **“the flashed cave … read back as zeros”** are unsupported and false for the cited dump (C3). They must be removed; the whole finding need not be downgraded.
- **F125:** the end-to-end recovery is CONFIRMED live at n=1 in the documented UPD/header state. The overreach is the H13/first-stage scope, not the live recovery grade (C5).
- **F126:** the mechanism and the three live replacement values are CONFIRMED within scope. The words **“LIVE — the hang at stage 28/29 with only the entry word patched”** exceed the transcript and must become a static, stage-28-first statement. **“The 3-word rescue card is live-proven”** is too broad without “for the integrity gates” and the six-word bypass. The absolute six-stock-word/chained-band reproduction is correctly left PROVISIONAL pending T-470; D-band bytes remain unobserved. Card 3 must not be described as blind confirmation of the caller linkage (C2/C4).
- **Cave and candidates:** the `.text` cave is correctly PROVISIONAL-static and not promoted; T-469 is a self-test PASS but not independently validated; T-472 is NOT READY. Those grades are faithful.

### (ii) Premise conflicts with the record

The concrete conflicts are C2 (three-word sufficiency and LIVE stage-28/29), C3 (disjoint dump), C4 (Card 3 attribution), C5 (H13), and C1 (the normal staging signature gate omitted from Option B). Failure X126 is consistent with the live `da0e != 8e05` banner. Failure X127 is consistent with Boot 1's crash and is precisely why the three words cannot be called a complete rescue alone. Finding F119 does not contradict the promotions, but its supporting use must follow C8 and the owner's ordering correction. T-468's D-band/chained-band correction and `0x1282`→`0x1682` typo remain PROVISIONAL as the framing states; its live `+0x44` residual is closed by the transcript.

### (iii) Stop rule and options

**PASS on stopping.** T-470 and T-473 stopped rather than making another attempt after the required consecutive tooling/validation failures. Their partial fresh-code results are not full validations, and their failing scripts are not passing tests. Restarting as new, owner-visible work with a changed method is the correct way to release the stops; silently retrying would violate the rule.

**Options:** A and C are faithful. A1/A2 need C7's limits. B is not a faithful actionable option under the current HOLD and the owner's “after validation and blind audit” instruction; “not calling it validated” is insufficient (C1). A successful tiny flash would also be a poorer and riskier answer to the outstanding offline questions, not a substitute for them.

### (iv) Missing from “What was NOT emulated or tested”

C6 enumerates the required additions; C1 adds the missing RSA/staging and exact-artifact delivery facts, and C8 adds the unresolved CodeSentry/runtime-writer observation.

## Checklist (role items 1–10)

| Item | Result |
|---|---|
| **1. Premises against the record** | **FINDING — C1–C5.** The paused-validation and provisional-cave grades are accurate; the specific LIVE/readback/H13/blind-audit premises above are not. No promotion depends on accepting T-469's provisional absolute-band correction. |
| **2. State in which the experiment runs** | **N/A for the three promotions** — they propose no new round. The historical evidence is correctly scoped to the successful success-transfer path and stock UPD/header state. **For checkpoint Option B: FINDING (C1)** — no exact candidate, delivery path, or camera-state plan exists to assess. |
| **3. Conclusions vs evidence** | **FINDING — F124 C3, F126 C2/C4, F125 C5.** F124's static conclusion follows from direct decode; F125's n=1 recovery conclusion follows from the live sequence; F126's static mechanism follows from T-468 and the caller reconciliation. The overclaims are the identified evidence labels and recovery/staging extrapolations. Boot 1/Boot 2 supplies a useful differential for the `.bss` mechanism, but not the nonexistent cave readback or an entry-word-only stage hang. |
| **4. Controls and observation windows** | **N/A for a new experiment.** The existing Boot-1/Boot-2 control is reported with n=1 scope, and the stock recovery has a functional photo/capture check rather than only a success banner. No future proving-flash observation window or long-term reliability claim is specified or reviewed. |
| **5. Misreadable outcomes** | **FINDING — C2/C3.** “Three words rescued the camera” misreads Boot 2 by omitting the six-word co-intervention; “stage 28/29 hung LIVE” converts a static counterfactual into observation; the disjoint dump can falsely be read as cave proof. The checkpoint must also prevent 41/41 and 130/130 self-harness counts from being read as independent PASS. |
| **6. Harness and emulator assumptions** | **Promotions: PASS after C4** — F124 has fresh blind static controls, and F126 has T-468's fresh-code validation; neither needs the paused emulators. **Checkpoint: FINDING — C6/C7.** T-470/T-473 did not complete their decisive checks; Unicorn does not model the hardware or prove coverage; boot-register and runtime-input assumptions remain open. |
| **7. Hidden callers and runtime dispatch** | **PASS for the promotions as scoped.** F124 is explicitly direct-CFG/normal-return only; F126 places selection in a decoded caller rather than claiming “0 callers.” The `.text` cave's computed-base/table-reader blind spot is correctly keeping it PROVISIONAL and unpromoted. T-472's indirect-reacher flags remain unvalidated and belong in the not-tested block. |
| **8. Tier and rules** | **Promotions: PASS with C9's explicit HOLD firewall.** They are Tier-0 records; F125 does not authorize another opening/UART session. **Checkpoint: FINDING — C1.** A proving flash is Tier 3, the HOLD forbids asking for it now, exact-hash/go/validation/critic gates are unmet, and Finding F122's staging fence cannot be omitted. No CodeSentry runtime-write route is proposed or permitted. |
| **9. Failure modes and recovery** | **FINDING — C1/C2/C5.** A bricked UPD has no evidenced H13 fallback; the three words alone do not recover Boot 1; a power cycle does not remove a flashed APP fault. The live UART recovery is valid only in its documented n=1 state. Option B has no exact modification or recovery design to review. No new unrecoverable payload is approved here. |
| **10. Cost** | **PASS for the promotions:** they use existing captures and offline evidence; no new camera time is needed. **FINDING for Option B:** offline A/C directly answer the open questions more cheaply and safely. A tiny flash cannot close the table-consumer bounds, fresh arithmetic, or C1 runtime-emulation gaps. |

## What I could not check

- The final Linear issue texts and final owner digest do not yet exist as files/commits. I reviewed the supplied intended wording only; I could not verify final labels, the final near-top NOT-tested block, or the lead's required written conversion of these points.
- I did not re-run T-469/T-470/T-472/T-473/T-474 tests or independently decode the firmware; that is the validators' role. I checked the plans against the sealed reports, transcripts, scripts, commits, and Linear corrections.
- I read the committed sanitized UART transcripts and rescue report, not the owner's Desktop originals, physical measurements, camera, stock card, or `DSCF0022.JPG`. The physical pad measurements, menu completion, and final camera functionality are owner-reported live primary observations recorded in those documents.
- The T-471 table-consumer follow-up is still in flight; no completed result was available to review. The cave therefore remains open as stated.
- The 2026-12-30 “No false-confidence go requests” rule is present in `.opencode/agents/research-lead.md:179` @ `49bf3c6`, not in the repository's top-level `AGENTS.md` at this horizon. I applied the role rule as supplied; this is a documentation-location observation, not a relaxation.
