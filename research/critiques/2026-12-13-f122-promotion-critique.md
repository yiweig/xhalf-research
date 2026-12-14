# Plan-critic critique — Finding F122 promotion draft (the T-405 RSA wall + the T-406 pre-check-only verdict)

**Assignment:** adversarial review of the proposed Finding F122 promotion before it
reaches the canonical record. The lead answers each point in writing (accepted and
fixed, or rejected with the reason); unresolved points go to the owner with the
promotion. This document is the only output. Linear was read-only for this review;
no Linear, camera, or other-agent file was modified.

**Date:** 2026-12-13 (record horizon 2026-12-13/14 as posted). **Mode:** read-only;
no execution on camera, no extraction, no build, no Linear write. The T-405/T-406
(and T-407/T-408) scripts' self-tests were re-run read-only for ground truth (see
below). HEAD moved during this review (`074a014` → `3a89bd9`, T-408 analyst); the
landed T-408 report was read and is covered below — no T-407/T-408 validation
existed in-repo or on Linear at the time of writing.

**Reviewed record (read in full, not trusted):**

- The draft as supplied in the assignment — title
  "Finding F122: the install-path content gate is an RSA-2048 signature PRE-CHECK — …"
  and the CONFIRMED (mechanism) / CONFIRMED (refusal's cause) / CONFIRMED (bounded)
  (pre-check-only scope) / Explicitly-OUT (window) / Consequences (1)–(5) body
  structure summarised there. Line numbers below cite the underlying evidence
  reports, which the draft must survive.
- `research/disassembly/T-405-install-verifier-map.md` @ `c9a561e` + `736519b`
  (Q1 AbilityWiFi chain, Q2 H1 adjudication + builder spec, Q3 flag census).
- `research/validation/T-405.md` @ `b7c0c25` (W1–W8 CONFIRMED, W6 CONFIRMED-scoped;
  148 + 12 checks).
- `research/disassembly/T-406-flash-handoff-map.md` @ `ff2351e` (post-confirm chain,
  engine checks, next-boot checks, window inventory).
- `research/validation/T-406.md` @ `074a014` (V1–V5 CONFIRMED, V3/V4 bounded;
  153 checks, 18 mutants; six minor corrections §8).
- Window material, read only to police the firewall:
  `research/disassembly/T-407-ptp-h-path-map.md` @ `d3f581e` (analyst-grade;
  validation in flight) and `research/disassembly/T-408-update-wifi-coupling-map.md`
  @ `3a89bd9` (analyst-grade, landed during this review; validation not yet filed).
  Neither is treated as validated evidence for any F122 CONFIRMED sentence.
- Live/board record (filtered Linear queries, team `XHF`, not a board dump):
  Finding F121 = XHF-643 (posted after the `a191756` critique; title carries
  "PROVISIONALLY at the verify step" and "mechanism UNKNOWN" — the edits were
  substantially applied), Failure X115 = XHF-640, T-404 = XHF-641, T-405 = XHF-642
  (analyst + validation comments posted), T-406 = XHF-644 (analyst + validation
  comments posted), T-407 = XHF-645 (analyst comment only), T-408 = XHF-646 (no
  comments at query time). Orientation: the Linear "Research state" document
  (updated 2026-12-11) points to checkpoint 4
  (`research/checkpoints/2026-12-11-checkpoint-4.md`) as the self-contained state;
  it was taken through that checkpoint + the linked issue bodies.
- Prior dispositions the draft must not re-litigate silently: F121's UNKNOWN
  mechanism / PROVISIONAL outside-ness (XHF-643), T-401's scoped held-slice
  negative, T-119's engine map, T-339's NAND header map, T-377/T-402's in-image
  verifier ranges, T-402's flash-readiness re-review (@ `21504b3`, XHF-638).

**Ground-truth re-run (read-only, this review):**

- `scripts/disassembly/t405_verifier_map.py --self-test` — PASS (71 checks).
- `tests/t405-validate.py` — PASS (148 checks, RESULT: PASS).
- `scripts/disassembly/t406_handoff_map.py --self-test` — PASS (66 checks).
- `tests/t406-validate.py` — PASS (153 checks, 18 mutants, RESULT: PASS).
- `scripts/disassembly/t407_ptp_h_path.py --self-test` — PASS (41 checks, analyst only).
- `scripts/disassembly/t408_update_wifi_coupling.py --self-test` — PASS (35 checks, analyst only).
- Commits `c9a561e` / `736519b` / `b7c0c25` / `ff2351e` / `074a014` / `d3f581e` /
  `3a89bd9` / `a191756` verified in `git log`; subjects match the reported contents.
  No byte re-derivation was repeated (the validators' job, both PASS); this review
  tests whether the promotion asks the right question, rests on checked premises,
  and can survive its own grading and its own open question.

---

## Verdict: PROMOTE WITH EDITS (mission verdict: PROCEED WITH CHANGES — not HOLD, not PROMOTE AS DRAFTED)

Both validated legs are genuinely CONFIRMED (T-405 W1–W8; T-406 V1–V5, V3/V4
bounded), and the promotion should go through **without waiting** for the T-407
validation or any T-408 validation. But the draft as written cannot be posted
as-is: two defects are **blocking** (Consequences (2)–(3) state the end-to-end
route and the discriminator as closed/dead unconditionally, which is exactly the
question the draft's own Explicitly-OUT paragraph leaves open; and the title
states bounded claims — "anywhere in the chain", "next-boot verifiers are
unkeyed" — without their bounds), and the rest are should-fix precisions that
are minutes of text. **No edit changes a byte, an address, or a check count —
every required edit is grading / scoping / wording — so the lead can correct the
promotion text and proceed in the same pass.** If E1/E2 were rejected, the
verdict would flip to HOLD until the window questions close (see F9).

**The single most important fix:** Consequence (2) must stop claiming the
update-menu route is closed. The draft's own body says the verify→read window's
host-reachability is UNKNOWN and OUT of this finding. A window replacement
(stock verified at staging, unsigned sum-valid bytes read by the engine) is
precisely a modified image passing the *route* without passing the *staging
verify* — and the newly landed T-408 analyst report (`3a89bd9`, §6) says in so
many words that the static evidence does **not** close it ("option B is not
closed by a static stop"). A CONFIRMED-labelled finding whose consequences
declare the route closed while its body declares the window open will be
quoted — within one cycle — as "F122 CONFIRMED the update route is dead", the
exact F120-retrospective F7 / F121-E1 failure mode this gate exists to stop.
The staging wall is CONFIRMED; the route's end-to-end closure is not, and the
promotion must keep those two sentences visibly different.

### Required edits (checklist for the lead)

- **E1 (blocking, F1):** Reword Consequences (2)–(3) to staging scope, with the
  window conditional in the same sentence, and an explicit no-strategy firewall.
  Suggested shape (wording flexible; the staging scope and the window
  conditional are not):
  > *(2) For any container presented at staging, content modification is
  > closed without the private key. The end-to-end update-menu route is NOT
  > claimed closed: a post-verify window replacement (T-407/T-408 analyst
  > material + runtime liveness, all Explicitly OUT) remains the named open
  > question, and any use of it is a Tier-3 owner decision (option B), not
  > authorised by this finding.*
  > *(3) The T-400/T-403 flash-based discriminator is dead as a staging-menu
  > flash of a modified image (both its images are modified containers —
  > including the bumps-only revert — so both fail the staging verify).
  > It is not claimed dead under a window route: if the window were ever
  > shown live and the owner chose option B, a discriminator could in
  > principle be revived through that route under a new Tier-3 design.
  > That revival is neither claimed nor authorised here.*
  Apply the same staging scope to the title's arrow ("can pass the staging
  verify", not "can pass" bare — see E2).
- **E2 (blocking, F2):** Retitle so the bounds travel with the claims. Replace
  "with no signature re-check **anywhere in the chain**" with "with no
  signature re-check **in the decoded post-confirm chain/engine/boot-entry
  census**", replace "the next-boot verifiers are unkeyed" with "**the
  re-derived next-boot entry/NAND legs are unkeyed (in-image ranges
  carried)**" (or equivalent), name the verifier "**Linux-side**
  `usr/sbin/AbilityWiFi`" (not bare "WiFi-side"), and append the window
  qualifier ("**the verify→read window is Explicitly OUT**"). Suggested shape
  (the bounds are not flexible):
  > *Finding F122: the staging signature verify is an RSA-2048 PKCS#1 v1.5
  > SHA-256 PRE-CHECK (Linux-side AbilityWiFi vs etc/.bpub.pem over
  > [0,T)‖[T+0x100,T+0x500) for the stock-consistent header; no matching
  > private key in held artifacts) — bounded: the post-confirm engine
  > re-checks only the additive sum/structure (return 9 before any stage
  > write) with no signature re-check in the decoded post-confirm
  > chain/engine census (43 unresolved BLX-reg), and the re-derived
  > next-boot entry/NAND legs are unkeyed (in-image ranges carried); the
  > verify→read window is Explicitly OUT.*
- **E3 (should-fix, F3):** W7 precision — six writers invert
  `0x1000904C` bit 5, one (card-out `0x404E8838`) stores 0; both census
  methods (analyst movw-site, validator 1,579-site literal-pool) converge on
  the same seven; carry the residual (a card-state change between the two
  live runs is implausible on the recorded same-card sequence, not
  cryptographically excluded) and keep the stock *live* pass PROVISIONAL
  (offline stock verify CONFIRMED; the PLAY-transfer remains F121's
  PROVISIONAL — do not upgrade it by silence).
- **E4 (should-fix, F4):** Fold in the T-406 validation's six corrections
  verbatim — the copy-*implementation* BLX distinction, the completed stage
  order (disk-image between resources and rawC; size-fit gate; backup
  reconciliation as post-DRAM metadata, not a rollback), the alternate
  entries, the HDR3 pointer-vs-count, the checksum-prefix sum-helper call,
  and the success-tail census scope (see F4 for the exact sentences).
- **E5 (should-fix, F5):** Carry the grading firewall: the ThreadX↔Linux
  IPC-ID bridge stays PROVISIONAL; the installed anchor is the container
  `/etc/.bpub.pem` by stock-pass inference (installed NAND not read); the
  ancillary `get_ota_header` callers / dead harness were audited, not
  bypasses; the RSA claim is for the declared header (hash 1 / crypto 1 —
  the fields are themselves hashed); "three paths" is pkeyutl + dgst
  (shared OpenSSL) + pure-python `pow` (math-independent), not three fully
  independent stacks; state static-only / no extracted file executed.
- **E6 (should-fix, F6):** Add the F121-supersession + cross-task
  reconciliation paragraph (mechanism UNKNOWN → CONFIRMED; outside-ness
  PROVISIONAL → CONFIRMED Linux rootfs; attribution PROVISIONAL →
  CONFIRMED by elimination, static-only; F121's map stands; T-401 scoped
  stands; T-119/T-339/T-377 carried, not re-derived; T-402 readiness
  superseded as an install verdict).
- **E7 (should-fix, F7):** Carry the builder-facing spec (T-405 §3.1) with
  its cannot-do firewall, and the three owner corrections (no PLAY button;
  "2.00" = (2,0,6); the verbatim refusal wording + its scoped plaintext
  negative) in one dated note.
- **E8 (note, F8):** Evidence line (full commit + script hashes), dedupe
  log (no `Finding F122:`; F121 = XHF-643 highest), and do not cite task
  "Done" status — cite the validation commits (see F8).

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. **Blocking** =
must be fixed before the issue is created. **Should-fix** = fix in the same edit
or state explicitly why not. **Note** = bookkeeping / residual that does not block.

### F1 (blocking) — Consequences (2) and (3) claim the route and the discriminator are dead, which is the open window question wearing CONFIRMED clothing

**Evidence.**

- The draft's own Explicitly-OUT paragraph is correct and complete: the
  verify→read window's host-reachability (the PTP/IP `H:\%s` lane, T-407
  analyst-grade @ `d3f581e` with validation in flight; the update-UI↔session
  coupling, T-408 analyst @ `3a89bd9` landed during this review, validation
  pending; runtime liveness, a live-round owner-gated observation) is "named,
  not claimed". T-406 §4 inventories exactly why it is open: after the
  pre-check, the engine re-checks only the additive sum + structure
  (validation V2, §3.1 — stock and the sum-valid mod both give
  `sum[0,T) == 0`), so an unsigned but sum-consistent container passes flash
  time (T-406 §2.2: "An unsigned but sum-consistent container passes it").
  The window is, in T-406's words, "not guarded by a re-check".
- Consequence (2) — "the update-menu route for content modifications is
  closed without Fujifilm's private key" — asserts the end-to-end conclusion
  the window question alone can supply. The counterexample is in the record
  itself: stage the *stock* container (verifies, offers the confirm), then
  replace `H:\FW_TEMP.DAT` in the verify→read window with unsigned sum-valid
  bytes; the engine reads them once (V5, one open / one read site), applies
  the sum, and flashes. No modified `FPUPDATE.DAT` ever "passed the staging
  gate" — it never went through it — yet the route delivered a modification.
  The title's narrower sentence ("no modified FPUPDATE.DAT can pass the
  staging gate") is true for files *presented at staging*; Consequence (2)
  generalises it to the route, and the generalisation is exactly what
  T-407/T-408 + the live observation must decide. T-408 analyst §6 is
  explicit that the static evidence does not decide it: "option B is **not**
  closed by a static stop", and a surviving session would give "the owner's
  option B … its runtime precondition confirmed". The draft, posted now,
  would close by prose what the analyst record leaves open by evidence.
- Consequence (3) — "the flash-based discriminator (T-400/T-403) is dead" —
  has the same shape with one extra wrinkle in its favour and one against.
  In its favour: both discriminator images are modified containers (T-400
  §1.1: fix = L2 patch + bumps to 2.00.09; revert = bumps-only to 2.00.10)
  carrying the stock `V`, so **both** fail the staging verify — the
  discriminator is dead *as a staging-menu flash*, unconditionally, and the
  promotion should say that (it is a stronger, true sentence than "dead").
  Against the unqualified "dead": under a window route the same two images
  could in principle be delivered (the engine/boot legs are unkeyed), so
  "dead" without the staging qualifier forecloses the option-B revival
  that T-408 §8 names as the owner's live-round question. A finding cannot
  both name the window as open and declare its principal consequence dead.
- The strategy dimension compounds the epistemic one. Option B (window use)
  is a Tier-3 owner decision (AGENTS.md "Autonomy tiers"; T-405 §8:
  "Any route that reaches the first stage's card update without this Linux
  verifier is a **strategy decision for the owner**"; T-406 §7: "any use of
  a reached window would be a separate, heavily-gated owner decision";
  T-408 §8: the live observation is "owner-gated"). Consequences (2)–(3) as
  drafted read as the lead deciding that strategy by consequence — the
  owner-declines-option-B outcome and the window-is-closed outcome are
  conflated into one technical sentence. They are different facts, and F122
  can only supply the first half of each.

**Why it matters.** This is the promotion's load-bearing mis-entry, in the
body rather than the title: the finding's *consequences* overclaim its
*out-of-scope paragraph*. Every downstream use — a future "route closed"
citation, a discriminator-retirement decision, an option-B declination
presented as technically forced rather than owner-chosen — inherits the
overclaim. It is also the only draft sentence that the in-flight T-407
validation or a future T-408 validation could directly falsify (see F9):
not because it is probably false — the static direction (no stop function,
no UI coupling) actually leans *toward* the window being live when WiFi is
up — but because it is not yet evidence at all.

**Suggested change (required).** E1 above. Rewrite (2) and (3) in the
staging-scoped form, put the window conditional *inside* each sentence
(not in a separate paragraph a skimmer drops), and add one firewall
sentence: "This finding makes no strategy recommendation and authorises no
window use; option B remains the owner's Tier-3 decision on the T-407/T-408
record plus a live-round observation." Consequence (4) (the version scheme
is moot) may stay unconditional — see F9/Q6 for why it is the one
consequence the window cannot revive.

---

### F2 (blocking) — The title states three bounded claims without their bounds (the F121-E1 failure mode, in the headline)

**Evidence.**

- "**no signature re-check anywhere in the chain**." The validated sentence
  is bounded three ways the title drops. (i) Method: V3's census is
  author-scopes + expanded scopes (validation §4.1) — 0 `BL`/`BLX(imm)` to
  `0x40583FC0`/`0x401316B8` and 0 *resolved* `BLX-reg` to either, with
  **43 unresolved runtime-dispatch sites** in the expanded scopes (11 in the
  author scopes), principally `[obj+0x60]` storage-method calls whose
  implementation is not in the slice text (§4.3.1: "A verifier reached
  *only* through such a slot would be invisible to this census"). (ii)
  Scope: the census covers the decoded APP post-confirm chain + engine
  ranges + boot-entry window; the scoped negative expressly "does not cover
  a computed/indirect call, the Linux userspace …, or a host write during
  the window" (T-406 §5). (iii) The draft *body* carries all of this ("0
  resolved BLX-reg … 43 unresolved runtime-dispatch sites", "blind spot
  carried"); the title carries none. Titles travel without bodies (F120
  retrospective, F7; F121 critique F1) — "anywhere in the chain" will be
  quoted as an unconditional architectural fact.
- "**the next-boot verifiers are unkeyed**." V4 is CONFIRMED (**bounded**):
  the boot vector (`0x4000022C → 0x40000338`) and entry + the NAND header
  checker (`0x400C8B1C`, `0xBEEF` + additive field sum, re-derived) were
  re-derived; "the full in-image verifier ranges (blob, loops) … are
  T-377/T-402's validated work, **carried, not re-derived here**" (§5, §9.3).
  The body summary states the carry; the title pluralises it into a
  re-derived universal.
- "**verified WiFi-side by `usr/sbin/AbilityWiFi`**" and "**no private key
  is held → no modified FPUPDATE.DAT can pass the staging gate**." Two
  smaller lifts. `AbilityWiFi` is the *Linux* side of the WiFi/BLE and IPC
  services (T-405 §2.1), not the WiFi module's firmware — "WiFi-side"
  invites the module reading. And "no private key is held" needs its scope
  in the headline or it reads as "no private key exists" (Fujifilm
  manifestly holds one — it signed the stock `V`); the validated negative
  is W6 CONFIRMED (**scoped**), blind spots carried (F5).
- The title's first clause also redefines "the install-path content gate"
  as the pre-check, one sentence before saying the engine re-checks the
  sum. That is defensible (F121 already named the cross-core verify the
  install gate), but only if the body keeps F121's distinction: the
  *signature* gate is pre-check-only; the *install path* still has the
  flash-time sum/structure and the next-boot legs. The title should not
  let a skimmer conclude "signature is the only content check anywhere".

**Suggested change (required).** E2 above (retitle). Whichever title is
chosen, it must contain (a) no unqualified "anywhere", (b) the carried /
re-derived split for the next-boot legs, (c) "Linux-side" for AbilityWiFi,
and (d) the window qualifier — or at minimum "(bounded census; window
OUT)" appended. Do not leave the bounds only in the body.

---

### F3 (should-fix) — The refusal's cause: the grade is right, the micro-detail and the residual must travel with it

**Evidence.**

- The draft's W7 sentence — "the seven writers … are all card-detect
  hardware state (`0x1000904C` bit 5 inverted)" — is wrong for one writer.
  Both reports agree: **six** sites do
  `ldrb [cardReg,#0x4C]; eor #0x20; ubfx #5,#1` (inverted bit 5), and the
  card-out site `0x404E8838` stores **0** with no card read (T-405 §4 table;
  validation §8: "the card-out site `0x404E8838 strb r4,[r5,r3]` with
  `r4=0` (no card read — stores 0)"). A promotion that says "all … inverted"
  hands the next checker a falsifiable sentence.
- The upgrade from F121's PROVISIONAL attribution to F122's CONFIRMED
  ("by elimination on the Boot handler, static-only", validation verdict
  table + §10.3) is sound and the critic does not contest the grade. But
  the elimination's one residual is stated in both reports and absent from
  the draft summary: "a card-state change between the two live runs is
  implausible on the recorded sequence but is not cryptographically
  excluded by static analysis alone" (validation §8; analyst §4:
  "makes that implausible"). The promotion must carry that sentence, or
  "CONFIRMED" will be read as "log-proven". It is not: no
  `nFWVerifyState` log line exists for the mod attempt (T-405 §9.2).
- The stock *live* pass must stay PROVISIONAL. Offline, stock verifies
  (W5 CONFIRMED); live, the stock OlderVer refusal + same-callee transfer
  is F121's PROVISIONAL positive control (XHF-643), which T-405 §6
  expressly keeps PROVISIONAL ("corroborative, not load-bearing for the
  mod attribution"). The draft summary's record-context line ("the stock
  passed the same verify in the PLAY check") must not migrate into F122's
  CONFIRMED core. F122's mod attribution does not need it (elimination on
  the Boot handler + W7 + the offline mod failure); saying so explicitly
  protects the grade better than importing the control.
- Positive detail to carry: the two censuses are methodologically
  independent and converge on the identical seven addresses (analyst:
  movw-site + register-offset stores; validator: 1,579-site literal-pool
  census with per-register constant tracking, §8) — that convergence, not
  the count alone, is the strength. The validator's first (defective)
  15-writer run was superseded and should be logged as such (see F8).

**Suggested change.** E3 above: "six writers invert `0x1000904C` bit 5;
one (card-out) stores 0; two independent censuses converge on the same
seven; the flag is therefore card-state, not file-correlated — CONFIRMED by
elimination on the Boot handler, static-only (a card-state change between
the live runs is implausible on the same-card sequence, not
cryptographically excluded; no device log line exists). The stock live
pass remains PROVISIONAL (F121); the stock offline verify is CONFIRMED."

---

### F4 (should-fix) — The T-406 validation's six minor corrections are non-load-bearing for the verdict, but the promotion must fold them in or it re-introduces superseded wording

**Evidence.** The lead's Q4 premise is correct: none of the six corrections
(validation §8, §11: "none is load-bearing") touches the pre-check-only
verdict — the sum still gates before any stage write, and no verifier/thunk
call appears in the expanded census. But a promotion that copies the analyst
report's superseded sentences will contradict its own validation within one
cross-check. Verification, correction by correction:

1. **HDR3 pointer vs count** (§3.2): `0x405F9390 str r0,[r4,#0x264]` stores
   the HDR3 *allocation pointer*; the count is `[buffer+0x10]`. The draft
   does not mention HDR3 counts — no action, provided the promotion does
   not import T-406 §2.1's "reads the HDR3 count (`0x405F9390 …`)" gloss.
2. **Success-tail census scope** (§4.1): the author's cut
   `[0x405EFDDC,0x405F0E00)` excludes the success tail
   `0x405F0F14–0x405F19E0`; the expanded census over the full index ranges
   (incl. the tail, the retry loop, rawC/DRAM stages, epilogue) still
   finds no verifier/thunk. The draft correctly says "across the expanded
   censuses including the success tail" — keep that exact scope, and do
   not cite the author cut alone as the census. Note the expanded ranges
   come from the disassembler index (38.5% byte coverage, direct edges
   only); the validator used them only to *widen*, and the author scopes
   are index-independent (§4.3.4) — one sentence, or a future reader will
   put the index blind spot on the wrong side of the claim.
3. **Copy-implementation BLX** (§4.2, the review question's example): the
   engine **does** `BLX-reg` the copy *implementation* `0x40011838` at
   `0x405F00F4`/`0x405F1704` — with backup-file arguments, not the
   `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` pair (whose literals appear only at
   the staging site). The draft's "no signature re-check" is unaffected,
   and its "no BL/BLX-imm and 0 resolved BLX-reg to `0x40583FC0`/
   `0x401316B8`" is literally true *for the thunk VA*. But if the
   promotion paraphrases this anywhere as "the engine never calls the copy"
   (function-identity reading) it becomes false, and the first reader who
   finds `0x40011838` will file a spurious contradiction. The promotion
   must keep the validator's distinction verbatim: *thunk-VA claim true;
   operation claim (staging copy not re-run) is what is confirmed.*
4. **Checksum-prefix helper** (§3.1): "calls only the chunk reader" holds
   for direct `BL`/`BLX-imm` only; the prefix also calls the sum helper
   `0x40057D68` twice via `blx sl` — the helper *is* the sum, not a
   verifier. The draft's "re-checks only the additive sum/structure" is
   consistent; just do not import the analyst's "only" sentence.
5. **Alternate entries** (§2): the file builder has a second direct caller
   `0x40485D00` (same `H:\FW_TEMP.DAT` + ctx shape) and there is a memory
   builder `0x405ADE54 → 0x405F9678 → … → parser → engine`. Neither
   introduces a signature check (both ranges are in the §4 census). The
   draft's singular chain (`0x4048A64C → … → 0x405EFDDC`) is the
   *Boot-confirm* path; the promotion should label it so, and state that
   the alternate entries were censused and converge on the same
   parser/engine without a signature check. (The handler's pre-calls —
   logger banner, drive check `blx` at `0x405F9B5C` — were resolved by
   the validator and are neither verifiers; no need to enumerate, but do
   not present the analyst table as the complete call list.)
6. **Stage list** (§3.2): the analyst list omits the **disk-image stage**
   between resources and rawC. The validator's full order is: backup →
   `damage FW1 checksum1` → size fit (`"Card update size not fit"`, code 8)
   → Firmware1 → Firmware2 → res files → **disk image** → rawC → DRAM →
   backup reconciliation (`recover backup file`, `restore FW1 checksum1`
   — post-DRAM metadata op3, *not* an image rollback) → `auto power off`.
   The draft's "backup → checksum1 repair → FW1 → FW2 → resources →
   rawC → DRAM; the disk-image stage" places the disk-image stage
   *unplaced* (a reader will put it after DRAM) and renames "damage" as
   "repair" without the string. It also omits the size-fit gate (a real
   pre-FW1 check, code 8) and the reconciliation tail (which a future
   "restore FW1 checksum1" discovery would otherwise appear to contradict
   "no rollback"). None of this bears on the verdict; all of it bears on
   whether the promotion's stage-order sentence is true.

**Suggested change.** E4 above. In particular: fix the stage order to the
validator's list (or label the draft's list "illustrative, not the full
order"); add the copy-implementation distinction in one sentence; scope
the chain to the Boot-confirm path + alternate entries; and phrase
"return 9 BEFORE any write" as "return 9 **before any stage write**"
(the `0x405AEDAC` pre-calls — disk control, logger — precede the engine;
"any write" bare is falsifiable in the other direction).

---

### F5 (should-fix) — Grading firewall: five small precisions the CONFIRMED core must not silently absorb

**Evidence.**

- **The ThreadX↔Linux bridge is PROVISIONAL, and the draft never says so.**
  T-405 §2.1: "The exact ThreadX message-ID ↔ Linux IPC-ID bridge
  (`0xF901`/`0xFC000200` ↔ `0x0B001000`) is **PROVISIONAL** — both ends are
  located, the bridge is not traced further here." Validation §2 (W1):
  "stays **PROVISIONAL** … not needed for the offline wall"; §10.2: both
  ends located, mapping untraced. The AbilityWiFi-internal chain
  (`0x0B001000 → 0x7637C → 0x761C0 → 0x75BAC → 0x74DC8 → 0x75008 →
  0x7538C → 0x75540`) is CONFIRMED *within the ELF* (W1, dual-decoder
  re-derivation); the claim that the ThreadX `0x40583FC0` call drives
  *that* dispatch is the un-traced link. The wall does not need the
  bridge (the offline crypto proof + the Boot-handler elimination carry
  it), which is why this is should-fix rather than blocking — but the
  promotion, which lists the chain as one continuous CONFIRMED chain,
  must carry the bridge grade or the next reader will treat the cross-core
  traversal as traced. (F121 already established the ThreadX half as
  CONFIRMED; F122 establishes the Linux half; the seam between them is
  PROVISIONAL. That three-way split is the honest structure.)
- **The installed anchor.** "Verified … against `etc/.bpub.pem`" is the
  *container* `/etc/.bpub.pem` (451 B, `51527686…`, RSA-2048, `e=65537`,
  DER-parsed). The installed NAND rootfs was not read (T-405 §9.3;
  validation §7 blind spot 4). The analyst's parenthetical "(container
  and installed rootfs; stock passes live, so the installed anchor is
  the same key)" (§2.2) rests on the stock *live* pass — which F3 keeps
  PROVISIONAL. The draft carries "installed NAND" as a W6 blind spot;
  it must also carry it for anchor identity, in one sentence, or the
  promotion will be read as having read the installed rootfs.
- **Ancillary callers.** `get_ota_header` has two more callers
  (`0x75DDC`, `0x75E9C`, in the truncate/copy helpers `0x75D8C`/
  `0x75E3C`); neither calls `gen`/`sig_verify`; the dead harness
  `0x75F10` calls the core and still verifies, with no `BL` callers;
  `0x75E3C` is uncalled (validation §2, W1). W8's "no second digest
  path" rests partly on this audit (core is the sole caller of gen/key/
  verify). One sentence — otherwise the "no bypass" reading is
  unsupported.
- **The RSA claim is for the declared header, and the declaration is
  hashed.** `sig_verify`'s hash-type switch (8 cases; type 1 → `0x2A0`/
  32 B) and crypto jump table (`0x75790`; type 1 → RSA `0x757C0`) were
  mapped for their *selections* (W4), but the non-RSA / non-SHA-256
  branches (`0x75834`, `0x758D0`) were not behaviourally mapped. The
  wall still holds for an attacker who flips those header fields —
  because the header is itself inside the signed range, any flip breaks
  `V` (W5: flipped-header control fails) and the flip must then verify
  under whatever scheme it declares. But "must be an RSA-2048 … signature"
  is, strictly, "must be a signature valid under the header-declared
  scheme, which for the stock-consistent header is RSA-2048 PKCS#1 v1.5
  SHA-256". The promotion should say the latter, and name the unmapped
  branches as a blind spot, rather than imply every branch was mapped.
  The same scoping applies to the signed range: `[0,T)‖[T+0x100,T+0x500)`
  is for the stock-consistent header (`data_off=0`, `data_len=T`,
  `sig_off=T`, `sig_len=0x100`, hash 1, crypto 1 — the fields the draft
  lists); `gen` parameterises the first block by `data_off`/`data_len`
  and the second by `S-arg6-0x400` with `arg6=0` (W3). `T` itself is
  size-derived (`T == S-0x500`), not a free builder parameter.
- **"Three independent paths" overstates the independence.** The three
  W5 checks are OpenSSL `pkeyutl`, OpenSSL `dgst`, and pure-python
  `pow` (validation §6). The first two share the OpenSSL library and the
  same validator-extracted key/digest inputs; only the third is
  math-independent (and it still consumes those inputs). "Reproduced on
  three paths, one of them (pure-python `pow`, EM == `00 01 FF…00 ‖
  DigestInfo‖H`) independent of OpenSSL" is the true sentence; "three
  independent paths" is the detachable one. Likewise the analyst's
  original proof was `pkeyutl` only; the three-path reproduction is the
  *validator's* — cite it as such.
- **No signing-oracle / key-existence claim.** W6 is CONFIRMED
  (**scoped**): no standard PEM/DER private material and no raw modulus
  fragment in the searched bytes (594 unpacked files + APP/UPD/PA-0 +
  four containers raw; DER OID `0` occurrences — crypto libraries store
  NIDs as integers, so the PKCS#8 leg is weak by construction). The
  title's arrow ("no private key is held → no modified … can pass")
  additionally assumes an RSA-2048 PKCS#1 v1.5 signature is not forgeable
  and that no signing oracle / second verifier path exists in scope
  (validation §10: "What would reopen the route: a held private key …, a
  second verifier path that writes flash without `sig_verify`, or a live
  bypass of the Boot-handler conditions — none was found in the searched
  scope"). The promotion should name those three reopeners as the
  wall's stated falsifiers — that *strengthens* the wall (it is
  falsifiable and was tested) where the bare arrow weakens it.

**Suggested change.** E5 above. Five short sentences in the CONFIRMED
mechanism paragraph: bridge PROVISIONAL; installed anchor by inference
(NAND not read); ancillary callers audited; RSA-for-the-declared-header +
unmapped branches + size-derived `T`; three-paths precision + the three
named reopeners. Also state once: static analysis only, no extracted
file was executed (T-405 §9.5; validation §10.1 — the crypto proof is
offline math on the exact bytes, not a camera execution of AbilityWiFi).

---

### F6 (should-fix) — The F121 supersession and the cross-task reconciliation paragraph are missing from the draft structure

**Evidence.** F122 exists because F121 deferred to it: F121's title and
body say the mechanism is UNKNOWN, the code is PROVISIONALLY outside the
held slices (candidate: the SquashFS), and the attribution is
PROVISIONAL (XHF-643, as posted after `a191756`). A promotion that does
not name its supersessions leaves the board with F121 saying UNKNOWN and
F122 saying RSA-2048, apparently contradictory, and with F121's
PROVISIONAL attribution apparently still open. AGENTS.md requires the
cross-task consistency check before promotion ("the lead checks the new
result against every finding, hypothesis and in-flight task it touches,
and records the check"); the plan-critic gate is in addition to it. The
draft's Consequences mention X115/T-400/T-403/T-402 but not the
standing halves of the prior record. The reconciliation the body needs
(five bullets, all already in the record):

- **F121 (XHF-643):** the install-gate *map* stands unchanged (copy →
  verify → parse/version per site, IPC semantics, per-site guard, third
  site `0x40499048`). F122 resolves F121's UNKNOWN (mechanism:
  RSA-2048 PKCS#1 v1.5 SHA-256 over everything except `V`, H1 CONFIRMED;
  H2/H4 REFUTED, W8) and its PROVISIONAL outside-ness (the code is in
  the container's Linux rootfs — `usr/sbin/AbilityWiFi`, CONFIRMED), and
  upgrades the live attribution to CONFIRMED by elimination, static-only
  (F3). F121's PROVISIONAL stock live pass is **not** upgraded (F3).
- **T-401 (XHF-637):** the scoped held-slice negative stands ("no
  semantic reader of `[T,T+0x500)` in the held UPD/APP/PA-0 window");
  only the system-wide "V is non-verifier" prose is retired — the
  consumer is the unheld (now: container Linux userspace) verifier.
  F121's F7 already recorded this split + T-401 §10's realised falsifier
  ("a ROM/pre-updater stage outside the held 64 KiB that enforces V");
  F122 should cite it, not restate it as new.
- **T-119 / T-339 / T-377 / T-402 (carried, not re-derived):** the
  engine map and stage structure (T-119, APP copy), the NAND-header op3
  write (T-339), the in-image verifier ranges + ROM leg (T-377/T-402,
  enumerated in F2/E2), and the T-402 boot-time leg (correct on its leg;
  superseded as an *install* verdict — F121 Consequence 1, restated by
  F122 Consequence 5). Naming the carries prevents a future reader from
  citing F122 as having re-derived them.
- **T-395 (XHF-631) / T-399 (XHF-635):** unaffected and standing (the
  hold-APP CurrVer census / the cross-version header diff) — name them
  so the retirement cannot be over-read, exactly as F121's F7 did for
  T-399. (T-395's design inference was contingent on H4; H4 is now
  REFUTED — the inference is moot, the census stands.)
- **Consequence (5) precision:** "the flash-readiness standard now
  includes this finding's enumeration" must not be readable as "the
  boot-time leg + the signature leg = readiness". The post-F122 standard
  is a *three-leg enumeration with no leg implying another*: (i) the
  staging verify (offline OpenSSL on the exact hash — stock passes, the
  candidate must too, which a modified image cannot); (ii) the flash-time
  sum/structure (engine, return 9 before any stage write); (iii) the
  next-boot legs (in-image verifier + NAND header). The T-402 readiness
  verdict (@ `21504b3`, READY WITH CONDITIONS on the boot leg) does not
  carry forward as install readiness; a future readiness must re-run leg
  (i) on the exact hash. Say that.

**Suggested change.** E6 above: one reconciliation paragraph with the
five bullets, filed as the finding's cross-task consistency record.

---

### F7 (should-fix) — The builder-facing spec and the owner corrections must be carried, with their firewalls

**Evidence.**

- **Builder spec.** T-405 §3.1 is the spec a signer would have to meet:
  only `V` is unhashed; `V` must be an RSA-2048 PKCS#1 v1.5 SHA-256
  signature of `SHA-256(file[0:T] ‖ file[T+0x100:T+0x500))` under the key
  matching `/etc/.bpub.pem`; preserve the header magic, the version
  string's format and non-zero minor, and the header's
  self-consistency (those fields are hashed and drive the verify
  parameters); the container `0x1FC` additive sum must still be 0 for
  the later stage (unchanged requirement — but, per §3.1.4, "not what
  failed live"). The draft summary does not list the spec among the
  promotion's contents; Q8 asks whether it is "carried without implying
  we can do it". It must be carried, and the firewall is one sentence:
  "This spec is for recognition (and for a legitimate signer); it is not
  a build instruction — from held artifacts, `V` cannot be recomputed,
  and the spec must not be read as implying a builder can satisfy it."
  (The spec also matters in the *other* direction: it is what makes a
  future "we found a key / a signing oracle" claim checkable.)
- **Owner corrections (2026-12-13), carried verbatim** (F121's E6
  required the same; F122 must not drop them now that it re-states the
  live refusal as CONFIRMED): there is **no PLAY button** on the X half
  (the update-confirm is the OK of the cancel/ok dialog; "Press [PLAY] to
  start" @ `0x40BAC1BB` is legacy shared-codebase text); **"2.00" =
  "2.00.06"**, internal triplet (2,0,6) (so the PLAY check's OlderVer
  refusal also live-confirms the running build); the owner's verbatim
  refusal wording **"firmware file is corrupted. turn off camera."**
  (XHF-640) is absent from held plaintext (the code-visible pair is
  "Check FW file FAILED" / "Please turn OFF camera") — a scoped
  plaintext negative, **not a doubt of the observation**; and the
  refusal appeared where the confirm was expected, after ~20 s staging
  (the same duration as the stock PLAY staging on the same card). The
  draft summary lists these as "corrections that bear on this" but its
  body structure has no paragraph carrying them — as F121's F6 warned,
  what is not in the promotion body will be lost.

**Suggested change.** E7 above: the spec (T-405 §3.1, with the cannot-do
sentence) + one dated 2026-12-13 owner-corrections note, in the body.

---

### F8 (note) — Number, title convention, labels, evidence line, and a status discrepancy to not import

**Evidence.**

- **Number free: PASS.** Filtered Linear queries (team `XHF`, `query:
  "F122:"`, `label: "finding"`) return no `Finding F122:` issue (the
  fuzzy matches are the recent tasks XHF-642/644/643 themselves); the
  highest F-number is F121 = XHF-643, then F120 = XHF-614. The lead's
  dedupe is credible and matches the F121 critique's census method.
- **Title convention: PASS in form.** "Finding FNN:" matches F118–F121;
  the long technical lede is the board's house style. The `finding` +
  `CONFIRMED` labels match F118–F121 practice (CONFIRMED-bearing bodies
  with PROVISIONAL / bounded sub-grades), **provided** the body states
  the coverage in its first paragraph and the title carries its bounds
  (E2) — otherwise the label leaks onto the window and the unmapped
  branches.
- **Evidence line: must be completed.** The draft cites the four
  commits; the promotion should also cite the script hashes and the
  key artifact hashes, so a reader can reproduce without guessing:
  analyst scripts `t405_carve_rootfs.py` (`bff83530…`),
  `t405_verifier_map.py` (`104e2483…`); validator scripts
  `tests/t405-validate.py` (`5afb3933…`), `tests/t405-key-search.py`
  (`dbc15ef2…`), `tests/t406-validate.py` (`2ea6e9f7…`), analyst
  `t406_handoff_map.py` (`7c41bc5b…`); manifest
  `research/extracted/T-405-rootfs-manifest.json` (`bdc3b62a…`);
  `AbilityWiFi` (`d9770f5c…`), `/etc/.bpub.pem` (`51527686…`); stock
  (`3c1c6629…`) / mod (`a6a2b62c…`, digests `b9ef8b7a…` / `8cd3dfcf…`,
  `V` and header byte-identical, 7 differing bytes all in `[0,T)` —
  validation §6). The validator-side supersessions should be logged as
  supersessions (T-405: the first 15-writer census and the TSS2 /
  592-file key-search defects; T-406: the BLX-mask / `lo=0` / Rn-field /
  double-count / synthetic-offset defects), so no reader treats a
  superseded FAIL run as live doubt.
- **Status discrepancy (do not import into the promotion).** The
  assignment describes the wall task and T-406 as "closed Done"; at
  query time XHF-642, XHF-644, XHF-645 and XHF-646 all show status
  **Backlog** (statusType `backlog`, no `completedAt`), with the analyst
  and validation *comments* posted (XHF-642: `b7c0c25` validation;
  XHF-644: `074a014` validation; XHF-645: analyst only; XHF-646: none at
  query time, T-408 analyst commit `3a89bd9` landed since). F121 itself
  (XHF-643) is likewise Backlog with `CONFIRMED` + `finding` labels.
  The promotion should cite the validation commits and PASS grades, not
  any "Done" status; the lead should reconcile the status field
  separately (it does not affect the evidence).

---

### F9 (note) — Waiting for the T-407 validation or T-408 gains nothing the promotion needs: stress-tested, the lead's position holds — **if** E1/E2 are applied

**Evidence.** The assignment asks whether the promotion should WAIT
regardless. Every plausible T-407-validation / T-408 outcome was tested
against the CONFIRMED set:

- **T-407 validation confirms** (0x9040 = host firmware-send, hardcoded
  `H:`, ≤40-byte name, no filter; only BL caller the PTP/IP receive path;
  the update flow calls no PTP/IP/WiFi stop function — T-407 §6,
  analyst grades): the CONFIRMED legs stand untouched (they share no
  premise with the dispatcher mapping — T-406 V5 confirmed only the
  `H:\%s` format + probe presence, which the validation does not need
  to re-prove). The Explicitly-OUT paragraph stays accurate.
- **T-407 validation refutes a sub-claim** (e.g. the "only BL caller" /
  "PTP/IP-only, no USB/PIMA caller" scope — T-407 §9.3 is BL-only; or a
  name/storage constraint the analyst missed): the window paragraph
  needs a one-line revision (the lane's transport or constraints
  change), and *nothing* in the CONFIRMED core falls. This is precisely
  why the promotion must keep T-407 at naming level ("the PTP/IP `H:\%s`
  lane, T-407 analyst-grade, validation in flight") and must not import
  the opcode/cap/no-stop specifics under CONFIRMED.
- **T-408 validation confirms the analyst census** (no WiFi message
  posted, no stop function called, zero references to `[0x413DA514]` in
  the update ranges; residual runtime coupling PROVISIONAL/UNKNOWN):
  the window's static half is "not stopped by the update" and its
  runtime half is still UNKNOWN. The CONFIRMED legs stand; the
  Explicitly-OUT paragraph stays accurate; option B still needs the
  live-round observation (T-408 §8).
- **T-408 validation refutes the census** (an indirect stop call or a
  posted WiFi event surfaces): the window could close statically — the
  only draft sentence that would then be *understated* is the
  Explicitly-OUT paragraph's neutrality, and the only sentences that
  would be *overstated* are Consequences (2)–(3) — which E1 already
  rewrites as conditional. No CONFIRMED sentence falls.
- **The live round (owner-gated) shows the session surviving to the
  confirm screen:** option B's precondition is confirmed; Consequences
  (2)–(3) in their E1 form survive verbatim ("not claimed closed …
  revivable only under a new Tier-3 design"), while in their *draft*
  form they are falsified. **The live round shows the session dropping:**
  the window closes in practice for the WiFi-on case; the E1 forms
  survive (they claimed only the staging scope); the draft forms become
  true *retroactively* — which is the definition of having smuggled them.
- **The owner declines option B entirely:** F122's E1 wording is
  invariant (technical staging wall + window open question + "any use is
  a Tier-3 owner decision"); a decline is a policy fact recorded
  elsewhere, not a technical closure, and the promotion must not record
  it as one. The draft's unqualified (2) conflates the two outcomes.

**Cost of HOLD.** F121's UNKNOWN mechanism and PROVISIONAL outside-ness
are the record's open flank until F122 posts: every builder-facing
sentence ("no image can be declared install-verifier-valid on
held-bare-metal evidence alone") currently has to be re-derived from
comments rather than cited from a finding. Holding F122 for the
T-407 validation leaves that flank open through the entire window hunt;
promoting now (with E1–E2) closes the mechanism question this week and
lets the window adjudication file as its own finding citing F122 —
the stated intent, and the one this review endorses. HOLD would be the
right verdict only if the promotion asserted the window (it must not,
after E1) or if a CONFIRMED sentence depended on it (none does, after
E1/E2).

**Suggested change (no blocking edit — stress-test recorded).** Add one
sentence to the Explicitly-OUT paragraph: "The CONFIRMED legs (mechanism
+ pre-check-only scope, commits `b7c0c25`/`074a014`) are invariant under
every T-407-validation / T-408 / live-round outcome; the window
adjudication files as its own finding citing this one. The only
sentences a window outcome can revise are the Explicitly-OUT paragraph
and the conditional Consequence (2)–(3) sentences above." File that
sentence so the HOLD temptation does not re-open when T-407/T-408 move.

---

## Review questions (assignment Q1–Q8) — answered

- **Q1 — Does any CONFIRMED element smuggle UNVALIDATED window material?**
  *In the body structure, no — the Explicitly-OUT paragraph is honest and
  correctly graded. In the consequences and the title, yes* (F1, F2).
  Consequences (2)–(3) import the window's closure as a conclusion while
  the body names it as the open question; the title's unbounded
  "anywhere" imports the census's blind spots as architecturally closed.
  T-407/T-408 specifics (opcode 0x9040, only-caller, no-stop,
  no-coupling) must stay at analyst-grade naming level — the draft
  summary does this, and the promotion body must continue to. After
  E1–E2: no smuggling remains; the CONFIRMED core (AbilityWiFi chain,
  header, signed range, RSA shape, three-path proof, W6 scoped negative,
  W7, V1–V5 bounded) contains no window fact.
- **Q2 — Is the pre-check-only bounding honest (43 unresolved; carried
  ranges; V3/V4 "bounded")?**
  *In the body, yes; in the title, no* (F2, F4). The body carries the 43
  (expanded) / 11 (author) unresolved sites, the positive controls
  (staging BLs found, planted BL detected), the index-widening-only use,
  the boot-entry + NAND re-derivation vs the carried in-image ranges,
  and the success-tail scope. The title drops all of it. The V3/V4
  "bounded" grades are correctly stated in the draft and must survive
  into the promotion verbatim — with the `0x40011838` copy-implementation
  distinction (F4.3) attached to any "no copy" paraphrase.
- **Q3 — Does the title/body survive every strategy outcome?**
  *The body, after E1, yes; the draft as written, no.* Host-reachable-
  and-live, not-reachable, and owner-declines-option-B are three
  different facts; the draft's (2)–(3) are true under at most one of
  them (not-reachable) and false or policy-conflated under the other
  two (F1, F9). Consequence (4) (version scheme moot) *does* survive
  all three — the version compare is pre-window and on the staged file
  (or absent in the Boot flow), so the scheme cannot decide a
  staging-presented mod and would not decide a window-swapped one
  either — and the promotion should say why, so (4) is not lumped with
  (2)–(3) as equally conditional. With E1's conditional (2)–(3) and
  the no-strategy firewall, the wording is invariant.
- **Q4 — Are the T-406 validation's six corrections non-load-bearing?**
  *Yes for the verdict; no for the wording* (F4). Copy-implementation
  BLX, disk-image stage, alternate entries, HDR3 pointer, sum-helper
  call, success-tail scope: none touches the sum-before-write or the
  no-signature-re-check conclusions. All six must nevertheless be
  folded into the promotion text (E4), because the analyst report's
  superseded sentences are what a cross-checker will find first.
- **Q5 — F122 free and the convention consistent?**
  *Yes, with the F8 hygiene* (F8). No `Finding F122:` issue; F121
  (XHF-643) is the highest F-number. "Finding F122:" + `finding` +
  `CONFIRMED` matches F118–F121, conditional on E2 so the label does
  not leak onto the window, the unmapped branches, or the carried
  ranges.
- **Q6 — Is the consequence list accurate against the record?**
  *(1) Yes, with the F3 residual carried* (X115 fully explained by
  elimination, static-only; no log line). *(2)–(3) No as drafted* (F1) —
  true in staging scope, unproven end-to-end. *(4) Yes, and invariant*
  (Q3). *(5) Yes in direction, vague as drafted* — replace with the
  three-leg enumeration (F6), and state that the T-402 readiness
  verdict does not carry forward as install readiness.
- **Q7 — Anything in the in-flight T-407 validation / T-408 that could
  undercut this promotion — should it WAIT?**
  *No WAIT, on the lead's terms — stress-tested* (F9). Neither the
  T-407 validation (dispatcher mapping, BL-only scope) nor T-408
  (analyst landed during this review @ `3a89bd9`; validation pending)
  shares a premise with the two CONFIRMED legs; every outcome revises
  at most the Explicitly-OUT paragraph and the conditional (2)–(3).
  The lead's position ("F122's legs are both validated and the window
  material is explicitly out of scope") holds — **provided E1 is
  applied**. Without E1, (2)–(3) *are* window claims and the promotion
  should HOLD. T-408's landing during this review changes the draft's
  "T-408, running" to "T-408 analyst @ `3a89bd9`, validation pending"
  — a one-line update, not a reason to wait.
- **Q8 — The builder-facing spec without implying we can do it?**
  *The spec exists and is sound (T-405 §3.1); the draft structure does
  not yet carry it* (F7). Carry it with the cannot-do firewall
  ("for recognition / for a legitimate signer; `V` cannot be recomputed
  from held artifacts") and the `0x1FC` sum reminder (required for the
  later stage; not what failed live). Do not present the spec's
  preservation list (magic, version format/minor, header
  self-consistency) as a checklist a builder can satisfy — item 2 (the
  signature itself) is the one that cannot be satisfied from held
  artifacts, and the promotion must say so in the same breath.

---

## Mission checklist (the plan-critic's ten items)

1. **Premises against the record — FINDING (fixed by E1/E2/E3/E5).** The
   byte premises re-derive (both validator scripts PASS on re-run;
   address/base mutants bite, incl. the 18 T-406 mutants). Three
   premises the draft treats as settled are not, in the form stated:
   the route's closure (window-dependent), the title's unbounded
   census, and the W7 "all inverted" micro-detail. Owner corrections
   are correctly in the record but must be carried into the promotion
   (E7). No part of the question has already been answered beyond what
   the draft says — F121's UNKNOWN is genuinely resolved by T-405.
2. **The state the experiment runs in — PASS (N/A to a promotion).** No
   experiment is run by the promotion. The noted state facts are
   carried: the verify runs Linux-side (AbilityWiFi) on the staged
   `H:\FW_TEMP.DAT`; the refusal occurred on the update handlers;
   runtime liveness (WiFi AP + PTP/IP session up) is explicitly
   UNKNOWN, not assumed in any CONFIRMED sentence. No USB-mode or
   CodeSentry (F119) interplay is claimed.
3. **Conclusions vs evidence — FINDING (fixed by E1).** "Route closed"
   and "discriminator dead" claim more than the window evidence
   separates: the alternative (a post-verify replacement of the staged
   file, read once by an engine that checks only the sum) is named in
   the draft's own OUT paragraph but not separated in its
   consequences. The pre-declared outcome that *is* separated —
   "no staging-presented modified container passes the verify" — is
   CONFIRMED and should be the consequence's sentence.
4. **Controls and observation windows — PASS.** The controls are real
   and complementary: flipped content / flipped header / truncated
   signature / data-only / whole-file / `arg6=0x100` (all fail, W5);
   the mod control is clean (same `V`, byte-identical header, 7
   differing bytes all in `[0,T)`); the sum controls (base+1, length
   from `0x14`/`0x1C`, 240 synthetic helper vectors); the census
   positive controls (staging BLs recovered, planted BL detected).
   Static windows are N/A; the one live observation window (the
   verify→read window) is named as unwatched, not pretended clean.
5. **Misreadable outcomes — FINDING (fixed by E1/E2).** The
   promotion's own outcomes are the misreadable ones: a title that
   states bounded claims unbounded, and consequences that state a
   window-dependent closure as closed, can each be produced (by a
   skimming reader) without their stated cause. Each such sentence
   needs its own pre-declared reading — the staging-scoped
   consequence, the bounded title, the INCONCLUSIVE-window reading
   ("the window question is open; this finding does not decide it").
6. **Harness and emulator assumptions — PASS.** No emulator or
   acceptance harness is leaned on; the proof is instruction-level
   re-derivation (dual decoders, field decoders) + offline signature
   math on the exact bytes. The promotion must state the scope of that
   proof: the OpenSSL/`pow` checks prove the *signature relation*,
   not a camera execution of AbilityWiFi (no extracted file was
   executed; the live attribution is static-only elimination) — E5.
   The X114 failure mode (harness fed the values the code expects) is
   not repeated: the crypto inputs are the hash-pinned stock/mod
   bytes, extracted by the validator itself.
7. **Hidden callers and runtime dispatch — FINDING (fixed by E2/E4/E5).**
   The census method is the right one and its positive controls are
   real (the validator's own scanner, not the 38.5%-coverage index as
   the census — the index only widened scopes). What remains is
   headline honesty: the 43 unresolved `BLX-reg` sites, the
   alternate entries, the ancillary `get_ota_header` callers, and the
   BL-only scopes of the W8 / T-407 censuses must be carried in the
   sentences that depend on them, not only in the body's blind-spot
   list. No "0 callers ⇒ never called" reading is present in the
   draft's method — PASS on the method, FINDING on the headlines.
8. **Tier and rules — FINDING (fixed by E1, narrowly).** The promotion
   itself is Tier 0 (lead proceeds; the plan-critic gate is the
   required control, now applied). No camera, no `.brn`/card, no
   vendor ops `0x1021–0x1026`, no protected-region, go-pinning,
   CodeSentry (F119), or live-arming rule is implicated. The one
   tier defect is Consequence (2)–(3) as drafted: reading as a
   strategy closure, they would pre-empt the owner's Tier-3 option-B
   decision. E1's firewall ("no strategy recommendation; any window
   use is a Tier-3 owner decision") repairs it. Nothing stays armed
   during normal use — the finding proposes no payload, no build, no
   flash.
9. **Failure modes and recovery — N/A to the promotion.** No
   modification or payload is proposed, and the promotion authorises
   no flash. (The underlying hypothetical — an unsigned sum-valid
   image flashed through a window — would face the T-406 §2.4 tail:
   sequential non-transactional writes, no rollback, the next boot
   running the unkeyed verifiers over a possibly partially written
   image; its recovery analysis belongs to a future Tier-3 design,
   not to this finding, and the finding must not be read as covering
   it. For completeness: the record's standing answer for a
   boot-verifier reject is the boot loop recoverable by none of
   power/battery/reflash/H13 — unchanged by this paper.)
10. **Cost — PASS.** The promotion is the cheapest possible artifact:
    two analyst reports + two validations already exist; the finding
    costs one Linear issue + no new analysis. Waiting for the T-407
    validation / T-408 validation would not save cost; it would defer
    the correction of F121's UNKNOWN mechanism for no epistemic gain
    (F9). The cheaper offline alternatives (re-deriving the window's
    runtime liveness statically) are exhausted by T-407/T-408's own
    verdicts — the remaining input is a live observation, owner-gated,
    which is not a cheaper substitute for posting F122.

---

## What could not be checked, and why

- **The T-407 validation (in flight) and the T-408 validation (not yet
  filed).** At the time of writing, XHF-645 carries only the analyst
  handoff (`d3f581e`) and XHF-646 carried no comments (the T-408 analyst
  commit `3a89bd9` landed during this review; no validation commit or
  Linear validation comment exists for either). T-407/T-408 material is
  therefore treated throughout as analyst-grade naming, never as
  evidence. If either validation later refutes a window sub-claim, only
  the Explicitly-OUT paragraph is affected (F9).
- **The installed NAND rootfs and the AbilityWiFi binary actually
  installed on the camera.** Not read (no live device); the anchor's
  identity rests on the container key + the stock-pass inference (F5).
  The WiFi core's own policy and the Linux daemon's runtime behaviour
  are outside the held APP code (T-408 §9.2).
- **The non-RSA / non-SHA-256 branches of `sig_verify`, and any signing
  oracle.** The hash/crypto tables' selections were mapped; the other
  branches' behaviour was not (F5). A signing-oracle search was not in
  T-405's scope; the wall's stated falsifiers (§10) include it.
- **The 43 unresolved `BLX-reg` runtime-dispatch sites, computed names,
  and unindexed code.** Principally `[obj+0x60]` storage dispatch
  (T-119 §11's open item); computed `H:\FW_TEMP.DAT` names via
  non-literal arithmetic remain possible (V5 narrowed, not closed).
  The index covers 38.5% of slice bytes (direct edges only) — used
  here only as the validators used it.
- **The live log line, the card state on the night, and the stock live
  pass.** No `nFWVerifyState` log was captured for either attempt; the
  attribution is elimination-based (F3) and the stock transfer stays
  PROVISIONAL (F121). This review does not re-litigate either.
- **Byte re-derivation.** Deliberately not repeated (the validators'
  job, both PASS, re-run here as calibration). Individual word-level
  re-derivation was not re-audited; nothing in this critique depends
  on a word a validator did not re-derive.
- **Linear status fields.** Filtered `get_issue` queries show
  XHF-642/644/645/646 as Backlog at query time despite validation
  comments being posted (F8). The board was queried by filtered sets
  (team / label / query / issue ID) rather than dumped, per the
  coordination protocol; Research-state orientation was taken through
  the 2026-12-11 document header → checkpoint 4 + the linked issue
  bodies rather than through the full document body. No state relevant
  to F122 was found missing.

---

## Consolidated edits for the lead (to be answered per-point)

The lead answers each edit/finding in writing. Unaccepted blocking edits
require a stated reason (a "rejected" answer on E1/E2 would in this
review's judgement force HOLD until the window questions close).

| # | Sev | Edit |
|---|---|---|
| E1 | blocking | Reword Consequences (2)–(3) to staging scope + window conditional + no-strategy firewall (text above) |
| E2 | blocking | Retitle with the bounds (no "anywhere"; re-derived vs carried legs; Linux-side; window OUT) (text above) |
| E3 | should-fix | W7 six-inverted + one card-out-zero; both censuses converge; residual + stock-live-PROVISIONAL carried |
| E4 | should-fix | Fold the six T-406 corrections (copy-impl distinction; completed stage order incl. disk-image/size-fit/reconciliation; alternate entries; HDR3 pointer; sum-helper call; success-tail scope; "before any stage write") |
| E5 | should-fix | Grading firewall (bridge PROVISIONAL; installed anchor by inference; ancillary callers audited; RSA-for-declared-header + unmapped branches; three-paths precision + three reopeners; static-only) |
| E6 | should-fix | F121-supersession + five-bullet cross-task reconciliation (incl. three-leg readiness enumeration) |
| E7 | should-fix | Builder spec (T-405 §3.1) with cannot-do firewall + dated owner-corrections note (no PLAY; (2,0,6); verbatim wording + scoped negative) |
| E8 | note | Evidence line (full commit + script/artifact hashes + supersession log); dedupe log; cite validation commits, not "Done" status |

*Offline, read-only. Report defects; do not fix. The lead owns the canonical
grades and the Linear record.*
