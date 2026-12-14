# Plan-critic critique — Finding F121 promotion draft (the T-404 install-gate map)

**Assignment:** adversarial review of the proposed Finding F121 promotion before it
reaches the canonical record. The lead answers each point in writing (accepted and
fixed, or rejected with the reason); unresolved points go to the owner with the
promotion. This document is the only output. Linear was read-only for this review;
no Linear, camera, or other-agent file was modified.

**Date:** 2026-12-13 (record horizon 2026-12-13/14 as posted). **Mode:** read-only;
no execution on camera, no extraction, no build, no Linear write. The two T-404
scripts' self-tests were re-run read-only for ground truth (see below).

**Reviewed record (read in full, not trusted):**

- The draft as supplied in the assignment — title
  "Finding F121: the install gate is a pre-version cross-core FW verify — … the
  first mod flash (a6a2b62c) was refused at this handler's fail branch, never
  reaching the version compare; …" and the CONFIRMED (a)–(d) / PROVISIONAL /
  UNKNOWN / Consequences (1)–(4) body structure summarised there. Line numbers
  below cite the underlying evidence reports, which the draft must survive.
- `research/disassembly/T-404-corrupted-gate-map.md` @ `a1c77e2c0c04f160b4d47b600bba73e6d16bebbd`
  (Q1 map, Q2 reconciliation, Q3 gate order; scripts + mutants cited therein).
- `research/validation/T-404.md` @ `a4be3671a313657bf38b604dbbe687a5f0a0416a`
  (C1 CONFIRMED, C2 CONFIRMED + corrections, C3 CONFIRMED, C4 CONFIRMED with
  third-site caveat, C5 CONSISTENT/PROVISIONAL; 143 checks + 24/24 address/base
  mutants).
- Live record: Failure X115 (XHF-640), round report (XHF-612, incl. the PLAY-check
  dated report, the mod-refusal report, the go and post-reboot stock check),
  T-404 handoff (XHF-641) + independent-validation comment on XHF-641,
  T-405 brief (XHF-642 — the running verifier hunt), annotations on T-401
  (XHF-637), T-395 (XHF-631) and the flash-readiness issue (XHF-638).
- Prior dispositions the draft retires or makes contingent: T-401
  (`research/disassembly/T-401-trailer-v-census.md`, §7 + §10), T-395
  (`research/disassembly/T-395-currver-readers.md`, §0/§7), T-399
  (`research/version-diff/T-399-cross-version-header-diff.md`, §0/§4), T-402
  flash-readiness re-review (`research/validation/T-402-flash-readiness.md`,
  Checks 1–4 @ `21504b3`), signed off in the Rev 4 flash plan (@ `9363c94`).
- Checkpoint 4 (`research/checkpoints/2026-12-11-checkpoint-4.md`) for board
  conventions and the F120 retrospective style
  (`research/critiques/2026-12-11-f120-promotion-retrospective.md`).

**Ground-truth re-run (read-only, this review):**

- `scripts/disassembly/t404_gate_map.py --self-test` — PASS (100 checks, 7/7
  mutants caught, exit 0), matching `a1c77e2`'s reproduction record.
- `tests/t404_gate_map_check.py --self-test` — PASS (143 checks, 24/24 mutants
  caught, exit 0), matching `a4be367`'s 143 + 24/24 claim.
- Short commits `a1c77e2` / `a4be367` verified in `git log`; both subjects match
  their reported contents. No byte re-derivation was repeated (the validator's job,
  PASS); this review tests whether the promotion asks the right question, rests on
  checked premises, and can survive its own grading.

---

## Verdict: PROMOTE WITH EDITS (mission verdict: PROCEED WITH CHANGES — not HOLD, not PROMOTE AS DRAFTED)

The T-404 gate *map* is genuinely CONFIRMED and independent validation is thorough;
the promotion should go through without waiting for T-405. But the draft as written
cannot be posted as-is: two defects are **blocking** (the title and the CONFIRMED
paragraph (c) each present a PROVISIONAL proposition as CONFIRMED text), three are
**should-fix** (gate-order scope, "FW verify" nomenclature ahead of H1/H2/H4, and the
positive-control / version-result compression), and the rest are notes. **No edit
changes the bytes, the call chain, or the tool counts — every required edit is
grading / scoping / wording — so the lead can correct the promotion text and proceed
in the same pass; there is no reason to HOLD for T-405.** The blocking edits E1–E2
below must be applied before the Linear issue is created; E3–E5 should be applied in
the same edit (they are five minutes of text and are exactly the sentences a future
reader will detach from the body). Unresolved points, if any, go to the owner with
the promotion per the gate.

**The single most important fix:** retitle so that the PROVISIONAL live attribution
carries its own qualifier *in the title* (E1). The body already hedges the
attribution correctly; the title does not — and titles are what the board shows,
what diligence quotes, and what survives compression. A CONFIRMED-labelled finding
whose title states a PROVISIONAL live fact as fact will be mis-cited as CONFIRMED
attribution within one quarterly cycle, exactly the failure the F120 retrospective
documented for "fix-site candidate" (F7).

### Required edits (checklist for the lead)

- **E1 (blocking, F1):** Retitle. Qualify the live clause as PROVISIONAL in the
  title itself, and demote "install gate is a pre-version cross-core FW verify" to
  the enumerated form ("at the cited staging sites"). Suggested shape (wording
  flexible; the PROVISIONAL tag and the site scope are not):
  > *Finding F121: the install-gate map (CONFIRMED): the updater stages
  > D:\FPUPDATE.DAT → H:\FW_TEMP.DAT then calls 0x40583FC0
  > (WifiInterface_FWVerifyStart, IPC 0xFC000200, ≤30 s); the live refusal for
  > a6a2b62c is PROVISIONALLY attributed to that verify step (C-B), never
  > observably reaching the version compare; the verifier's algorithm UNKNOWN
  > pending T-405.*
  If the board prefers shorter titles, the minimum that passes is to append
  "(live attribution PROVISIONAL)" and to replace "never reaching the version
  compare" with "not observably reaching the version compare".
- **E2 (blocking, F2):** Split body (c): keep the call semantics (bl, guards, IPC
  channel, 30 000 ms timeout, payload==0, return codes 0/1/2) CONFIRMED; move
  "executes on the WiFi/Linux side" **and** "NOT in the held APP/UPD/PA-0" to
  PROVISIONAL/bounded (per-link table, T-404 §8), and retain "candidate home:
  SquashFS `[0x86C3D20, 0x8FD2820)`" as *candidate* only.
- **E3 (should-fix, F3):** Replace "on every file-staging path" with the enumerated
  sentence: verify guards version at `0x40498EA8 → 0x40498ED0` and at
  `0x40486B24 → 0x40486B8C`; a third gate call `0x40499048` re-checks the already-
  staged file without verify (no fresh-file bypass *on the assumption staged bytes
  originate only via the verified path* — persistence UNKNOWN; the WiFi-OTA stager
  is unmapped; the census is BL-only, BLX/indirect is the blind spot). State the
  handler topology (Boot handler gates the confirm; SetupMenu handler gates the
  version compare; both call the same `0x40583FC0`).
- **E4 (should-fix, F4):** Add the nomenclature firewall in one sentence:
  "'FW verify' is the code's own API name (`WifiInterface_FWVerifyStart` /
  `NetLib_Wifisystem_OTAFWVerify`); if T-405 finds H4 the check is a cross-copy
  consistency check, not a digest/signature — the promotion's 'content' language
  must not be read as digest."
- **E5 (should-fix, F5):** Expand PROVISIONAL (i)–(ii) with their assumptions
  (byte-unchanged steps 3–7 ≠ flag independence; stock control = SetupMenu-handler
  identity + third-site exclusion + same-callee transfer), keep the stock-pass
  sentence PROVISIONAL, and split Consequence (2): "no live version result" is
  established regardless of C-A/C-B; "the verify failed before the compare" is
  PROVISIONAL.
- **E6 (notes F6–F8, apply in the same pass):** carry the owner corrections
  verbatim alongside the code pair (census scope + PLAY legacy + (2,0,6) triplet +
  OlderVer specificity for stock); carry the prior-record sentences precisely
  (T-401 scoped vs whole-system, T-399 stands, T-395 stands vs contingent, T-402
  correct-on-its-leg / invalidated-as-install-verdict); log the dedupe
  (F120 = XHF-614 is the highest; no F121) and the evidence hashes; note that the
  validation's supersessions (unchecked `sscanf`, third site) override the
  analyst report where they differ.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. **Blocking** =
must be fixed before the issue is created. **Should-fix** = fix in the same edit
or state explicitly why not. **Note** = bookkeeping / residual that does not block.

### F1 (blocking) — The title smuggles the PROVISIONAL live attribution into CONFIRMED title language

**Evidence.**

- The draft title states two live propositions as fact: (i) the first mod flash
  "was refused at this handler's fail branch", and (ii) it "never reach[ed] the
  version compare". Proposition (i) — that the dialog is the Boot handler's fail
  branch (`0x4048A2F0`, event `0xF6000031`, guard at `0x4048A448`/`0x4048A450`) —
  is CONFIRMED (validation C1). Proposition (ii), and the causal reading the title
  invites ("refused *by the verify*, before the compare"), is not.
- The validation grades the live-step attribution **PROVISIONAL by construction**
  (C5): the identical dialog fires for C-A (`[0x40E6696F]==0`, RAM flag, setter
  UNKNOWN, base word 738× in the slice) and for C-B (verify ≠ 0); no byte-visible
  discriminator separates them, and there is no device log line
  (`verify H:\FW_TEMP.DAT failed` / `nFWVerifyState`) from the mod attempt
  (validation §C5, §4; report §8 per-link table: "Mod never reached the version
  compare — PROVISIONAL"; "Verify is content-binding — PROVISIONAL"). The draft
  *body* gets this right under PROVISIONAL; the *title* does not.
- The title's first clause compounds the lift: "the install gate **is** a
  pre-version cross-core FW verify". Two problems. First, it singles out the
  verify as *the* gate, where the map is copy → verify → parse (Boot path) and
  copy → verify → version-compare (SetupMenu path) — the verbatim established
  board term "install gate" is T-392's version compare (`SetupMenuVersionUpCheck`
  `0x40485F08`), so redefining it as the verify invites collision for anyone
  citing F121 alongside T-392/T-393. Second, "pre-version" without the C4 scope
  (F3) reads as a handler-universal law (see F3); the validated sentence is
  per-site.
- Board titles do travel without bodies (F120/F119/F118 titles are all
  self-contained technical claims; the F120 retrospective F7 shows a conditional
  ("if L2") being shortened downstream to "Candidate A is VALIDATED"). A title
  that states "was refused … never reaching the version compare" under a
  CONFIRMED label *will* be quoted as "F121 CONFIRMED that the mod failed the
  cross-core verify" — the opposite of what validation supports.

**Why it matters.** This is the promotion's only load-bearing mis-entry: the
canonical finding's *headline* overclaims its *body*. Every downstream use —
the T-405 brief (which already imports the live attribution as a premise),
a future builder citing "the verify rejected a6a2b62c" as CONFIRMED, a version-
scheme decision citing "the compare never ran" as if byte-proven — inherits the
overclaim.

**Suggested change (required).** E1 above. Whichever title is chosen, it must
contain (a) the word **PROVISIONAL** adjacent to the live clause and (b) no
unqualified "never reaching the version compare" — use "not observably reaching"
or "did not observably reach". Do not leave the qualification only in the body.

---

### F2 (blocking) — CONFIRMED paragraph (c) promotes two PROVISIONAL propositions: side-location and absence from held slices

**Evidence.**

- The draft's CONFIRMED (c) asserts as CONFIRMED fact (i) "the verification
  executes on the WiFi/Linux side" and (ii) "its code is NOT in the held
  APP/UPD/PA-0", with the SquashFS range as parenthetical. The underlying record
  grades both PROVISIONAL. T-404 §4 calls the side-interpretation explicitly
  "(PROVISIONAL)": the strings `PowerOn Linux`, `bIsLinuxOn`,
  `NetLib_Wifisystem_OTAFWVerify`, shared RAM `0x413Cxxxx` and IPC `0xFC000200`
  *point to* a WiFi/Linux execution, but the algorithm, keys and input region are
  "not in the held APP/UPD/PA-0" only as a bounded search result — the Linux
  rootfs is compressed and unexamined (§10.1), the PA-0 window is page 0 only
  (§10.5), and an IPC-dispatched routine need not appear in a BL-caller census at
  all. The per-link table (report §8) therefore grades "Verify executes outside
  the held bare-metal — PROVISIONAL" and "Verify algorithm/keys/input region —
  UNKNOWN". Validation C3 CONFIRMS the *mechanism* (calls, guards, channel,
  timeout, payload paths) and expressly defers the exact call graph into the
  power-on helper to T-405 (§C3 tail, §5); validation §5 repeats "not in the held
  APP/UPD/PA-0 (T-405's task)" as a blind spot, not as a re-proven absence.
- The draft moves the whole paragraph — mechanism *plus* location *plus*
  absence — under CONFIRMED. The candidate range is correctly hedged even inside
  the draft ("candidate home"), but a reader skimming the CONFIRMED heading will
  retain "code lives OUTSIDE the held slices" as validated, when the validation
  validated "the API and IPC are here; the body is not here".
- A second inheritance is silently lifted in (b): "copy (vfsFileCopy, **no
  digest**)" is cited under CONFIRMED. Validation §3 correction 6 is explicit:
  this is inherited from T-401 §7, validated here only to the extent of thunk
  identity (`vfsFileCopy` thunk → `0x40011838`); **the body was not re-audited**.
  The CONFIRMED heading implies the 143 checks re-proved the copy's digest
  behaviour. They did not, and the promotion should not say they did.

**Why it matters.** The outside-ness sentence is the promotion's most
T-405-sensitive claim. If T-405 finds the verifier in unindexed APP bytes or in
a different compressed region (the assigned FAIL case expressly contemplates
"another core's firmware, the WiFi module's own image, a second compressed
region"), a CONFIRMED outside-ness sentence is directly undercut, while a
PROVISIONAL sentence survives with a revision note. The same applies, at lower
stakes, to "no digest": the T-401 §7 byte-loop reading is sound for the copy's
role but has not been re-derived in this validation.

**Suggested change (required).** E2 above. Split (c) into a CONFIRMED
mechanism half and a PROVISIONAL location half, cite the bounded nature
("not found in the held APP/UPD / PA-0 page-0 window; the body is
IPC-dispatched, so absence rests on the T-401 §8 digest-constant census +
string cluster, not on call-graph completeness"), and mark the copy as
"byte copy + length compare (T-401 §7; T-404 validates thunk identity only)".
Keep the SquashFS range as *candidate* under the PROVISIONAL half.

---

### F3 (should-fix) — The gate-order sentence overgeneralises: C4 caveat, BL-only scope, unmapped stagers, and the copy's step 0

**Evidence.**

- The draft's CONFIRMED (d) says "on **every** file-staging path the verify runs
  strictly before the version compare". The validation's CONFIRMED sentence is
  narrower: CONFIRMED **for the cited sites**, with a completeness caveat —
  "verify before version holds for every file-staging path but is incomplete as
  a handler-wide statement" (validation §C4). The T-404 analyst report did not
  enumerate the third gate call `0x40499048` (SetupMenu handler, later state,
  predecessor `bl 0x40123C30`, `H:\FW_TEMP.DAT` call, no verify/copy on that
  path); the validator found it by whole-slice BL census. The draft does carry
  the caveat in parentheses ("a third site `0x40499048` re-checks the already-
  staged file unguarded — no fresh-file bypass"), which is to its credit — but
  the headline "every … path" plus the title's "install gate is a pre-version
  … verify" detach the caveat, so a reader can still conclude "the version gate
  is verify-guarded everywhere" (see Q3).
- Three further scope facts the promotion should carry alongside the caveat:
  (1) the census is **BL-only** (validation §5: "computed/indirect dispatch
  (`blx`) could still hide further callers; the three BL sites found match the
  report's three"); (2) for the WiFi-OTA variant (`FUN_404869CC`), **no copy
  call exists in its range** — who stages the file was not mapped (validation
  §5, last bullets), so "no fresh-file bypass" for that variant assumes a
  stager outside the mapped range; (3) "no fresh-file bypass" itself assumes
  staged bytes originate only via the verified path — `H:\FW_TEMP.DAT` persistence
  across power cycles is unexamined, so an unverified staged file surviving a
  reboot is not excluded by bytes.
- Two micro-scopings a precise promotion should not lose: (a) `FUN_405AE02C`'s
  step 0 (`bl 0x404721AC`, PTP/data-acquire wait — report §3.2) precedes the copy;
  the draft's "=" list starts at the copy, which is fine as a *content-step* list
  but should be labelled as such; (b) the copy's "no digest" (see F2) and the
  `sscanf` correction (below) both supersede analyst-report lines that a reader
  cross-checking T-404 §3.2/§3.3 will find contradicted.

**Suggested change.** E3 above. In particular, replace "every" with the two
addressed sites, put the third site *in the same sentence* as the guard claim
(not in a parenthetical a skimmer drops), and append the BL-only + persistence
and stager qualifications as one scope sentence. Do not put "the install gate is
a pre-version verify" in the title without "(at the cited staging sites)".

---

### F4 (should-fix) — "Cross-core FW verify" survives H1/H2/H4 only as a code-symbol name — the body must say so, and the title must stop implying a digest

**Evidence.** The lead's stated position is that the promotion "should not wait"
for T-405 because "the gate map is stable regardless of the adjudication; the
adjudication becomes its own finding". The position is largely sound (see F9),
but the title/body conjunction "cross-core **FW verify**" + (b)'s "**content**
verify" can shade into "content-digest/signature verify" in the one case where
that shading is wrong. T-404 §6.4's three live hypotheses grade differently in
kind: H1 (stale 256-byte trailer `V` as signature/digest over `[0,T)` — the wall
if keyed), H2 (unmodeled pure-FW digest over P7), H4 (container-declared version
vs internal CurrVer consistency — the only *new semantic* inconsistency). If
H4 wins, what `0x40583FC0` returns 0/1 for is a **cross-copy field-consistency**
question ("does `FFSD_BRN (2,0,7)` agree with `CurrVer (2,0,0)`?"), not "does
this digest match". It remains a "verify" — the firmware calls it
`WifiInterface_FWVerifyStart` (`0x404CA1DC`, msg `0xF901`) and logs
`NetLib_Wifisystem_OTAFWVerify` with `nFWVerifyState` — but a promotion titled
"cross-core FW verify" that elsewhere says "cross-core **content** verify" will
be read as a digest claim by the next builder, who will then treat the mod's
seven bytes as digest input rather than as a version-mismatch input (with
consequences for rebuild: recompute a digest vs make the copies consistent).

The saving fact — and the reason to PROMOTE (with the firewall sentence) rather
than HOLD — is that every H1/H2/H4 outcome leaves the F121 CONFIRMED chain
intact: the copy at `0x405AE058`, the verify call at `0x405AE068`, the IPC
channel/timeout/payload semantics, the Boot vs SetupMenu guards, and the
algorithm-UNKNOWN status. None of the adjudication's directions undercut a
*structural* sentence. The undercut risk is purely lexical. (The same
room exists for H3, graded "PROVISIONAL, low" — a semantics variant of the
additive sum reproducing `sum[0,T)=0` exactly; it too would leave the map
standing.) No sentence in the draft asserts "signature" or "digest" — but the
draft must *foreclose* the reading explicitly, because the board's prior H4
(XHF-19, "the 0x500 trailer is an authenticity/signature envelope") makes
"signature" a loaded word in this workspace.

**Suggested change.** E4 above. Terminology rule for the promotion: "FW verify"
is always introduced as the API name; "content-binding" appears only under
PROVISIONAL with its H1/H2/H4 spread named; the H4 conditional ("if T-405 finds
H4, the check is a consistency check, not a digest") is written once in the
UNKNOWN paragraph. Also disambiguate once: T-404's local H1/H2/H4 are *not*
board hypothesis H4 (XHF-19).

---

### F5 (should-fix) — The positive control and the "no live version result" sentence are each half-CONFIRMED: keep the split visible

**Evidence.**

- The draft files the positive control under PROVISIONAL (ii): "the stock file
  passing the same verify live in the PLAY check (the positive control — the
  version gate is reached only when verify returns 0, and stock reached the
  version refusal)". **The grade is correct — do not upgrade it.** As a
  standalone SetupMenu-path deduction it is strong (guard `1A000005` at
  `0x40498EC0`; gate `bl 0x40485F08` at `0x40498ED0` reached only on verify==0;
  and the PLAY observation is specifically the **OlderVer** equal-version
  refusal per the XHF-612 dated report — the stock `3c1c6629…` (2,0,6) against
  running (2,0,6), ~20 s staging, no offer line seen). But as filed, the
  sentence elides the transfer it needs: (a) **handler identity** — the PLAY
  flow is the SetupMenu handler's `0xF0000007`/`0xF1000036` state, while the
  mod's dialog is the Boot handler's `0xF6000031` fail branch; the "same verify"
  is the same *callee* `0x40583FC0` with the same `H:\FW_TEMP.DAT` argument,
  and the transfer assumes the callee is path-independent (same channel, same
  payload semantics — CONFIRMED as callee, assumed as path-independence); (b)
  **third-site exclusion** — the control assumes stock's OlderVer refusal came
  via the first-state guarded call, not the unguarded `0x40499048` re-check (the
  latter stages no file; whether its staged input persisted from an earlier
  verified copy is unexamined); (c) **SetupMenu prologue extent** — index-
  unconfirmed (`0x40498A40..0x404992EC`; the cited regions decode from
  `0x40498E48`; the prologue was not mapped — validation §5). Any one of these
  failing does not refute the map; jointly they are why the control stays
  PROVISIONAL, and the promotion should name them so a future
  "stock passed, therefore CONFIRMED" upgrade cannot cite this sentence.
- The companion consequence (draft Consequence 2: "the version scheme has **NO
  live result** (the mod never reached the 2.00.07-vs-2.00.06 compare)") splits
  in two. The first half is established **regardless of the C-A/C-B split**: the
  mod was not installed, the confirm/version-acceptance was never observed, the
  card re-hash was byte-identical (`a6a2b62c…`, XHF-612 post-reboot comment), and
  the post-reboot stock check passed (boot normal; AUTO POWER OFF sixth cell
  still "OFF" = stock 2.00.06) — so the 2.00.07-vs-2.00.06 scheme has literally
  no live accept/refuse result on either branch. The parenthetical half
  ("because the verify failed before the compare") is PROVISIONAL. The draft
  bundles them; the title then drops the PROVISIONAL half (F1).
- A related compression the promotion should undo: the handler topology that
  makes this intelligible is never stated. Two handlers share the verify:
  `0x4048A2F0` (Boot/offer; success formats "Update to FW Ver.%x.%02x%02x"
  + "Press [PLAY] to start"; fail draws "Check FW file FAILED"/"Please turn OFF
  camera"; the `-BrokenFW!` log class lives in the *SetupMenu* error block,
  validation §C2) and `0x40498A40` (SetupMenu; copy → verify → version compare
  → OlderVer refusal) plus the OTA variant `FUN_404869CC` (verify →
  `0x40486B8C`). The draft's "(both cited handlers verify-guarded)" names no
  handlers; a reader cannot tell which dialog's strings belong where.

**Suggested change.** E5 above. Add one handler-topology sentence and the
three transfer assumptions to PROVISIONAL (ii), specify the stock refusal as
OlderVer (equal), and rewrite Consequence (2) in the split form. Promptly paste
the title fix (E1) so the split survives compression.

---

### F6 (note) — Wording discrepancy and owner corrections: the handled core is right; carry the scope and the three corrections verbatim

**Evidence.** The T-404 string census is the model wording handling: no
"corrupt" hit in the update-path block `[0xBAC0E0, 0xBAC340)`; "firmware file",
"file is corrupted" absent from APP/UPD; 9 container hits = 6 APP + 2 UPD RTOS/LZO
debug + 1 Linux-kernel "Kernel stack is corrupted" at `0x82C6C09` (the positive
control that the raw scan finds real plaintext); the code-visible pair and its
slots are tabulated (report §2.2); discrepancy "stated plainly" (report §2.2
tail). Validation §C5 re-derived the negative over the whole container
(`'is corrupt'` only at `0x82C6C09`) and *scoped* the SquashFS exclusion (the
`hsqs` at `0x86C3D20` not decompressed) rather than claiming universal absence.

The draft's Consequence (3) ("the owner's exact on-screen wording is absent from
held plaintext (scoped negative, not a doubt of the observation)") preserves
this honestly. For the canonical finding to be self-contained it still needs,
in the same paragraph where the code pair appears: (a) the owner-reported
sentence **verbatim** — "firmware file is corrupted. turn off camera."
(XHF-640 title / XHF-612 round report) — placed *next to* "Check FW file
FAILED"/"Please turn OFF camera" so no reader equates them; (b) the census
scope ("APP/UPD/container plaintext; SquashFS compressed, excluded"); (c) the
three live owner corrections the record carries (2026-12-13): there is **no
PLAY button** (the X half confirms via the cancel/ok OK; "Press [PLAY] to
start" @ `0x40BAC1BB` is legacy shared-codebase text); **"2.00" = "2.00.06"**,
internal triplet (2,0,6), so the PLAY check's OlderVer refusal also
live-confirms the running build is (2,0,6) (XHF-612); and the refusal appeared
**where the confirm was expected, after ~20 s "processing"** (staging — the
same duration as the stock PLAY staging on the same card). None of these is
currently contradicted by the draft; (c) is simply absent from the summary
structure and will be lost if the promotion does not carry it — the F120
retrospective F9 shows this loss mode concretely.

**Suggested change.** Add the verbatim owner sentence + scope + the three
corrections as one dated 2026-12-13 note in the promotion body (or as a dated
annotation on the finding's evidence). No doubt is cast on the observation;
the absence is scoped to plaintext.

---

### F7 (note) — Prior-record reconciliation: the draft's direction is right; state the standing halves so the retirement cannot be over-read

**Evidence.**

- **T-401 (XHF-637).** The draft's Consequence (4) — "T-401's whole-system
  'V is non-verifier' disposition retired" — is correct and precisely matches
  the filed annotation (XHF-637, T-404 annotation @ `a1c77e2`): T-401 §7's
  `FUN_405AE02C` path description omitted the `0x405AE068 → 0x40583FC0` call
  (a *path-enumeration* defect; the offset/constant censuses stand); the scoped
  negative ("no semantic reader of `[T,T+0x500)` in the held UPD/APP/PA-0
  window") **stands**; only its system-wide prose ("`V` is non-verifier";
  "the updater's verifier is the additive sum over `[0,T)`" as the *sole*
  story) does not survive. The promotion should quote that split, and add what
  the record already knows: T-401 §10 listed its own falsifier — "a ROM/pre-
  updater stage outside the held 64 KiB that enforces `V`" — which is now
  realised (outside-held cross-core verify). Without that sentence, "retired"
  reads as a repudiation of T-401's method; with it, it reads as what it is:
  the bounded census behaving exactly as bounded censuses should.
- **T-399 (XHF-635).** §4 ("reader negative, bounded; `V` purpose undecidable
  from held bytes") **remains correct** and is now the pivotal open item
  (report §7.3). The draft's Consequences do not name T-399; it should name it
  in the same breath as T-401, or a reader will infer §4 was also touched.
- **T-395 (XHF-631).** The draft's "design inference contingent on H4" matches
  the annotation (XHF-631 @ `a1c77e2`): the census sentence "no **held** consumer
  compares the copies" stands as written (T-395 §0 Q7 / §3 — no LDR/pool/MOVW/
  ADR reference to `0x40000984`/`0x400009A0`/`0x40486094`/`0x40486228`; the
  only parser reads the *candidate* file; the updater parses `H:\FW_TEMP.DAT`
  via header word `0x1C`); only the design inference ("the deliberate
  2.00.07-vs-(2,0,0) inconsistency is safe") is falsified *if* H4 holds. Keep
  both halves in the promotion, with the held-APP scope in the same sentence.
- **T-402 flash-readiness (@ `21504b3`, XHF-638).** Consequence (1) is accurate
  in substance: the readiness review executed the boot-time verifier
  (`0x40000338`, `$r7 = 0xDEFaf5$` stock==mod, flip → `0xDEFBA2`, blob control
  inert) + the container additive sum (`sum[0,T)=0`, `0x1FC = 0x03B26181`).
  Both are correct *on their legs* (XHF-638 reconciliation @ `a1c77e2`:
  "correct on that leg, and the ROM-leg bound was never the missing piece").
  The inference "executed verifier accepts ⇒ live acceptance" is what the live
  refusal contradicts. The promotion should (i) name the additive-sum leg
  alongside `0x40000338` (Consequence 1's "`0x40000338`" shorthand alone can be
  read as leaving the sum as a live-install candidate), and (ii) say "no image
  can be declared *install*-verifier-valid on held-bare-metal evidence alone"
  — *undecidable*, not *all fail*. The X115 structural answer (Consequence 3)
  already sits in this paragraph; keep the executed-vs-install verb distinction
  in the same sentence.

**Suggested change.** One reconciliation paragraph with the four bullets above
(T-401 scoped/whole-system + realised falsifier; T-399 stands/pivotal; T-395
stands/contingent + scope; T-402 legs). This paragraph is the finding's
cross-task consistency record (AGENTS.md "Cross-task consistency before
promotion") and should be filed as such, not compressed to two clauses.

---

### F8 (note) — Number, title convention, labels, and evidence line: PASS with one leak to close

**Evidence.**

- **Number free: PASS.** The findings census (Linear `label=finding`, team XHF)
  shows F120 (XHF-614) as the highest F-number; the `F121` query returns no
  `Finding F121:` issue (matches are substring collisions in task titles —
  XHF-574/XHF-609/XHF-619-XHF-616 et al. — none is a Finding F121). The lead's
  dedupe is credible. The highest-board state is also consistent with
  AGENTS.md ID series (Findings keep the `F` prefix; pre-X failures written in
  full — the draft's use of "Failure X115" is correctly qualified).
- **Title convention: PASS in form.** "Finding FNN:" matches every recent
  promotion (F120: "Finding F120: …", F119: "Finding F119: …"). The lede
  technical clause is the board's house style (F118/F119/F120 all front-load
  the mechanism).
- **Labels ("finding" + CONFIRMED): PASS as the board pattern, with the F1
  caveat.** Recent CONFIRMED-bearing findings carry `finding` + `CONFIRMED`
  even when their bodies contain PROVISIONAL sub-claims (F118: CONFIRMED with a
  PROVISIONAL root-cause sub-grade; F120: CONFIRMED with the lever-identity
  UNKNOWN). The pattern is therefore *applicable* here (gate map CONFIRMED,
  attribution PROVISIONAL, algorithm UNKNOWN), **provided** the body states the
  coverage in its first paragraph so the label cannot leak onto the attribution.
  The draft's body structure does this; the title (F1) undoes it. Condition the
  label on E1.
- **Evidence line: PASS.** Commits `a1c77e2c…` and `a4be367…` exist and were
  verified; the 143 + 24/24 counts were re-run to PASS in this review. The
  promotion should (i) cite the full hashes and both script paths
  (`scripts/disassembly/t404_gate_map.py`, `tests/t404_gate_map_check.py` +
  SHA-256s as filed), and (ii) *explicitly log the validation's
  supersessions* where they differ from the analyst report — the unchecked
  `sscanf` (validation §3.1 overrides report §3.3's "step 8 (parse failure) →
  r4=1"; the parse **cannot** reject the mod at all), the `BrokenFW` address
  correction (`0x40BAC77A`, not mid-format `0x40BAC765`), the `sz_ota_fw_path`
  neighbour, and the third site (which the analyst report never enumerates).
  A reader cross-checking the promotion against T-404 §3.3 without that log
  will find a contradiction and wonder which version is canonical.
- **Failure-scope note.** Failure X115 (XHF-640) is correctly referenced as the
  live record; its own scope box already states "WHICH check fired is UNKNOWN
  (diagnosis: T-404)". The promotion is that diagnosis's CONFIRMED half; it
  should cite X115's full identifier in the consequences, not just "X115's
  structural answer".

---

### F9 (note) — Waiting for T-405 gains nothing the promotion needs: stress-tested, the lead's position holds — HOLD would cost more than it buys

**Evidence.** T-405 (XHF-642, running now — brief filed 2026-12-14; no commits
yet) hunts the verifier inside the coordinator-approved Linux-rootfs extraction
(carve SquashFS `[0x86C3D20, 0x8FD2820)` from `firmware/original/2.00/FPUPDATE.DAT`
`3c1c6629…`, verify `hsqs` magic, pin bounds from the superblock, into
`firmware/extracted/2.00/linux-rootfs/` + `unsquashfs` under
`linux-rootfs.unpacked/`, manifest at `research/extracted/T-405-rootfs-manifest.json`)
and returns H1/H2/H4 adjudication + a builder-facing spec, plus Q3 flag census.
The assignment asks whether the promotion should WAIT regardless. Every
plausible T-405 outcome was tested against the CONFIRMED set:

- **H1 wins** (stale `V` signature; keyed wall): CONFIRMED chain stands; the
  PROVISIONAL attribution upgrades to CONFIRMED *for the verify step*;
  Consequence (1) strengthens ("unaffected images cannot be made valid without
  the key"); F121 needs only a one-line revision note. No CONFIRMED sentence
  falls.
- **H2 wins** (recomputable pure-FW digest): same as H1 minus the wall —
  the builder gains one recompute. CONFIRMED stands.
- **H4 wins** (cross-copy consistency): only the *name* needs the F4 firewall;
  the map stands. This is the sole case where a currently-ambiguous word could
  mislead — which is why E4 is required now, not a reason to HOLD.
- **FAIL (verifier not in the rootfs** — WiFi-module image / second compressed
  region / another core's firmware**): CONFIRMED stands (the note says
  elsewhere); the candidate-home sentence is revised; outside-ness survives.
- **Flag-census leg (T-405 Q3) finds the flag file-correlated** (a setter that
  reads the candidate file): the PROVISIONAL narrowing *weakens* further — but
  the promotion already grades it PROVISIONAL and names the census as an upgrade
  path, so this is a downgrade within the prediction, not an undercut of a
  CONFIRMED claim. (Conversely, a non-file-correlated flag setter *strengthens*
  C-B but does not by itself make it CONFIRMED — the log line is still the
  cleaner upgrade, validation §4.)
- The one genuine undercut scenario — T-405 finding verifier *code* inside held
  APP bytes the censuses missed (unindexed remainder, computed reads) — is
  precisely why F2 demotes outside-ness to PROVISIONAL now. Once demoted, there is
  no CONFIRMED sentence for T-405 to undercut. That is the design the promotion
  should file.

**Cost of HOLD.** F121's map is the record's stop against the next
false-green: until the executed-vs-install distinction is canonical, the T-402
READINESS verdict invites the inference "executed accepts ⇒ flashable", which
the live refusal has already falsified (XHF-638). Holding F121 for the
adjudication leaves that mis-scoped verdict uncorrected in the finding registry
through the entire T-405 hunt; promoting now (with E1–E5) corrects it this
week and lets T-405's adjudication file as its own finding that *cites* F121
rather than *blocking* it — the lead's stated intent, and the one this review
endorses. HOLD would be the right verdict only if the promotion asserted the
adjudication (it does not) or if a CONFIRMED sentence depended on it (none
does after E2).

**Suggested change (no blocking edit — stress-test recorded).** Add one sentence
to the UNKNOWN paragraph qualifying the non-interference: "The CONFIRMED map
(map/commit, IPC semantics, per-site guard) is invariant under every H1/H2/H4/
FAIL outcome of T-405; the adjudication files as its own finding citing this
one. The only sentences T-405 can revise are the PROVISIONAL location and
attribution sentences above." File that sentence so the HOLD temptation does not
re-open when T-405 moves.

---

## Review questions (assignment Q1–Q8) — answered

- **Q1 — Does any CONFIRMED element smuggle the PROVISIONAL attribution?**
  *Yes — in the title, and in CONFIRMED (c)*(see F1, F2). The body PROVISIONAL
  section is honest; the title (unqualified "was refused … never reaching the
  version compare") and (c) (side-location + held-slice absence under
  CONFIRMED) are not. After E1–E2: no. The remaining CONFIRMED set — the
  handler/branch conditions, the step order, the signs and slots, the IPC
  semantics, the per-site guard — smuggles nothing.
- **Q2 — Overclaim ahead of T-405; should the promotion WAIT?**
  *No WAIT.* With the F4 firewall sentence, every CONFIRMED sentence survives
  every H1/H2/H4/FAIL direction (F4, F9). The admissible HOLD-avoidance rests
  on two conditions: the name is the API name (not a digest claim) and the
  location is PROVISIONAL. The lead's "map stable regardless of adjudication;
  adjudication becomes its own finding" is stress-tested and holds. H4 in
  particular leaves "FW verify" standing as a symbol while converting the
  check's *meaning* to consistency — hence the required sentence.
- **Q3 — Is the C4 caveat carried so no reader concludes "the version gate is
  verify-guarded everywhere"?**
  *Emphatically carried in the body, not carried in the title.*"Both cited
  handlers verify-guarded; a third site `0x40499048` re-checks the already-staged
  file unguarded — no fresh-file bypass" is the right content but the wrong
  prominence for the headline "every file-staging path … install gate is a
  pre-version verify". E3 makes the third site part of the claim sentence and
  titles the claim per-site (F3). The misreading risk is closed only when the
  third site cannot be detached from "verify before version".
- **Q4 — Is the wording discrepancy handled without doubting the owner?**
  *Yes in substance; complete it in scope* (F6). The draft's "scoped negative,
  not a doubt of the observation" is the correct posture and matches the
  report/validation census. It needs the verbatim pair, the plaintext scope,
  and the three dated corrections in one place.
- **Q5 — Positive-control deduction graded correctly?**
  *Yes, PROVISIONAL is correct; CONFIRMED would overclaim* (F5). What the
  stock OlderVer refusal does prove (guard semantics + same callee + same path)
  and what still rests on handler identity / third-site exclusion / SetupMenu
  extent should be spelled out so the grade cannot be silently upgraded later.
- **Q6 — Consequences accurate against the record?**
  *(1) Yes in substance* (correct on the boot leg; invalidated as install
  verdict — the F7 phrasing). *(2) Split needed* (F5): "no live version
  result" is established; "because the verify failed" is PROVISIONAL. *(3) Yes*
  (X115 structural answer + scoped wording negative — complete per F6). *(4) Yes
  in direction, compresses the standing halves* — expand per F7.
- **Q7 — F121 number and title convention?**
  *Number free; convention consistent* (F8). Highest is F120 (XHF-614); no
  `Finding F121:` issue found. Title prefix "Finding F121:" matches the board.
  `finding` + `CONFIRMED` labels match F118–F120 practice, conditional on E1 so
  the label does not leak onto the attribution.
- **Q8 — Anything in T-405 or the prior record the draft misstates?**
  *No material misstatement found; two precisions to take* (F7, F9). The draft's
  prior-record direction (T-401 retired / T-395 contingent) matches the filed
  annotations exactly; the standing halves, the T-399 stand, and the realised
  T-401 falsifier should be quoted. T-405 can undercut none of the CONFIRMED
  set after F2; its flag-census leg can only move the PROVISIONAL attribution
  within its predicted direction. The validation's supersessions (unchecked
  `sscanf` etc.) must be logged as supersessions (F8).

---

## Mission checklist (the plan-critic's ten items)

1. **Premises against the record — FINDING (fixed by E1/E2/E3).** The byte
   premises re-derive (both scripts PASS; mutants bite, incl. the 24
   address/base mutants). Two premises the draft treats as CONFIRMED were not
   (attribution; side-location). Owner corrections (no PLAY; "2.00" = (2,0,6);
   ~20 s staging; verbatim refusal wording) are correctly noted in the record
   but one correction set (F6) must be carried verbatim into the promotion.
2. **The state the experiment runs in — PASS (N/A to a promotion).** No
   experiment is run by the promotion. The noted state facts are carried: the
   refusal occurred on the *menu* update flow (SetupMenu/Boot update handlers,
   unarmed paths); the success strings include legacy "Press [PLAY] to start"
   on a body with no PLAY (owner correction) — the map correctly treats the
   strings as code text, not as button labels. No USB-mode or CodeSentry
   interplay is claimed.
3. **Conclusions vs evidence — FINDING (fixed by E1/E5).** The pre-declared
   "mod never reached the version compare" is an outcome the *observational*
   design (no log capture) cannot distinguish from C-A; the promotion must not
   promote the outcome reading beyond PROVISIONAL, and must separate the
   reading that *is* established (no live version result at all) from the one
   that is not (why it did not reach it).
4. **Controls and observation windows — PASS.** The live controls are real and
   complementary: the card re-hash (`a6a2b62c…` byte-identical post-attempt)
   closes the degraded-copy alternative; the post-reboot stock check
   (boot + OFF cell still "OFF") closes the write-started alternative; the
   stock PLAY run on the same card closes the staging-path alternative; the
   byte-level mutex `sscanf`/`KC36D10`/5-byte window closes the parse-failure
   alternatives. The remaining control (a device log line) is named, not
   pretended.
5. **Misreadable outcomes — FINDING (fixed by E1/E5).** The promotion's own
   outcome is the misreadable one: any reader who takes the title at face value
   misreads PROVISIONAL as CONFIRMED. The promotion must give every such
   sentence its own pre-declared reading (the split consequences, the flag
   alternative, the log-line absence).
6. **Harness and emulator assumptions — PASS.** No emulator or harness result
   is leaned on for the install gate; the 143-check decoder proof is
   instruction-level with mutants, not an acceptance harness. The *executed*
   verifier's offline harness (Failure X114 class) is explicitly re-scoped by
   Consequence (1) — the promotion does not repeat the X114 error of running
   the checked code on synthetic memory and declaring the camera's behaviour
   covered (wrong question, answered correctly). The copy's thunk-only
   validation is the one inherited leg — carried by E2.
7. **Hidden callers and runtime dispatch — FINDING (fixed by E3).** The
   whole-slice BL census is the right method (three BL sites; the report's own
   index blind spot — D1/multi-range, T-375 — is not leaned on, and the
   validator's 38.5%-coverage caveat is respected). The "every path" headline
   still elides the BLX/indirect caveat and the unmapped WiFi-OTA stager;
   E3 repairs this. A "0 callers ⇒ never called" reading is nowhere present —
   PASS on the method, FINDING on the headline.
8. **Tier and rules — PASS.** A finding promotion is Tier 0 (lead proceeds on
   its own; the plan-critic gate is the required control, now applied). No
   camera, no .brn/card, no vendor ops, no protected-region, go-pinning,
   CodeSentry (F119), or live-arming rule is implicated. No flash, build, or
   Tier 3 decision is pre-empted by the promotion (it explicitly refuses to
   declare any image install-verifier-valid until T-405).
9. **Failure modes and recovery — N/A to the promotion.** No modification or
   payload is proposed. The promotion's only action-guiding sentence
   ("no further image can be declared install-verifier-valid on
   held-bare-metal evidence") is itself protective. (The underlying
   verifier-reject failure mode — a mod accepted for a menu write that then
   fails boot verification — is the T-377/T-402 record's boot-loop
   recoverable-by-none-of-power/battery/reflash/H13, unchanged by this paper.)
10. **Cost — PASS.** The promotion is the cheapest possible artifact: two
    reports already exist; the finding costs one Linear issue + no new
    analysis. Waiting for T-405 would not save cost; it would defer the
    correction of the live T-402 verdict (F9) for no epistemic gain.

---

## What could not be checked, and why

- **The verifier's code itself (T-405 is running; nothing committed).** No
  Linux-rootfs extraction was performed here — this review's permission is
  read-only and the component is coordinator-approved *for T-405 only*.
  Whether the SquashFS range is the verifier's home, a second region, or
  off-container remains unseen; hence the candidate/PROVISIONAL treatment (F2).
  This is declared as a blind spot, not as doubt in the record.
- **The SetupMenu handler prologue extent and the WiFi-OTA stager.** Both are
  index-unconfirmed / unmapped in the validation (§5). The per-site guard
  claims hold; handler-wide completeness does not beyond the BL census — hence
  E3's wording.
- **Whether `H:\FW_TEMP.DAT` staging persists across power cycles.** The
  "no fresh-file bypass" sentence assumes origin-only-via-verified-path. A
  persistence census (power-cycle test or a writer census for `H:\FW_TEMP.DAT`)
  was out of scope for the critic and for T-404; the promotion takes it as a
  stated assumption.
- **The live flag value on the night of the refusal.** No device log was
  captured. The attribution cannot be closed from held bytes (validation §C5;
  this review does not re-litigate).
- **Byte re-derivation.** Deliberately not repeated (validator's job). The two
  scripts' PASS results were re-run as the calibration for this critique;
  individual word-level re-derivation was not re-audited. Nothing in this
  critique depends on a word the validator did not re-derive.
- **Linear state beyond XHF-640/641/642/638/637/631/612/635/636/639 + the
  findings census.** The board was queried by filtered sets (team/label/query)
  rather than dumped, per the coordination protocol; Research state orientation
  was taken through checkpoint 4 + the linked issue bodies rather than through
  the full Research state document body. No state relevant to F121 was found
  missing.

---

## Consolidated edits for the lead (to be answered per-point)

The lead answers each edit/finding in writing. Unaccepted should-fix/blocking
edits require a stated reason (a "rejected" answer on F1/F2 would in this
review's judgement force HOLD until the title,(c) are re-specified).

| # | Sev | Edit |
|---|---|---|
| E1 | blocking | Retitle with PROVISIONAL in the title (proposal above) |
| E2 | blocking | Split (c) CONFIRMED mechanism vs PROVISIONAL location; note copy thunk-only |
| E3 | should-fix | Per-site guard sentence + third site + BL-only + stager + persistence assumption; handler topology |
| E4 | should-fix | API-name firewall sentence (H4 = consistency, not digest) |
| E5 | should-fix | PROVISIONAL (i)–(ii) transfer assumptions + split Consequence (2) |
| E6 | note | Verbatim wording + PLAY/(2,0,6)/staging note; four-bullet prior-record reconciliation; dedupe + evidence hashes + supersession log; T-405 non-interference sentence |

*Offline, read-only. Report defects; do not fix. The lead owns the canonical
grades and the Linear record.*

