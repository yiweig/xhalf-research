# Key-swap route package — plan-critic review (2026-12-14)

**Role:** `plan-critic`. **Date:** 2026-12-14. **Mode:** read-only review of the
package as composed by the lead; no live work, no Linear writes, no files touched
except this report.

**Package under review (all commits verified in-repo):**

- Design: `research/patches/T-417-key-swap-design.md` @ `67888a8` — validated
  **PASS (design) / INCONCLUSIVE (live)** @ `6f8161d`
  (`research/validation/T-417.md` §§1–12 original FAIL + §§13–14 re-validation,
  both intact).
- Viability: `research/disassembly/T-418-smp-settling.md` @ `3e2c79d` (HEAD) —
  analyst verdict **STATICALLY UNDECIDABLE / abort-blocked**; author self-test
  34/34 + 19/19 mutants. **No independent validation exists** (no
  `research/validation/T-418.md`; HEAD is the T-418 commit itself).
- Facts: T-416 @ `afd1d34`, validated **PASS** @ `12481d3` (V1–V6).
- Owner's route decision: T-411 / `XHF-652` comment 2026-12-14 ("C3a — the route
  chosen: the key-swap, designed end to end … NO BUILD … The read-only PEM scan
  stays Tier 3: it comes to the owner WITH the designed route, validated and
  critiqued").
- Composed ask: ONE owner-gated read-only Tier-3 session = T-417 §10 scan + T-418
  probe P1 (CPU0 CBAR → SCU Control/Config/CPU-Power-Status reads).

**Method.** Fresh read of all three artifacts + validations; commit hashes
verified against `git log`; all self-tests re-run green (T-416 13/13 + 27/27,
T-418 34/34 + 19/19, T-417 emulation 65/65, revalidation 122/122); T-418's core
words spot-read from the held APP slice (`0x4000143C=0xE3063040`,
`0x40001440=0xEE013F30`, sole ACTLR site in `0x4000143C–0x40001758`) — a critic
spot-check, **not** a validation. `XHF-652` read via Linear MCP (read-only).

---

## Findings (blocking → should-fix → note)

### Blocking

**F1 — P1 is presented as a session leg, but it has no Tier-0 design and no
validation; presenting it co-equal with the validated §10 scan launders its
status.** (Review Q5, Q8.)
T-418 §5.3 is a one-paragraph probe sketch: no payload spec, no round order, no
output layout, no abort/interpretation table. Its register map — CBAR
(`mrc p15,4,Rt,c15,c0,0`) → `PERIPHBASE[31:13]` → SCU `+0x00/+0x04/+0x08`,
bit-0 = SCU enable — is asserted from ARM architecture knowledge with no
held-bytes source, and no validator has checked the offsets/bit semantics for
this SoC (see N1). T-418 itself is unvalidated: its 34/34 is the author's
self-test, and its self-grades ("PASS (verdict)") are not independent
validation. The owner's mandate was explicit — the route comes *validated and
critiqued*; P1 has had neither. Any camera-side addition (new reads, new round)
needs a builder spec, a validator pass, and this gate before it can ride along.
*Suggested change:* either **split the ask** — present the §10 scan now as the
decision-ready Tier-3 session (it is designed + revalidated PASS), with P1
named as an analyst proposal requiring its own Tier-0 design → validation →
critique cycle — or complete P1's design + independent validation + the combined
session card, then re-critique. In every citation, label T-418 **analyst
verdict, not validated**.

**F2 — "One session settles EVERYTHING" is false as composed; the package
overpromises closure the artifacts do not deliver.** (Review Q3, Q8.)
Two independent gaps, both already on record:
(a) R-final.b (fragment-cache residency via `msblk+0x10`, inode-mapping flags,
zone diagnostics) names **no fixed VAs** — validator W6 item 2, *carried
unchanged* through the revalidation (`research/validation/T-417.md` §13.7:
"carried over unchanged … the §10 pointer/LRU capture under-specification").
The sweep finds plaintext hits (hence `P_page`/`P_frag` PAs de facto), so the
*functional* addresses are covered, but the "captured facts required for the
swap go" list promises residency/LRU proof the specified reads cannot produce.
(b) Design §5 claims "the swap go (a later session) needs no further scanning."
False across boots: page/fragment PAs, L1 indices and residency are per-boot
volatile. The swap payload's pre-checks (L1 full-word, bounds, §6) do **not**
re-verify that `P_page`/`P_frag` still hold the PEM/fragment extent; a stale PA
fails closed (safe refusal) but wastes the swap session and invites a blind
re-scan under pressure.
*Suggested change:* demote R-final.b pointer reads to confirmatory (or pin the
VAs before the session); add a swap-session requirement — in-payload re-locate
or re-verify of both copies before any remap; reword the ask to "captures all
§10-listed facts; the swap session re-verifies PAs in-session."

**F3 — P1-positive is misreadable under the fastboot branch: the caveat swallows
the go rule.** (Review Q1, Q6; checklist 3, 5.)
The summarized rule — "`SCU_CTRL[0]=1` + the static chain satisfies the go
rule" — is unsound as stated. The static chain (CPU1 `ACTLR=0x6040` via
`0x4000143C`) holds only on the **normal** `0x200/0x201` branch; on the fastboot
`0x20B/0x208` branch CPU1's ACTLR is overwritten from the runtime blob of
UNKNOWN content (T-418 §3.1/§5.1, PROVISIONAL live). So `SCU=1` can be true
while live CPU1 is `SMP=0`. Nothing in §10+P1 observes which branch ran live,
so P1-positive alone does not decide go/no-go — exactly the misreadable outcome
the checklist forbids. The encouraging fact: the branch evidence is
**CPU0-readable and cheap** — the gate word `[0x40E48C0C+0x20]` (0 ⇒ normal
branch) and the blob ACTLR fields (`0x40E48C60+0xC0`, `0x5FC04100+0xB0`)
named by T-418 itself.
*Suggested change:* pre-declare the go rule as: P1-positive satisfies the rule
**only if** live-branch evidence also holds (flag==0, or blob ACTLR field
==`0x6040`); otherwise P1-positive = INCONCLUSIVE → P2 decision. Add those two
reads ahead of P1 in the session card (they are plain CPU0 RAM reads; the
payload change still needs the F1 validation cycle).

### Should-fix

**F4 — P1's risk framing understates likelihood and omits session ordering.**
(Review Q2; checklist 5, 9.) T-418 frames the external-abort risk as
conditional ("if CBAR is unimplemented or the base is unmapped"). On the held
CPU0 L1 capture, most plausible PERIPHBASE candidates fall in unmapped indices
(e.g. the reset-region `0xF8000000` needs L1 index `0xF80`, absent from the
1,030-entry capture), so a fault is a **likely** outcome, not an edge case;
its consequence is hang → power cycle → hook unrestorable that round → §10 PAs
stale. T-418 also lumps "unreadable/bus fault" with the negative (SCU-off) —
wrong: a fault is *probe failed* (INCONCLUSIVE, P2 still open), not evidence
SCU is off.
*Suggested change:* P1 runs **LAST** (after the sweep, context reads and
restore/verify, in a separate output buffer) so its hang cannot destroy §10
evidence; add a P1-hang abort entry (power cycle; hook cleared by reboot; §10
data already harvested); pre-declare fault ≠ negative.

**F5 — "Satisfiable by exactly one read" buries P2 and the SCU-programmer
paradox; a cheaper offline step comes first.** (Review Q1, Q2; checklist 10.)
The design's own positive-evidence alternatives are a readable SCU control **or**
a live CPU1 visibility proof (T-417 §3). P2 proves end-to-end coherency
*regardless* of the SCU/ACTLR split **including the fastboot case** — the one
thing P1 cannot do (F3). If P1 faults or reads negative, the route is not dead;
the fork is P1 (cheap gate) → P2 (decisive, write-class) decision. Also: T-418
finds **no held image programs the SCU**, so a positive P1 would itself imply an
unheld programmer — say so plainly, or the owner will read P1-positive as
"confirmation of the held chain." And before any Tier-3 ask, one Tier-0 check
is cheaper than the probe: an MMIO-store census of the held APP/UPD/kernel for
writes to PERIPHBASE-candidate bases / SCU offsets (T-418's negative census
covers symbols/strings/CP15; an unnamed MMIO store is its blind spot).
*Suggested change:* present the fork honestly (P1 gate → P2 if inconclusive);
run the offline MMIO-store census first.

**F6 — Hit classification is not pre-declared; stale heap copies are a live
false-positive source.** (Review Q3; checklist 5.) T-416 copy #6: the freed
1 MiB heap buffer retains the PEM bytes after each verify, so the sweep can hit
stale heap copies. The design reports all hits and aborts on >4/ambiguous, but
the page-vs-fragment-vs-heap classification rules (page-cache header? fragment
surroundings? malloc header?) are not written down before the session.
Consequence of a wrong hit is a safe pre-flash refuse, not corruption — but it
wastes the sitting.
*Suggested change:* pre-declare classification + heap-exclusion rules in the
session card.

**F7 — Decision-boundary wording must be tightened in the owner-facing text.**
(Review Q4, Q7.) (a) One precise sentence: the session writes only the vehicle
hook slot + output buffer (proven H12 mechanics), reads only otherwise, and
restores/verifies every round — "read-only" must not be misread as "no writes
at all." (b) Surface the both-layer deviation from the owner's page-only sketch
once, in the delivery summary (T-416 F1 forces page+fragment; a page-only swap
is reverted by eviction). (c) Label the P1 recommendation as the
analyst's/lead's, with P2 alive — the owner chose the route, not the probe.

### Notes

- **N1.** Validator to source P1's register map from the Cortex-A7 TRM (the
  cited DEN0013B is A9-lineage): confirm SCU offsets, Control-bit semantics, and
  pre-declare Config/Power-Status plausibility thresholds (what values count as
  "CPU1 present/powered"?). Junk-register misread (reading a different
  peripheral) is the F3-class error to rule out.
- **N2.** Sweep duration / watchdog / CodeSentry: the scan touches Linux data
  outside the APP fence (owner's C3a rationale); watchdog timing for a 124 MiB
  in-payload sweep remains unmodeled (design §9) — record time bounds in the
  session card.
- **N3.** The owner's 2026-12-13 Auto-Power-Off (1 min) concern does not touch
  the scan; the swap→unplug→menu-install window must beat auto-off/eviction
  (design F7) — note it in the swap leg's future session card, not this ask.
- **N4.** Carry the validator's §13.7 wording residual: add one line —
  "no two-section fallback is used" — after §4's straddler sentence when the
  session card is written.
- **N5.** T-418's negatives are honestly scoped (direct `BL`/`B.W` only;
  indirect/computed dispatch not ruled out, §6). My spot-reads confirm the core
  ACTLR words; they do not validate the census.

---

## Verdict: **HOLD**

The §10 scan alone is decision-ready (designed, revalidated PASS, Tier 3,
fail-closed). The **combined §10+P1 one-session ask as drafted** is not: F1
(P1 undesigned + unvalidated), F2 ("settles everything" overclaim), F3
(P1-positive misreadable under fastboot) each block presenting it as a single
session that "settles the go/no-go and all the addresses." Hold is narrow —
either path lifts it:

1. **Split the ask:** present the §10 scan to the owner now; P1 follows as its
   own Tier-0 design → validation → critique cycle (with F3's branch-evidence
   reads and F4's last-round ordering built in). — *or* —
2. **Complete the combination:** P1 design + independent validation (including
   the A7 register-map sourcing, N1) + combined session card (round order,
   interpretation/abort tables, hit-classification rules), then re-critique.

F4–F7 must be answered in writing before the session card is sealed.

---

## Answers to the lead's eight review questions

1. **Honest viability?** In the artifacts, yes (abort-blocked stated everywhere;
   fastboot caveat present). In the *composed summary*, no: "SCU=1 + static
   chain satisfies the go rule" compresses away F3; "exactly one read" compresses
   away F5. Neither overclaims SMP-on, but the satisfiability branch is
   overstated.
2. **P1 risk framing?** Read-only nature and power-cycle recovery: honest.
   Likelihood, fault≠negative separation, and session ordering: incomplete (F4).
   P2/P3 non-recommendation: justified on risk, but P2 must stay visible as the
   decisive alternative (F5); P3's non-recommendation is correct (no CPU1
   agent path).
3. **One-session soundness?** No (F2, F4, F6). §10 captures the §10-listed facts;
   it does not settle R-final.b residency, cross-boot PA staleness, or P1's
   interpretation.
4. **Decision request crisp?** The boundary "scan ≠ swap go" is maintained in
   the artifacts (T-417 §13: "nothing licenses the swap go"). The *combined* ask
   blurs a second boundary: "owner's PEM scan" vs "new MMIO probe with hang
   risk" (F1, F7).
5. **Validated statuses?** Correct in the artifacts (design PASS / live
   INCONCLUSIVE; facts PASS; T-418 analyst verdict). Risk is adjacency
   laundering in presentation (F1).
6. **Failure-mode honesty?** Swap/flash table F1–F10: complete, recoveries
   stated, boot-loop headline first, power-cycle-before-revert ordering correct.
   Combined-session P1-hang recovery: missing (F4).
7. **Pressure on the owner?** No bad-faith pressure; "abort-blocked" is honest.
   But "satisfiable by exactly one read: P1" pre-decides the probe choice —
   label it analyst/lead recommendation with P2 alive (F5, F7).
8. **Record misstatements?** None material in the artifacts (commit hashes,
   counts, grades all verified; my re-runs reproduce). Compressions in the lead's
   summary: both-layer vs page-only, PoC-sufficiency, P1-satisfiability,
   "no writes except none" (F7; design itself correct on all four).

## Checklist (mission items 1–10)

1. Premises vs record — **FINDING** (F2, F3); remainder PASS (hashes/grades verified).
2. State the experiment runs in — **PASS** for §10 (CPU0 USB/ThreadX state, maps
   held); **FINDING** for P1 (MMIO mapping unknown — F4).
3. Conclusions vs evidence — **FINDING** (F3).
4. Controls/windows — PASS with notes (double-reads, aborts fail closed; residency
   can move during the sweep — N2).
5. Misreadable outcomes — **FINDING** (F3, F4, F6).
6. Harness/emulator assumptions — PASS for T-417 (models labeled, D7 executed);
   **FINDING** for P1 (no harness; architecture assumption unvalidated — F1, N1).
7. Hidden callers/dispatch — PASS (scopes stated); MMIO-store blind spot → F5.
8. Tier/rules — PASS (§10 Tier 3; `.brn` guard, attestation, go-pinning hooks,
   nothing armed); combined-card gap → F1.
9. Failure modes/recovery — PASS for swap/flash; **FINDING** for P1-hang (F4).
10. Cost — **FINDING** (F5: offline MMIO census before the Tier-3 ask).

## Could not check (and why)

- **A7 SCU register map against the TRM** — no ARM TRM held in-repo; offline
  discipline. Needs validator sourcing (N1).
- **Live boot branch (normal vs fastboot)** — unobservable offline; this is the
  substance of F3.
- **T-417/T-418 Linear issue bodies** (`XHF-658`/`XHF-659`) beyond `XHF-652` —
  repo artifacts are primary evidence; issue text would be lead-owned status, not
  technical evidence. (Read-only anyway.)
- **Full T-418 census re-derivation** — spot-read core words only; a full
  re-derivation is the validator's job (F1).

---

## Re-review (2026-12-14, post-HOLD completion chain)

**Role:** `plan-critic`. **Date:** 2026-12-14. **Mode:** read-only re-review of the completed chain; no live work, no Linear writes, no files touched except this report. This is a fresh-eyes check of whether the HOLD lift was completed — not a redo of any validation.

**Post-HOLD chain verify (all commits confirmed in-repo):**

- T-418 validation @ `44da578` (`research/validation/T-418.md`, FAIL overall: V1–V4 byte-facts CONFIRMED, V5 reasoning / V6 P1 A7 register map REFUTED; Failure X118 per T-420 provenance table).
- T-419 @ `de3a56d` (`research/disassembly/T-419-scu-census-and-branch.md`) + validation @ `f1f1f1b` (`research/validation/T-419.md`, PASS with one non-load-bearing B5 AP-gloss correction; 25/25 + 31/31).
- AGENTS.md decoder note @ `521970d` (AP=001 under AFE=1 = PL1 RW / PL0 no access).
- T-420 design @ `4d584fc` (`research/patches/T-420-gonogo-design.md`, amended revision; six-address leg + T-417 delta + composed §4 ask) + validation @ `d6fab4a` (`research/validation/T-420.md`, PASS — D1–D7 CONFIRMED, 141/141, 16 mutants bite).
- Standing record: T-417 design `67888a8` / revalidation PASS @ `6f8161d`; T-416 PASS @ `12481d3`.
- Self-tests re-run green at HEAD: T-420 harness 76 PASS + T-417 65 PASS; T-420 validator 141/141; T-419 validator 25/25. Critic spot-checks (not a validation): T-420 §3.1 delete target real (`T-417 §5` line 364 "needs no further scanning" still present in the frozen validated file — correct, the delta governs the session card, see E1); T-420 §4 license block read in full; validator §9 recount verified (harness emits 77 lines: 76 E-blocks + regression; 3 vacuous placeholders confirmed as non-evidence).

**Verdict: PRESENT WITH EDITS** — the corrected package may reach the owner once the lead's session card (a) carries the full T-420 §3 delta verbatim where it cites T-417 §5/§10, (b) carries the validator carry-overs E2–E5 below, and (c) names the T-417 §3 SCU-requirement supersession (E6). No finding below re-HOLDs the package; all twelve original findings are addressed in substance. The edits are owner-facing wording/carry-over fixes, not new camera-side work.

### Per-finding disposition (F1–F7, N1–N5)

| ID | Disposition | Evidence |
|---|---|---|
| **F1** P1 undesigned/unvalidated | **ADDRESSED (via withdrawal, not completion)** | P1 never got a design/validation because T-418 validation refuted its architecture (V6 FAIL: A5/A9-lineage SCU map on a Cortex-A7; CBAR=GIC base, `PERIPHBASE+0x0000` Reserved, DDI0464F §7.2 no SW map). T-420 §5 F1 row states this explicitly ("Withdrawn, not completed… not presented co-equal until validation→re-critique lands") and §1/§4 gate language withholds co-equal status; the replacement six-address leg (§2) is Tier-0 designed + emulated + independently validated (D1–D7 CONFIRMED @ `d6fab4a`). The HOLD lift ("complete P1 … or split") is superseded by the third outcome the record produced: P1 dead, replacement leg through the identical design→validation→critique cycle. T-418 is labeled analyst verdict / byte-facts CONFIRMED / go-rule REFUTED wherever cited. |
| **F2** "settles everything" | **ADDRESSED** | T-420 §3.1 deletes the §5 sentence and inserts the replacement paragraph (scan captures §10 facts; swap session RE-VERIFIES PAs in-session); §3.2(a) demotes R-final.b to confirmatory (sweep hits supply functional PAs de facto); §4 rewords the ask ("captures all §10-listed facts; the swap session re-verifies PAs in-session"). D5 CONFIRMED (delta target real, validated files byte-identical, regression gate meaning correctly scoped). Residual: the frozen T-417 file still prints the old sentence — acceptable only if the session card never cites it without the delta (E1). |
| **F3** P1-positive under fastboot | **ADDRESSED; residual blind spot disclosed (E2)** | P1-positive no longer exists. Go rule is branch-conditioned (T-420 §2.4: GO iff live CPU1 bit 6=1 via §2.3 provenance — live blob field for A/B, static `0x6040` only for NORMAL — AND CPU0 bit 6=1 AND shareable/cacheable AND caches enabled); §2.3 Row-5-first + explicit `gate=0&result=1` / `result∉{0,1}` AMBIGUOUS + quiescent-snapshot (B6) validated D2. Residual: missed-B false-NORMAL (mailbox overwrite → NORMAL row → static-`0x6040` false-GO), mechanism disclosed in §2.3 but false-GO consequence unnamed — see E2. Consequence bounded (T-417 F6 safe-refuse, no flash), so not a HOLD. |
| **F4** fault ordering / fault≠negative | **ADDRESSED** | §2.2: leg runs LAST (R0 → sweep → R-final → restore/verify → leg → double-read), separate output buffer, fault recorded (VA + sentinel) as INCONCLUSIVE never SMP=0/SCU-off, hang abort = power cycle with §10 evidence already harvested (§2.7 table). All six addresses PL1 RW on the held map (D1/D4 CONFIRMED) so no fault is expected — discipline applied anyway, which is exactly the F4 rule. Harness E5 scope honestly bounded (D4). |
| **F5** P2 buried / paradox / offline census first | **ADDRESSED** | Fork stated (§2.5 P2 named as heavier DECISIVE write-class fallback, "not designed beyond naming/risk", no P2 payload/layout/sequence specified; §4 fork: ambiguous/inconclusive → P2; go-rule block verified to contain no P2 arm, D3). Paradox stated as history (§5 F5 row). Cheaper offline step executed before any Tier-3 ask: T-419 G1 census (SCU-window zero; validator B1 strengthened with MOVW/MOVT + Thumb-pair scans) + branch evidence. |
| **F6** heap classification | **ADDRESSED** | §3.2(b) pre-declared PAGE/FRAGMENT/HEAP-excluded/OTHER-abort table incl. HEAP-only-session abort and >4-hit abort; HEAP never selected. D5 CONFIRMED (absent from original, abort list extended not narrowed). |
| **F7** wording (a/b/c) | **ADDRESSED** | §3.2(c) precise read-only sentence verbatim; (d) both-layer deviation labeled with T-416 F1 justification; (e) recommendation labeled analyst's/lead's with P2 alive. D5 CONFIRMED. |
| **N1** A7 map sourcing from TRM | **ADDRESSED (moot-superseded)** | T-418 validation §8 text-extracted DDI0464F locally (the stronger form of this ask); the survivor fact is "no register map", sourced via T-418 §8 / B7 pinned extraction (D3 limit stated). |
| **N2** watchdog/CodeSentry | **ADDRESSED** | §2.6 table: per-round wall-clock logging, round cap, no blind extension; fence scope logged, fault handled by §2.2 not read as Sentry signal. |
| **N3** auto-off | **ADDRESSED** | §2.6: continuous PTP/USB pacing, owner at camera, abort-over-idle; swap→install window explicitly deferred to the future swap card, not this ask. |
| **N4** no-two-section line | **ADDRESSED** | §3.2(f) verbatim carried. |
| **N5** T-418 negatives scoped | **ADDRESSED** | D1/D2/D4 scope language preserved (direct `BL`/literal/MOVW-MOVT only; computed/indirect/DMA/unheld stages not excluded); validator B3/B4 strengthenings carried. |

### (a) License

Within license everywhere. §4 licenses the SCAN and settles the GO/NO-GO, and "licenses nothing else: no descriptor write, no key write, no remap, no flash, no arming during normal use, nothing left armed after the session" (hook restored+verified every round). Validator D6 negative search confirmed. The hook-slot + output-buffer writes are the session's proven H12 mechanics under the §3.2(c) precise-read-only sentence — inside the license, not an expansion of it. The ask states Tier-3 gates (hash-pinned go, day-of attestation, owner at camera, `.brn` guard + C-3 re-guard, `SESSION_APPROVED`, fail-closed). No swap go, no build, no P2 arm anywhere in §4.

### (b) F3 fix real?

Yes. The go rule now requires the branch evidence: SMP is decided by inspecting the live blob field's bit 6 (A/B) rather than assuming `0x6040`, and NORMAL is a static-path inference gated on `gate=result=0` with no B marker — conditions that did not exist in the §10+P1 composition. No P1-positive path remains. The only surviving misread path is the new, smaller missed-B false-NORMAL residual (E2), whose downstream is a safe-refuse swap attempt, not a brick — a disclosed, bounded blind spot, not the unconditioned P1-positive error.

### (c) F2 fix real?

Yes. The phrase "settles everything" / "no further scanning" survives in T-420 only as the *removed/does-not-hold* form (§3.1 header, delete line, quoted replacement, §5 table, §6 E6 predicate); the operative §4 ask claims only "captures all §10-listed facts … settles the GO/NO-GO; licenses nothing else", with the in-session re-verification stated in both §3.1 and §4. R-final.b is confirmatory throughout. The frozen T-417 file retaining the old sentence is correct record-keeping (validated files are not edited post-PASS) provided the session card cites the delta, not the raw §5 (E1).

### (d) New issues since the HOLD

**E1 (must fix in card): cite the delta, not the frozen §5/§10.** The T-417 file still prints "needs no further scanning" (line 364) and the R-final.b targeted-pointer row. Any owner-facing card quoting §5/§10 must carry §3.1/§3.2(a–f) inline (or cite T-420 §3 as superseding), as T-420 §3 itself instructs ("the lead applies the delta … in the session card").

**E2 (must fix in card): name the missed-B false-GO consequence.** Validator D2(i): if mailbox `0x308` is overwritten between B's ack and the snapshot, the six words read as NORMAL and the static `0x6040` inference can false-GO; the design discloses the mechanism ("B can be missed — degrades to rows 3/4") but does not name the consequence. Suggested one line for the card: "A missed-B false-NORMAL can produce GO without CPU1 SMP-on evidence; the swap session's T-417 F6 safe-refuse bounds this to a wasted sitting (no flash). A GO is therefore 'no evidence of SMP-off', not a CPU1-observed proof." This is also the honest GO/NO-GO asymmetry the owner should decide on.

**E3 (must fix in card): the two §3 wording remainders.** (i) "Outside the pre-declared sets" is never enumerated (D2(ii)) — either enumerate the stale-mailbox value sets or strike the phrase; the executable rule ("any non-`0x308` mailbox = no B") is already exhaustive (180-combo check). (ii) §2.2 "(see §2.6)" for P2 must read §2.5 (§9 doc typo).

**E4 (must fix in card): cite harness counts honestly.** T-420 harness emits 77 lines (76 E-blocks + 1 regression), of which 3 are vacuous always-PASS placeholders (E1 `if False else True`, E3 `or True`, E4 `__doc__` guard) — i.e. 74 meaningful + regression + nested T-417 65/65. "76 checks (incl. regression)" understates by one and overstates meaningful coverage by three. The card must not cite "76" as evidence count without the validator's recount; recommend recount + placeholder removal before any number is cited to the owner (§9). No verdict impact: all 74 meaningful checks pass and all substantive mutants bite.

**E5 (should fix in card): snapshot-order model note.** The harness order list omits the trailing stability double-read (§2.2 places it after the leg). Substantive order (leg last among new-address reads) is correct; the session log should record the double-read as actually executed, not as modeled.

**E6 (must fix in card): supersession of the T-417 §3 go-rule foundation.** T-417 §3's DEN0013B four-requirement list (SCU-enable as a separate requirement, P1-satisfiable) was refuted for this core by T-418 V5/V6 and is replaced by T-420 §2.4. The §3 delta amends §5/§10 only, so the card must state explicitly that the operative go rule is T-420 §2.4 and T-417 §3's SCU requirement does not hold for the Cortex-A7 — otherwise an owner reading T-417 §3 + T-420 §4 gets two go rules. (Staleness note, not an error: T-419 §3.5's "PL1 RW / PL0 RW" parenthetical is superseded by the B5 correction + AGENTS.md `521970d` note; the card should use PL1 RW / PL0 no access if it cites that section.)

No other new issue. Limits properly carried: live values UNKNOWN until read; quiescent-snapshot assumption load-bearing (six reads non-atomic — without it a mid-A transient can transiently read as RELEASE-FAILED); gate writer/blob producers UNKNOWN (scoped negatives, computed/indirect/DMA/unheld stages not excluded); DDI0464F prose pinned extraction (§4 limit, sufficient per D3); L1 map hash-verified not re-measured (session must run in the same PL1 ThreadX context or re-confirm descriptors); author-harness mutants are arithmetic stand-ins backed by exact-word predicates (validator-audited substance passes the address/base gate — phrasing in §6 overstates the mechanism slightly, E4 covers the citation).

### (e) Owner ask crisp?

One read-only Tier-3 session, contents enumerated (§4: validated §10 scan with §3.2 amendments + six-address leg, separate buffer, LAST, §2.3 table + §2.4 rule), risk profile honestly stated (no remap → external-abort class absent; residual fault handled by LAST-separate-buffer + power-cycle + INCONCLUSIVE discipline; snapshot/timing limits disclosed), nothing armed afterward (hook restored+verified every round), Tier-3 gates restated (exact-hash-pinned go, day-of attestation, `.brn` guard, owner at camera, fail-closed, `SESSION_APPROVED` by lead only for this plan). With E1–E4/E6 carried, the ask is decidable without overclaim: it licenses the SCAN and settles GO/NO-GO, and says so in those words.

### Checklist (mission items 1–10, re-review scope)

1. Premises vs record — **PASS** (all HOLD premises re-checked; P1 premise withdrawn with ledger X118; validated grades cited correctly).
2. State runs in — **PASS** (CPU0 PL1 ThreadX map, L1-confirmed; quiescent-snapshot timing stated).
3. Conclusions vs evidence — **PASS with E2** (go rule follows from six words + attributes; missed-B false-GO named only after E2).
4. Controls/windows — **PASS** (double-reads, sentinel discipline, aborts fail closed; residency/confirmatory split per F2).
5. Misreadable outcomes — **PASS with E2/E3** (Row-5-first + explicit AMBIGUOUS + fault≠negative + heap-exclusion; missed-B + sets wording still to name).
6. Harness/emulator assumptions — **PASS with E4** (models labeled; meaningful-vs-vacuous recount owed before numbers are cited).
7. Hidden callers/dispatch — **PASS** (scoped negatives stated everywhere; census strengthened by B1/B3/B4).
8. Tier/rules — **PASS** (Tier-3 read-only session; `.brn`/go-pinning/restoration hooks restated; nothing armed).
9. Failure modes/recovery — **PASS** (leg table §2.7 complete; power-cycle recovery; no unrecoverable mode introduced; swap/flash headline unchanged from validated T-417).
10. Cost — **PASS** (offline census executed before the Tier-3 ask; P2 held as off-path fallback, not built).

## Could not check (and why)

- **Live six values / live branch** — runtime facts, unobservable offline; this is the session's purpose, not a review gap.
- **DDI0464F prose against a fresh TRM PDF pull** — offline discipline; pinned extraction (T-418 §8) accepted by both validators as sufficient for grading, per their stated limits.
- **Linear issue bodies** (`XHF-661` etc.) beyond the repo record — repo artifacts are primary evidence; Linear is lead-owned status and read-only for this role.
- **Full independent re-derivation of the six addresses/tables** — that is the validators' completed work (D1–D2, 141/141; B1–B7, 25/25); this re-review re-ran their scripts and spot-checked the delta/ask text, and does not re-litigate byte derivations.


---

## Sign-off (2026-12-14, post-owner-deltas, card @ `991d4c2`)

**Role:** `plan-critic`. **Date:** 2026-12-14. **Mode:** sign-off review of the final session card after the owner's two approved-in-principle deltas (T-421, validated PASS @ `4591d50`, M1–M6 CONFIRMED). Read the final card (`research/plans/2026-12-14-keyswap-session-card.md` @ `991d4c2`), the design as amended (`8f24446` + `ec1f923` + `4c7094e`), the T-421 validation, and the Owner decision delta text (T-411/XHF-652 comment). Harness + validator re-run at HEAD (T-420 101 + regression, T-417 65/65, T-177 41/41 per validation record; validator 98/99 pre-`991d4c2` E4 count fix, the one failure being the since-fixed stale "75" line — now 101 on the card, confirmed by grep).

**Verdict: SIGNED OFF.** The card is decision-ready for the go-request chain (payload build → its validation → go request with exact payload + driver hashes). No HOLD, no blocking edits.

### (a) The two deltas implemented faithfully — nothing more, nothing less

**Delta 1 (interrupt masking, owner's choice (a) vs (b)) — faithful.** The design picks (a) unmasked *with the evidence the owner required*: the five-op sweep inventory (`COUNTER_GUARD → DESC_CHECK_L1 → READ_LOOP_ALREADY_MAPPED → RESUME_STORE → TAIL_CALL_HOOK`), the (i)–(v) justification (guard is counter-only; descriptor check is already-mapped PL1 `LDR` + full-word compare; read loop is `LDR`s from mapped sections + `STR`s only to the output buffer, no page-table stores, no `TLBIMVA`, no `DCC*`, no CP15 writes, no CPSR dependency; resume store to output buffer; tail-call to hook), and the honest contrast: (b) is named and rejected for exactly the right reason (a "few MiB ⇒ ms masked" still needs the UNKNOWN timer unit to prove safety against F69's period; masked time 0 is the only unit-independent choice). The 7-field per-round wall-clock logging and the 30 s ceiling (FWVerify precedent `E3072530` = 30000 ms, re-derived from bytes) with breach ⇒ session abort, hook restored and verified, no retry — all present in design §2.2/§2.6/§2.7 and verbatim into the card. Finding F69 cited in the card's risk profile (kdeb-2 consumer `0x401EEDF4`, period 4,000,000 unit UNKNOWN, `cmdTaskInit` both arms). "Nothing more": removing CPSR save/restore along with `cpsid` is entailed by (a) (nothing masked, nothing to save) and matches the owner's "only the counter guard and the hook restore discipline remain."

**Delta 2 (key residency + priming) — faithful.** KEY-NOT-RESIDENT is its own pre-declared outcome row (sweep completes, zero PAGE/FRAGMENT, HEAP-only counts here; distinct from FAULT; meaning: no address captured, swap cannot proceed on this sitting's facts, recorded, swap decision waits, no write / no power cycle needed). The step was added on the owner's stated condition — and the condition checks out: the OlderVer refusal is the version gate's UI-drawer arm with no flash worker and no reboot (T-404 map, re-derived by M4), and the camera demonstrably stayed on through the PLAY check into the same-power-on mod attempt (XHF-612 round history; validator notes the round report itself is Linear-record, not repo-held — the code fact plus the owner-executed never-off discipline carry the protocol, which is honest). Priming sequence (genuine stock `3c1c6629…5d68` re-hashed by the validator, ~20 s staging+verify populating the page/fragment caches per the validated T-416 path, EXPECTED OlderVer, back out, cable in never powering off, prompt file removal, any unexpected dialog/hash/power change ⇒ NO SESSION) matches the design §4.1 and the card Step 0 word-for-word in substance (M6). The priming file is the genuine stock `FPUPDATE.DAT` (not a `.brn`), placed by the owner for the camera's own menu flow and removed before cable-in; the `.brn` ban, pre-flight guard, and day-of attestation are untouched.

### (b) The validator's notes carried honestly

- **Builder prescription (M1):** the design presents `cpsid`-freedom as a *prescription* to build without `mrs cpsr`/`cpsid if`/`msr cpsr_c` (the T-367 reference vehicle *does* mask; the delta removes those three steps), verified at the design-logic level with the byte-proof obligation on the future builder (CPSR census over the built image). That is the honest scoping: the card decides the architecture; the build validation must byte-prove the as-built payload. No overclaim of proof on bytes that do not exist yet.
- **Driver-discipline caveat (M2):** the harness `ceiling_decision` echoes the restored flag rather than enforcing restore; restore is driver discipline stated in text, and no driver exists yet to byte-prove. The card commits to it as session procedure ("aborts the session with the hook restored and verified") without claiming a harness proof. Honest.
- **M3 relabel, explicitly accepted:** T-417 §3.2(b) called a HEAP-only session "an abort (inconclusive scan)"; T-421 renames the *same action* (no address → swap waits, no write, no power cycle) to a completed-scan negative outcome, justified because a completed sweep with sentinel OK is data, not a probe failure. The epistemic label legitimately moves INCONCLUSIVE → negative. Accepted.
- **OTHER>4 reconciliation:** fixed at `4c7094e` (design §4.1 qualifier carries §3.2(b)'s OTHER rule into the RESIDENT row). The card's outcome bullet summarizes; the design is the operative spec. Carried.
- **Count corrections:** the design headline still understates by one (§1/§6 "100 E+G meaningful" vs the §6 block sum 101; harness prints 101) — non-load-bearing, direction-safe (understates), and the *card* (what the owner decides on) now states 101 + regression = 102 with the 75-count history explained. One-line nit for the lead at the next design touch; not a sign-off blocker.

### (c) Within license everywhere

The card requests ONE read-only Tier-3 session (Step 0 priming protocol + the validated §10 scan + the six-address GO/NO-GO leg, unmasked, 30 s-ceilinged) and "nothing beyond." It does NOT license the swap (explicit "separate Tier-3 go, only after you read the go/no-go evidence"), any build, any write beyond hook/output mechanics, or anything persistent; E1/E2/E6 carry-overs (re-verify wording, "GO = no evidence of SMP-off", supersessions) stand. The priming step — the camera's own menu reading the genuine stock file through its normal verify path, refusing before any worker — is inside the license precisely because the owner approved it as Delta 2. Writes remain hook slot + output buffer only; nothing armed afterward (hook restored + verified every round).

### (d) Decision-ready for the go-request chain

Yes. The card is approvable as the plan; the chain that follows is the standard one — payload build to the validated spec (Tier 1, validator sign-off, with the M1 builder obligations: CPSR census, write-set gate, hit-classifier note), then the go request naming the exact payload + driver hashes per go-pinning (any camera-side change voids it). Nothing in the card presumes those hashes exist yet; its close states the pinning rule explicitly.

### Residual risks (disclosed, not new, not blocking)

Live wall-clock behaviour (USB/PTP stalls vs the 30 s ceiling; hang-vs-slow disambiguation) and runtime cache residency post-priming are unmeasured until the sitting — that is what the session tests, with KEY-NOT-RESIDENT pre-declared as the negative. The watchdog unit stays UNKNOWN; unmasked is unit-independent for masking risk, and hang vectors are bounded by ceiling + power-cycle discipline, not proven. CPU1 preemption/race behaviour without masking is asserted by argument (preemption can only delay; output/counter are not ISR state), not measured — the session is the measurement.

— sign-off end.

---

## Sign-off (2026-12-14, post-driver-completion, pair payload `79f8e71d…` + driver `453f54a3…`)

**Role:** `plan-critic`. **Date:** 2026-12-14. **Mode:** driver-completion sign-off. Read the T-422 build (`8b48980`) + its validation FAIL/NOT READY (`f8e352c`, Failure X119), the T-423 completion (`e034d83`), and the T-423 re-validation PASS/READY (`b5697a1`, R1–R7 CONFIRMED, 44/44). Spot-checked at HEAD: SHAs recomputed (`453f54a3…`, `79f8e71d…` — both match the handoff), driver `--self-test` 20/20 + `--simulate` 3/3 re-run, validator 44/44 re-run, `run_one_round`/`restore_and_verify`/`guard`/`arm`/`wr` definitions + `main` round wiring + `SESSION_APPROVED` reset-in-`finally` read in the source; stale `max_entries_driver: 8` confirmed present in the git-ignored builder manifest (`build/payloads/t422_manifest.json:8`); the design's earlier count nit is now corrected (101 E+G + regression = 102 lines in §1/§6).

**Verdict: SIGNED OFF.** The exact pair (payload `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` + driver `453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f`) is decision-ready for the owner's go request, on the standing owner conditions (day-of card-state attestation including the Step-0 priming-file accounting, owner at the camera, hash-pinned go).

### The named chain, closed

- **Build validation WITH the M1 obligations — landed.** T-422 P2 CONFIRMED the byte-proof on the exact payload bytes: validator's own broad raw-word census (CPS/SPSR covered, zero hits over code `[0,284)` *and* all 320 B), own Capstone disassembly (mnemonic set contains zero CPSR ops), T-367 control finding exactly the 3 removed ops, injected-word mutant biting. P3 CONFIRMED (write-set `r0–r3/ip/pc` only, ABI/entry-path/S4 byte-exact, address/base mutants refusing `0xE0`). The payload has not moved since (hash-unchanged; T-423 carries the S4 proof forward and says so rather than silently redoing it). The builder-prescription caveat from the card sign-off is discharged for this artifact pair.
- **Failure X119 fix is real machinery, not docstring.** The T-422 skeleton's four absences are each present and *executed* on the round path: `run_one_round` runs image write + readback-verify → gadget arm → payload arm → 0x1008 triggers → capture → restore-and-verify per round in strict order with abort exits; the 7-field log takes real `time.time` (identity-checked) start/end with measured duration; the restore is CHECKED through the tool's real `_zp_restore` read-back comparison (forged payload-stage failure fails the round with `hook_restore=FAIL` + abort — the final-CHECK path the driver's own harness does *not* exercise, proven by the validator's mutant); the 30 s ceiling is enforced in the executed loop with the 30.0-continues / 30.5-aborts boundary and a 2-restore-call breach proof before abort; `guard` calls the real fail-closed `brn_guard` (0x1007/0x1008) and `arm` compares link generation at three points (both C-3 branches executed); `wr` refuses RECORD_HI/off-span with the readback compare; the 7-entry cap agrees driver/payload (8 refuses); `--run` refuses rc 2 pre-link on missing/wrong go.

### Observations honestly carried (not buried)

1. **Stale `max_entries_driver: 8` (git-ignored builder manifest).** Verified present. The go pin governs the operational cap at 7 (driver refusal + payload `bhs` agree); the go packet must cite 7 as authority and the builder should emit 7 on its next run. Non-blocking.
2. **Uncaught `LinkLost` traceback** (valid-go/no-camera path → rc 1 traceback instead of a clean `_fail`). Fail-closed in effect (`finally` resets `SESSION_APPROVED`, nothing armed) — but the go request must state it so the session log is not misread, per the lead's decision. Hygiene note, non-blocking.
3. **RFINAL as hit logging, not a leg** (`PHASES` lists it; `main` runs R0 → SWEEP → GONOGO → DOUBLEREAD with RFINAL realized as SWEEP hit-context logging — visible in the source comment). Matches the completion standard; the docstring's order sentence should say so. Minor, non-blocking.
4. **The validator's one-time correct-go `--run`.** Self-disclosed in the validation (§8): no camera connected, USB discovery found nothing, nothing sent, not repeated, script never re-executes it. Honest recordkeeping; no safety consequence; the validation's independence is not compromised by an explicitly disclosed manual check (its 44 checks are simulation-only).

### License

Unchanged from the card sign-off: the pair implements the licensed session (unmasked read vehicle, 7-field logging + ceiling, guard/re-guard, cap 7) and nothing beyond — read-only rounds, hook/output writes only, abort-closed, nothing armed afterward. No flash, no build/deploy, no swap.

### Residual (session-observable only)

USB/PTP pacing vs the 30 s ceiling, F69 servicing, the live L1 walk vs the held map, actual sweep hits (matcher proven, presence not), and the PTP format-filtering limit of the `.brn` sweep (owner attestation authoritative) — all pre-declared in the validations; single best next experiment is the live session itself under the owner's go.

— sign-off end.
