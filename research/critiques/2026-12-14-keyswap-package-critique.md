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
