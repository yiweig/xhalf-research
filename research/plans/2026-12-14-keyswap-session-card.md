# The key-swap session card — the decision request (2026-12-14)

**For:** the owner's Tier-3 decision. **Status:** Rev 4 — the previous GO is SPENT (the T-424 pair's session ran and was
REFUSED at the first round — Failure X122, the REQ clobber — and is closed). **This card
now covers the T-426 FIXED pair — A FRESH GO IS REQUIRED and has not yet been requested:**
the sweep payload `468c6a1b…` (456 B, the clobber fix: the REQ relocated to the
writer-safe span, the distinct E1/E2/E3 refusals, the rewrite discipline) + the sweep
driver `753daba4…` — validated PASS (`63c4ec3`) and the critic's fix sign-off
(`fdee182`) conditional on the lead's F1–F3 (APPLIED). The six-address go/no-go leg is unchanged
(the payload `79f8e71d…` + the driver `453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f`
@ `e034d83` — validated, signed off). **The stock file stays on the card through the
session.** Nothing beyond the one session is licensed.

---

## The ask

**Approve ONE read-only Tier-3 session at the camera — or decline.** No swap, no build,
nothing armed, nothing persistent. The session captures the scan facts and settles the
go/no-go; every later step remains its own owner-gated decision.

## Step 0 — priming (before the cable, same power-on)

Card holds `EnablePTPAP.txt` + genuine stock `FPUPDATE.DAT` (hash-verified
`3c1c6629…5d68`); no `.brn` of any name. Navigate to firmware update; wait ~20 s
staging + verify (the key read into page/fragment cache per T-416); receive the
EXPECTED OlderVer warning (no flash worker; the camera stays on); back out; **cable in
with the camera never powering off**. **The stock `FPUPDATE.DAT` STAYS on the card
through the session** (the owner's procedure change, 2026-12-14: removing it
mid-sitting means pulling the card with the camera on — on this body possibly the
battery/card door and a power cut, which would void the priming; the file is not
`.brn`, not `firmware*`, only acts on a menu-started update, and is refused as
same-version anyway) — **removed only after the final power-off, and the day-of
attestation covers `FPUPDATE.DAT` present during the session.**
**Any unexpected dialog, hash mismatch, or power-state change ⇒ NO SESSION.**

## The session (one sitting)

The proven H12 one-shot read vehicle delivers, in this order
(`R0 → sweep → Rfinal → RESTORE → GONOGO → DOUBLEREAD` — the go/no-go leg last among
new-address reads; the double-read the stability repeat). **All read rounds run
UNMASKED** (decision (a) with the §2.2 evidence: the counter guard + descriptor
checks + already-mapped reads only; no `cpsid`, CPSR untouched; the payload inherits the
host task's interrupt state so the boot-armed watchdog F69 keeps its timer serviced).
**The driver logs wall-clock start/end/duration + status/count/sentinel/resume/
hook-restore per round; a 30 s per-round ceiling (the FWVerify 30 s precedent) aborts
the session with the hook restored and verified.** The vehicle delivers:

1. **The §10 scan** (the validated T-417 design's proposal): the key page's physical
   address / L1 index / residency, the fragment-cache entry-0 state, and the
   neighboring structures the swap design needs.
2. **The go/no-go leg** (the designed + validated T-420): the six-address read — the
   gate `0x40E48C2C`, the result `0x40E48C30`, blob A's ACTLR `0x40E48D20`, the state
   byte `0x40E48D58`, the mailbox `0x5FC04000`, blob B's ACTLR `0x5FC041B0`.

**Writes: the hook slot and the output buffer only** — the proven H12 mechanics.
**Nothing stays armed afterward**; the driver returns fail-closed as always.

**Sweep payload + declared numbers (T-424):** 2 MiB chunk per round
(62 rounds over 124 MiB, exact); PEM/DER matching in the payload;
per-round ~0.25 s est. (payload scan + ~21 ms measured overhead);
sweep ~15 s; sitting ~5–15 min incl. priming. **The lead's host-script timeout is PINNED at
≥ 1800 s in the session plan — never below the declared sitting total (the X121
lesson, made structural).** The
six-address leg (`79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` + driver `453f54a347252090b5c22c6ff5e29bd9069e6a312fd0cc1479b296a47478604f`) is unchanged; **the sweep pair (T-426, the clobber fix): the payload `468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` (456 B) + the driver `753daba43e059b12928e45ce915258e4feb9dfd3bbb959b341c7e6bceecf0522`** — the REQ relocated to the writer-safe span, the distinct E1/E2/E3 refusals, the rewrite discipline.

## What it settles

- **The go/no-go**, per the validated Row-5-first interpretation table:
  - result==1 ⇒ RESTORE-A ran ⇒ CPU1's live ACTLR = the blob-A field — read its bit 6;
  - the mailbox == `0x308` ⇒ RESTORE-B ran ⇒ the blob-B field — read its bit 6;
  - the clean triple (gate==0, result==0, no B marker) ⇒ **the NORMAL path ran — the
    static `ACTLR=0x6040` chain (SMP=1) holds**;
  - gate≠0 & result==0 ⇒ RELEASE-FAILED; any other combination (`gate==0&result==1`,
    `result∉{0,1}`, both markers) ⇒ **AMBIGUOUS — the raw values recorded, no inference**.
  - **The go rule (per the Cortex-A7's own TRM, DDI0464F): GO iff live CPU1 SMP=1 AND
    CPU0 SMP=1 AND the target mapping shareable/cacheable. No SCU bit exists to read.**
  - The one bounded limit, named plainly: **"GO = no evidence of SMP-off"** — a missed
    restore-B marker could read as NORMAL; a false GO would make the eventual swap
    *refuse* (the verify fails), never make it unsafe.
- **The scan facts:** the key page's address and residency for the swap design's
  payload leg.
- **The PEM/B64 merge rule (the critic's F1, pre-declared before the ≤4 qualifier):**
  a PEM-header candidate followed by its base64-DER continuation in the same block
  counts as **ONE candidate** (the executable "both" per the C2 ruling), never two —
  a single resident key cannot spuriously trip the >4 OTHER-abort.
- **NO HIT: not resident OR live matcher failure (undistinguished)** (the owner's
  grading rule, added before the sitting, 2026-12-14): a full sweep with zero
  PAGE/FRAGMENT hits. **NOT a clean KEY-NOT-RESIDENT** — there is no live positive
  control (the payload's descriptor gate admits only the Linux window, which the APP
  cannot write), so "not resident" and "the live matcher failed" cannot be
  distinguished from a zero-hit sweep alone. Hits are reported as candidate PAs with
  their pattern class; the 26/24/32 B exact matches stand as the evidence.

## What it does NOT license

The swap itself (a separate Tier-3 go, only after you read the go/no-go evidence this
session captures); any build; any write beyond the proven hook/output mechanics;
anything persistent. This card's go, if given, names the exact driver + payload hashes;
any camera-side change voids it.

## The honest bounds (the critic's edits, applied on this card)

- **The operative wording (E1):** the swap session — whenever it is later proposed —
  **re-verifies its own per-boot-volatile addresses in-session**. The frozen T-417
  design correctly keeps its earlier historical text as a record; this card's wording
  is the operative one.
- **The honest counts (E4):** the harness at T-421 runs **101 meaningful E+G blocks
  + the regression gate = 102 PASS lines (the nested T-417 65/65)** — the earlier
  75-count was the pre-T-421 state (the three vacuous placeholders removed at
  `ec1f923`); the T-421 recount is conservative by one (validated `4591d50`).
- **The supersessions (E6):** T-420 §2.4 **supersedes** T-417 §3's refuted SCU
  requirement (Failure X118 — the A7 has no external SCU registers; the A9-lineage
  probe was withdrawn); T-419 §3.5's AP gloss is **superseded** by its validation's B5
  and the standing AGENTS.md decoder note (`AP=001` under AFE=1 = PL1 RW / PL0 no
  access).

## The risk profile

- **No remap for the go/no-go leg:** all six addresses are PL1 RW identity-mapped on
  CPU0's live L1 — no faulting read is expected.
- **The fault discipline anyway:** the leg runs last, in its own buffer; **a fault is
  INCONCLUSIVE, never negative**; the hang class (a repeated fault spins) is
  power-cycle recoverable per the validated fault map.
- **The H12 vehicle's standing gates:** the counter guard, the MMU pins, the full-word
  L1 checks, the COLDDATA safety `[0x000,0x400)`, the hook RMW restore verified; the
  watchdog/auto-off wall-clock bounds on the sitting; CodeSentry's fence respected
  (these are data reads, outside the code fence).
- **The standing rules restated:** the `.brn` ban; the no-opening rule; the day-of
  card-state attestation — **covering the stock `FPUPDATE.DAT` present during the
  session**; nothing runs without your explicit go for this exact session.
- **Finding F69 (the boot-armed software watchdog, the kdeb-2 consumer `0x401EEDF4`,
  the timer period 4,000,000 unit UNKNOWN, `cmdTaskInit` both arms):** the unmasked
  reads keep its interrupt tick serviced. A per-round 30 s ceiling breach
  (hang/interrupt storm) aborts the session with the hook restored; masked time is 0,
  so no timer-starvation window exists.

## The evidence trail (every load-bearing claim validated)

| Component | Status | Evidence |
|---|---|---|
| The key-swap payload design (the both-layer swap; the C'-style remap; the signing pipeline; the flash leg with the boot-loop headline first and the power-cycle-before-revert ordering) | validated PASS | T-417 @ `67888a8`; the validation + re-validation @ `6f8161d` |
| The key's life facts (the fragment-only file; the 65-sharer fragment; the read path; the not-durable page cache) | validated PASS | T-416 @ `afd1d34`; the validation @ `12481d3` |
| The verifier-side byte facts (the ACTLR static chain; the fastboot branch; the boot-ROM censuses) | CONFIRMED | T-418 @ `3e2c79d`; the validation @ `44da578` (the P1 sketch refuted — Failure X118) |
| The go/no-go facts (the six addresses; the interpretation table; the no-remap finding; the A7 SMP rule) | validated PASS | T-419 @ `de3a56d`; the validation @ `f1f1f1b` |
| The go/no-go leg's design + the §10 scan composition + the T-417 delta | validated PASS | T-420 @ `ec1f923`; the validation @ `d6fab4a` |
| The gate trail | two critiques passed | `fa7bb22` (HOLD, 12 findings) → the fix chain → `1aa5a34` (PRESENT WITH EDITS, the dispositions verified) |

The three validation catches of the whole route honestly in the ledger: X116, X117,
X118 — each caught offline, before a single camera minute was spent on it.

---

*The camera remains untouched stock. Nothing on this card runs without your explicit go
for this exact session; the driver + payload hashes will be pinned in the session log
before the first round, per the go-pinning rule.*
