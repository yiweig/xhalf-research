# T-348 — the RAM-persistence marker round: the PLAN (owner direction 2026-12-07 §1)

**Task:** T-348 (Linear `XHF-582`) · **Author:** research lead · **Date:** 2026-12-07
**Status: PLAN PLUS VALIDATION ONLY.** No live run without the owner's explicit go plus the
day-of card attestation, the owner at the camera. No new payload code; no arming; no hooks;
no fix work.

> **Dated amendment 2026-12-07 (from T-349, XHF-581's successor check — the validation's
> prescribed fixes; the pre-amendment package is sealed at commit `ce20015`,
> plan SHA `5f526771…`, driver SHA `f5ec28e8…`):** (1) the plan's §3 wording now names the
> `.brn` guard's own validated `0x1007`/`0x1008` sweeps (the earlier "no `0x1008`" was
> wrong); (2) the placement-era citation corrected (§27 on); (3) the outcome-1 wording
> disambiguated from the outcome-2 differential; (4) the `0x124A` conflation corrected;
> (5) the DRIVER's read shape fixed per the validator's D1 demonstration (the raw
> `Link.read16` returns the 5-word reply; the driver now slices `params[1:5]` exactly as
> the validated adapter does). The validation verdict on the pre-fix package: NOT READY,
> safe but unsound (D1 was fail-closed dead-on-arrival); this amendment implements its
> minimal-fix prescription.

**The trigger for this task (owner hand-checks, 2026-12-07, recorded on XHF-580/XHF-572):**
Gate 0 (a) of the T-346 plan **FAILED** — attaching the cable puts the camera in USB mode,
in which it cannot take photos, enter lever review, or do anything else. The T-346 design
(H12 running *during* lever review) is impossible as designed. The unplug check is
INCONCLUSIVE (the return to the shooting screen is fast enough that an APP restart cannot
be ruled out by eye). **This wall affects the whole phase plan, not just this bug: any RAM
test of a UI change faces it. The question that now decides the route: does RAM survive
leaving USB mode?**

---

## 1. The question, and what each answer means

- **RAM persists across USB-mode exit** → the install-unplug-test pattern works: H12
  installs while connected; the owner unplugs, exercises the UI normally (a shot, a lever
  review), re-plugs; the host reads what was logged. Route (i) proceeds as the owner's §2
  sink-logger redesign (the patch-engineer's, with the full gate set, on the owner's
  separate go). This pattern becomes the RAM test bench for the eventual fix.
- **RAM does not persist** (or the result is ambiguous beyond a next discriminator) →
  stop and report; the RAM-test stage of the phase plan needs rethinking before any
  route continues (the owner's §3).

## 2. The location (owner rule: a 16-byte window scratch, offset >= 0x400, previously used safely, backed up first)

**Primary: window offset `0x9FE`, VA `0x40E4E900` — the T-236 placement block A.**

| Safety citation | Source |
|---|---|
| Chosen and justified by T-236 (4-aligned VA; the whole span inside the window; above the no-write zone) | `tools/h12/sidc-payload.py` lines 120–124 (`PLACE_VA = 0x40E4E900`; `RECORD_HI = 0x400` — the tool refuses any write below 0x400) |
| **Written safely across the armed sessions**: every armed round's P1 writes its payload blocks here via the same 16-byte `0x1027` write this round uses | the runbook's armed sessions from §27 on (the placement era; amended per T-349) |
| **Read for freshness by every pre-flight** — the camera leaves it alone between rounds: "the placement region read as stable zero-fill" (runbook §27 era; amended per T-349); "the placement stable/all-zero" (S36) | the runbook's P0 baselines |
| Values **hold within a session** — a round's end state: "the output region still holding the capture (power-cycle-volatile)" (S29) | runbook §29 |
| The offset `0x9FE >= 0x400` satisfies the no-write rule | the tool's `need(RO_A_OFF >= RECORD_HI)` class of checks |

**Auxiliary (OPTIONAL, flagged as an addition beyond the direction's minimum — the owner
may strike it): a second 16-byte marker at window offset `0xBFE`, VA `0x40E4EB00` — the
T-245 live-proven output block.** Same op class, same round, same restore. Its purpose: if
outcome 2 (ambiguous) hits, "M2 lost at one location but intact at the other" is a sharp
region-reuse-vs-restart discriminator, obtained in the same round at zero extra risk.
Both locations are read/written with the validated `link.read16`/`link.write16`
(op `0x1027` Send/Write), and **both are backed up before any write and restored after
the read**.

**What the prior evidence does NOT show (stated honestly):** every prior inter-session gap
included a power cycle or a long auto-off — the zero-fresh placement read at the next
session's P0 is therefore consistent with BOTH "the camera re-zeroes it on mode
transitions" and "the sessions' power cycles cleared it". **That is exactly the ambiguity
this round resolves: the unplug→use→replug arc here involves NO power cycle.**

## 3. The round protocol (the owner's design, verbatim structure; ~6 minutes)

0. **Pre-flight (fail-closed before):** the day-of card attestation (no `.brn` of any
   name; `EnablePTPAP.txt` at the root) recorded by the owner; Image Capture and Photos
   quit, `icdd` stopped; the driver starts `SESSION_APPROVED=False`, requires
   `--run --go <the go string>`, then connects, opens the session and runs the **`.brn`
   guard** (`brn_guard` — the PTP card-store enumeration + the GetObjectInfo sweep,
   fail-closed; the standing AGENTS rule applies even though this round arms nothing).
1. **Backup:** read the 16 bytes at `0x9FE` (and `0xBFE` if the auxiliary is kept);
   record them (expected: zero-fill per the freshness records — backed up regardless).
2. **Control (while connected):** write **M1** (a distinct 4-word pattern); read back and
   verify; **wait the stated fixed interval — 120 seconds — still in USB mode**; read
   again and verify M1 intact. *Expected per prior evidence: values hold across
   minutes-long in-session gaps (S29's held end state; S36's multi-minute round), so the
   control should PASS; a failure is the "control fails" outcome (the location is
   unsuitable → re-plan with another).*
3. **Test:** write **M2** (a second distinct pattern); read back and verify.
4. **The owner's arc (no host involvement):** unplug; **shoot once with Classic
   Negative as the current film sim; enter lever review once**; re-plug; signal the
   host (the driver waits at a prompt).
5. **Reconnect + read:** the driver re-finds the camera, opens a fresh session, re-runs
   the `.brn` guard, and reads the location(s).
6. **Restore + verify (fail-closed after):** write the backed-up contents back; read
   and verify byte-for-byte; the driver returns to `SESSION_APPROVED=False`.

The driver never sends ops `0x1021–0x1026`; never writes below window offset `0x400`;
sends no arming or payload requests and fires no card events — the trigger machinery is not
used at all. **The only object requests are the `.brn` guard's own validated `0x1007`/
`0x1008` listing sweeps** (the guard is the standing pre-flight; amended per T-349 — the
earlier "no `0x1008`" wording was wrong). It aborts restore-first on any failed gate.

## 4. The pre-declared outcomes (owner, verbatim) — with the next discriminators pre-named

- **M2 intact** (at the primary location, AND at the auxiliary too if it is kept —
  any loss moves the reading to outcome 2): RAM persists across
  USB-mode exit → proceed to §2 of the owner's direction (the sink-logger redesign;
  patch-engineer, artifacts only, full gate set, **no work until the owner's go**).
- **M2 lost or changed, with the control intact: AMBIGUOUS — do NOT conclude "restart".**
  Report it, and propose the next discriminator. Pre-named here (in order of preference):
  1. **The pool-head boot fingerprints:** the free/in-use head words at window offset
     `0x123A` (the `0x124A` block is the VFS hook-slot baseline, a different object —
     conflation amended per T-349) are per-boot state (S49 recorded the fresh-boot free-head contract
     at the pool-base value `0x40E62C58`; every session's P0 logs its heads). A restart
     re-seeds them to the boot fingerprint; a mode transition likely does not. Read the
     heads in step 1 (before unplug) and again in step 5 (after replug): heads at fresh
     boot values AND M2 gone → restart-leaning; heads unchanged AND M2 gone →
     region-reuse-leaning. (Still reported as ambiguous-leaning, never as "restart
     proven".)
  2. **The auxiliary marker's differential** (if kept): lost-at-one/intact-at-the-other
     is region reuse, not a restart.
  3. **A repeat round with a different region class** (a fresh location choice, re-planned).
- **Control fails:** the location is unsuitable → pick another, re-plan.
- **Any read (or write) fails: INCONCLUSIVE** — attempt the restore, report, stop.

## 5. The standing live rules (owner, verbatim)

The owner's explicit go plus the day-of card attestation (no `.brn` of any name;
`EnablePTPAP.txt` at the root), the owner at the camera · no ops `0x1021–0x1026` · no
writes to `[0x000, 0x400)` · quit Image Capture and Photos, stop `icdd` · fail-closed
drivers before and after · restore-verify.

## 6. The stop rules

Any failed gate (the guard, a read/write code, a readback mismatch, the control) →
attempt the restore, verify, stop, report. The outcome table is pre-declared; no
improvisation past it. If the result is ambiguous: report + the discriminator proposal;
**if RAM does not persist (per the outcomes): stop — the phase plan needs rethinking
before any route continues.**

## 7. What this plan does NOT do

No live run; no §2 sink-logger work (gated on this round's outcome-1 AND the owner's go);
no patch, no image, no flash; no new film sims, aspect ratios or raw; nothing past
`0x10000`; no RawCBoot; no UART. The T-346 plan and the T-347 validation stay on record
as history.

## 8. The driver (fail-closed; PLAN-stage artifact, never run without the go)

`scripts/disassembly/t348_marker_round.py`: a thin driver importing only the validated
module (`tools/h12/sidc-payload.py`, SHA `5cc2c9b5…`): `Link`/`reconnect`,
`read16`/`write16` (op 0x1027), `brn_guard`. Gates: `SESSION_APPROVED=False` default;
`--run` refused without `--go` matching the exact go string; the `.brn` guard before
anything and again after the replug (fresh session); the backup before any write; the
offset assertions (`>= 0x400`); the restore-first abort path; the outcome classification
printed per the pre-declared table; `--self-test` (constants only, no USB).

## 9. For the independent validator (T-349)

Validate THIS document and the driver against their sealed SHAs: (1) the location
citations — that the runbook/tool say what §2 claims (the placement block's fresh/stable
records; the T-236 placement; `RECORD_HI=0x400`; the S29 held end state); (2) the protocol's
fidelity to the owner's design (the four outcomes verbatim; the no-power-cycle novelty
honestly stated); (3) the driver's fail-closed gates (read it against the tool's
`read16`/`write16`/`brn_guard` signatures; the ops actually used — 0x1027 only + the PTP
session ops; nothing below `0x400`; no arming paths reachable); (4) the pre-named
discriminators' citations (the pool-head boot fingerprints; S49's contract value); (5) that
no step writes anything the standing rules forbid, and that the auxiliary marker is
clearly flagged as optional. Return PASS/FAIL/INCONCLUSIVE per item; do not promote.
