# Plan-critic critique — T-377 first-flashed-mod flash plan (the Tier-3 request's core)

**Assignment:** the plan-critic gate (AGENTS.md "Plan-critic gate": every Tier-3 proposal
before it reaches the owner) — evaluate the T-377 flash plan as the basis for the owner's
Tier-3 flash decision on the project's **first flash**: does the plan ask the right question,
rest on checked premises, and can it misread its own outcome?

**Reviewed record (read in full, read-only):**

- `research/plans/2026-12-11-t377-flash-plan.md` @ `8af8c00` (52 lines) — the plan under review
- `research/validation/T-396-flash-readiness.md` @ `fdb0801` (150 lines) — executed-verifier
  re-review, READY WITH CONDITIONS on both exact hashes
- `research/images/T-396-both-images.md` @ `041bf6b` — the build (round-trip, diff maps,
  gate matrix, protected regions)
- `research/disassembly/T-392-version-comparison.md` @ `34bcf63` + `research/validation/T-393.md`
  @ `dbb75d6` — SAME-VERSION-REFUSES, offer blindness, mutants
- `research/disassembly/T-395-currver-readers.md` @ `db1d79a` — the CurrVer readers census
- `research/disassembly/T-377-settings-label-census.md` (§12, the OFF→ON census) +
  `research/images/T-388-auto-power-off-on.md` — the edit's provenance (1F 01 → 69 03, ID 287 → 873)
- `research/validation/T-377-flash-readiness.md` @ `412fa79` + `research/validation/T-391-rom-leg.md`
  @ `47cc054` — the executed-verifier arc and the ROM-leg bound
- `research/disassembly/T-119-official-update-authentication.md` (§7.1, §9 — the updater's
  sequential writes, no rollback, 3-attempt retry, partial-update UNKNOWN) and
  `research/icatch/T-064-early-boot-recovery.md` (C2 — the owner's manual: a failed update may
  leave the camera inoperable; rollback impossible)
- Linear XHF-612 (T-377, incl. the owner's 2026-12-11 decisions comment: version space, PLAY
  redesign, ROM-leg acceptance, chain), XHF-632 (T-396, incl. the protected-region refinement
  note), XHF-631 (T-395), XHF-629 (T-393), XHF-27 (H13 — CONFIRMED-static, not live-demonstrated)
- `research/checkpoints/2026-12-11-checkpoint-4.md` (§1.1, the F119 / CodeSentry ordering note)
- Prior critiques in this chain: `2026-12-11-f120-promotion-retrospective.md`,
  `2026-12-11-t379-fix-design-critique.md`, `2026-12-11-t380-lever-identity-plan-critique.md`,
  `2026-12-11-t390-rehunt-design-critique.md` — used as premise obligations, not re-litigated

**Mode:** read-only (repository + Linear reads). No camera, no live run, no Linear write, no
re-validation suite (the critic reviews; the validator validates — T-396's executed verifier
stands on its own subprocess reproduction). One premise check was done by the critic and is
recorded here because the plan's safety depends on it: a read-only `shasum -a 256` of the two
git-ignored build images and the stock container on disk — all three match the hashes in
`T-396-both-images.md` §0/§11 and in the plan's table exactly (`55528d6f…8bca`,
`2e6e6d6c…f469`, stock `3c1c6629…5d68`, each 165,795,434 B). No other test was re-run.
This document is the only output.

---

## Verdict: PROCEED WITH CHANGES — do not send this plan to the owner as-is

The plan is **fundamentally sound and should be the basis of the Tier-3 request** — it is not
a different-direction problem and not a REWORK. The question it asks is the right one (prove
the patch → build → flash pipeline end to end with the smallest visible APP data change, with
a validated recovery), the images it names are the right images (byte-clean diffs, protected
regions untouched, executed verifier stock == mod == revert with a biting negative control,
the ROM-leg bound owner-accepted with its completeness argument), the version ladder is
correctly derived from the validated gate, and the PLAY-check redesign is the right live
confirmation of the static SAME-VERSION-REFUSES finding. The chain behind it — census →
build → executed-verifier re-review → readers census → this plan — is the strongest chain
the project has built, and the plan carries most of it honestly.

But as written, the plan **cannot be safely acted on by the owner at the camera**, for one
blocking reason and a set of bounded ones. The blocking reason: **the gating PLAY check is
not bound to any file.** The stock file it must use is named only as "the stock 2.00.06
`FPUPDATE.DAT`" — no hash, no size, no provenance, no instruction to verify it — while the
record proves that the two *other* files in play (the mod and the revert) both **pass** the
gate from stock. A wrong file on the card therefore does not produce a wrong refusal; it
produces a successful flash of the mod or the revert *inside the gate that was supposed to
protect the flash*, and the plan's pre-declared reading ("it updated, so the model is
refuted") would then be exactly wrong. The remaining findings are the outcome-table
completeness the first flash needs (post-install boot loop, verification failure, revert
failure), an H13 / mid-flash recovery statement that over-promises against the standing
record, a missing flash-form card attestation, and a handful of visible-effect wordings that
could make the owner misread a successful flash as a failure (or vice versa). Every one of
them is a Tier-0 edit to the plan text; none needs new evidence work, a new build, or a
re-review. With the P0/P1 edits landed and answered in writing by the lead, this plan
should proceed to the owner's Tier-3 decision without further critique of its direction.

**The single most important edit (blocking): bind the PLAY gate to the exact stock file and
the exact OlderVer predicate.** Add the stock SHA-256
`3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (165,795,434 B,
`firmware/original/2.00/FPUPDATE.DAT`), require a host-side hash verification before the
copy, require the offer to read `2.0006` (any other offer version = wrong file, STOP), and
restate the PASS as *the OlderVer refusal screen specifically* — any other refusal, no
offer, or no PLAY response is INCONCLUSIVE/STOP, not "proceed". Until that edit lands, the
gate that protects the whole flash is a gate with no keyhole.

> **Risk headline (checklist item 9 — recoverable by none of the named recoveries):**
> the one failure this plan cannot recover from is the **verifier-rejection boot loop**:
> a verifier mismatch at APP load takes `"reboot" → [0x1000003C]=1` or `"can't recovery" →
> assert` with **no APP init this boot** (T-336 §5; T-377 validation §4; T-396 §3). A power
> cycle / battery pull reboots into the same rejected APP; the update menu lives in the APP
> and is unreachable; H13 rescues a *first-stage load* failure, not an APP its verifier
> rejects (T-396 §3). That is the stake of the owner-accepted ROM-leg bound, and the plan
> currently buries it in a mid-document bullet. It belongs at the top of the Tier-3 request,
> in those words, so the owner accepts the bound knowing its price.

---

## What the plan gets right (stress the strengths)

- **The hashes in the table are exact and are the validated ones.** Mod
  `55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca` (7 bytes / 5 runs)
  and revert `2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469`
  (4 bytes / 4 runs) match T-396's build and T-396's re-review byte for byte — the critic
  re-hashed the on-disk images read-only and they match (see Mode). The diff classes, the
  `0x1FC` correction words, the protected-region identity and the zero sums are all
  correctly carried from the build/validation rather than re-asserted.
- **The PLAY redesign is the correct live confirmation, and its two outcomes are the
  owner's.** The earlier offer-only hand check was a proven false green (T-392 §4–§5,
  T-393 check 3: the offer does no version comparison). Pressing PLAY on the stock file
  exercises the install gate the static finding actually proves, and the plan pre-declares
  both branches (refusal → proceed; actual update → identical stock reinstalls, STOP, model
  refuted — XHF-612, owner's 2026-12-11 decisions). That is the pre-declaration discipline
  working as designed; the findings below are about *sharpening* the predicate, not replacing it.
- **The ROM-leg bound is carried, not hidden.** The plan states the bound, its completeness
  argument (unmodified first stage; updater-maintained header checksum; APP-bytes-only at
  stock size; identical-input daily boots), and that it is the owner-accepted residual
  (T-391's INCONCLUSIVE, T-396 §2, XHF-612 decision 3). An honest plan for a first flash
  must carry its undecided half in the open; this one does — it needs the stake moved to
  the top (see headline), not the bound re-litigated.
- **The census recommendation is presented as a recommendation.** "The lead's recommendation
  is to leave them unbumped for the minimal diff" (plan §17) correctly attributes the
  consistency call instead of presenting the 2.0006 self-reports as a settled fact — the
  finding below (F10) is only that the option's *cost* and the owner's *choice* are unstated.
- **The visible-effect section does not promise a version page the bytes do not build.**
  The plan correctly states the version-up screen shows major.minor only and that the
  rev-bearing string is the offer line reading the candidate file (T-395 §4.2–§4.3). The
  one wording slip ("reboots into 2.00.07", F8) is the exception, not the pattern.
- **Tier and go-pinning are correctly invoked.** Tier 3 for the first flash of a new image
  class, the go pinned to exact hashes with any image change voiding the request, the
  first stage and NAND header never touched, stop-and-report with no blind retry — all
  correct in form; the findings are about making the pin *operable* at the card.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. "P0" = blocks the owner
go; "P1" = must fix before the owner go; "P2" = must fix before the owner go (same pass);
"P3" = hygiene, fix in the same pass.

### F1 (P0, blocking) — The PLAY gate's file is unbound: no stock hash, no size, no provenance, no verify step — and the wrong file flashes successfully inside the gate (Q2)

**Evidence.**

- The plan's PLAY setup (`research/plans/2026-12-11-t377-flash-plan.md:25`): "the **stock
  2.00.06 `FPUPDATE.DAT`** copied to the card". No SHA-256, no size, no source path, no
  instruction to verify anything. The two built images are bound by hash in the table
  (`:9-10`) and by truncated hash in the operative steps (`:41`, `:43`); the third file
  in the sequence — the one whose identity the entire gate depends on — is bound by nothing.
- The stock identity is fully established in the record and was omitted: `firmware/original/
  2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256
  `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`
  (`T-396-both-images.md` §1; `T-388-auto-power-off-on.md` §1; re-hashed read-only by this
  critic — matches). The builder's round-trip proofs are anchored to it; the owner's
  current camera state (stock 2.00.06) is attested against it.
- The consequence of a wrong file is not a wrong refusal — it is a successful unintended
  flash. The validated gate matrix (T-396 §8, from the actual instruction words):
  stock(6) → mod(7) **OK**, stock(6) → revert(8) **OK**. So if the owner copies the mod
  file for the PLAY check, the camera installs the mod; if the revert file, it installs
  stock-behaviour at 2.00.08 and consumes the ladder (the mod would then refuse). In both
  cases the plan's pre-declared reading ("if it updates instead: it reinstalls the identical
  stock… STOP — the version model is treated as REFUTED") is *exactly backwards*: the model
  would be confirmed and the camera would already be flashed. The gate as written cannot
  distinguish "model refuted" from "wrong file copied".

**Suggested change (required for the gate).** Bind the PLAY file as strictly as the built
images:

> **The PLAY file is the stock container, pinned:** `firmware/original/2.00/FPUPDATE.DAT`,
> 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.
> Before copying, hash-verify the host file (`shasum -a 256` or equivalent) against that
> value; copy it to the card as `FPUPDATE.DAT`; the card must hold exactly that one
> `FPUPDATE.DAT` and nothing else (see F6). The offer must then read
> `Update to FW Ver.2.0006` — **any other offer version (2.0007 / 2.0008) or any offer
> failure means the wrong file is on the card: STOP, remove it, re-verify, do not press
> PLAY.** If the stock hash cannot be verified, the PLAY check does not run.

The offer-line cross-check costs nothing and turns the most dangerous confusion (mod file
mistaken for stock) into a detectable one at the screen, before PLAY.

### F2 (P0, blocking) — The PLAY PASS predicate is "any refusal"; only the OlderVer refusal proves the version model (Q1)

**Evidence.**

- The plan (`:27-28`): "**Expected: the OlderVer REFUSAL**… Back out; remove the file.
  **Proceed**…" and "**If it updates instead:** … STOP". Every non-update outcome is filed
  as the OlderVer refusal. But `SetupMenuVersionUpCheck` runs environment pre-checks
  *before* the version compare — high temperature, battery, card, file existence,
  project/model (T-392 §3) — and the offer path itself can fail before any check
  (verifier status ≠ 2, SD-card flag, project mismatch — T-392 §5, T-393 check 3). A
  refusal from any of those, a corrupted copy, a card the camera does not like, or a PLAY
  press that reaches no state machine at all would all be filed by the plan as "version
  model confirmed live, proceed to flash" — when in fact nothing about the version gate
  was exercised.
- The record does name the specific refusal: the `OlderVer` branch (`bls 0x4048624C`,
  return 1, log label `"…eErr:%d(OlderVer), eStage:%d"` at `0x40BABFA3`, T-392 §3.3),
  the Fail drawer (`0x4058F254`) in `FUN_404869CC`, and the state-machine branch to
  message `0xF6000032` (T-392 §4). The plan never tells the owner what screen / message /
  error to expect or to record, so the owner cannot distinguish the gating refusal from
  any other.

**Suggested change.** Restate the PLAY outcomes with the predicate narrowed to the named
branch, and give the owner a recording instruction:

> **PASS (proceed):** the OlderVer refusal — the fail/OlderVer screen (message
> `0xF6000032` family). Record the exact screen text / error shown (photo or verbatim
> note) in the session record. **Any other outcome — a different error, no offer, PLAY
> doing nothing, or an update that fails mid-way — is INCONCLUSIVE: STOP, do not proceed,
> report the exact screen.** A mid-update failure during the PLAY stock reinstall is
> *not* "the identical stock reinstalls, the camera is fine" (see F4): it is the mid-flash
> class, and the camera state afterwards is whatever the updater left — report, do not
> assume stock.

The same narrowing applies to the mod-flash refusal (outcome (ii), plan `:52`): "the
install refuses" must not be read as "the live version behavior contradicts the static
model". A refusal there can be a container-verifier rejection (status ≠ 2, sum, project),
an environment pre-check, or a stale/wrong file (F3) — each with a different meaning. Its
pre-declared reading should be **INCONCLUSIVE with the recorded screen text as the reason**,
stop-and-report, no retry without fresh analysis (the plan's own standing rule, `:50`).

### F3 (P1) — The operative flash steps bind by truncated hash only, with no source path and no copy-verification — the stale T-388 image is one copy-slip away (Q2)

**Evidence.**

- The table gives full hashes (`:9-10`); the steps that the owner acts on give
  `55528d6f…` and `2e6e6d6c…` (`:41`, `:43`), name no build path, and give no instruction
  to hash the file before or after copying it to the card as `FPUPDATE.DAT`.
- The `build/images/` tree on disk holds at least four confusable containers: the T-339
  round-trip rebuild, the **T-388 candidate `4f99be99…1907`** (the same OFF→ON edit
  *without* the version bump — the image T-392 proved would refuse at install),
  the mod, and the revert. Copying the T-388 image for the mod flash would produce a
  same-version refusal that outcome (ii) would then misread as a version-model
  contradiction (see F2). The plan never names the excluded hashes or the two correct
  build paths (`build/images/t396-auto-power-off-on-v207-candidate.dat`,
  `build/images/t396-revert-stock-v208-candidate.dat` — T-396 §0/§11).

**Suggested change.** In steps 2 and 4, repeat the full hash, the size, and the build path;
add one copy discipline for every step (PLAY included, F1): hash-verify the host file
against the pinned value *before* copying; remove the previous `FPUPDATE.DAT` from the
card first; after copying, use the offer line as the on-camera cross-check (`2.0006` for
PLAY, `2.0007` for the mod, `2.0008` for the revert — T-395 §4.3) and treat any mismatch
as STOP. List the T-388 `4f99be99…` image explicitly as **excluded — do not copy** (it is
the same-version image that refuses).

### F4 (P1) — Four outcomes a first flash must name are missing: post-install boot loop, verification failure, revert failure, and PLAY mid-update failure (Q1, Q6)

**Evidence.** The plan pre-declares outcomes for the mod flash only (`:52`: (i) installs +
marker; (ii) refuses; (iii) fails mid-way). The following are all physically possible,
all change the camera state, and none has its own reading:

| # | Outcome | Why it is distinct | What the plan does today |
|---|---|---|---|
| M1 | The update **completes**, the camera **does not boot** (loops / hangs / "can't recovery") | Distinct from (iii): the writes finished; the verifier then rejects the installed APP at load (T-396 §3). Menu unreachable; H13 does not cover it. | Filed nowhere — (iii) is "update fails mid-way", not "update succeeded, boot fails" |
| M2 | The camera boots, but the **marker does not show** (no ON in the sixth cell) | Distinct from (i): the flash pipeline worked but the census prediction failed (or the owner is on the wrong screen / wrong language — F8). Pipeline proof is *not* complete. | No reading; the sequence (`:42-43`) asserts the marker as the verification step with no failure branch |
| M3 | The **revert refuses or fails** (from the mod) | By the ladder it should pass (7 → 8). A refusal would mean the mod's gate, the file, or the environment is not as modelled — and the camera *stays on the mod*, which is a safe, known state. | Step 4 (`:43`) has no outcome table at all |
| M4 | The **PLAY stock reinstall fails mid-way** | The plan's PLAY-update branch (`:28`) assumes the identical stock cleanly returns. An interrupted reinstall is the mid-flash class (F5), not a clean stock return. | Assumed away ("the camera is fine") |

**Suggested change.** Add a compact outcome table covering M1–M4, each with its camera state
and recovery: M1 → STOP, report, **no retry, no menu reflash attempt** (menu unreachable),
H13 does not cover it — the boot-loop class, recoverable by none of power cycle / battery
pull / menu / H13 (headline). M2 → the camera is on the mod and bootable: the revert image
is the recovery (8 > 7 passes); do not re-flash the mod (same-version refusal by design);
report the exact screen + language + stored value. M3 → the camera stays on the mod
(known-safe: a data edit that never touches boot/update per the census); STOP, report the
screen; any retry is a fresh analysis, not a second PLAY. M4 → treat as the mid-flash
class (F5), report, do not assume stock. The revert step needs the same (i)–(iii)
structure as the mod step, with "marker absent (OFF restored)" as its success predicate.

### F5 (P1) — The mid-flash / H13 recovery statement over-promises against the standing record, and the "never power off" discipline is not carried (Q6)

**Evidence.**

- The plan states both "a mid-flash failure ⇒ the updater's own failure handling (the
  standing record; the battery rule)" (`:36`) and, for outcome (iii), "report; **H13 the
  backup**" (`:52`). The standing record is less reassuring than either shorthand. T-119 §9:
  writes are **sequential and non-transactional** (backup → FW1 → FW2 → resources → disk →
  rawC → DRAM), with **no rollback**; the whole stage block retries up to 3 times, which
  "can rewrite a partially written image but cannot undo a completed one"; a partial image
  "may be detected at the next boot or may not — statically UNKNOWN". The owner's manual
  (T-064 C2, manufacturer primary) states a failed update may leave the camera inoperable
  and rollback is impossible. And H13 itself is **CONFIRMED-static, not live-demonstrated**
  (XHF-27), scoped to a first-stage load failure — T-377 validation §4 and T-396 §3 both
  state an APP verifier rejection is *not* that class. "H13 the backup" for a mid-flash
  failure therefore names a backup that (a) has never been demonstrated on this unit and
  (b) may not cover the failure in question, depending on which stage was writing.
- The "battery rule" is invoked parenthetically (`:36`) but never stated: full battery is
  mentioned only for the PLAY setup (`:25`), and the operative flash step (`:41`) says only
  "the ~5-minute update". The duration itself is uncited in the held record (no source was
  found by this critic — see "could not check"), and T-119's 3-attempt retry means the
  window is not fixed at 5 minutes. Nowhere does the plan say: do not power off, do not
  remove the battery or the card, do not press buttons, do not open the camera, until the
  camera itself prompts/powers off — i.e. the updater's own discipline, whatever warning
  the update screens themselves carry (the critic found no held update-warning string —
  see "could not check").

**Suggested change.** Split outcome (iii) into the three classes the record distinguishes,
and state the discipline explicitly in the flash step:

> (iii-a) an error return with the APP still bootable → the updater's handling; report;
> a menu reflash is the recovery *only if the camera boots to the menu*. (iii-b) a
> first-stage load failure → H13 is the standing backup (**static, never demonstrated
> live on this unit**, XHF-27). (iii-c) a partial install that the next boot rejects →
> the boot-loop class: neither H13 nor the menu covers it. **During every update (PLAY,
> mod, revert): full battery, do not power off, do not remove the battery or the card, do
> not press buttons, until the camera finishes or powers off itself. The update may take
> longer than ~5 minutes (the updater retries); the discipline lasts until the camera
> says it is done.**

### F6 (P1) — No flash-form card attestation: the standing `.brn` rule is invoked but not operationalised for the card that will hold `FPUPDATE.DAT` (Q2, checklist 8)

**Evidence.** The plan's card discipline is one line: "`FPUPDATE.DAT` is the official update
filename (allowed on the card during an update; removed afterwards — the standing
no-`.brn`/no-`firmware*` rule is unaffected)" (`:49`). The standing rule (AGENTS.md) is
absolute for a reason: on this unit (blank strap), a `.brn` file is handed to the generic
boot loader `0x4000F270` (volatile boot, Failure F107), and a strap-named `.brn` is routed
to the card ISP which writes flash (Failure F108); any boot landing on the card path would
boot or flash it. Every live-session plan operationalises this as a day-of card-state
attestation (no `.brn` of any name; `EnablePTPAP.txt` at the root; owner at the camera) —
but a flash is not a PTP driver round, so the `.brn` guard does not mechanically apply, and
the plan substitutes nothing. "The scratch card" (`:25`) and "removed afterwards" (`:40`)
do not state what the card's root must contain at each step, and the sequence changes the
card's one file three times without a re-attestation between changes.

**Suggested change.** Add a flash-form attestation, re-taken before each of PLAY / mod /
revert (the file changes each time):

> **Card attestation (owner, at the camera, before each step):** the scratch card's root
> holds **exactly one** `FPUPDATE.DAT` — the pinned hash for that step (F1/F3) — and
> **no `.brn` / `*.brn` file, no `firmware*` file, and no second `FPUPDATE.DAT`**; the
> camera is not USB-connected; the owner is at the camera; the battery is full. After
> each step, remove the `FPUPDATE.DAT` and confirm the root is empty before the next
> copy. If the root cannot be confirmed to that state, the step does not run.

This is the flash analogue of the session attestation, not a copy of the USB one
(`EnablePTPAP.txt` / Image Capture / `icdd` are live-session conditions and are N/A here —
the plan should say so rather than leave the owner to wonder which conditions apply).

### F7 (P1) — The plan drops the grades and conditionals the validation chain carries (Q1, checklist 1)

**Evidence.** T-396's READY WITH CONDITIONS names its conditions and residuals (§4):
the ladder hand check, the plan's remaining gates, and the ROM-leg bound as the accepted
residual with the §3 failure mode as its stake. The underlying findings carry explicit
scopes the plan does not: the *running* camera's installed APP is PROVISIONAL (held APP
proved 2.00.06; the device's build is attested stock, not re-read — T-393 §6); the
offer-vs-check ordering is UNKNOWN (the `0xF6000031` sender has no direct caller —
T-392 §5/§9); the census is index/whole-slice-scoped with the view-`0x2e` identification
inferred from sibling drawers, not a decoded registry name (T-377 §12.3); the update-path
separation is PROVISIONAL as stated in T-396 §4; the rendering layer for the version
drawers is PROVISIONAL (T-395 §4). The plan states the corresponding facts flatly
("never boot, never the update path", "the offer displays… press PLAY", "the camera
reboots into 2.00.07") with no residual list. For the project's first flash, the owner
should accept the bound *and* the conditionals in one place, not discover them in the
validation reports afterwards.

**Suggested change.** Add a short "**Residuals the owner accepts with this go**" box
(carrying, not re-litigating): (1) the ROM-leg bound and its boot-loop stake (headline);
(2) the running build is attested stock 2.00.06, not re-read — the PLAY check (F2) is
the live confirmation of exactly this premise; (3) the census exclusivity is scoped
(whole-slice scans; view identification inferred); (4) H13 is static and undemonstrated
live; (5) the update duration is an estimate and the updater retries. Each with its
one-line source. This is the Tier-3 risk statement the T-396 conditions require.

### F8 (P2) — Visible-effect wordings that can make a successful flash look like a failure (Q4)

**Evidence.**

- "**The camera reboots into 2.00.07**" (`:41`). The running APP's gate constant is
  2.00.07, but **no current-version page reads it**: the version-up drawers read only
  major/minor (`+3/+4`, `+7/+8`) and build `2.00` / `2.00 -> 2.00` (T-395 §4.2, §6 —
  "the owner's expectation that the version screen would show 2.00.07 is not supported
  by the held code"). An owner who reboots and looks for 2.00.07 on a version screen will
  not find it and may read a successful flash as a failure. The plan correctly states the
  major.minor-only screen in §17 but then contradicts the implication in step 2.
- "**The verification: the AUTO POWER OFF screen shows 'ON'**" (`:42-43`). The edit moves
  an array *cell* (the sixth option, ID 287 → 873); the selection handler does not read
  the array, so the **stored AUTO POWER OFF value is unchanged** (T-377 §12.5). The
  verification predicate is "the sixth option cell reads the current language's ON", not
  "the current value is ON" — and in a non-English UI the cell reads the translated ON,
  not the literal string "ON" (the ID-swap property, T-377 §12.5). The plan also never
  records the pre-flash baseline (stored value, UI language, OFF cell), which is the free
  control for this observation.
- The other self-reports "still report 2.0006" (`:17`) is a fair summary but slightly
  over-uniform: the EXIF/XMP/movie getters print major/minor only (`2.00`), the CLBT OSD
  and device-info dump print `2.0006`, the setup format OSD prints `2.0` (T-395 §4.6–§4.7).
  No functional reader compares them (T-395 §5), so nothing gates — but the owner should
  not expect every self-report to literally read 2.0006.

**Suggested change.** Three wording edits: (a) step 2 → "the camera reboots into the mod
APP (gate 2.00.07; **no version page shows the rev — the version-up screen still reads
`2.00`**; the offer line is the only rev display)". (b) The verification step → the exact
navigation (SET UP → POWER MANAGEMENT → AUTO POWER OFF), the predicate "the **sixth
option cell** reads ON (ID 873, in the active language); the stored AUTO POWER OFF value
is unchanged — record the pre-flash stored value and language as the baseline, and set
the UI to English for the verification if it is not already". (c) §17 → "the other
self-reports stay stock-like (`2.00` / `2.0006` per reader — T-395 §4.8)".

### F9 (P2) — The one-way ladder's follow-on numbers are left to a vague standing rule; the re-mod trap should be pre-declared (Q3)

**Evidence.** The plan (`:21`) states the ladder, the one-way note ("after the revert, any
further mod or stock install needs a further bump") and the standing rule ("every
subsequent flash takes the next higher patch number"), but never states the numbers, and
never states that this go authorises exactly two flashes. The trap is concrete: after the
revert (2.00.08), re-copying the mod file (2.00.07) or the stock file (2.00.06) **refuses
by design** (equals/older — T-396 §8 matrix). An owner who wants the mod back and re-copies
the 2.00.07 file will get a refusal that is not a fault — but nothing in the plan tells
him that in advance, or what the next authorised number is.

**Suggested change.** Add one clarifying sentence (the critic's recommendation is to
pre-declare, not to leave it open):

> **This go authorises exactly two flashes: the mod at 2.00.07, then the revert at
> 2.00.08. No third flash is authorised.** If the mod is wanted again after the revert,
> the next mod is **2.00.09** (and its revert 2.00.10), each consuming the next patch
> number monotonically — that requires a new build, a new executed-verifier review on the
> new hashes, and a fresh go. Re-copying the 2.00.07 (or stock) file after the revert
> will refuse at the gate **by design**; that refusal is expected, not a fault. Any
> future official release installs only if the gate reads it as strictly newer than the
> running version (the gate math, T-392 §3.3) — the plan does not assert Fujifilm's
> numbering beyond that.

(The "official releases (2.10+)" phrasing, `:21`, should be softened to the gate-math
statement above: the held bytes prove the comparison, not Fujifilm's future numbering.)

### F10 (P2) — The consistency option's cost is unstated and the owner's choice is not recorded (Q5)

**Evidence.** The plan carries the lead's recommendation to leave the unbumped copies
(`:17`) — correctly as a recommendation — but states neither the option's cost nor that
the owner is choosing it. T-395 §10 names the option's price in terms the plan omits:
bumping the creator (`0x4048682C`), the BT builder (`0x404CD028`) and the getters
(`0x400DE174`) as well, "each a separate, declared P7/P8 edit with its own image-sum
delta" — i.e. 3 more declared byte edits, each moving the `0x1FC` correction word and
therefore producing **different images with different hashes that would need their own
build, diff map, and executed-verifier review**. The census also lists a fourth untouched
copy the §10 option does not name — the early HCE boot log (`0x400DE19C`, T-395 §3.2 C4) —
so "full consistency" as §10 frames it is 3 edits with the log still at 2.0006, and true
four-copy consistency is 4; the plan should not let the owner believe the option is
either free or fully specified. The external consequence is also unstated: the phone app
is told `2.0006` by the BT handshake (T-395 §4.4) and may keep offering the update (the
safe direction, since the file is newer); no in-APP reader compares the copies (T-395
§5), but external consumers are UNKNOWN.

**Suggested change.** Add one decision sentence to §17:

> **Consistency is the owner's choice, recorded before the go.** The lead recommends
> leaving the copies unbumped (the minimal 7/4-byte diffs; no in-APP comparison, T-395
> §5). Bumping them instead (creator + BT builder + getters — 3 more declared edits, each
> with its own `0x1FC` delta; the early boot log is a fourth copy the census lists
> separately) would be **different images with different hashes**, requiring a new build
> and a new executed-verifier review — it is not covered by this go. As written, the
> camera will report `2.0006`/`2.00` to the phone app, EXIF/XMP, CLBT and `COLDDATA.BIN`
> while the gate holds 2.00.07/2.00.08; the phone app may keep offering an update.

### F11 (P2) — Go scope and gate ordering: "whenever you choose" and "each time" leave the revert's authorisation ambiguous (Q1)

**Evidence.** Step 4 authorises the revert "whenever you choose" (`:43`) with no
re-attestation, battery, hash-check or fresh-go condition, while the standing rules say
the go is for the exact hashes "each time" (`:47`). Is the revert covered by the same go
as PLAY + mod (possibly days later), or does it need a fresh go? The plan also has no
intermediate gate after PLAY (confirm the stock file is removed and the camera still
boots stock before the mod copy) and no post-verification power cycle (the verifier runs
at every handoff — a second boot is a free, stronger pass than the first).

**Suggested change.** State the go's scope explicitly, e.g.: "One go covers **PLAY + the
mod flash + verification in one sitting** (fresh card attestation before each file
change). **The revert requires a fresh go** at the owner's choice, with the same
attestation, battery and hash checks — it is a separate flash decision, not an open-ended
standing permission." Add the two free intermediate gates: after PLAY, remove the stock
file and confirm the camera boots (stock behaviour) before copying the mod; after the
mod verification, power-cycle once and re-check the marker before the revert decision.

### F12 (P3) — Hygiene: CodeSentry, the "~5-minute" duration, and USB-mode (Q6, checklist 8)

- **CodeSentry (Finding F119):** the plan never mentions it. For completeness the Tier-3
  request should carry one line: a *flashed* image is loaded by the boot loader before
  CodeSentry is programmed (the T-364 ordering correction, checkpoint 4 §1.1 — the owner
  correction on F119), so the monitor class that closed the RAM code-patch route does not
  apply to these bytes; the monitor watches for RAM writes to the code region thereafter.
  One line prevents the owner re-asking whether F119 forbids flashing.
- **"The ~5-minute update"** (`:41`) is uncited (see "could not check"). Either cite the
  source or soften to "a multi-minute update (the updater retries; do not power off until
  the camera finishes — F5)".
- **USB mode:** the steps are owner-at-camera menu actions; the plan should state once
  that the camera is in normal (not USB) mode with the card in the camera — the update
  menu is a UI state, and per-view structures do not exist in USB mode (the T-367 R1
  lesson, checklist item 2). Trivial, but a first-flash plan should not leave the mode
  implicit.

---

## Per-question verdicts (the assignment's Q1–Q7)

**Q1 — The gates' completeness: is every gate stated and ordered so no step can be reached
without its predecessor passing, and is recovery from each outcome stated? Verdict:
FINDING (F1, F2, F4, F11).**
The *order* is right (PLAY → mod → verify → revert-on-demand) and no step is reachable
without its predecessor in the sequence as numbered. The *predicates* are not yet gates:
PLAY passes on any refusal (F2), the mod copy is bound by a truncated hash with no
verification (F3), and the stock-file identity that the first gate depends on is unbound
(F1). Recovery is stated for the PLAY-update branch and for mod outcomes (i)–(iii), but
four outcomes have no recovery at all (M1–M4, F4), the revert has no outcome table, and
the revert's authorisation ("whenever you choose" vs "each time") is ambiguous (F11).
The plan's outcome (ii) does cover a mod-flash refusal in the sense of "stop; re-analyze"
— the defect is its *reading* ("the live version behavior contradicts the static model"),
which over-attributes any refusal to the version gate (F2). With F1/F2/F4/F11 landed, every
gate is stated, ordered, and has a recovery.

**Q2 — The hashes' binding: is every owner action bound to the exact hashes, and is the
PLAY stock file's provenance stated? Verdict: FINDING (F1, F3, F6) — the blocking finding
of this critique.**
The two built images are bound correctly in the table (full hashes, verified by this
critic against the on-disk images). The operative steps then weaken the binding to
truncated hashes with no source path and no copy-verification (F3), and the PLAY file —
the highest-risk binding, because the wrong file flashes *successfully* — has no hash at
all (F1). A wrong file on the card can make the PLAY check misleading in both directions:
the mod/revert file installs (gate bypassed, reading inverted), and a corrupted or stale
file mimics an OlderVer refusal (gate passed without being exercised, F2). The plan does
not tell the owner how to confirm the stock file is the true stock. F1's edit (pinned stock
hash + size + source + host verification + offer-line cross-check) closes this completely,
at zero cost.

**Q3 — The one-way ladder's consequences: should the next mod's version be pre-declared?
Verdict: FINDING (F9, narrow) — the critic recommends pre-declaring.**
The plan correctly states the one-way property and the monotonic rule, and correctly notes
official releases remain newer. What it leaves open is the immediate future trap: after
the revert, the 2.00.07 file refuses by design, and an owner who wants the mod again has
no pre-declared number, no statement that this go covers exactly two flashes, and no
warning that the refusal is expected. Leaving it to the standing rule is defensible only
if the rule is made unambiguous (monotonic consumption, never reuse, this go = two flashes).
The F9 sentence does that and pre-declares the next rung (2.00.09 / 2.00.10) as requiring
a new build + review + go. This is a P2 clarification, not a design flaw — the ladder
itself is correct.

**Q4 — The visible-effect claims: is any effect overstated, in particular a current-version
page? Verdict: PASS with F8's wording edits.**
The plan does **not** claim a current-version page reading the bumped constant — it
correctly states the version-up screen is major.minor only and the rev appears only in
the offer line (T-395 §4.2–§4.3). The OFF→ON marker claim is census-backed (single drawer,
single call site, array-cell edit — T-377 §12, T-388) and the offer-line claim is exact.
The residual overstatements are smaller: "reboots into 2.00.07" implies a display the
bytes do not build (F8a); "the screen shows ON" conflates the sixth option cell with the
stored value and ignores the active language (F8b); "still report 2.0006" over-uniformises
the per-reader values (F8c); and "never boot, never the update path" drops the census's
scoped qualifier (F7). None is a false effect claim; all are misread risks at the camera.

**Q5 — The census consistency option: is the recommendation presented as a choice, and is
its cost stated? Verdict: FINDING (F10, narrow).**
Presented as a recommendation: **yes** — the plan's best wording choice in the document
("the lead's recommendation is to leave them unbumped"). Cost stated: **no**. The option
is 3 more declared edits (creator + BT builder + getters, T-395 §10) with their own
`0x1FC` deltas — i.e. different images, different hashes, a new executed-verifier review —
with a fourth copy (the early boot log, T-395 §3.2 C4) that §10 does not even name. And
the decision itself is not recorded as the owner's. F10's one decision sentence fixes all
three. The recommendation itself is sound (minimal diff; no in-APP comparison; the phone
app's stale report is in the safe direction) and the critic endorses it.

**Q6 — The failure modes: is anything missing that a first-flash plan must name, and is
the H13 relationship correct? Verdict: FINDING (F4, F5).**
The boot-loop mode is named correctly and correctly attributed to neither H13 nor the menu
(T-396 §3) — the plan's strongest failure-mode sentence. What is missing or misstated:
the post-install boot loop as distinct from mid-flash failure (M1), the verification
failure (M2), the revert failure (M3), the PLAY mid-update failure (M4) (F4); the mid-flash
class collapsed into "the updater's own failure handling" + "H13 the backup", against a
record that says sequential writes with **no rollback**, 3-attempt retry, partial-update
detection UNKNOWN, a manual that says a failed update may leave the camera inoperable, and
H13 static/undemonstrated and scoped to first-stage load failure (F5); and the
never-power-off discipline during the multi-minute update, including the battery/card/
button prohibitions and the point that the window exceeds "~5 minutes" when the updater
retries (F5). The H13 relationship as stated in §36 is correct; as stated in outcome (iii)
("H13 the backup") it is not. F5's three-way split makes both true at once.

**Q7 — The gate verdict: let it reach the owner as-is, with named edits, or blocked?
Verdict: PROCEED WITH CHANGES — not as-is, not blocked. The single most important edit
is F1 (bind the PLAY stock file by full hash + verify + OlderVer-only predicate).**
This plan should reach the owner **after** the P0/P1 edits (F1–F8) are landed and the lead
has answered each in writing. It should not reach the owner as-is, because the PLAY gate
as written can be passed — or bypassed by a successful unintended flash — without the
owner or the plan ever knowing (F1/F2). It is not blocked in the REWORK sense: no new
evidence, build, or re-review is needed; the stock hash, the OlderVer predicate, the
H13 scope and the outcome rows all already exist in the record and need only be carried
into the plan. If the lead cannot produce the stock-hash verification step (e.g. no
host tooling available at the camera), the Tier-3 request should say so explicitly and
let the owner decide whether to proceed on the offer-line cross-check alone — that is an
owner decision, not a plan defect the critic can close.

---

## Checklist (plan-critic, items 1–10)

1. **Premises against the record — FINDING (narrow, F7).** The load-bearing premises are
   checked and still true: the diff maps and hashes (re-hashed by this critic), the
   protected regions, the gate matrix, the executed verifier with its biting control, the
   census chain (T-377 §12 → T-388 → T-396), the owner's dated decisions (version space,
   PLAY redesign, ROM-leg acceptance, P0 refinement to `0x1FC`-only — all correctly
   carried, including the APP-side location of the version bytes). Nothing re-asks an
   answered question. The defect is *grading*, not fact: PROVISIONAL/UNKNOWN premises
   (running build, offer ordering, census scope, update-path separation, H13 liveness)
   are stated as flat facts (F7). The original T-377 recovery premise ("reflash stock from
   the menu", XHF-612) is correctly *not* carried — it was superseded by the version-space
   decision, and the plan's revert image is the right replacement.
2. **The state the experiment runs in — PASS with F12.** The update menu is a normal-UI
   state (not USB mode); the PLAY trigger, the AUTO POWER OFF screen, and the revert's
   menu all exist in that state, and the census's never-boot/never-update scope is exactly
   what keeps the revert reachable from the mod. The plan never states the mode explicitly
   (F12): one line ("normal mode, card in camera, owner at camera, not USB-connected").
   The PLAY→state-machine routing itself was not re-derived (T-392 §9) — that is precisely
   what the PLAY check tests live, and F2's INCONCLUSIVE branch covers a PLAY that does nothing.
3. **Conclusions vs evidence — FINDING (F2, F4).** Outcome (i) (marker shows → pipeline
   proof) follows, with F8's predicate sharpened. The PLAY-refusal conclusion does *not*
   follow from "any refusal" (F2); the mod-refusal conclusion over-attributes (F2); the
   PLAY-update conclusion assumes a clean stock return (M4, F4); the revert has no
   conclusions at all (F4). Alternatives are named for the version model (the PLAY check
   itself) but not separated for the refusal class.
4. **Controls and observation windows — PASS with F8/F11.** The PLAY check is the right
   positive control for the version model; the stock OFF cell + stored value + language
   baseline (F8) is the missing free control for the marker; a post-verification power
   cycle (F11) is the missing persistence window. The boot-loop observation window is the
   first boot itself (the verifier runs at every handoff), so no long watch is needed —
   but the plan should say the second boot is part of the verification, not leave "reboots
   into 2.00.07" as the whole observation.
5. **Misreadable outcomes — FINDING (F2, F3, F4, F8).** Stale/wrong file (F1/F3), wrong
   screen (DATE STAMP also has ON/OFF — F8), wrong language (F8), stored-value vs option
   cell (F8), any-refusal-as-OlderVer (F2), post-install boot loop filed as mid-flash (F4).
   The emulator-always-succeeds class is correctly avoided by the executed verifier +
   accepted ROM bound (strength). Each case above needs its own pre-declared reading
   (most are INCONCLUSIVE/STOP with the recorded screen as the reason) — F2/F4/F8 supply them.
6. **Harness and emulator assumptions — PASS.** The executed verifier is the APP's own
   code over a captured NAND-header state with a biting in-range control — the Failure X114
   discipline honored (no synthesized values; the ROM leg is bounded and accepted, not
   emulated away). The census rests on whole-slice scans, not the 38.5%-coverage index
   alone. The one harness-shaped residual is the ROM leg itself, carried as the accepted
   bound (headline). No gate passed because the harness was fed the expected values.
7. **Hidden callers and runtime dispatch — PASS (scoped).** No "cold / unreachable /
   0 callers" claim is made from the index alone: the array's single reference and the
   drawer's single `BL` are whole-slice scans (T-377 §12.3), and the gate's uniqueness is
   stated as "the only version comparison *in the held APP*" with the bounded-scan scope
   in T-395 §5/§7. The plan should keep that scope word ("held APP") wherever it repeats
   the claim, and carry the view-`0x2e` inference caveat (F7). Runtime-registered dispatch
   is the known residual class (T-375 D1) and is honestly inherited, not hidden.
8. **Tier and rules — PASS with F1/F3/F6/F12.** Tier 3 correctly claimed (first flash,
   new image class, persistent during normal use until the revert — stated). Go-pinning
   correctly invoked but incompletely operationalised (F1/F3). Protected regions and the
   first stage / NAND header correctly stated and verified. CodeSentry: N/A to flashed
   bytes by the boot-ordering correction, but should be said in one line (F12). No vendor
   ops, no window writes, no COLDDATA writes, no opening the camera. The `.brn` standing
   rule needs its flash-form attestation (F6); the USB-session conditions (Image Capture /
   `icdd` / `EnablePTPAP.txt`) are correctly N/A to a card-menu flash and should be named
   as such.
9. **Failure modes and recovery — FINDING (F4, F5).** Headline above: the verifier
   boot loop is recoverable by **none** of power cycle, battery pull, menu reflash, or
   H13 — flagged here and required at the top of the Tier-3 request. Mid-flash recovery
   is three classes, not one (F5). The revert image recovers every *bootable* wrong state
   (M2/M3) and a power cycle recovers nothing flashed (correctly stated, `:43`). Nothing
   else in the plan is irrecoverable-by-none; the mid-flash classes are recoverable by
   *some* of menu / H13 / revert depending on which stage was writing, which is why F5
   splits them.
10. **Cost — PASS.** No cheaper way to the same answer exists: the PLAY check is a free
    live confirmation of a static finding; the marker is an owner hand check with no
    instrument; the baseline recording (F8), the hash checks (F1/F3) and the power cycle
    (F11) are all free additions. Leaving the census copies unbumped (F10) is the
    cost-optimal choice (the consistency option costs 3–4 more declared edits and a full
    re-review for no functional change). The flash's cost is the risk itself, which is
    the Tier-3 decision the owner is being asked to make — not a cost the plan can
    engineer away further.

---

## Anything the critic could not check, and why

- **The live UI behaviour the PLAY check depends on** — the exact OlderVer screen text /
  error the owner will see, whether the offer is shown before the check, and whether PLAY
  reaches the state machine. The `0xF6000031` sender has no direct caller and the ordering
  is UNKNOWN in the held bytes (T-392 §5/§9); the critic did not perform the UI trace
  (that is the PLAY check's own work, live). F2 is written to be safe under either ordering.
- **The camera's installed APP build.** Held APP proved 2.00.06; the device's build is
  attested stock, not re-read (T-393 §6). The critic has no camera access and did not
  re-read it; the PLAY check (F1/F2) is the plan's live confirmation of this premise.
- **H13's live efficacy and the mid-flash partial-write behaviour.** H13 is static and
  undemonstrated (XHF-27); whether a partial install is detected at the next boot is
  statically UNKNOWN (T-119 §9). Neither can be checked offline; F5 states them as the
  residuals they are.
- **The "~5-minute" update duration and the updater's own warning text.** No held source
  was found by this critic for the 5-minute figure or for a "do not power off" string in
  the update screens. The plan should either cite its source or use F5's wording (multi-minute,
  retries, discipline until the camera finishes).
- **On-camera rendering of "ON"** (width/clipping in the 166×30 px cell) and the literal
  screen text in the owner's active language. Accepted on the owner's (a-i) decision
  (2 characters against a 6-character stock maximum — zero layout risk per the census)
  without re-rendering; F8's baseline recording is the live check.
- **The git-ignored images beyond their hashes.** The critic verified the three SHA-256s
  read-only (see Mode) and read the build/validation reports in full, but did not re-run
  the builder, the diff scans, or the executed-verifier suite — that is the validator's
  work (T-396, reproduced by the lead), and re-running it would duplicate the gate this
  critique sits beside, not inside.
- **Other Linear documents beyond the tasked set** were not dumped (per
  `docs/linear-mcp-workflow.md` orientation discipline). The scope was XHF-612/632/631/629
  plus XHF-27 for H13.

---

*Plan-critic, read-only. Report committed by the critic; the lead answers each finding in
writing (accepted and fixed, or rejected with the reason); unresolved points go to the owner
with the Tier-3 proposal. No Linear write was made by this critique.*
