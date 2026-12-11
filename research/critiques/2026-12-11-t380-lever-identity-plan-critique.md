# Plan-critic critique — T-380 lever-identity session plan (XHF-616) before the owner's go

**Assignment:** the plan-critic gate (AGENTS.md "Plan-critic gate": every live-session plan
before it reaches the owner) — evaluate the T-380 session plan as the basis for the owner's
one go `OWNER-GO-T380-IDENTITY`: does the plan ask the right question, rest on checked
premises, and can it misread its own outcome? Tier 0 (plan + validation + critique) then
Tier 2 (the round, already-proven class, one go, owner at the camera).

**Reviewed record (read in full, read-only):**

- `research/plans/2026-12-11-t380-lever-identity.md` @ `cfd72d7` (81 lines) — the plan
- `scripts/disassembly/t367_read_driver.py` @ `c27ab7d` (SHA `632bff5b…`, 447 lines) — the
  dependent R1→R2 driver delta; driver SHA verified by hash (matches T-382 pins)
- `research/validation/T-382.md` @ `19ad10d` (198 lines, 61/61 claimed) — independent
  validation, checks 1–6 PASS with one stated residual (persistence hostage to USB entry)
- Linear XHF-616 (T-380 — owner's routing Tier 0 + Tier 2, lead's design resolutions,
  owner's two-sitting protocol), XHF-618 (T-382), XHF-615 (T-379 — conditional design),
  XHF-574 (T-342), XHF-617 (T-381)
- `research/disassembly/T-342-lever-event-consumer.md` (299 lines) + `scripts/disassembly/t342_lever.py`
  — the source→key record (Q1 §2.2, the two tables, the queue, the two gaps §2.4)
- `research/patches/T-379-lever-fix-design.md` @ `5d1acca` (edit pass applied) +
  `research/critiques/2026-12-11-t379-fix-design-critique.md` — stage gates (identity closes
  build, identity + update-menu trace close flash)
- `research/patches/T-374-review-snapshot-design.md` §2.3(a) + OQ-2 — the key byte as a
  captured diagnostic, "which key code is SNAP2 is UNKNOWN"
- `research/critiques/2026-12-11-f120-promotion-retrospective.md` — F5 (SNAP2 lean not
  symmetric), F7 ("review-style" undefined; L2≠review; "when storing"), §10 (the FREE
  tethered discriminator proposal)
- `research/checkpoints/2026-12-11-checkpoint-4.md` §4 (proven-instrument inventory, live
  protocol state) + `research/runbooks/h12-live-session-log.md` S78/S79/S80 (T-367
  attempt 1, re-run R1 captured then R2 never ran, T-371 R12-only)
- T-382 check 3 (R2-refusal sequencing validated code-only, "never executed"), check 4
  (outcome coverage — the driver never synthesises the interpretation)

**Mode:** read-only (Linear reads + repository reads). No camera, no live run, no Linear
write. No re-validation, no test re-run (T-382 reproduced 61/61 as a subprocess; this
critique reads the code and the record, and checks premises against them). This document
is the only output.

---

## Verdict: REWORK — blocked; do not send this plan to the owner as-is

The plan asks the right question (the one decisive unknown for the validated T-379
fix: `MSG_KEY_L2` vs `MSG_KEY_SNAP2`), with the right instrument (the proven
declared-table read, payload image UNCHANGED `f0f7174b…`, fail-closed dependent
construction @ `c27ab7d` validated 61/61 by T-382), the right owner's-control
structure (a positive control before the lever read), and the right fail-closed
posture (five pre-declared outcomes, three INCONCLUSIVE with "report, no
improvisation"). The mechanics are sound and the validation is honest about its
one residual (the go can be consumed as INCONCLUSIVE without resolving the
identity).

But the plan **cannot read its own answer**. Outcomes 1–3 are stated as
"the lead maps both captured bytes offline through the source→key table
(`0x401F121C` / `0x40B18AF6`) and reports which message arm each byte names" —
and the record contains **no numeric key→arm mapping by which that offline
step could name an arm**. The source→key table in the record maps Silego
interrupt *sources* to key *codes*; the round captures a key *code* and needs
key→*message-arm*. T-342 never decodes what key each `FUN_401F1210` jump-table
handler produces, never names the key-code numbers for L2 vs SNAP2, and T-374
explicitly grades "which key code is SNAP2 is UNKNOWN". A perfect capture
therefore yields two raw bytes that no cited byte can convert into "L2" or
"SNAP2" — outcomes 1 and 2 are indistinguishable, and outcome 3 ("shows a
USB-entry code") has no named USB-entry value against which to test. This is
not a wording fix; it is the interpretation layer of the round, and the go
would be spent before it exists.

Three further gaps would independently misclassify even a perfect capture:
the control's premise (that a freely chosen non-lever button traverses the
same Silego store) is unproven — the Silego thread in the record handles
lever flags (bit 4, and a second path at bit 2), sources `0..0x12` undecoded,
so a playback/menu button may never touch `[P+0x6C]` at all; outcome 1
over-claims "Candidate A confirmed as the review's draw" where the record
grades "review-only: UNKNOWN (depends on L2=review)" and the L2 arm itself
logs `"** enter L2 when storing"`; and the protocol leaves owner-mistake
cases (lever pressed during sitting 1's plug-in, auto-power-off between
press and plug-in, a control button co-inciding in key code with the lever,
a power cycle between press and read clearing the RAM byte) without their
own pre-declared readings, so they collapse silently into outcomes 3/4/5.

**The single most important edit (blocking): publish the numeric key→arm
table before the go** — decode the `FUN_401F1210` jump-table handlers at
`0x401F121C` (what key each handler stores), state which path feeds
`[*(0x40D65428)+0x6C]` (first path only, per T-342 §2.2 — not the
`0x40B18AF6` second path), trace key→message-arm through the UI-queue
consumers (`0xF40000C4` → `FUN_4041AB6C` L2 / `FUN_4041F930` SNAP2) with
byte citations for the key values that name each arm, and prove the mapping
is unique (no two sources/arms sharing a key code, or state the alias).
Until that table exists in the record, the round is a raw-byte capture, not
a decisive identity test, and its pre-declared outcomes must be downgraded
to raw-byte language ("lever byte = 0x…; arm not yet named"). Everything
else below is a bounded edit in the same pass; this one is new offline
evidence work, not prose.

This is **not a fault in the instrument or the driver** — T-382's six checks
stand, and the F120 retrospective's cost note (the FREE tethered
discriminator reading `[*(0x40D65428)+0x6C]` through the proven instrument)
was the right proposal. It is a fault in the plan's last mile: the step
from captured byte to claimed reading was assumed, not derived. With the
F1–F6 edits landed (numeric table, control-thread premise, outcome-1
downgrade, mistake-case readings, same-session/same-day wording, pin
completeness), the plan should proceed to the owner's go. As written, it
must not reach the owner.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. "P0" =
blocks the go; "P1" = must fix before the go; "P2" = must fix before the go
(session-log level); "P3" = hygiene, fix in the same pass.

### F1 (P0, blocking) — Outcomes 1–3 are not decidable from the round's outputs: no numeric key→arm mapping exists in the record

**Evidence.**

- The plan's offline step (`research/plans/2026-12-11-t380-lever-identity.md:49-50,
  56-58`): "Then the lead maps both captured bytes offline through the
  source→key table (`0x401F121C` / `0x40B18AF6`) and reports which message
  arm each byte names"; outcome 1: "the lever byte maps to **MSG_KEY_L2**";
  outcome 2: "maps to **MSG_KEY_SNAP2**"; outcome 3: "the control byte shows
  a **USB-entry code**". No numeric value is named anywhere in the plan for
  the L2 key, the SNAP2 key, the USB-entry key, or any control-button key.
  A reader with the two captured bytes cannot apply the table.
- T-342 §2.2 describes the two tables precisely, and neither is a key→arm
  table: (i) `FUN_401F1210` (`0x401F1210`, `cmp r0,#0x12; ldrls pc,[pc,r0,lsl #2]
  @0x401F1214`) maps interrupt *sources* `0..0x12` by jumping to handlers
  (`0x401F121C` is a code-pointer jump table — T-345 confirms "dispatch-table
  entries @`0x401F121C` all in-slice code", `research/validation/T-345.md:76`);
  (ii) `FUN_401F13B0` table `0x40B18AF6` maps Silego *values* `2..0xE` to keys
  `1..0xD` (`01 02 … 0D`, T-342 §2.2; `scripts/disassembly/t342_lever.py:74-75`).
  Both tables map *upstream* of the captured byte (source→key); the plan
  needs the *downstream* step (key→message-arm), which neither table
  performs. Inverting source→key to get source from key would require
  bijectivity the record never states.
- T-342 never decodes what key each handler produces. The mechanical check
  (`scripts/disassembly/t342_lever.py:41-43`) asserts only the dispatch
  words (`cmp`, `ldrls`, `strb r2,[r3,#6] @0x401F1398`); no handler-target
  key immediate is asserted anywhere in the record. The handlers' key values
  — the only place the source→key *values* live on the first path — are
  undecoded.
- T-342 never names the key-code numbers for the two arms. The UI queue
  `0xF40000C4` feeds both `FUN_4041F930` (SNAP2, `0x4041FA64` consumer) and
  `FUN_4041AB6C` (L2, `0x4041ADB8` consumer) (T-342 §2.3 table), but no
  cited byte says which key code routes to `MSG_KEY_L2` (`0xF0000015`,
  T-376 §2.1, re-derived in T-379 §4) versus `MSG_KEY_SNAP2`. The only
  synthesis in the record is T-342 §9's "with the source value known, the
  key code and UI mode are deterministic from `0x401F121C` / `0x40B18AF6`" —
  a determinism claim whose key→mode step is not byte-cited.
- T-374 states the gap explicitly: "Its value domain is the Silego
  source→key table (`0x401F121C` / `0x40B18AF6`) and **which key code is
  SNAP2 is UNKNOWN** (the source→physical-lever map is a device property,
  T-342 §2.4)" (`research/patches/T-374-review-snapshot-design.md:242-244`),
  retained only as a captured diagnostic: "It is retained as a *captured
  diagnostic* … so the round itself can correlate 'lever pressed' with the
  key byte — the resolver for OQ-2 is the capture, not a prior static
  fact." OQ-2 (`:711`) makes the resolver "the R6 key-byte capture **+ the
  Silego register map**" — the capture alone is not the resolver, by T-374's
  own statement. The plan promotes the capture into the resolver without
  the register-map half and without the key→arm step.
- T-382 check 4 confirms the driver cannot compensate: "the driver never
  synthesises the interpretation (bytes are `raw`/uninterpreted; mapping is
  the lead's offline work)" (`research/validation/T-382.md:145-147`), and
  the outcome table it validates is consistency of *driver print shapes*
  with plan outcomes, not decidability of the mapping ("classification is
  the lead's offline reading", `:152`). The validation is correct about
  what it checks; it does not supply the missing table.

**Why it matters.** Checklist item 3 (conclusions vs evidence) and item 5
(misreadable outcomes): the round's claimed readings do not follow from what
the round observes. A lever byte of, say, `0x05` is equally consistent with
L2, SNAP2, a USB-entry code, and a stale control code without the numeric
table — the pre-declared outcome collapses into the lead's post-hoc
interpretation, which is exactly the "lead's called it" failure the
plan-critic gate exists to prevent. Outcome 3 has no testable predicate at
all: "USB-entry code" names no value, so any control byte could be labelled
USB-entry after the fact.

**Suggested change (required for the gate — new offline evidence, Tier 0).**
Derive and commit the numeric mapping with byte citations before any go:
(1) decode the 19 handler targets of `0x401F121C` and state the key each
stores (via the `strb r2,[r3,#6] @0x401F1398` path); (2) state which thread
path writes `[*(0x40D65428)+0x6C]` (first path only per T-342 §2.2; if the
second `FUN_401F13B0` path also writes it, cite the store); (3) trace
key→message-arm from the queue consumers (`FUN_4041AB6C` /
`FUN_4041F930`) to the key values that select L2 (`0xF0000015`) and SNAP2,
with addresses; (4) state the USB-entry key (the value, if any, that USB-mode
entry writes through the same store — or state that no such write exists
and outcome 3 is therefore untestable and must be removed); (5) restate
outcomes 1–3 in numeric form ("lever byte = 0xNN, the L2 key per [cited
bytes]"). Until (1)–(5) land, downgrade the outcome table to raw-byte
language and grade the round INCONCLUSIVE-by-construction for the identity
(it captures the lever's key code for later mapping; it does not decide
L2 vs SNAP2). Do not let the owner go on the current table.

### F2 (P0, blocking) — The plan applies the wrong table (and inverts the direction) to the captured byte

**Evidence.**

- T-342 §2.2 describes two distinct thread branches: the bit-4 branch reads
  `[0x40FD14C4+0x22C]`, maps via `FUN_401F1210` (jump table `0x401F121C`),
  stores `[global+6]` **and** `[*(0x40D65428)+0x6C]` (`strb r0,[sl,#0x6C]
  @0x401F1580`), and posts the UI queue (`0x401F15E0`); the bit-2 branch
  reads `[0x40FD14C4+0x234]`, maps via `FUN_401F13B0` (table
  `0x40B18AF6` = `01…0D`), and "**posts `r1 = key`** to the same queue
  (`0x401F16AC`)". The `+0x6C` store is cited only for the first branch.
  No cited byte shows the second branch writing `[P+0x6C]`.
- The plan lumps them: "through the source→key table (`0x401F121C` /
  `0x40B18AF6`)" (`:49-50`). If the captured byte comes from the first
  branch (the only branch the record shows storing it), the second table
  (`2..0xE → 1..0xD`) does not describe it; if both branches write the
  byte, their key domains can alias (the second domain is exactly
  `1..0xD`, an identity-shifted range likely to collide with first-path
  handler keys), and uniqueness fails without the F1 decode.
- The direction is inverted throughout: the captured byte is post-mapping
  (a key code). Applying a source→key table "forward" to a key code is
  category error; applying it backward needs the uniqueness proof F1
  requires. The plan never states which direction the lead applies or why
  it is sound.

**Suggested change.** Fold into F1: name the single table (or tables) that
produce the captured byte, with the branch citations, and state the
direction of the mapping with its uniqueness justification. Remove the
"`0x401F121C` / `0x40B18AF6`" slash from the protocol until both tables
are shown to govern the byte.

### F3 (P1) — The control's premise is unproven: a freely chosen non-lever button may never touch the persisted byte

**Evidence.**

- The plan's control (`:40-41`): "press a **known non-lever button** of your
  choosing (record which one — e.g. the playback or menu button)"; outcome 1
  requires "The control byte reflects the pressed button (a non-lever
  code)". This is the owner's pre-declared INCONCLUSIVE branch structure
  (XHF-616: "the byte reflects the pressed button's key code (≠ the lever's)
  → the method valid, proceed"), but the byte only "reflects" the press if
  the button's firmware path reaches the `strb r0,[sl,#0x6C] @0x401F1580`
  store.
- The record shows that store inside `SilegoSensor_InterruptThread`
  (`0x401F1478`), gated on lever-class event flags: bit 4 (the `+0x22C` /
  `FUN_401F1210` branch) and bit 2 (the `+0x234` / `FUN_401F13B0` branch).
  No byte in the record shows a playback, menu, or other non-lever button
  traversing that thread or that store. The dispatch sources `0..0x12`
  (19 Silego sources) are never enumerated by physical button; T-342 §2.4
  states the Silego interrupt-source→physical-lever map "is a device
  register-map property", and nothing in the record extends the thread's
  domain to the control buttons the plan suggests.
- The owner chooses the button at the camera, so the round's load-bearing
  premise depends on an unrecorded choice: if the chosen button is not a
  Silego-thread input, the control byte is stale (whatever the previous key
  left) and "differs from the lever byte" can hold for the wrong reason —
  or, worse, the control byte can equal the lever byte because neither
  press touched the byte (outcome 4's reading "the byte did not update on
  the lever press" would then describe the *control* button, not the
  lever).

**Suggested change.** Establish the control button's path offline before
the go: either cite the byte path showing the chosen control input reaches
the same store (or a second store to the same byte), or restrict the
control to a button whose Silego source is established in the F1 decode
(e.g. a second Silego-sensor input, if one exists), and record the choice
in the session log. Name the residual explicitly in the plan: "if the
control button does not traverse this thread, the control is invalid and
the round is INCONCLUSIVE by construction — the plan must state which
button is valid before the go, not discover it after." The current wording
("any known non-lever button of your choosing") must not survive to the go.

### F4 (P1) — Outcome 1 over-claims: lever→L2 is not "Candidate A confirmed as the review's draw"

**Evidence.**

- The plan (`:56`): outcome 1 reads "**Candidate A confirmed as the
  review's draw** — the T-379 build gate closes". This repeats the wording
  the F120 retrospective flagged as a FINDING (F7): "review-style" is
  undefined and does heavy lifting; the L2 arm's own log strings are
  `"MSG_KEY_L2 "` / `"** enter L2 when storing"` (T-376 §2.1), "a *storing*
  context on its face, and the arm ends with a draw-state byte set to 5…
  suggesting a capture-time draw, not obviously a review draw"; T-376 §6.3
  row A grades "review-only: UNKNOWN (depends on L2=review)". The model
  sentence the retrospective endorses is F118's dated note: "the draw is
  reachable by both mechanisms; which one the physical lever's review uses
  is UNKNOWN (the message identity…)" — the identity, not the review
  status.
- T-379's design states the conditional correctly throughout ("CONDITIONAL
  ON L2", "If the lever produces SNAP2, this design's site is wrong and the
  fix must be re-sited", `research/patches/T-379-lever-fix-design.md:3-21,
  475`), but the plan's outcome compresses "lever produces L2" into "A is
  the review's draw" without the "when storing" discussion. A lever→L2
  result decides the *message identity* (and therefore the build gate's
  site) only on the further premise that the L2 arm is the review's draw —
  which F120 explicitly leaves conditional.

**Suggested change.** Restate outcome 1 as the message-identity result it
actually is: "The lever byte is the L2 key per [F1 table]: the physical
lever produces `MSG_KEY_L2`. The L2 arm's direct draw is therefore the
lever-reachable draw; its status as the *review's* draw remains conditional
on the 'when storing' reading (F120 F7), tracked on the T-379 build gate —
state which premise the lead takes and cite it." Do not let "Candidate A
confirmed as the review's draw" stand as the pre-declared reading. (This
is the T-379 critique's P1-3 class of defect: a true statement in one
place truncated into a false consequence at the decision point.)

### F5 (P1) — The protocol leaves owner-mistake cases without pre-declared readings; each collapses into a different outcome's sentence

**Evidence.** The protocol (`:39-47`) is six steps for two sittings. The
following mistake cases are all physically possible at the camera, all
change the captured byte, and none has its own pre-declared reading —
checklist item 5 requires each misread case to have "its own pre-declared
reading (INCONCLUSIVE, with the reason)":

| # | Mistake / physical case | What the byte shows | Where the plan files it today |
|---|---|---|---|
| M1 | The owner presses the **lever during sitting 1** (after the control press, before or during plug-in) | The control sitting's byte is the lever's key | Filed as outcome 1 failing ("control ≠ lever" false) → outcome 4 ("the byte did not update on the lever press") — wrong cause (the byte *did* update, on the wrong press) |
| M2 | The camera **auto-powers-off** between the unplugged press and plug-in | The RAM byte is cleared at boot; the read sees the boot/USB-entry value | Filed as outcome 3 ("USB-entry code") or outcome 5 ("0/garbage") — right INCONCLUSIVE, wrong reason; the plan never names auto-off |
| M3 | The owner chooses a control button whose **key code coincides with the lever's** (shared code, or a button the F1 decode shows aliasing) | Control byte = lever byte by coincidence | Filed as outcome 4 ("persistence suspect") — the method is fine; the choice was bad. The plan cannot distinguish M3 from a genuine non-update |
| M4 | The owner **power-cycles between press and plug-in** | The RAM byte is cleared (BSS); same as M2 | Filed as outcome 3/5. The plan's own hygiene line ("A power cycle after each sitting is the normal hygiene", `:75-76`) is ambiguous about timing and invites this mistake: after the *read* (safe) vs after the *press* (fatal) |
| M5 | The "film lever — review the latest photo" action is **multi-event**: press vs hold, press-and-release generating two keys, or the lever activating a different channel/mode than intended (physical channels 0/1/2 = film/EV/aperture per the diagnostic path, T-342 §2.2; photo vs video mode unspecified) | The byte shows the *last* key of a pair, or a non-film channel's key | Filed as outcome 2 or 1 ("maps to SNAP2/L2") — the mapping would be technically correct and physically misattributed |
| M6 | **Plug-in delay**: the owner plugs in, the driver reconnects, and the `.brn` guard + R1 run seconds later; any USB-entry key event (outcome 3's premise) overwrites before R1 captures `P`/`+0x6C` | USB-entry code (outcome 3) — or, if USB entry writes only *some* boats, a stale press | Outcome 3 is correctly INCONCLUSIVE, but the plan never defines the promptness requirement (how fast the reads must follow plug-in) or what counts as "shows a USB-entry code" (F1: no value named) |

The common structure: the plan's five outcomes assume the protocol was
followed exactly. The camera does not grade intent — M1–M6 produce byte
patterns indistinguishable from protocol-faithful outcomes 1–5, and the
lead's offline mapping then converts a protocol breach into a physics
conclusion.

**Suggested change.** Pre-declare M1–M6 (or their physical equivalents in
the lead's wording) each with its own reading — INCONCLUSIVE with the
reason — and tighten the protocol so they are detectable or prevented:
state the camera mode and the exact lever action ("photo mode; single press
(not hold) of the film lever to review the latest photo; release fully
before plug-in"); state the control button by name (per F3) with its
expected key (per F1); forbid power-cycles between press and plug-in and
state the hygiene power cycle as "after the sitting's reads complete, before
the next press"; state how the owner handles auto-power-off (keep the
camera awake / re-press after any auto-off and record it); record each
press immediately (which button, lever press count, any auto-off, time of
plug-in) in the session log so M1/M2/M5 are auditable. If the owner
reports a mistake mid-session, the plan must say NOW that the sitting is
INCONCLUSIVE for the recorded reason — not "file under closest outcome."

### F6 (P2) — "Same sitting" wording vs two sittings; persisted-RAM vs boot; P-identity between sittings

**Evidence.**

- The plan labels sitting 1 "the positive control (the owner's requirement,
  **same sitting as the lever read**)" (`:39`), then implement the lever
  as "Sitting 2" (`:45-47`) with its own plug-in and read. A control and a
  lever press cannot occupy the same plug-in (the byte holds the last key
  only), so "same sitting" cannot mean same plug-in; XHF-616's protocol
  ("(i) The control (the same sitting): … plugs in … (ii) The lever:
  unplug, press … plug in") means same *session* (one go, same day), i.e.
  two sittings. The plan's wording promises what its protocol contradicts.
- The plan calls the byte "**persisted**" (`:14`) and the round "the
  persisted key byte". It is persisted only in RAM until the next key
  overwrites it — `strb r0,[sl,#0x6C]` into a BSS struct cleared at boot.
  It does not survive a power cycle, an auto-power-off boot, or firmware
  reset. Between the two sittings the plan itself prescribes a power cycle
  as hygiene (`:75-76`). That is safe only if the cycle is strictly
  after-read / before-next-press; as written, the timing is unstated (F5
  M4).
- Each sitting captures its own `P = *(0x40D65428)` (R1) and reads
  `[P+0x6C]` (R2). Across two sittings and a power cycle, `P` need not be
  the same value — different boot, different struct instance. The control
  byte and the lever byte are then bytes of *different structs* in
  *different boots*. T-382's per-sitting provenance (`build/t380-<sitting>.bin`)
  preserves both `P` values, which is good — but the plan never states that
  the lead will compare the `P` values first (same struct vs different
  struct), and what follows if they differ. Outcome 4 ("lever equals
  control") means something different if `P1 ≠ P2` (the byte was re-created
  fresh) than if `P1 = P2` (the same struct retained its value).

**Suggested change.** Retitle the control "the same session (same day, same
go), the first sitting"; state the hygiene cycle as after-read/before-press
only; call the byte "the RAM-resident last-key byte (cleared at boot)"
throughout; and add the offline comparison step: "record `P1` and `P2`;
if `P1 ≠ P2`, state the consequence for the control↔lever comparison
before applying the outcome table." All in the same edit pass; none changes
the round's mechanics.

### F7 (P2) — The Tier-2 claim is acceptable but must be stated honestly: the dependent mechanism itself has never run on the camera

**Evidence.**

- The plan's Tier-2 line (`:4`): "an already-proven class — the same
  vehicle, the same payload image, writes only to proven-safe targets,
  nothing left armed"; instrument section (`:18-35`): "nothing new on the
  camera side", "the read class has never wedged in five live rounds".
- The camera-side claim is true and validated: payload image UNCHANGED
  (`f0f7174b…`, 344 B, table VA `0x40E4F068`, example `0efbf440…` — the
  T-371 code), vehicle unchanged (`sidc-payload.py` SHA `5cc2c9b5…`, T-382
  check 5: tool pin, `.brn` guard, `WRITE_SPANS`/`wr`, code-SHA, `table_va`,
  seed/clear, acceptance triple, restore-per-round, image limits all kept).
- What has *not* run live is the R1→R2 dependent sequencing. The runbook is
  unambiguous: S79 (T-367 re-run) — "R1 CAPTURED … THEN A HOST-SIDE DRIVER
  ERROR AT R2's CONSTRUCTION; STOPPED PER THE OWNER'S RULE (no patch, no
  re-run)"; "R2–R12 never ran" (`h12-live-session-log.md:2743-2744`). The
  T-371 R12-only round (S80) was a static single-table round that never
  used the dependent path. T-382 check 3 is explicitly "code-reviewed only,
  never executed" for the live R2-refusal sequencing, with the offline
  harness covering only the pre-session refusal. "Five live rounds" of the
  read class are therefore five *static-table* rounds; the dependent
  construction has zero live executions.
- The risk contraction the plan relies on is real but must be stated: the
  construction is host-side (the R2 entry is built after R1's capture and
  before any R2 camera traffic, `t367_read_driver.py:349-375`), the payload
  execution is byte-identical to the proven pops (384-B images, acceptance
  triple per round, restore+verify after every round), the fail-closed
  refusal sends nothing for R2 and leaves the slot restored, and each
  sitting is a fresh process (T-382 §3). A sequencing defect therefore
  presents as INCONCLUSIVE (refusal, rc 3, 1/2 rounds) or a driver error
  (stop), not as an armed or wedged camera — within the standing stop
  conditions.

**Why this is P2, not P1.** AGENTS.md Tier 2 requires "a validated vehicle
and payload class used before without incident" — satisfied: the *vehicle
and payload* are proven; the *construction* is host-side and fail-closed,
and T-382 validated it. The assignment's question is whether the plan is
*honest* that this is the first live dependent execution. As written ("the
proven class — nothing new on the camera side"), a reasonable owner could
read "nothing new" as "this exact sequencing has run before". It has not.

**Suggested change.** One honest sentence in the Tier-2 paragraph and in the
go request: "The vehicle and payload image are the proven T-371 class
(unchanged, validated); **this round is the first live execution of the
host-side R1→R2 dependent construction** (S79 halted before R2 traffic; T-371
was static). The construction is host-side and fail-closed (nothing is sent
for a refused R2; the slot is restored+verified after every round), so a
sequencing defect presents as INCONCLUSIVE or a stopped driver, not as an
armed camera — stated so the go covers the first dependent execution
explicitly, not by implication." The go then covers it knowingly; no
re-validation is needed (T-382's code-review suffices for Tier 2 on this
argument, provided the go names it).

### F8 (P2) — Pins and attestation: complete for the payload + driver; incomplete for the tool, the L1 map, and the second sitting

**Evidence.**

- Stated correctly: payload hashes (`f0f7174b…` code, `0efbf440…` example,
  `:20-22`), driver @ `c27ab7d` SHA `632bff5b…` (`:23`), go string
  `OWNER-GO-T380-IDENTITY` (`:68-69`, matching driver `GO_REQUIRED`,
  `t367_read_driver.py:44`), pins stated "in the session log **before each
  sitting**" (`:67-68`), the re-pin + scoped re-confirmation path for
  substitutions (`:69-70`), `.brn` guard "at each sitting's session open"
  (`:71`), day-of attestation covering both sittings "on the day" (`:72-73`).
  The 2026-12-11 go-pinning adjustment (host-side fix needs validator
  re-confirmation + byte-identical camera-facing transcript, AGENTS.md) is
  compatible: the driver delta is pinned *before* the go, not after.
- Not stated in the plan (all enforced or loadable by the driver, none
  pinned in the session log): the tool SHA (`5cc2c9b5…`, driver
  `TOOL_SHA`, T-382 check 5 — the driver refuses on mismatch, but the go
  should name it); the held L1 map (`research/captures/l1-map-complete.json`)
  — the driver loads it by path (`t367_read_driver.py:61`) and every
  descriptor in both sittings (including the R2-dependent one) derives from
  it; if the map file changes between sittings, the camera-facing table
  bytes change without any payload/driver change — that is a camera-side
  change that voids the go, and the plan never names the map pin.
- Attestation scope: "covers both sittings on the day" presumes same-day
  sittings. The standing rule requires the day-of attestation (no `.brn`
  of any name; `EnablePTPAP.txt` at the root; owner at the camera; Image
  Capture/Photos quit; `icdd` stopped) — a per-day act that a between-
  sittings reopening of Image Capture or restart of `icdd` would silently
  void. The plan does not state what happens if the sittings slip to a
  different day (fresh attestation; is a fresh go needed when the go string
  and pins are unchanged?), nor does it require re-confirmation of the
  host conditions before sitting 2.

**Suggested change.** In the pins paragraph and the session-log template:
state all four pins before sitting 1 (payload code/example SHAs, driver
commit + file SHA, tool SHA, L1-map SHA + path); state the same-day
condition ("both sittings run on the attestation day; if sitting 2 slips
to another day, take a fresh day-of attestation and re-state the pins
before sitting 2 — the go covers the pinned artifacts across the day
boundary only on a fresh attestation"); and require the host checks (Image
Capture/Photos quit, `icdd` stopped, `.brn` guard PASS per sitting) to be
re-confirmed in the session log before each sitting. All Tier-0 edits.

### F9 (P3) — Stop conditions and the consumption of the go: honest, but the next step must name the owner

**Evidence.**

- The plan states the stop correctly (`:74-75`): "**Stop on any refusal or
  driver error — no patch-and-re-run.**" Outcomes 3–5 "end the round with
  a report and no re-run; the interpretation table is applied only on
  outcomes 1–2" (`:62-63`). T-382's residual is the same ("a 'failed' round
  is possible by design", `research/validation/T-382.md:193-196`).
- What is not stated: the go is *consumed* by outcomes 3–5 (and by a
  sitting-2 refusal after a passing sitting 1). The standing stop
  conditions ("two consecutive failed attempts at the same task", AGENTS.md)
  mean an INCONCLUSIVE round is not silently re-runnable under the same go;
  any retry is the owner's decision on a fresh go. The plan's "report, no
  improvisation" is honest about the round but silent about the decision
  structure it creates: the owner should know *before* the go that INCONCLUSIVE
  is a designed outcome that spends the go without resolving the identity
  (the validator's "single most important residual," T-382 §6), and what
  the options then are (owner decides: retry, take the Silego-map static
  route, re-site — none is pre-authorised).

**Suggested change.** Add to the safety case: "Outcomes 3–5 (and any refusal
in either sitting) consume the go: the round ends with a report; any retry
requires a fresh go on the owner's decision. The identity remains UNKNOWN
after an INCONCLUSIVE round; no outcome authorises a build except outcome 1
as restated in F4, and no outcome authorises a flash (T-379 stage gates:
identity + update-menu trace)." One paragraph; no mechanics change.

### P3 hygiene (same pass)

- **"Persisted key" language** (F6): replace with "RAM-resident last-key
  byte" everywhere; note BSS-cleared-at-boot on first use.
- **"Never wedged in five live rounds"** (F7): qualify to "the static-table
  read class (five live rounds, T-367 R1 / T-371 R12); the dependent
  construction has not yet run live (see F7 sentence)."
- **Sitting-2 isolation** is already correct (fresh process per invocation,
  disjoint `build/t380-<sitting>.bin` + provenance, module state fresh —
  T-382 §3) and the plan should say so in one line so the owner does not
  re-ask: "a sitting-1 refusal cannot leak into sitting 2; sitting 2 is a
  fresh invocation under the same go."
- **SNAP2 lean carried** (F120 F5): the plan currently frames L2 vs SNAP2
  symmetrically. One sentence in "The question" suffices: "the record is
  not symmetric — T-342 §2.3 textually leans SNAP2/ViewSnapOneHold while
  T-376/T-378 find a direct film-sim draw only on the L2 arm — so a SNAP2
  result is not a surprise branch; the hunt continues on the SNAP2 side
  (the data-installed blind spot, T-376 §6.1)." No outcome changes; the
  framing prevents the momentum error the F120 critique warned against.

---

## Per-question verdicts (the assignment's Q1–Q7)

**Q1 — Does the plan ask the right question, and is the answer decidable by
the round's outputs? Verdict: FINDING (F1, F2, F4).**

The question is right and is the correct next question: T-379's design is
validated and rests; the single decisive unknown blocking the build gate is
the physical lever's message (`MSG_KEY_L2` vs `MSG_KEY_SNAP2`); XHF-616,
T-374 OQ-2, and T-379 OQ-2 all name it; the F120 retrospective §10 already
proposed this round's shape (the FREE tethered discriminator) as the
cheapest resolver. The plan is also right to route interpretation offline
(driver prints raw bytes only — T-382 check 4 — which is the correct
Failure X114 discipline: no harness synthesis of the conclusion).

The answer is **not** decidable by the round's outputs as specified.
Walking the five outcomes against the record's table semantics:

- *Outcome 1* (control differs, lever maps to L2 ⇒ "Candidate A confirmed
  as the review's draw"): the "maps to L2" step has no numeric table (F1),
  applies the wrong table in the wrong direction (F2), and even a sound
  L2 mapping would not confirm the *review's* draw (F4). Not decidable;
  double over-claim.
- *Outcome 2* (lever maps to SNAP2 ⇒ "the hunt continues"): same missing
  table; additionally, "the SNAP2-side drawer — the data-installed blind
  spot" (T-376/T-378) is a scoped negative's blind spot, not a positive
  identification — a SNAP2 result re-opens the hunt, it does not locate
  the drawer. Decidable *only* as "lever produces SNAP2; draw still
  unknown" once F1 lands.
- *Outcome 3* (control shows a USB-entry code ⇒ INCONCLUSIVE): "USB-entry
  code" names no value (F1). Not testable. The branch structure is the
  owner's pre-declared one and should be kept — but it must be given a
  numeric predicate before the go or it will be applied by assertion.
- *Outcome 4* (lever equals control ⇒ INCONCLUSIVE): the byte comparison
  is the one outcome that *is* mechanically decidable from the outputs
  (two raw bytes, T-382 §4). Its *reading* ("the byte did not update")
  fails — M1/M3/F3 above produce the same equality for other causes.
  Decidable observation, unsound reading.
- *Outcome 5* (0/garbage or refusal ⇒ INCONCLUSIVE): decidable — the
  driver distinguishes a captured R2 from a refused R2 (print formats +
  rc 3 + 1-round provenance, T-382 §4) and 0/garbage is observable. The
  "garbage" boundary needs one line ("non-canonical value per the F1
  table, or 0 with `P` valid") so it cannot absorb a real key code the
  lead has not yet mapped.

Could two arms share a key code? The record does not exclude it: the same
queue feeds both arms, the first path's handler keys are undecoded, and the
second path's domain (`1..0xD`) would alias any handler key in that range.
Uniqueness is F1's proof obligation, not an assumption. What the table
structure actually supports today is: *source→key values exist in the
handlers (first path, undecoded) and in `0x40B18AF6` (second path,
decoded)* — nothing about *key→arm*.

**Q2 — Does the control prove what it claims, and are the remaining
confounds named? Verdict: FINDING (F3).**

The control's *intent* is correct and is the right response to the
persistence assumption: show the byte reflects a known press and survives
plug-in before trusting the lever read (XHF-616's pre-declared branch).
What it *proves*, if it passes, is narrower than the plan states: it would
prove that *that particular chosen button*, pressed unplugged, is reflected
in `[P1+0x6C]` after plug-in, in that boot. It does not prove the lever
press will be reflected (different input, different thread path per the
record), nor that survival generalizes (a different boot, `P2`, outcome-3
conditions differ per sitting). The plan names outcome 3 (USB overwrite)
and outcome 4 (no update) as the control's failure modes, but not the
precedent confound — the control button may not traverse the store at all
(F3) — nor staleness (the control byte showing a *previous* key, differing
from the lever byte for the wrong reason), nor the P-identity confound
(F6). With F3's restriction to a button whose path is established, and the
recorded `P1`/`P2` comparison, the surviving confounds are nameable in two
lines; as written, the control can pass while proving nothing, and the
plan would call that "the method valid, proceed" (XHF-616).

**Q3 — Is the owner's protocol burden stated so it cannot be done wrong?
Verdict: FINDING (F5, F6).**

The protocol is short, owner-at-camera, two ~1-minute tethered reads with
unplugged actions between — the right burden level for a Tier-2 round, and
"the owner presses buttons with the camera unplugged, on battery; the reads
happen only while tethered" (plan `:32-35`) correctly keeps nothing armed
during the owner's actions. But "cannot be done wrong" fails on the
six cases in F5's table, none pre-declared: lever-during-sitting-1 (M1),
auto-power-off (M2), key-code coincidence (M3), mid-interval power cycle
(M4), multi-event/multi-channel lever action (M5), plug-in delay (M6).
Each silently misclassifies into a different outcome's sentence. The
"record which one" requirement for the control button is stated (`:40-41`)
but with no expected value and no pre-registration (the button is chosen
*at* the camera), so the round cannot fail-closed on a bad choice. The
fixes are all Tier-0 prose + session-log fields (F5's list); the owner
burden itself does not increase.

**Q4 — Is the Tier-2 claim honest that the dependent mechanism has never
run live, and is it acceptable within Tier 2? Verdict: PASS with F7's
one-sentence honesty edit.**

Tier 2 (AGENTS.md) is satisfied on its terms: same vehicle (H12
hook-window, `sidc-payload.py` unchanged), same payload image (UNCHANGED
`f0f7174b…`, the T-371 code), writes only to the proven window spans
(T-382 check 5), nothing left armed (restore+verify after every round,
fresh process per sitting). The dependent construction is host-side
(R2 entry built from R1's capture before any R2 traffic); the payload
execution is byte-identical pops under the acceptance triple; the refusal
precedes traffic and leaves the camera safe. A sequencing defect therefore
cannot wedge or arm — it INCONCLUSIVEs or stops, inside the standing stop
conditions. Within Tier 2 that is acceptable — *provided* the go names the
first-live-dependent-execution explicitly (F7), because T-382's sequencing
check is code-review-only and the "proven class" language without the
qualifier misleads by omission. The validator's readiness PASS, read with
its §3/§6 residuals, already is that honest statement; the plan must copy
it into the go request.

**Q5 — Are the pins complete and the attestation required for both sittings?
Verdict: FINDING (F8, narrow).**

Complete: payload code/example hashes, driver commit + SHA, go string
(`OWNER-GO-T380-IDENTITY` = driver's `GO_REQUIRED`), pins stated before
each sitting, `.brn` guard per sitting, day-of attestation for both
sittings on the day, substitution re-pin path. Incomplete (F8): the tool
SHA and the L1-map SHA are load-bearing pins the plan never names (the
map's absence is the only one that can void the go without touching any
named pin, since descriptors derive from it per sitting); the attestation's
same-day presumption and the host-condition re-confirmation before
sitting 2 are unstated. All Tier-0 prose, all fixable in the pins
paragraph. The go-pinning rule itself is correctly applied (pins before the
first round; the 2026-12-11 host-side-fix adjustment is compatible because
the delta is pinned before the go, not discovered after it).

**Q6 — Do the stop conditions cover the go-consumption case, honestly?
Verdict: PASS with F9's paragraph.**

"Stop on any refusal or driver error — no patch-and-re-run" plus "outcomes
3–5 end the round with a report and no re-run" is the correct stop
structure, and the plan pre-declares INCONCLUSIVE with the reason for each
of 3–5 (checklist item 5, satisfied in form). The honesty gap is only the
decision structure (F9): the go is consumed by an INCONCLUSIVE round, the
identity stays UNKNOWN, and any retry is the owner's fresh-go decision —
stated nowhere in the plan's words. T-382's residual says it; the plan
should carry it into the go request so the owner gos knowing INCONCLUSIVE
is a designed, go-spending outcome, not a failure to be re-run.

**Q7 — Gate verdict. Verdict: BLOCKED (REWORK) — do not let this plan reach
the owner as-is. The single most important edit is F1's numeric key→arm
table (or, failing that derivation, downgrading outcomes 1–2 to raw-byte
capture language).**

With F1–F6 landed (numeric table + single-table direction/uniqueness proof;
control-button path restriction; outcome-1 downgrade to message identity;
M1–M6 pre-declared readings + tightened protocol; same-session/same-day +
power-cycle-timing + `P1`/`P2` comparison wording), plus F7–F9 (first-live-
dependent sentence in the go; four-pin + per-sitting host-check session
log; go-consumption paragraph), this plan should proceed to the owner's go
without further mechanics changes. No new payload class, no new vehicle,
no re-validation of the driver is needed. What is needed is the offline
derivation the plan assumed. RESERVED point: if the F1 decode shows the
key→arm step is *not* in the APP bytes (e.g. adjudicated by the Silego
device property with no APP trace), the round cannot decide the identity
even with perfect captures and must be re-scoped to raw-byte capture +
Silego-map correlation — the lead should return for a fresh critique of
that re-scope, not proceed on this outcome table.

---

## Checklist (plan-critic, items 1–10)

1. **Premises against the record — FINDING.** The instrument premises are
   checked and still true (payload unchanged since T-371, driver delta
   scoped exactly, T-382 61/61, tool/`WRITE_SPANS`/gates kept). The
   interpretation premises are not: the source→key mapping as a key→arm
   table is cited as if it existed where the record grades the key→SNAP2
   step UNKNOWN (T-374 §2.3(a)/OQ-2; T-342 §2.4); the control-button
   thread premise is unchecked (F3); outcome 1's "review's draw" promotes
   a conditional (F120 F7) to confirmed. Nothing in the round re-asks an
   already-answered question (the F120/T-379 chain correctly gated on this
   identity).
2. **The state the experiment runs in — FINDING (narrow).** The measured
   byte lives in RAM in a BSS struct, set post-boot by a battery-powered
   press and read while tethered in USB mode. It exists in the tethered
   read state *only if* no boot/USB-entry event cleared or overwrote it —
   which is outcome 3's premise, correctly pre-declared but without a
   numeric predicate (F1) or auto-off/power-cycle handling (F5 M2/M4). The
   trigger (lever press) can only fire unplugged (lever review cannot
   happen while USB is connected — correctly in the protocol); the read
   can only happen tethered — the plan's two-sitting structure respects
   both states. Per-view structures' USB absence (T-367 R1) does not
   apply to this struct, but the plan should say why in one line (the
   struct is populated by the sensor thread, not a view).
3. **Conclusions vs evidence — FINDING (F1, F4).** Outcome 4/5 conclusions
   follow from the outputs; outcomes 1/2/3 claim more (arm named; candidate
   confirmed) than the round observes (two raw bytes). Alternatives are
   named for 3–5 but not separated for 1–2 (L2≠review; shared-key alias;
   stale/control-path confounds).
4. **Controls and observation windows — FINDING (F3).** The positive
   control exists in structure and is the owner's requirement — good. It
   is not yet a control (unproven thread premise, unrecorded expected
   value, post-hoc "differs" test). Observation windows: N/A in the
   wedge-window sense (a read round, not an armed watch); the analogue —
   the press→read interval — is unbounded in the plan (F5 M6).
5. **Misreadable outcomes — FINDING (F5).** Full buffer / early-firing
   trigger / stale value / timer / host bug / always-succeeds emulator:
   the stale-value case is outcome 4 (named, wrongly reasoned); the
   emulator class is correctly avoided (driver never interprets —
   Failure X114 discipline, T-382 check 4). The protocol-mistake class
   (M1–M6) has no per-case INCONCLUSIVE readings. The USB-overwrite case
   has the right reading with no testable predicate.
6. **Harness and emulator assumptions — PASS.** No emulator claim is made;
   the vehicle is the proven live vehicle, not a harness. The Failure X114
   lesson is honored (payload code grounded in the live T-371 capture;
   descriptor authority is the held live dump `l1-map-complete.json`,
   Finding F99 — with the map-pin hygiene added in F8). The one
   harness-shaped gap is the never-executed live sequencing (T-382 check 3
   code-only), contained by the fail-closed ordering (F7).
7. **Hidden callers and runtime dispatch — PASS (scoped).** No "cold /
   unreachable / 0 callers" claim is made anywhere in the plan or driver.
   The interpretation's hidden-caller exposure is stated as the risk
   (F1/F2): the key→arm step could hide in runtime dispatch exactly as the
   T-375 D1 lesson warns — which is why the decode must be byte-cited, not
   inferred from the index.
8. **Tier and rules — PASS with F7/F8.** Tier 2 correctly claimed for the
   vehicle + payload; the go-pinning rule correctly applied (pins before
   the first round, go string matches the driver, substitution path
   stated); `.brn` guard per sitting; no vendor ops `0x1021–0x1026`; no
   window `[0x000,0x400)` writes; CodeSentry fence (F119) respected (read
   class, no code writes); nothing armed during the owner's actions or
   after either sitting. Add the F7 first-live-dependent sentence and the
   F8 map/tool pins.
9. **Failure modes and recovery — PASS.** For a read round the failure
   modes are refusal (fail-closed, nothing sent for R2, slot restored),
   driver error (stop), INCONCLUSIVE capture (report). Recovery: power
   cycle returns the camera to stock; the battery pull remains the (never-
   needed for this class) wedge escape; nothing is flashed and nothing
   persists (RAM read only). Nothing is irrecoverable by any of battery
   pull / power cycle / reflash / H13 — H13 is neither needed nor claimed.
10. **Cost — PASS.** This is the cheapest resolver in the record: the F120
    retrospective's FREE tethered discriminator, no new payload class, two
    ~1-minute tethered reads. The offline F1 decode is the only added cost
    and is Tier-0 desk work. No cheaper way to the same answer exists
    (a Silego datasheet would be the alternative resolver, T-342 §2.4 —
    the round is cheaper and the record already points at it).

---

## What the plan gets right (stress the strengths)

- **The instrument choice is correct and the validation earns it.** Payload
  image UNCHANGED (same code that captured T-371), the dependent
  construction fail-closed in every case T-382 demonstrated (9 P-cases +
  short capture, never `KeyError`, refusal before any camera traffic),
  `SESSION_APPROVED` hygiene, per-sitting process isolation, the acceptance
  triple per round, restore+verify after every round. T-382 Check 2's
  re-derivation of the key-store premise from the slice (pool
  `0x401F16E0 = 0x40D65428`, `ldr sl,[r8] @0x401F156C`, `strb r0,[sl,#0x6C]
  @0x401F1580`) is exactly the "derive it yourself" discipline this gate
  requires, and the straddle-strictness residual is stated honestly
  (rare false-refusal, benign INCONCLUSIVE, never a wild read).
- **The outcome table's shape is correct.** Five outcomes, three of them
  INCONCLUSIVE with "report, no improvisation," the interpretation applied
  only on 1–2, and the driver's outputs distinguishable per outcome
  (T-382 §4). This is the pre-declaration discipline working as designed —
  the round cannot drift into a post-hoc reading. The defect is not the
  shape; it is that outcomes 1–3 are pre-declared *into a table that does
  not exist yet*.
- **The owner's control requirement is structurally honored.** A positive
  control before the lever read, in the same session, under the same go,
  with the owner's pre-declared "control overwritten by USB entry ⇒
  INCONCLUSIVE" branch taken verbatim into the plan. The F3/F5 critique
  is that the control needs its thread premise and expected value before
  the go — not that a control is absent.
- **The safety case is complete at the level it covers.** Nothing armed
  during the owner's actions, hook restored+verified every round, `.brn`
  guard at each sitting's open, stop on any refusal, battery pull as the
  wedge escape, power-cycle-after-each-sitting hygiene (modulo F6's timing
  clarification). There is no armed-during-normal-use exposure (the T-374
  class is not invoked) and no CodeSentry interaction (F119 respected).
- **The driver never interprets.** "The driver prints the raw slot word P
  and the 16 key-block bytes … interpretation is offline work" (driver
  docstring, `t367_read_driver.py:28-30, 435`) with a test asserting the
  driver never maps key bytes to messages (T-382 sequencing check). That
  separation is the Failure X114 discipline in its correct form — which is
  also why the missing table is the plan's problem, not the driver's.

## Anything the critic could not check, and why

- **Test re-execution (61/61).** Deliberately not re-run: T-382 reproduced
  61/61 as a subprocess; the test *code* was read (the construction and
  sequencing checks, the "driver never interprets" assertion). If a future
  reader re-runs and finds a different total, F7's code-only residual
  should be re-read first.
- **The `FUN_401F1210` handler key values and the key→arm dispatch bytes.**
  The critic read T-342, T-345, and the mechanical checks in full and
  found the handler keys undecoded and the key→arm step uncited. The
  critic did not perform the decode (that is F1's Tier-0 work; re-
  disassembly would be the disassembly-analyst's task and would duplicate
  validation). The finding is therefore about the *record as it stands*:
  if the lead can cite handler/consumer bytes that already exist in an
  unreviewed report, F1 dissolves into a citation edit — and the critique
  should be answered with those citations.
- **Whether the chosen control button traverses the sensor thread.** Same
  standing: the record as it stands shows lever-class flags only (T-342
  §2.2). If the lead holds a byte path from a named button to the store,
  cite it (F3 dissolves).
- **Runtime facts with no static instrument:** Silego source numbering
  (19 sources, device property); whether the key struct (`P`) changes
  value across boots; whether USB entry writes the key byte (the existence
  and value of the "USB-entry code"). Each is named as UNKNOWN above;
  the plan treats them as open, and the critic treats them as open.
- **Other Linear documents beyond Research state** were not dumped (per
  `docs/linear-mcp-workflow.md` orientation discipline). Filtered sets
  (XHF-616/618/615/617/574) were the scope.

---

*Plan-critic, read-only. Report committed by the critic; the lead answers
each finding in writing (accepted and fixed, or rejected with the reason);
unresolved points go to the owner with the go request. No Linear writes,
no camera work, no driver or plan edits were made by the critic.*
