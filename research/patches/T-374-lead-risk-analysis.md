# T-374 — the lead's risk analysis (against the design @ `c751aa8`)

**Mandate (the owner, 2026-12-11):** "patch-engineer design + lead risk analysis; then
validation; no build until my decision." The design document is
`research/patches/T-374-review-snapshot-design.md` (XHF-609). This is the lead's
independent risk analysis: what the armed-during-use exposure actually buys, what a
payload bug could do there, whether the design bounds it, and the conditions under
which I would recommend the round at all. **Nothing is built; nothing runs; the owner
decides after the validator's view.**

---

## 1. The risk-class delta, stated plainly

Every prior live round in this project — the sink-logger arc, both snapshot rounds, the
T-371 round — armed and fired **within one supervised, tethered session**: the host
watching, the owner at the camera, a wedge observable within seconds. This design arms
and then **the camera operates untethered** for an owner-controlled gap. Three things
change:

1. **A payload bug bites during normal use, in-hand.** The interim-invocation set
   (§2.2: every successful file open in normal use) is where a bug would fire — during
   the gap, with no host observability until replug. The recovery is unchanged
   (battery pull; all round state is volatile RAM), but an in-hand wedge would be the
   project's first unsupervised failure. The owner should go in knowing that.
2. **The payload runs in a NEW live caller context.** The proven read/copy rounds ran
   from the ZP decode hook; this design runs from `AllocNode`'s k=1 slot, mid-`FsOpenFile_S`,
   with a different live register environment (`r4`=node, `r5`=id, `r6`=index live
   across the hook call — the design's §6.1 names them). The prior rounds' clean record
   transfers only partially: the ABI gates must be re-proven for THIS caller in any
   build, and the design mandates exactly that (§4.3's mutant list: the `r4` mutant,
   the worker-receives-original-r0/r1 check).
3. **The exposure length is a human choice.** The protocol forbids the false-fire
   classes (no new photo, no playback/menus/BT, no card reseat — §5.2), but nothing
   yet states how LONG the gap should be. **My addition: the gap should be minimal —
   arm, lever press, replug, within a couple of minutes.** Every minute armed is more
   interim invocations (each a bug-bite opportunity) and more auto-off/restart
   exposure.

## 2. The wedge risk (worst credible, and its probability)

The wedge history is now explained end to end (Finding F119): the sink-logger wedges
were **CPU stores into the CodeSentry-monitored APP code region**. This design makes
**no code-address write at all** — its only non-window store is the slot dword at
`0x40E4F14C`, a window data write outside both enabled regions (F119's live registers
put the window outside the fence). The read/copy class itself has never wedged in five
live rounds (S1-long and W-target watched 10 minutes each; both snapshot rounds; the
T-371 round).

The residual wedge paths are the design's §6.3 classes 1–2 (an ABI violation or a
return-path bug in the new caller context) and 5 (a CPSR restore miss). Each is
mutant-gated in the design's build requirements. **My read: LOW probability if the
build gates match §4.3's list, recoverable consequence (battery pull, volatile-only
state), unacceptable-to-tolerable experience (an in-hand hang) — the owner's call.**

## 3. The card risk (the honest worst case)

The design states it correctly: **an ABI bug that corrupts a live node is not, by
read-only alone, prevented from feeding a subsequent camera card write** (a
config/database save). The bounds:

- **The protocol removes the largest write path** — no new photo while armed (capture
  save is both a false-fire class and the biggest card write); a lever review of an
  existing photo does not write the card.
- **The payload never stores through a card-facing pointer** — its stores are the
  window output, its own header words, and the slot dword.
- **The `.brn`/boot tail risk is nil for this round**: the payload creates and opens
  no file; the card-state attestation + the Session-1 guard (before arming, as the
  standing rule requires) cover the boot-file rules.
- **The scratch card is the designated card.** It holds the owner's recent test
  photos; the worst credible card outcome is a corrupt config/database region — a
  **content loss on a test card, not a camera loss**, and typically self-healing
  (the camera re-initializes its databases). I record this so the owner weighs the
  card's contents, not just the camera.

**My verdict: LOW, and bounded by protocol + store discipline.** The dominant risk of
the round is the wedge class (§2), not the card.

## 4. The expected-value question — the §2.5 timing trilemma is the decisive risk

The design's own honest core: the hook fires **mid-open, before the MakerNote parse
and possibly before the view-push**, so the round succeeds only if the lever review
performs a qualifying open **after** both (sub-case 1). Whether sub-case 1 exists at
all is UNKNOWN from the held bytes (`FUN_404470BC` has 0 direct callers in the index;
the design names no static resolver).

**The round is therefore a lottery on sub-case 1, with three pre-declared exits:**
(i) the callback named — the call-site answer the fix needs; (ii) not fired / not
qualified — the sentinel + entry count prove it; (iii) INCONCLUSIVE — a fired-but-wrong
moment, classified and discarded.

What the round buys even on a negative: the entry count (OQ-3's answer: how many
opens the gap actually had), the persistence discriminators (OQ-5: restart vs
persist on unplug), and — if the shot fires — the key-byte correlation (OQ-2). **But in
my judgment that diagnostic bundle alone does NOT justify a new-risk-class round; the
call-site chance is the justification.** So my recommendation is conditional:

| The validator's verdict on sub-case 1 (the design's own first question) | My recommendation |
|---|---|
| **Impossible-leaning** (evidence the draw precedes any post-parse open, or the review opens no file after the parse) | **DECLINE the round** — the exposure buys only outcome (ii)'s diagnostics |
| **Possible** (held-byte evidence of >=2 review opens with the parse between them) | The owner's value call; I would support running it with §5's additions and the minimal-gap rule |
| **Genuinely unknown** (the design's own position holds after an independent attack) | The owner's value call, made with open eyes: a bounded, battery-recoverable exposure against the fix's blocking unknown, with a pre-declared negative outcome |

## 5. The protocol review — my confirmations and two additions

**Confirmed correct, and subtle:**

- **The replug "read FIRST, guard LAST" order (§5.3) is right, and the reason
  matters:** the `.brn` guard's enumeration sweeps are themselves `0x1008` operations —
  file opens. Running the guard against a still-armed slot would fire the payload and
  consume the shot with a guard-initiated open. The design's order (read → classify →
  restore → guard) protects both the shot and the guard's semantics. The standing rule
  ("the guard before arming anything") is honored where it applies — Session 1, before
  the arm (§5.1 step 1).
- **The one-shot self-restore IS the double-entry guard** (§4.3): the second entry of
  the observed n=2 shape reads the restored worker and never reaches the payload; the
  `done` flag covers the hypothetical re-entrant entry; the mandated double-entry
  emulation test covers the rest. The restore order (after the copy, before the
  tail-call) means the in-flight open always completes through the worker.
- **The publication invocation before the gap** (§5.1 step 3: one benign entry with
  `enable=0`) proves the code is published and executable while still supervised —
  a good addition I endorse; it spends one counted entry to remove the
  "was-it-even-runnable" ambiguity from the gap.
- **The per-entry status discipline on R5/R6** (a refuse on the key-struct pointer
  must not lose the R2 callback answer) is the right shape.

**My two additions:**

1. **The minimal gap** (§1 above): state it in the round plan — arm → lever press →
   replug within a couple of minutes; no wandering.
2. **OQ-7 written down BEFORE the press:** the owner records which existing photo and
   which non-Provia film sim is being levered **before** the lever press (not
   recalled afterwards) — the stale-PB classification row (§5.4) depends on it.

**Also noted:** an auto-power-off during the gap is fail-safe (the arm clears; the
persistence discriminators report the restart) — a wasted round at worst, and the
minimal-gap rule shrinks its window.

## 6. The open questions, weighted

- **OQ-1 (the trilemma) — decisive.** The validator attacks it first, exactly as the
  design requests; my recommendation is conditional on the verdict (§4).
- **OQ-4 (re-entrancy) — acceptable residual.** The `done`-flag guard plus the
  mandated double-entry emulation test bound it; the copy is ~284 B with IRQ/FIQ
  masked (the T-367 CPSR shape).
- **OQ-6/OQ-8 (the descriptor layout) — interpretation risk, not capture risk.** The
  capture reads the live node whatever its provenance; if `[node+0x20]` turns out not
  to be a draw dispatcher for the review view, §5.4's INCONCLUSIVE rows handle it and
  the offline analysis of the captured VA decides. The fix built on a captured answer
  must re-check the layout assumption (heap provenance included).
- **OQ-5 (USB disconnect) — covered** by the discriminators; a wasted round at worst.
- **OQ-3 (the named interim activities) — the round's own by-product** (the entry
  count + the owner's activity log); acceptable to leave unresolved pre-round.

## 7. The lead's bottom line

The design is the **minimal viable form** of the observation, and it meets the
project's honesty discipline: the qualifying condition is stated as
necessary-not-sufficient, the false-fire classes are tabulated rather than hidden, the
negative outcomes are pre-declared, and the eight open questions each name a resolver.
The instrument class it extends (the declared-table read payload) is the most
validated thing in this project, and the one behavior that ever wedged a camera is
confirmed excluded by this design (no code-address writes; F119).

**My recommendation to the owner is conditional on the validation:** DECLINE if the
validator's attack on §2.5 finds sub-case 1 impossible-leaning; otherwise this is a
bounded, battery-recoverable, protocol-disciplined shot at the fix's blocking unknown,
which I would support with the two protocol additions above (the minimal gap; the
pre-press photo record) — and with no build until your explicit go for the built
artifacts, per the standing rules.

---

*Lead's analysis only — against the design @ `c751aa8`; the validator's view follows
(T-375); the owner decides. Nothing built, nothing run.*
