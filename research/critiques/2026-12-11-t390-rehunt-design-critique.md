# Plan-critic critique — T-390 SNAP2 re-hunt design (XHF-626) before the owner

**Assignment:** the plan-critic gate (AGENTS.md "Plan-critic gate": every Tier-3
proposal and every owner-directed design before it reaches the owner) — evaluate
the T-390 design `research/disassembly/T-390-snap2-rehunt-design.md` @ `ca4278f`
(415 lines) as the basis for the owner's SNAP2 re-hunt decision: does it ask the
right question, rest on checked premises, and can it misread its own outcome?
Tier 0 (plan + critique), then — only if the owner approves — a Tier 0 hunt.

**Reviewed record (read in full, read-only):**

- `research/disassembly/T-390-snap2-rehunt-design.md` @ `ca4278f` — the design
- Linear XHF-626 (T-390 — the owner's routing, 2026-12-11, after the validated
  P6 negative)
- `research/disassembly/T-376-review-registration.md` (§§0–6, incl. the
  follow-up candidate table §6.3 and the `[node+0x20]` registrations §6.2)
- `research/disassembly/T-385-lever-input-trace.md` (§§1–9) +
  `research/validation/T-386.md` (62/62)
- `research/disassembly/T-387-p6-decompression-scan.md` (§§0–7) +
  `research/validation/T-389.md` (36/36, NOT-FOUND scoped)
- `research/disassembly/T-383-key-to-arm-table.md` (§1) — the T-380 blocking
  edit's result (no Silego key reaches L2 or SNAP2)
- `research/patches/T-379-lever-fix-design.md` (stage gates, §1 slot
  reconciliation, §4 path exclusivity, §6 failure modes, §9 verification)
- `research/critiques/2026-12-11-f120-promotion-retrospective.md` (F2 the
  joint discriminator condition; F4 the PROVISIONAL candidate set; F5 the
  SNAP2 lean) and `research/critiques/2026-12-11-t380-lever-identity-plan-critique.md`
  (F1 the missing numeric table — now supplied by T-383/T-384 as a negative)
- `research/validation/T-378.md` + `research/validation/T-378-full.md`
  (§§3–9 restored: BFS scoped negative §4, conditional inference §5)
- `research/checkpoints/2026-12-11-checkpoint-4.md` (§3 the pending-decision
  menu — this design is its option (a2), expanded)

**Mode:** read-only (Linear reads + repository reads). No camera, no live run,
no Linear write, no re-validation, no test re-run (critic role; T-386/T-389
reproductions are cited, not repeated). This document is the only output.

---

## Verdict: PROCEED WITH CHANGES — do not send to the owner as-is

The design asks the right question — the owner's pre-declared not-found branch
after the validated P6 negative (T-387 §4.1; T-389 §0) — and frames it
correctly as conditional: "This design does not re-open [the lever-identity
question]; it prepares the SNAP2 half so that, if the owner's next
discriminator says SNAP2, the drawer hunt is ready and bounded" (§1). Its
pre-declared outcomes, its T-379 stage gates (§7: "No outcome authorises a
build or a flash"), its stated blind spots (§9.2), and its honest §10
orienting-look-up list are the right shape. The premises table (§1 P1–P10) is
mostly validated work, honestly graded where it matters most (P1's lever
identity UNKNOWN; P9's stability PROVISIONAL).

But the design's centrepiece, sub-hunt 2, is specified in an encoding that
cannot find the mechanism it is modelled on — and its negative would therefore
be misread. The two proven `[node+0x20]` installers it cites as its precedent
(P5; T-376 §6.2.2) are **object-relative** stores (`str r2,[r4,#0x5DC]`
@`0x4020E7D8`, node `0x412C3708` = object `0x412C314C + 0x5BC`;
`str r3,[r4,#0xC60]` @`0x40211FAC`, node `0x412C3D8C`), not `str [base,#0x20]`
stores. Sub-hunt 2's census (§3.3 step 1) enumerates only the latter ("every
`str rX,[rY,#0x20]` whose `rX` is a literal code pointer (the 385 raw hits)").
Run as written, the census excludes its own motivating examples, and the
"scoped negative" it could return (§7(ii)) would be a pattern artefact, not a
negative about the review view. That is the Failure X114 class in static form:
the scan passes only for the pattern the scanner was given.

Three further gaps would independently misclassify a faithfully executed hunt:
the outcome table does not classify a named-but-excluded drawer, an H2
positive, or a partial sub-hunt success (Q1); the effort weighting still calls
sub-hunt 2 "the likeliest" (§11) while §9.3 argues — correctly — that the one
proven review-style draw is a direct call and the fallback is sub-hunt 1 (Q2);
and the value-source filter's "falsifiable half" searches the wrong stability
predicate (store-0 to `+6/+9` only, drawer-body literals only) for a
branch-aware, caller-context question (Q3). None of these is a re-direction of
the research; all are bounded edits to the design the owner would approve.

**The single most important edit (blocking): rewrite sub-hunt 2's installer
census as an object-relative, offset-difference census with a positive-control
gate.** Enumerate `str <code-ptr>,[object+disp]` for *any* `disp` where the
same object also receives the dispatcher store at `disp−4` (and the
`+0x14/+0x18`-equivalent stores at `disp−0xC/disp−8`), exactly the
`FUN_4020E240`/`FUN_40211F40` encoding; add the MOVW/MOVT pass to the first
pass, not to §9.2 as a footnote; and require the census to **recover the known
positives** (nodes `0x412C3708`/`0x412C3D8C` and the five `FUN_405BE2DC`
callbacks) before any negative from it counts. Until that rewrite lands,
sub-hunt 2 should not be the centrepiece — sub-hunt 1's construction-chain
trace should be, with sub-hunt 2 demoted to the targeted completeness check it
actually is (§9.3's own conclusion, carried into §11's headline).

With the F1–F6 edits landed, this design should reach the owner. As written,
it must not.

---

## Findings ordered by severity

Each finding cites the record and names a concrete suggested change. "P0" =
blocks the gate; "P1" = must fix before the owner sees the design; "P2" = must
fix in the same edit pass; "P3" = hygiene.

### F1 (P0, blocking) — Sub-hunt 2's census pattern misses the proven installer encoding, so its negative is meaningless and its "likeliest" claim is untested

**Evidence.**

- The precedent (P5; T-376 §6.2.2, C376-11): `FUN_4020E240` loads
  `r4 = 0x412C314C` and builds the node at `0x412C3708` (`r4+0x5BC`); the
  drawer store is `str r2,[r4,#0x5DC]` @`0x4020E7D8` (`0x4022AAFC`), the
  dispatcher store `+0x1C` is at `r4+0x5D8`, the handler `+0x24` at `r4+0x5E0`.
  `FUN_40211F40` is the same shape: `str r3,[r4,#0xC60]` @`0x40211FAC`
  (`0x40208CB0`), node `0x412C3D8C` = `r4+0xC40`. Neither store has displacement
  `0x20`; both are object-relative stores whose node's `+0x20` field is
  `object+0x5DC` / `object+0xC60` respectively. T-376 grades the store
  addresses/values CONFIRMED and the "`+0x5BC` = node+0" layout reading
  PROVISIONAL (§6.2.2) — the *pattern* (same object, offsets differing by
  `0x20−0x1C = 4`) is what is proven.
- The design's census (§3.3 step 1): "For every `str rX,[rY,#0x20]` whose
  `rX` is a literal code pointer (the 385 raw hits), keep the store only if
  the same destination base also receives (a) a store at `+0x1C` … (b) a store
  at `+0x14/+0x18` … or (c) a push into `0x413B5B94`." §10 confirms the 385
  are "`LDR`-literal only, no MOVW/MOVT" and "approximate". A census over
  displacement-`0x20` stores cannot contain either precedent installer, by
  construction. The one installer class it *does* contain is the other
  mechanism, `FUN_405BE2DC`'s `[node+0x20]` stores (`0xE5832020` @`0x405BE308`/
  `0x405BE364`, T-376 §3.C) — whose five callbacks T-376 §6.1 already proved
  reach no film drawer at depth 8.
- §3.5 then promises "**Output:** a complete view-node/installer table" and
  §7(ii) a "scoped negative" on its basis, while §9.2 lists the MOVW/MOVT
  computed-address gap as a blind spot. "Complete" over a pattern that
  excludes the precedent class is the T-380 critique's F1 defect in static
  form: the interpretation (here, the negative) is assumed to follow from an
  output (here, an empty filtered set) by which it cannot.
- The filter criteria compound it: (b) "`+0x14/+0x18` consistent with the
  T-376 node layout" is satisfied by any struct with a code pointer at `+0x20`
  and small stores nearby — the 385 will not narrow to view nodes by (b)
  alone, and the design gives no expected residue count or false-positive
  budget, so the hunt cannot tell "filtered to view nodes" from "filtered to
  a tenth of all function-pointer structs". Criterion (c) — a push into
  `0x413B5B94` — is a property of the *push site*, not the node, and T-370's
  census (68 stores: advances, setters, default nodes — T-376 §3.A) shows
  pushes are generic view machinery, not review evidence.

**Why it matters.** Checklist item 6 (harness assumptions) and item 3
(conclusions vs evidence): the centrepiece's negative is pre-loaded. A hunt
that runs §3.3 faithfully and finds nothing has proven only that the review
node is not a displacement-`0x20` literal store — a class the record never
claimed for constructors. The owner would read §7(ii) as "the review view has
no registered drawer" and keep the L2 site on that basis. That reading is
unearned.

**Suggested change (required).** Rewrite §3.3 step 1 as an offset-difference
census over a single object base: for every `str <literal-or-MOVW/MOVT code
ptr>,[rObj+disp]` (any `disp`), keep the store iff the same `rObj` receives a
code-pointer store at `disp−4` (the `+0x1C` dispatcher) and/or stores at
`disp−0xC/disp−8` (the `+0x14/+0x18` fields), and record the node as
`rObj+(disp−0x20)`. State the positive-control gate explicitly: the census
must recover `0x412C3708→0x4022AAFC`, `0x412C3D8C→0x40208CB0` and the five
`FUN_405BE2DC` callbacks, or it is invalid and no negative is reported. Move
the MOVW/MOVT pass into the census (it is §9.2's admitted blind spot; a
centrepiece cannot carry its decisive blind spot as a footnote). Demote
"complete" (§3.5) to "complete over the offset-difference + MOVW/MOVT classes
searched", with the residue count stated so the owner can judge the filter's
discrimination. This is the single most important edit (see verdict).

### F2 (P0, blocking) — The outcome space does not cover reachable observations; the hunt's own outputs can fall between (i)–(iii)

**Evidence.** §7 declares three outcomes:

| Outcome | Design's content |
|---|---|
| (i) Drawer named | SNAP2-reachable `+0x20` drawer (or direct draw) named, filter passes → re-site |
| (ii) Scoped negative | searched classes contain no SNAP2-reachable drawer → keep-both or keep-L2 |
| (iii) INCONCLUSIVE | ambiguity named (e.g. mechanism outside `[node+0x20]`) → no build |

Reachable observations the table does not classify:

1. **Named-but-excluded.** The census finds a SNAP2-reachable node whose
   drawer reads the live config and stability holds (§5.3 step 1: "NOT the
   review's draw"). That is not (i) (filter fails), not (ii) (a drawer was
   found — the "no drawer" premise is false), not (iii) (nothing is
   ambiguous). It is arguably the *most likely* census result, given T-376
   §6.3 rows B/C/D are exactly live-config registered drawers. Its T-379
   implication (keep-L2, do not re-site to a shared menu node) is nowhere
   stated, so the hunt report would force-fit it into (ii) and the owner
   would read "no review draw" where the record says "a shared live-config
   draw, excluded by the discriminator".
2. **H2 positive.** Sub-hunt 5 finds a producer-class computed constant. Then
   the L2 arm is live again, T-379's site stands, and the SNAP2 hunt is moot —
   the exact reverse of the strengthened hypothesis. §7 has no row for it
   (H2 is "parallel", its outcomes live in §6.4 as settle-language, not as a
   hunt outcome), and §11 asks the owner to approve "the SNAP2 drawer hunt
   … or both in that order" with no stated conflict rule if both return
   positive.
3. **Partial sub-hunt success.** The hunt is five sub-hunts with per-sub-hunt
   outputs (§§2.5, 3.5, 4.5, 5.5), but §7 outcomes are monolithic and §8.2
   stops the *hunt* on "two consecutive fruitless sub-hunts". If sub-hunts 1
   and 2 are fruitless, §8.2 stops before sub-hunt 3 (physical trigger) and
   sub-hunt 4 (the filter sub-hunts 1–3 feed) ever run — yet a named trigger
   with no named drawer is a coherent partial result with its own T-379
   implication (identity support without a fix site). Conversely, if 2 is
   fruitless but 1 names a direct draw, §8.2's "drawer named (sub-hunt 2 …
   or sub-hunt 1's direct chain) → stop" is fine — the two stop rules
   (§7 vs §8.2) are not reconciled.
4. **The arm constructs nothing.** T-385 §6: the SNAP2 arm "logs the state
   rather than constructing it directly"; its view constructor "is called
   elsewhere". Sub-hunt 1's question ("which view/state does the arm
   construct?") and output ("producer-condition → view-construction table")
   presuppose the arm is causal. The reachable alternative — the arm is a
   downstream notification and construction happens at the *producer* sites'
   callees — is not an output the table can represent. It would be filed as
   (iii) INCONCLUSIVE ("ambiguity named") when it is in fact an informative
   negative about the arm's causal direction that should redirect the trace
   to the producers (which sub-hunt 3 §4.3 step 3 already enumerates — see
   F5's overlap point).

**Suggested change (required).** Add per-sub-hunt outcome rows to §7 and two
hunt-level rows: (iv) *named-but-excluded* (drawer named, value filter fails
on the joint condition → keep-L2, no build, no re-site to a shared node) and
(v) *H2 positive* (producer named → L2-dead strengthening reversed, T-379
stands, SNAP2 hunt moot — state which result wins if both hunts return
positive). Reconcile §8.2: fruitless-stop should be per-sub-hunt (stop that
sub-hunt, report its INCONCLUSIVE) with a hunt-level stop only when the
*drawer question* (sub-hunts 1+2+4 jointly) is closed. Add the
"arm-is-notification" output to sub-hunt 1 ("if the arm's callee closure
contains no construction, trace the producer sites' callees to construction —
the causal direction is reversed").

### F3 (P1) — Effort weighting: the design's §9.3 risk assessment is right, and §11's headline contradicts it; the effort should shift to sub-hunt 1

**Evidence — judging the direct-vs-registered likelihood (assignment Q2).**

- *For direct:* the one proven review-style draw is a direct `BL`
  (`PB_DrawFilmSimuFilter` @`0x4041CD7C`, T-376 §2) inside a message-handler
  arm of the same dispatcher family (`FUN_4041AB6C`; the SNAP2 arm is in
  `FUN_4041F930`, T-385 §6). The SNAP2 arm already performs direct `BL`s to
  its callees (design §10 lists ten). A direct `BL` to a film drawer inside
  the arm or one callee hop would be the L2 pattern repeated.
- *Against direct (from the arm itself):* design §10's callee list for
  `[0x40420460,0x40420600)` contains no film drawer — but that window's end
  (`0x40420600`) is an assumed arm extent, not a branch-derived boundary of
  the kind T-376 established for the L2 arm (`beq 0x4041C8CC` … `b
  0x4041D08C`, §2.1). If the SNAP2 arm extends past `0x40420600`, a direct
  call beyond the window is invisible to the design check and to sub-hunt 1
  step 1 ("scan `[0x40420460,0x40420600)`"). Sub-hunt 1 must first establish
  the arm's extent from the dispatcher's branch structure, as T-376 did for
  L2, before any callee list is a premise.
- *Against direct (depth-8):* T-376 §6.1 already ran the depth-8 direct-edge
  closure from the SNAP2 roots (264 functions) and from `DrawPreviewInfo`
  (31) and `SnapOneHold_Create` (471): none reaches `PB_DrawFilmSimuFilter`,
  the converter, the FSIM drawer, `FilmFilterSubLcdDrawer`, or the selector
  (validated, T-378 §4). A direct draw *inside the arm itself* is the one
  place that BFS structurally cannot see (T-376 §6.1: "the L2 arm reaches
  `PB_DrawFilmSimuFilter` only because it calls it directly … not through a
  BFS") — which is precisely why sub-hunt 1's arm-extent + arm-body scan is
  the highest-value step, and why re-running the same depth-8 closure
  (sub-hunt 1 step 5; sub-hunt 2 step 4) without a stated delta (raw scan
  over unindexed bodies; arm-body scan; producer-site callees) re-asks an
  answered question.
- *For registered:* the view framework's OSD draws are `[node+0x20]`-dispatched
  (`FUN_404E3BAC`; `FUN_405BE2DC`'s five callbacks — T-376 §3.C), and a
  view like `ViewSnapOneHold` is presumably pushed into `0x413B5B94` like any
  view. But the five proven registered callbacks are OSD/preview draws: their
  depth-8 closures reach no film drawer either (T-376 §6.1), and their
  one-hop callees are OSD helpers (T-376 §3.C). The registered film-icon
  drawers proven in the record are the *menu* nodes (B/C), which are
  live-config and shared — the review node, if registered, is a sixth,
  unproven instance of the class, not a member of the proven set.
- *Net judgment:* on the current record, a direct draw in the SNAP2 arm or
  its immediate callees is **at least as likely** as a registered drawer, and
  the registered hypothesis rests on a mechanism proven only for menu views.
  §9.3 says exactly this ("if it judges the direct-draw probability high, the
  design's effort should shift from sub-hunt 2 to sub-hunt 1") and then §11
  headlines the opposite ("the likeliest sub-hunt to name the drawer is
  sub-hunt 2 … because … the review view is a view like any other"). The
  owner reads §11, not §9.3.

**Suggested change (required).** Re-order and re-scope: make sub-hunt 1 the
centrepiece (arm extent from the dispatcher; arm-body raw scan; callee
closure over *raw* bodies including unindexed code, not index bodies only —
49.65% of the slice is unindexed, T-376 §1.4; producer-site callees for the
reversed-causality case, F2.4); demote sub-hunt 2 to the targeted
completeness check §9.3 describes ("not the only method"): *once sub-hunt 1
names the node the SNAP2 state pushes, read that node's `+0x20`; the
full-census version runs only if sub-hunt 1 names no node*. Carry §9.3's
conclusion into the §11 headline verbatim. State sub-hunt 1's delta from
T-376 §6.1's answered BFS in one sentence, so the owner is not funding a
re-run.

### F4 (P1) — The value-source filter is bound to the wrong predicate; the normal-playback contrast is not actually used

**Evidence.**

- P9 is correctly graded (owner-reported, one photo; stability PROVISIONAL)
  and §5.2 carries the joint condition — the F120 retrospective's F2 lesson
  learned. But §5.1's question and §5's title ("the binding discriminator",
  "the binding filter") state the exclusion unconditionally ("Only a drawer
  that does not draw the live config can be the lever review's draw"), and
  §5.3 step 1's "NOT the review's draw under P9" compresses the joint
  condition at exactly the decision point. The F120 critique (F2/F7) showed
  this compression is how the condition gets lost downstream. The filter is
  *conditional*, not binding; say so in the title question.
- The stability predicate (§5.3 step 4; §5.4 step 3) searches for "a write of
  `psViewEffect[+6]/[+9]` to 0". Three mismatches with the joint condition
  (T-378 §5: "the live config is not reset to 0 on the review path"):
  (a) `+7` is omitted — under `[+9]=1` the selector reads `[+7]`
  (`nXFilterSelect`, T-376 §6.2.3), so a `[+7]` reset is a stability failure
  the search cannot see; (b) "to 0" is narrower than "any write" — a review-
  entry overwrite of `[+6]` with a photo-derived or default value (non-zero
  but index-0-equivalent, or a branch change via `[+9]`) falsifies stability
  without a store-0; (c) the search form is unspecified — writes can arrive
  via the pointer slot (`*(0x40D65418)+6`), via the struct base
  (`0x40E65930+6` — the checkpoint's form, checkpoint 4 §1.3; T-370 §2
  `[0x40D65418]=0x40E65930`), or via an object-relative base. A store-0-only
  search for `+6/+9` in one form is a weaker test than the assumption it
  checks, and §5.3 step 4's "fails open to candidate if found" then fails
  *closed* (excludes) in the cases it misses.
- The classification method (§5.4 step 1: "list its literal-pool reads in the
  `0x40D65418` / `0x40E0F51C` / `0x40E0F514` slots") classifies the *drawer
  body*, but the PB path is classified by its *caller context*: `PB_DrawFilmSimuFilter`
  reads `[buf+0x1A0]`; the converter reads `*(0x40E0F514+8)` (= `*(0x40E0F51C)`,
  T-379 §1.1). The same drawer function is live-config, photo-derived, or
  constant depending on the context the caller passes (L2 arm: zeroed local;
  normal playback `FUN_40562460`: real PB context, converter called
  directly — T-378 §4). §5.3 step 2 gestures at this ("or the drawer's
  context is a PB struct") but §5.4 gives no caller-context step. A SNAP2
  direct `PB_Draw` with a real context would be misclassified by §5.4 as
  "constant/default" (the buffer gate) when it is in fact the photo path —
  and the fix implication differs completely (supply the marker vs supply
  nothing).
- The normal-playback contrast is invoked in §5.2 ("normal playback correct")
  but never *used* as a method: normal playback's correctness is evidence
  that the PB slot holds the still photo's values at draw time (T-379 §1.4),
  which is what makes a photo-sourced SNAP2 drawer a candidate and a
  live-config drawer a non-candidate. The design should state that inference
  once, in §5.3, as the reason the photo class passes — otherwise the
  contrast is decoration.

**Suggested change (required).** Rewrite §5.3/§5.4 as branch- and
context-aware: (1) classify by *caller context* first (what buffer/context
does the call site pass? zeroed local / real PB / none — the T-379 §2.2
read-set method: the converter's complete read set is provable by a
whole-body scan), then by drawer-body reads; (2) make the stability search
branch-aware and write-general: any write to `+6/+7/+9` on the review path
(pointer-slot, struct-base, and object-relative forms), recording which
branch field it affects — a `[+9]`-only write that leaves the branched field
at CNEG does *not* rescue a live-config drawer, and the design should say
so; (3) retitle §5 ("the conditional value-source filter") and carry the
joint condition into every "NOT the review's draw" sentence; (4) state the
normal-playback inference explicitly as the photo class's justification.

### F5 (P1) — Premise grades overstate the design's own look-ups, drop three validated scoping qualifiers, and carry a superseded producer condition

**Evidence (spot-check, assignment Q5).** Most load-bearing premises rest on
validated work — P1 (T-376 §2; T-378 checks 1–2; T-379 §1), P4 (T-376 §3.B;
T-378), P8 (T-385 §5; T-387; T-389 36/36), P10 (T-376 §1.4), P9's observation
half (XHF-572; F118). The drops are specific:

- **P2 is graded CONFIRMED (bytes) on orienting look-ups.** Its sources are
  "T-376 §6.1; T-385 §6; design check §10". §10 is, by the design's own
  statement, "small, cited" look-ups (no script, no hash gate, no validation)
  — including the ten-callee list that expands T-376 §6.1's six roots. The
  callee list is a hunt *input*, not a validated premise; grading it
  CONFIRMED lets sub-hunt 1 treat its roots as settled. Grade P2's §10 half
  "orienting look-up, pending the hunt script" and let the hunt's script
  promote it.
- **P3 carries a superseded producer condition.** P3: "`0x4040EE74`
  (`[*(0x40D6541C)+0xE8] == 3`…)". T-386 §5 (validated) corrects this:
  "`==3` falls to the direct post; `!=3` takes the receive-gated post path —
  both eventually post. The design's 'fires on `==3`' is imprecise". P3 also
  omits the `0x4029B028` producer's `[state+0xF]` counter cap at 8 (T-385 §6)
  — a producer that caps at 8 is not a producer that fires on the stated
  condition unconditionally, and sub-hunt 1's condition table needs the cap
  to state reachability. A design whose first sub-hunt is the
  producer-condition table cannot carry the pre-correction form.
- **P5 drops the node-layout qualifier.** T-376 §6.2.2: "The node-layout
  mapping (`+0x5BC` = node+0, `+0x5DC` = node+0x20) is **PROVISIONAL**; the
  store addresses and values are **CONFIRMED**." P5 states "writes node
  `0x412C3708` with `+0x20 = 0x4022AAFC`" as CONFIRMED (bytes) without the
  split. The distinction matters to F1's rewrite: the *pattern* is confirmed,
  the *node identity* is provisional — the hunt must not treat `0x412C3708`
  as a proven node base when enumerating by it.
- **P7 drops the sibling-hunt scope.** "no sibling configures `0xF0000015`"
  (P7, CONFIRMED). T-386 §2's own hunt is scoped: "the only configured ids
  are the FocusRing pair … (Scan-pattern blind spots: computed bases without
  the literal; `MOVW/MOVT` base loads; stored ids from computed values)."
  P7 should carry that scope sentence; sub-hunt 3 is then honestly the
  completeness attempt, not a re-check of a CONFIRMED negative.
- **Missing load-bearing negative: T-383.** The design never cites T-383 in
  the P table, yet T-383 §1 (validated T-384, 60/60) is the record's
  strongest physical-trigger premise: "No Silego key value maps to
  `MSG_KEY_L2` or `MSG_KEY_SNAP2`" and the T-380 target byte is a 0/1
  validity flag, not a key. Sub-hunt 3's physical-trigger question ("which
  physical/UI event fires the SNAP2 producers' conditions?") must state that
  the Silego route is closed by T-383 and the key-engine class (P7) is the
  only key route left — otherwise the hunt can spend its engine census
  re-testing a route T-383 refuted, and the owner cannot see that the
  T-380 live round is a closed route (T-380 critique BLOCKED/REWORK; T-383
  supplied its F1 edit as a negative). One P-row citing T-383/T-384 closes
  this.
- **Missing scoping: the candidate set and the SNAP2 lean.** The design
  hunts "the review view's drawer" without citing that the candidate set it
  hunts within is PROVISIONAL as a set (C376-14; F120 retrospective F4) and
  omits `FUN_4066C888`'s FSIM call @`0x4066D990` (T-378 §4 completeness note).
  And §1's "does not re-open that question" is the right conditional frame,
  but the owner weighting SNAP2-hunt vs H2 (Q4) needs the asymmetry the F120
  critique required (F5): T-342 §2.3 textually leans SNAP2/ViewSnapOneHold
  while T-376/T-378 find a direct draw only on L2. One sentence in §1.
- **Citation and overlap hygiene.** P9 cites "F120 retrospective F1/F2" for
  the joint condition; the joint condition is F2 (F1 is the T-378
  truncation, now restored as T-378-full). Sub-hunt 1 steps 2–4 and sub-hunt
  3 steps 2–3 enumerate the same three producer-condition writers (mode
  field, `Q[0x48]`, `[*(0x40D6541C)+0xE8]`) — the effort table (§8.1) counts
  them twice (1 session + 1 session) and two tables can diverge. Assign the
  writers to sub-hunt 1; sub-hunt 3's delta is the engine census + the
  review-space test only. The review-space set
  (`0xF4000030/31`, §4.1) is uncited anywhere in the design — cite its
  record source or drop it (the FocusRing pair `0xF000001A/1B` in the same
  set is known non-review; including known negatives dilutes the test).

**Suggested change.** Re-grade P2 (§10 half), correct P3 per T-386 §5 +
the counter cap, restore P5's PROVISIONAL split and P7's scope sentence, add
a T-383 P-row, add the one-sentence asymmetry frame in §1, fix the F1/F2
citation, de-duplicate the writer enumeration, and cite or drop
`0xF4000030/31`.

### F6 (P1) — The H2 parallel option is honestly framed but over-claimed in §6.4 and under-ordered for the owner's choice

**Evidence.** §6 is the design at its most honest: it states what H2 settles
("the held-bytes half of the L2-dead question") and what it does not ("the
physical lever identity"), it reuses T-387's parser/discipline, and §9.1
states the approval question. But §6.4's settle-language overreaches the
method in §6.3:

- "the **held-bytes half of the L2-dead question, fully** — either a
  producer-class computed constant exists (name it) or none does (the
  producer is unheld or the arm is dead)". The §6.3 patterns
  (`movw #0x0015`+`movt #0xF000` in a window; `sub #6` from `0xF000001B`;
  `add/orr` from a `0xF00000xx` base) do not cover: `movw/movt` into
  *different* registers joined by `orr`/`mov`; `add #0x15` to `0xF0000000`;
  subtraction from another base; a table indexed by a base (T-387 §6 blind
  spot 1, which §6.2 quotes); a value assembled at runtime (memcpy from a
  data table, a loaded dispatch word). A negative over §6.3's patterns
  closes the *pattern classes searched*, not the computed half "fully".
  T-389 §6's correct phrasing — "the `movw`/`movt`-class scan" as "the
  single most important residual" — is the grade to copy.
- The IPC-caller census (§6.3 step 3) assumes a Linux producer would post via
  "/dev/ipc_send ioctl `0x8201`" (T-125/T-130 ampfs path). T-385 §4.2/T-386
  check 6: the Linux rootfs is a connectivity companion and the 31-name AMP
  IPC registry "has no UI/key service"; "no APP relay of a received Linux
  word to the service-1 UI queue was found". The prior that a Linux producer
  exists *and* uses that ioctl is therefore doubly unproven, and a binary
  that posts it via a libc ioctl wrapper or a shared-memory/ampfs channel
  is invisible to a direct-call census. The census is worth doing; its
  negative must be scoped to "direct `0x8201` callers", not "Linux
  producers".
- Cost (§6.4: "bounded … one session … linear decode pass over the `.text`
  sections (the largest are `libstdc++`, `libc`, the kernel; the rootfs is
  858 files) plus a small ioctl-caller census") understates the decode work:
  T-387's 30-hit classification (§3/§8) needed ELF section resolution per
  hit, `.a` member parsing (`libabbsa.a`/`libbsa.a` contribute hits), and
  kernel `Image` handling — §6.3's "every decompressed rootfs ELF `.text`
  section and the kernel `Image`" omits `.a` members and `.ko` files (covered
  as rootfs files by T-387, e.g. `bcmdhd.ko`), omits literal pools embedded
  *inside* `.text` (ARM pools decode as instructions — the dominant
  false-positive class for a `movw/movt` pattern scan), and omits Thumb/ARM
  interworking (the `mvn`+`b.w` hits are Thumb-2). None is fatal; together
  they are the difference between "one session" and "one session plus the
  classification harness T-387 §8 needed".
- Approval (§6.4: "No new approval beyond the owner's existing P6
  decompression approval, if the lead treats it as the same input and the
  same discipline") assumes the conclusion §9.1 correctly poses as a
  question ("State it in the task request"). The owner, not the lead's
  treatment, decides whether a new pattern over the same input needs a new
  approval. §6.4 should match §9.1.
- **Ordering (the cost/benefit the owner needs).** H2 is one session; the
  SNAP2 hunt is 4–5 (§8.1). H2's positive *reverses* the strengthened
  hypothesis and moots the hunt (F2.2); H2's negative deepens L2-dead and
  *justifies* the hunt. The SNAP2 hunt's positive names a drawer but does
  not decide the lever identity (design §1). Decision-theoretically H2
  dominates as the first spend — it is also T-389's named "single most
  important residual" (§6). §11 nevertheless asks for "both in that order"
  (SNAP2 first). The design should present the ordering trade-off and a
  decision rule ("H2 first; if positive, stop and re-site to L2; if
  negative, proceed to the SNAP2 hunt"), or state why the owner's routing
  prefers SNAP2 first despite it. As written the owner cannot choose
  informedly — which is the stated purpose of the parallel option.

**Suggested change.** Downgrade "fully" to the T-389 phrasing, scope the
IPC census negative, price the classification harness into §8.1, align §6.4's
approval sentence with §9.1, and add the ordering decision rule (H2-first,
with the mooting consequence stated).

### F7 (P2) — T-379 implications: the stage gates are correctly stated; the re-site and keep-both paths need their own gates made explicit

**Evidence.** §7's table (re-site / keep-both-or-keep-L2 / no build) and its
closing line ("No outcome authorises a build or a flash. T-379's stage gates
stand: identity closes the build gate; the update-menu trace closes the flash
gate") are correct and are the design's strongest gate discipline — they
match T-379 §4/§8 (identity = OQ-2 closes the build gate; update-menu trace =
OQ-3, PROVISIONAL, closes the flash gate) and the owner's fix requirements
(checkpoint 4 §2). The gaps are in the *content* of the two active rows:

- **Re-site (i)** says "the fix must be designed at the SNAP2 drawer's site".
  That future fix has no design, no validation, no path-exclusivity analysis
  (T-379 §4's boot/update separation was site-specific), and no failure-mode
  table (T-379 §6, including the stale-passing case §6(b2) and the
  verifier-miscomputed case §6(d)). The design should state that a re-site
  outcome triggers a *new* Tier-3 proposal through validator + critic — it
  does not inherit T-379's safety case by analogy. Relatedly, the shared-
  drawer sub-case ("a fix must be gated on the review node/mode") names a
  gate whose feasibility the hunt never traces: the hunt's producer-condition
  table (sub-hunt 1) is the natural source for a gateable mode field, but no
  sub-hunt is assigned to answer "is there a review-only gate signal at this
  node?" — without it, (i)'s shared sub-case is undecidable by the hunt's
  own outputs.
- **Keep-both (ii)** — "only if the negative is *partial* (a shared drawer
  that could be the review's) and the owner wants a dual-site fix" — needs
  the interaction stated: two patched draws on related paths can both fire,
  conflict, or double-draw, and a shared-node patch gated on the review mode
  is a third site, not a second. "Keep-L2" as a headline risks the F120
  F7 momentum error (a conditional candidate read as the evidenced
  direction); the row's own text ("the identity is still UNKNOWN, so the
  build gate stays closed") is correct — the headline should say
  "keep-L2-as-only-candidate (no build)".

**Suggested change.** Add to (i): "a re-site triggers a new Tier-3 proposal
(design + validation + critic + path-exclusivity/failure-mode tables for the
new site); T-379's safety case does not transfer." Assign the gate-signal
question to sub-hunt 1's output (the mode field the producer table names is
the candidate gate). Retitle (ii)'s headline and state the double-draw
interaction for keep-both.

### F8 (P2) — Controls, windows, and hidden-dispatch discipline: stated as blind spots, not enforced as gates

**Evidence.** §9.2 is a good blind-spot list (index coverage, indirect
dispatch, data-installed callbacks, computed addresses, lever identity
UNKNOWN). What is missing is enforcement — the T-380 critique's core lesson
(positive controls, decidable predicates) applied to a static hunt:

- **No positive controls.** Neither census (sub-hunts 2, 3) is required to
  recover a known positive before its negative counts: sub-hunt 2 must
  recover B/C + the five callbacks (F1); sub-hunt 3 must recover the
  FocusRing pair (`0xF000001A/1B` via `0x40E7ABE0`) and the three known
  SNAP2 posts (`0x4029B028`, `0x4041E47C`, `0x4040EE74`) from its own
  method. A census that cannot find what is known cannot exclude what is
  unknown — the X114 discipline for scans.
- **Unjustified windows.** Depth 8 (sub-hunts 1–2) is inherited from T-376
  §6.1 without a sensitivity statement: the L2 draw was at depth 0 *in the
  arm*, the menu registration is constructor→push (not a call chain at all),
  and a producer→construction chain through the UI module
  (`FUN_404DB31C` family, T-385 §7 resolver 1) can exceed 8. "Two of five
  steps yield no new edge → INCONCLUSIVE" (§2.5) and "two consecutive
  fruitless filters" (§3.5) are arbitrary stopping windows with no
  per-step definition of "fruitless" (no new edge *to what target set?*).
  The hunt can stop one step before the edge it exists to find.
- **Per-body scans miss unindexed code.** Sub-hunt 1 step 1 scans "each
  callee's body" and sub-hunt 2 step 4 re-runs closure "from the SNAP2
  roots" — bodies and roots as the index defines them. With 49.65% of the
  slice outside every record (T-376 §1.4), a callee that is unindexed
  code has no body to scan. The D1 lesson (T-375) is that "outside the
  index" ≠ "not code"; the scan for the *targets* (drawer VAs, push sites)
  must be whole-slice raw, with per-body scans as the supplement, not the
  reverse. The dispatcher itself illustrates it: `FUN_404E3BAC` has 0
  direct callers (table element 0, T-376 §1.5) — direct-edge reachability
  from any root misses the framework's own dispatch.
- **Unspecified scans.** Sub-hunt 1 step 2 (writers of `[0x412C3018+0x14]`):
  displacement `0x14` is among the commonest ARM store displacements; the
  design gives no filter-width estimate (contrast sub-hunts 2/3, which cite
  385 and ~50 from §10 checks). If the residue is thousands of stores, the
  two-step dataflow (literal → base → store, across calls that clobber the
  base register) needs a stated register-tracking method and a stated
  false-negative scope, or the writer map is incomplete in a way §7 cannot
  see. Same for `Q[0x48]` (which `Q`? the queue base is never defined in the
  design) and `[*(0x40D6541C)+0xE8]` (two-step form; T-386's nuance on the
  post path must be in the scan predicate).

**Suggested change.** Add the positive-control gates (above); replace the
"two fruitless" stops with per-target stop predicates ("no new edge to the
target set {…} in two consecutive *targeted* steps"); make target scans
whole-slice raw with index-body scans as supplement; and specify the
writer-scan register method, residue estimate, and `Q` base definition before
the owner approves the budget.

### F9 (P3) — Hygiene

- §3.5 "complete view-node/installer table" → see F1's replacement wording.
- §5 title "the binding discriminator/filter" → "the conditional
  value-source filter" (F4).
- P9's "F120 retrospective F1/F2" → "F2" (F5).
- §11 "the likeliest sub-hunt … is sub-hunt 2" → carry §9.3 (F3).
- §1 "the decisive unknown remains P1-vs-P2" is correct; add the T-342/F120
  asymmetry sentence so the unknown is not read as symmetric (F5).

---

## Per-question verdicts (the assignment's Q1–Q7)

**Q1 — Does the design ask the right question, and is it decidable by the
proposed sub-hunts? Verdict: FINDING (F1, F2, F8).**
The question is right: after T-387/T-389's validated stored-word negative,
the SNAP2 side is the owner's pre-declared next candidate for the review's
draw, and checkpoint 4 §3's option (a2) is exactly this hunt. Walking the
sub-hunts:

- *Sub-hunt 1* (arm construction + producer conditions) can name the
  construction chain, the node the SNAP2 state pushes, and — if the
  reversed-causality case is added (F2.4) — the producer sites' callees. It
  cannot name a data-installed drawer (its closure is direct-edge), and as
  specified it re-runs T-376 §6.1's answered BFS without a delta. Decidable
  for direct construction; silent for registered draws by design.
- *Sub-hunt 2* (registered-drawer census) as specified cannot name the
  review node's drawer even if it exists in the proven encoding (F1), and
  its "either direct closure or condition-table edge" reachability (§3.3
  step 3) is a disjunction that inflates: a menu node whose push is
  condition-adjacent to a producer writer counts as "SNAP2-reachable"
  without ever being reached from the SNAP2 arm. Reachability should be
  graded (direct-closure = strong; condition-table = weak/provisional) and
  (i) should require strong, or state the weak grade in the outcome.
- *Sub-hunt 3* (physical trigger) can name configured engine pairs and
  producer writers; it cannot name the *physical* lever (a device property,
  T-342 §2.4; the Silego route is closed by T-383) and its engine half
  targets a review-space id (`0xF0000001`) the record shows is posted
  internally, not engine-configured. Its writer half duplicates sub-hunt 1.
- *Sub-hunt 4* (value filter) can classify a found drawer's source *if*
  rewritten per F4 (caller context + branch-aware stability). As specified
  it classifies the wrong object by the wrong predicate.
- *Sub-hunt 5* (H2) can close the pattern classes searched (§6.3); it cannot
  close the computed half "fully" (F6).

The pre-declared outcomes do not cover the space: named-but-excluded, H2
positive, partial success, and the arm-is-notification case are all reachable
and unclassified (F2). With F1/F2/F4/F8 landed, the outcomes would be
decidable; as written, the hunt can produce an answer the outcome table
cannot read — the T-380 F1 defect, in static form.

**Q2 — The design's own risk (direct draw): how likely is registered vs
direct, and should effort shift? Verdict: FINDING — shift to sub-hunt 1
(F3).** The evidence is set out in F3: for direct, the L2 precedent and the
handler-arm family; against direct, the arm-body callee list (on an
unproven arm extent) and the answered depth-8 BFS; for registered, the
framework's dispatch pattern; against registered, that the proven registered
film drawers are menu-only and the proven registered callbacks reach no film
drawer. Net: direct is at least as likely as registered, and sub-hunt 1 is
the sub-hunt that can see a direct draw. The design's §9.3 already reaches
this conclusion; §11 contradicts it. **Re-order:** sub-hunt 1 first as the
centrepiece (arm extent → arm-body raw scan → closure + producer callees);
sub-hunt 2 only as the targeted check on the node sub-hunt 1 names, with
the full census as the fallback if sub-hunt 1 names no node. That is a
re-scope, not a re-direction — the same five sub-hunts, the same budget
class, a different centre of gravity.

**Q3 — The value-source filter: is the discriminator correctly bound, and
is the normal-playback contrast correctly used? Verdict: FINDING (F4).**
The joint condition is correctly *stated* in P9/§5.2 and incorrectly
*compressed* in §5.1/§5.3 — the exact F120 F2 failure, half-learned. A
live-config drawer could still be the review's draw under conditions the
record allows beyond the design's store-0 search: a `[+7]` reset (omitted),
a non-zero overwrite of the branched field, a `[+9]` branch change that
leaves the read field at 0, or — most importantly — a *caller-context*
difference the drawer-body scan cannot see (the PB_Draw case). The
normal-playback contrast is cited but not used: its inferential work (the PB
slot holds the still photo's values at draw time, T-379 §1.4, hence a
photo-sourced drawer explains both observations and a live-config drawer
explains neither) should be stated as the photo class's justification.
Rewrite per F4.

**Q4 — The H2 parallel option: honestly presented, cost/benefit choosable?
Verdict: FINDING (F6).** Honestly framed in intent (§6/§9.1 state the
settle-scope and the approval question), over-claimed in the settle sentence
("fully"), scoped too broadly for the IPC census, under-priced for the
classification work, and — decisively for the owner's choice — presented
without the ordering decision rule. H2 is one session against 4–5, its
positive reverses the hypothesis and moots the hunt, and it is T-389's named
single most important residual. The owner should be asked to choose with
that trade-off and a stated rule (H2 first), not "both in that order".

**Q5 — Premises: does every load-bearing premise rest on validated work or
an honestly-stated look-up? Verdict: FINDING (F5).** Mostly yes — P1, P4,
P8, P10, and P9's observation half are validated and correctly graded, and
§10's honesty about orienting look-ups is exemplary. The exceptions are
P2's CONFIRMED grade on those same look-ups, P3's superseded condition, P5's
dropped PROVISIONAL split, P7's dropped scope, and the missing T-383
negative, candidate-set scoping, and asymmetry frame. All are one-line-to-
one-paragraph edits; none requires new evidence work.

**Q6 — T-379 implications and the stage gates. Verdict: PASS with F7's
notes.** The design states what each outcome means (re-site / keep-both /
keep-L2) and — correctly — that no outcome authorises a build or a flash,
with the identity/update-menu gates named. It authorises nothing: no live
work, no build, no flash, nothing armed (Tier 0 throughout; H2's approval
question posed, §9.1). The notes are content, not gates: a re-site needs a
new Tier-3 proposal (T-379's safety case does not transfer), a keep-both
needs the double-draw interaction, and "keep-L2" needs its no-build headline.

**Q7 — Gate verdict. Verdict: PROCEED WITH CHANGES.** The design reaches the
owner after the F1–F6 edits (census rewrite + positive controls; outcome
rows (iv)/(v) + per-sub-hunt stops; sub-hunt 1 as centrepiece with §11
carrying §9.3; branch/context-aware value filter; premise re-grades + T-383
row; H2 settle-scope + ordering rule), plus F7–F9 in the same pass. It is
not blocked (REWORK): the question, the conditional frame, the stage gates,
and the budget class are all sound, and the fixes are design edits, not new
evidence. **The single most important edit is F1's census rewrite** — an
object-relative, offset-difference census with a positive-control gate —
because as written the centrepiece cannot find what it hunts and its
negative cannot be read.

---

## Checklist (plan-critic, items 1–10)

1. **Premises against the record — FINDING.** Validated where it matters
   (P1/P4/P8/P10; P9 observation half); grades overstate orienting look-ups
   (P2), carry a superseded condition (P3/T-386 nuance + counter), drop two
   scoping qualifiers (P5 layout PROVISIONAL; P7 sibling scope), and omit
   the T-383 closed-route negative, the candidate set's PROVISIONAL grade
   + `FUN_4066C888` omission (C376-14; T-378 §4), and the SNAP2-lean
   asymmetry (F5). The question was partially already answered: T-376 §6.1 /
   T-378 §4's depth-8 BFS negative is re-run without a stated delta (F3).
2. **The state the experiment runs in — PASS with notes.** Offline hunt:
   no camera state is assumed; view/BSS structures are correctly treated as
   runtime objects named statically. Notes: the producer conditions are
   runtime state — the hunt can name candidate writers, not live firing
   (sub-hunt 3's "physical-trigger statement" overclaims); the SNAP2 arm's
   extent and the view node's existence in the review state must be
   branch- / push-derived (F3/F8), not assumed from a scan window.
3. **Conclusions vs evidence — FINDING.** Outcome (i)'s conclusion (drawer
   named → re-site) follows only if reachability is strong and the filter
   is the joint condition (F2/F4); (ii)'s conclusion ("no drawer") claims
   more than the census pattern can support (F1); H2's "fully" claims more
   than §6.3's patterns (F6). Alternatives are named (§9) but not separated
   in the outcome rows (named-but-excluded; H2 positive).
4. **Controls and observation windows — FINDING.** No positive controls are
   pre-declared for either census (F8); depth 8 and the "two fruitless"
   stops are unjustified windows that can close before the effect (F8).
   Static hunt: no wedge-window analogue; the judgement window is the
   stop predicates, and they need per-target definitions.
5. **Misreadable outcomes — FINDING.** Full-buffer/early-trigger/stale-value
   analogues: a live-config drawer misread as excluded on a store-0-only
   stability search; a PB_Draw misread by drawer body instead of caller
   context; a shared menu drawer misread as the review's via the
   disjunctive reachability; an H2 negative misread as "fully closed".
   Each needs its own pre-declared reading (F2/F4/F6) — the design's
   three-row table does not give them.
6. **Harness and emulator assumptions — FINDING (narrow).** No emulator is
   used; the scan patterns *are* the harness. The displacement-`0x20`
   literal-only pattern is given the values the known installer class does
   not have (Failure X114's shape); the MOVW/MOVT pass is a blind spot
   rather than a first-pass pattern. Fix via F1 (object-relative pattern +
   positive controls + MOVW/MOVT in the first pass).
7. **Hidden callers and runtime dispatch — FINDING.** The design *states*
   the blind spots (§9.2) and then specifies methods that rely on them
   (index-body scans over a 49.65%-unindexed slice; direct-edge reachability
   that misses the table-dispatched `FUN_404E3BAC`; "complete" language
   over a literal-only census). T-375 D1's lesson is that "0 callers" is
   never proof — the same holds for "0 installers in this pattern" (F8).
8. **Tier and rules — PASS.** Tier 0 offline throughout; no live session,
   no payload class, no CodeSentry interaction (F119 fence untouched), no
   protected-region writes (read-only slice; P6 streamed, nothing
   persisted — T-387 discipline, approval question posed in §9.1), nothing
   armed. H2 remains Tier 0 *conditional on* the owner's approval treatment
   (§6.4 aligned with §9.1, F6).
9. **Failure modes and recovery — N/A for the hunt, correctly so.** No
   modification or payload is proposed; nothing in the hunt can wedge,
   brick, or need H13, and the design authorises no build/flash (§7/§8.2).
   Note for the re-site row: the future SNAP2 fix's failure modes are not
   this design's to table, but §7 should say they are not T-379's to
   inherit (F7). Nothing irrecoverable by power cycle / battery pull /
   reflash / H13 is proposed.
10. **Cost — FINDING.** The SNAP2 hunt is 4–5 sessions (§8.1); H2 is 1
    session with higher decision value (F6's ordering argument); the
    sub-hunt 1/3 writer overlap is double-counted (F5); the full 385-census
    is proposed where a targeted node read (after sub-hunt 1) is cheaper
    (F3); and T-376 §6.1's BFS is re-run without a delta (F3). No cheaper
    way to the drawer exists than the re-scoped hunt — but the hunt as
    scoped is not the cheapest way to its own answer.

---

## What the design gets right (stress the strengths)

- **The conditional frame is exemplary.** §1 ("does not re-open that
  question"), §7's stage gates, and §8.2's "any live/camera/build temptation
  → stop; this design authorises none" are exactly the gate discipline the
  F120/T-379 chain earned. The design cannot be misread as a build licence.
- **The premises table + §10 orienting-look-up list** is the honesty
  standard the T-380 critique demanded: every premise cited, the design's
  own small checks listed separately from validated work. The defect (F5)
  is grading, not concealment.
- **The value filter's *attempt* at falsifiability** (§5.3 step 4 — search
  for the reset that would falsify the exclusion) is the right instinct,
  in the right place; it needs the correct predicate, not removal.
- **H2 is offered as the owner's choice, not smuggled as scope** (§6/§11),
  with its settle-scope stated. The defect is ordering and settle-language,
  not inclusion.
- **Budget and stop conditions are bounded and per-sub-hunt** (§8) — once
  the stop predicates are made per-target (F8), this is a fundable,
  terminable hunt.

## Anything the critic could not check, and why

- **The §10 orienting look-ups' bytes** (arm callee list, `FUN_40203BD8`
  body, the 385/50 counts): critic role is read-only review, not validation;
  no scan was re-run. The counts are treated as approximate filter-width
  estimates (as §10 states), not premises. If the hunt's scripts re-derive
  them and disagree, F3/F8's residue estimates should be re-read.
- **Whether the SNAP2 arm's extent is `[0x40420460,0x40420600)`** and whether
  the ten-callee list is complete: it is not branch-derived in the record
  (contrast the L2 arm, T-376 §2.1). Establishing it is assigned to the
  hunt (F3) — the critic cannot supply it from the cited record.
- **Runtime facts no static review can check:** `psViewEffect` stability on
  the review path; the physical lever's message; the Silego source→channel
  map (device property, T-342 §2.4); whether the review view is pushed into
  `0x413B5B94` in the review state (vs USB mode, where the slot is NULL —
  checkpoint 4 §1.3). Each is named UNKNOWN/PROVISIONAL in the record and
  treated as open here.
- **H2 pattern feasibility beyond the record** (Thumb-literal-pool false-
  positive rates, `.a`/`.ko` coverage effort, ioctl-wrapper visibility):
  assessed from T-387's classification record (§§3/8) and T-385 §4.2, not
  from new decoding. The hunt's script will price it.
- **Linear beyond XHF-626** was not dumped (per `docs/linear-mcp-workflow.md`
  orientation discipline); the filtered issues named in the reviewed record
  were the scope.

---

*Plan-critic, read-only. Report committed by the critic; the lead answers
each finding in writing (accepted and fixed, or rejected with the reason);
unresolved points go to the owner. Linear is read-only for the critic; the
lead records the outcome on XHF-626.*
