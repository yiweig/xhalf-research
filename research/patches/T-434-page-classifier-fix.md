# T-434 — the PAGE-classifier fix (run-4's one remaining gap)

**Task:** the run-4 sitting's one remaining gap (Linear XHF-652, the
run-4 record @ `c685eb2`). **Role:** `patch-engineer`.
**Date:** 2026-12-16. **Tier:** 1 — build only, never deployed; nothing
sent to any camera; payloads frozen (phase-1 `60abdfb6…`, phase-2
`66147bc2…` — both re-verified at the wrapper pins; candidate
`866dbd8d…` unchanged).

**Verdict in one line.** **PASS (fix built, suites green).** The
classifier's signal priority is inverted as designed: the low-12
invariant is now PRIMARY (page-aligned `R40 & 0xFFF == 0x000` ⇒ PAGE;
`+0x33E` ⇒ FRAGMENT) with the +27 continuation + verified PEM head as
CONFIRMATION; the surroundings veto (and the HEAP class) is retired.
The run-4-shaped world now classifies both pairs and runs the swap legs.

---

## 1. The live evidence (run 4, `c685eb2`)

From the run-4 log tail (`research/sessions/logs/t433-session-2026-12-16-r4.log`,
lines 391–393):

```text
scan: hits=[('0x7cf34000', 1999, 'HEAP'), ('0x7cf3401b', 1999, None), ('0x7f7a933e', 2039, 'FRAGMENT'), ('0x7f7a9359', 2039, None)] -> PAGE=None FRAGMENT=2138739518 other=['0x7cf34000'] ambiguous=False
SCAN FAILED: SCAN_AMBIGUOUS
real_run rc=7 in 7.6s
```

Both true pairs were found live for the first time: the page-cache copy
at the perfectly 4 KiB-aligned `0x7cf34000` (low-12 `0x000`) with its
+27 continuation at `0x7cf3401b`, and the fragment copy at exactly
`+0x33E` (`0x7f7a933e`) with its continuation at `0x7f7a9359` (the
spurious population gone this boot). The fragment pair classified
FRAGMENT correctly; the page pair was classified HEAP by the context
heuristic; the pairs-present gate (correctly requiring BOTH) stopped
fail-closed. The diagnosis stands: the design's §4.2 rule let the
R-final context OVERRIDE the low-12 provisional ("the low-12 provisional
→ the R-final context decides"), and the surroundings model misjudges a
real page-cache page — the page IS the cached file page (T-429 §2:
`pagecache_get_page` first); its neighbors are the cache's own
page-metadata class, whose first word satisfies the retired
malloc-shape heuristic (`size` nonzero, 8-aligned, `0x10..0x4000000`),
so the old `_looks_like_malloc(before)` veto fired. Same fake-vs-live
class as the `trigger()` bug and the starved REQ: the fakes modeled the
surroundings one way; the live page differs.

## 2. The change (exactly what changed)

Host-side only (`scripts/patches/t433_session_driver.py`, no camera
bytes touched, no `tools/h12/` edit):

1. **`classify_hits` signal priority (design §4.2 amended, Appendix E
   row 9).** Paired hits (`+27` continuation) with `low-12 == 0x000`
   ⇒ PAGE and `low-12 == 0x33E` ⇒ FRAGMENT **when the span's PEM head
   is verified** (`head[:26] == -----BEGIN PUBLIC KEY-----`); the
   same hits without a continuation, with an unverifiable head, or
   with no head harvest ⇒ OTHER (fail-closed). Non-invariant low-12
   paired hits ⇒ OTHER (the OTHER class, unchanged). Surroundings
   (malloc-shape / zero-run / page-base) never override; the HEAP
   label is retired (no longer emitted). The pair rule, exactly-one
   ambiguity, and the pairs-present gate (in `leg_scan`) are untouched.
2. **`_harvest_context` gains `head`** — the 64 B at the hit (the
   span's first 64 B), which the page-base round already read
   (`data2[64:]`); no new camera reads.
3. **`_looks_like_malloc` retired from classification** (retained with
   a note so probes can document the surroundings datum).
4. **`leg_scan` docstring + driver header restated.**

The design amendment (`research/patches/T-430-swap-design-rev2.md`):
§4.2 classification paragraph restated (confirmation rule replaces
the surroundings tests; HEAP definition retired; surroundings still
harvested/logged as records); R-final bullet names the span-head
harvest; §8 O-NR's HEAP sentence retired; the "(HEAP included)"
parentheticals in §8 O-AMB and the pairs-present bullet retained
VERBATIM as a parenthetical history (operative no-pairs triggers
preserved character-for-character; heap-shaped hits, now OTHER,
still count toward the >4 total exactly as the parenthetical says);
Appendix E row 9 records the above. **Nothing else in the design
moves** — the §4.4 low-12 invariants, the stock pre-arm, payloads,
candidate, leg order, and outcome-table branches stand.

## 3. Failure modes (the modification names its failure modes)

- **What could go wrong:** a span at an invariant PA that verifies a
  PEM head but is not one of the two caches (e.g. a heap residue whose
  bytes are a stale stock copy). The pre-arm would pass on its stock
  bytes; the swap would write the owner PEM there.
- **Impact:** the bounded §4.4 item-2 residual — one transient +4 KiB
  page of owner bytes in RAM, discarded on reclaim (no `writepage`, no
  flash write on any path); the power cycle clears it; the menu verify
  still gates any install. The BOTH-pairs requirement + exactly-one
  ambiguity further confine it (a second page-like pair ⇒ AMBIGUOUS
  abort, rc 7).
- **Recoverability:** host-side only. Nothing here runs on a camera
  (this change cannot wedge anything); disable by reverting the driver
  commit — no reflashing exists to be undone. H13/power-cycle
  questions do not apply to a classifier constant; they continue to
  apply, unchanged, to the swap itself (§3.3, F1–F10).
- **Integrity checks:** none disturbed — the classifier reads no
  checksummed bytes and writes none; the APP backdoor checksum, the
  first-stage load sum, and the candidate `0x1FC` are untouched
  (candidate `866dbd8d…` re-pinned and matching).

## 4. The fakes' surroundings model, corrected

Every probe world in `scripts/patches/t434_pairs_present.py` now plants
the live shape at R40: the preceding 64 B start with a size-like word
(`0x00000840`) that satisfies the retired malloc-shape heuristic (the
run-4 datum itself — asserted by the probe), and the 256 B after the
span are non-zero file-data (no zero run). The fake sweep/render
harvest is unchanged (sparse RAM).

## 5. Evidence (gates, counts, mutants)

All offline; **nothing ran on any camera.** New driver SHA-256
`13f423f0…`; re-pinned wrapper SHA-256 `78c5eda5…` (driver pin line at
`scripts/patches/t433_live_wrapper.py` 29); the wrapper's six pins
(P1/P2/candidate/tooling) re-verified — the payloads and candidate are
byte-untouched.

| Suite | Result |
|---|---|
| session scenarios (`tests/t434-session.py`, incl. the 7 restore-negatives) | **ALL PASS** (rc 0 nominal / rc 7 ambiguous / rc 8 NO-GO / rc 5 gap-evict / rc 6 pre-arm / status gating / 7 leg-class restore failures) |
| counterproof (`tests/t434-counterproof.py`) | **19/19 PASS** (aware rc 0 / dead rc 10) |
| round-trip (`tests/t433-roundtrip.py`) | **PASS** (P1 remap-live, P2 restored `0x7ce1d406`, span == PEM) |
| simulate (`--simulate`) | **28/28 PASS** (24 prior + run-4-live-shape PAGE, no-head fail, wrong-head fail, singleton-not-PAGE, non-invariant-OTHER) |
| gates (`scripts/patches/t433_gates.py`) | **77/77 PASS** (75 prior + G7 run-4-live-shape PAGE + G7 no-head fail-closed) |
| pairs probes (`scripts/patches/t434_pairs_present.py`) | **7/7 PASS** (pairs-present / no-pairs-flood rc 7 / pair-broken mask-mutant rc 7 / clean boot rc 0 / no-hit rc 7 / **run-4-shaped rc 0 + swap legs** / **singleton rc 7**) |
| validator probes (`tests/t434c-pairs-v1.py`) | **19/19 PASS** (incl. V5 wrapper pins + V4 O-AMB verbatim) |
| fake self-check (`tests/t434_fake.py`) | **PASS** |

Mutants that must fail and do (address/base mutant gate applies to the
invariant compares):

- **Mask-mutant (broken pair):** byte-0 flip of R60's PEM header ⇒ no
  PEM hit, the +27 B64 singleton is never a class ⇒ rc 7, pair not
  masked by the flood (unchanged).
- **Singleton mutant (new):** R40's +27 B64 continuation zeroed ⇒ the
  aligned-base hit is a singleton ⇒ rc 7, R60 untouched, P1 never
  armed (the pair rule intact).
- **No-pairs flood / no-hit / clean boot:** rc 7 / rc 7 / rc 0
  (unchanged).
- **Head mutants (simulate/gates):** wrong head bytes and missing head
  both fail closed (OTHER, never PAGE); low-byte-only PAs outside the
  window still fail.
- **Pre-existing stale (not this change):** `tests/t433b-v5v6-mutants.py`
  and `tests/t433c-v346.py` fail on the CURRENT driver already (the
  4→5-value return-arity change and a string-order check, pre-T-434) —
  they table the retired HEAP semantics; left untouched (historical
  validation, validator-owned).

## 6. Hand-off (what the validator should look at hardest)

1. **The unified confirmation rule** (`+27` + PEM head ⇒ class) does
   not re-check surroundings at all. Attack it with a world I have not
   imagined (e.g. an aligned-base heap residue + a genuine fragment
   pair): BOTH-pairs-present would proceed; the residual is bounded by
   §4.4 item 2, but the validator owns the re-rating.
2. **The head harvest origin.** `head` is `data2[64:]` — bytes the
   existing page-base round already read. If the live harvest ever
   returns a short head, `classify_hits` fails closed (recorded,
   OTHER) — verify that against the run-5 transcript shape.
3. **The "(HEAP included)" parentheticals** retained verbatim in §8
   O-AMB + the pairs-present bullet deliberately keep the retired
   word for the record; V4's verbatim check still passes. If the
   critic wants them gone, say so before the fifth go — a design edit
   is a delta.
4. **Run-5 delta (proposed fifth fresh go, one line):** the driver with
   the classifier's signal priority (`13f423f0…`), wrapper (`78c5eda5…`);
   payloads + candidate frozen. Nothing else changes.
