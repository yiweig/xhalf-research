# T-378 — COMPLETION (restoration of the truncated §§3–9)

**Date:** 2026-12-11. **Task:** T-378 (XHF-613) follow-up.

**Why this file exists.** `research/validation/T-378.md` as committed at
`d15529a` (15,005 bytes) ends mid-§3 at the literal marker
`...[truncated 11041 chars]`. Sections 0–2 of that file stand as committed
(verdict summary; Check 1; Check 2). The prose for the remainder of §3 and
§§4–6 (SNAP2 BFS + candidate table; lead's conditional inference; diff
honesty), §7 (scope), §8 (validator defect log), and §9 (T-376 defects) never
landed in the archive. This addendum restores those sections, reconstructed
from the three committed validator scripts (`tests/t378_candidateA.py`,
`tests/t378_q2_index.py`, `tests/t378_snap2_diff_inference.py`) — whose checks,
docstrings and INFO lines encode the substance — and from the session record
(exploratory disassembly outputs, sealed-test re-runs, own container hashes).
**This is a restoration, not new validation:** nothing below was re-run or
re-graded for this follow-up; every verdict, address, number and mutant named
here is the one the committed scripts check and the session record produced
(147/147 at `d15529a`). Wording is reconstructed; substance is what was
validated. The truncation itself is recorded as the P0 defect in
`research/critiques/2026-12-11-f120-promotion-retrospective.md` (F1).

---

## 3 (remainder). Check 3 — Index fix + sweep — PASS

- Every record's `ranges` list is sorted, non-overlapping, and contains its
  entry (27,683 records, 34,446 ranges, 4,347 multi-range, 0 bad).
- Header numbers recomputed: coverage union 7,506,725 (50.35%),
  `code_fraction` 0.503453, direct edges 93,117 (pre-fix: 5,736,433 / 0.384725 /
  80,901).
- **D1 gate** (manual branch arithmetic, not `xhalf.branch_target` alone):
  `by_addr(0x4041C984)` → `FUN_4041AB6C` (3 ranges); word `0xEB00A9CC` →
  `BL 0x404470BC`; `0x404470BC.callers == [0x4041AB6C]`.
- **Independent callee sample (validator's own selection, not T-376's 40):**
  9 multi-range records (`FUN_4041AB6C`, `FUN_402111C0`, `FUN_404db31c`,
  `FUN_4022A5A4`, plus a stride sample); callees re-derived from raw
  `BL`/`BLX(imm)` sites over *all* ranges → 0 mismatches. Coverage union
  re-derived from the ranges == 7,506,725.
- **39-query sweep, independently re-run.** The pre-fix index was loaded from
  `git show 67c828c:research/tooling/firmware-2.00-app-index.json` (blob SHA
  verified `323f6ed0…`, never via T-376's `PRE_FIX` dict, which was used only
  as the expected-changed target). Result: **18 CHANGED / 21 UNCHANGED**, the
  changed set exactly matching T-376 §1.5. The lever-relevant changes:
  `FUN_404470BC` 0→1 (`FUN_4041AB6C`), `PB_DrawFilmSimuFilter` 2→3
  (`FUN_4041AB6C`), `SnapOneHold_Create` 3→4, `FUN_4041AB6C` 3→4,
  `PlaybackOsdMainDrawIconFilmFilterType` 0→1 (`FUN_4066C888`),
  FSIM drawer 1→2 (`FUN_4066C888`). The index's `callers` are `BL`/`BLX(imm)`
  only: tail-`B` dispatch (e.g. `PB_Draw`'s `b 0x40508FB0` tail @`0x405622A4`)
  is not an index edge — that is why `0x40508FB0` gains only the `BL`
  caller, not the tail. Unchanged negatives noted: the four raw-capture
  functions keep 0 callers; `FUN_404E3BAC` keeps 0 (table element 0 only).

### 3.1 The three sealed tests fail ONLY by construction (update paths, NOT applied)

Actual re-runs (validator, 2026-12-11), failure lines verbatim:

- `tests/t110-validate.py` — 92 checks, **5 FAIL**:
  `IDX-01a union 5736433 == header 7506725`;
  `IDX-01b fraction 0.384725 … rounds to header 0.503453`;
  `IDX-02a unique callee pairs 93117` (pins 80,901);
  `IDX-09 records at 8-string cap: 799 (docs say 4,508 records; header 4,508 = dropped strings)`;
  `DOC-01a index file SHA … == INDEX.md` (test literal pins `323f6ed0…`;
  `scripts/analysis/INDEX.md` already carries `4e66c224…`).
- `tests/t373_independent_verify.py` — 83/85, **2 FAIL**:
  `Q1 unindexed stores (got 7: [0x40451514, 0x4046a5f0, 0x4046a63c, 0x405ba8f0, 0x405bce48, 0x405bd4c4, 0x405c387c])`
  (pins 8); `Q1 distinct indexed functions (got 51)` (pins 50).
- `tests/t273-ptp-allocnode-validation.py` — 384 checks, **2 FAIL** (not 1 —
  see §9):
  `FAIL V5 index code_bytes_union | got 7506725 want 5736433`;
  `FAIL V5 index coverage fraction 38.5%` (pins `0.384725`, line 779).

Update paths (stated; validator did not edit another task's tests): re-baseline
the pins to tool output — t110: `5736433→7506725`, `0.384725→0.503453`,
`80901→93117`, IDX-09 doc wording (4,508 = dropped strings, not records;
actual records at the 8-string cap = 799), DOC-01a SHA literal `→4e66c224…`;
t373: `8→7`, `50→51`; t273 (lines 776/779): `5736433→7506725`,
`0.384725→0.503453`. No other checks in any of the three tests fail; the
pinned values are index-shape/tool-output pins, not firmware claims.

**Check 3 verdict: PASS.**

---

## 4. Check 4 — SNAP2 BFS negative + candidate table — PASS (scoped)

**Method (validator's own graph).** Direct `B`/`BL`/`BLX(imm)`/`Bcond` words
(`bits27:25 == 0b101`) whose target is an *exact* indexed entry, attributed to
the containing record via `by_addr`; BFS depth 8 from each root set. Unindexed
owners are dropped (49.65% of slice bytes remain outside every record — the
negative is over indexed functions only). Targets: `0x405621D4` (PB_Draw),
`0x40561F64` (converter), `0x402294D4` (FSIM drawer), `0x4022AAFC`
(FilmFilterSubLcdDrawer), `0x4022A5A4` (selector).

**Positive controls (the graph finds real hits):** from `FUN_4041AB6C`,
`PB_DrawFilmSimuFilter` *is* reached (the L2 direct `BL`); from
`PB_DrawFilmSimuFilter`, the FSIM drawer *is* reached.

**Results (visited / hits):**

| Root set | Visited | Any of the five targets? |
|---|---|---|
| `0x4044520C` (`DrawPreviewInfo`) | 31 | **none** |
| SNAP2 arm roots (6: `0x4000CC48`, `0x4015BBB0`, `0x4023226C`, `0x4043C4D4`, `0x4049F690`, `0x4044520C`) | 264 | **none** |
| `SnapOneHold_Create` `0x404A04F8` | 471 | **none** |
| `0x4059F110` | 325 | **none** |
| `0x405A5454` | 297 | **none** |
| `0x405A5878` | 297 | **none** |
| `0x405A7E98` | 297 | **none** |
| `0x4059F178` | 325 | **none** |

Visited counts match T-376 §6.1/§6.4 exactly (31/264/471/325/297/297/297/325).
SNAP2's own call confirmed: `BL @0x404204CC → 0x4044520C` (`DrawPreviewInfo`
itself is reached; its closure is preview-info/OSD, not the film drawers).

**Interpretation.** If the physical lever produces `MSG_KEY_SNAP2`, the held
bytes give no *direct-branch* path at depth 8 from that arm to the same
film-sim draw as the L2 arm. The L2 arm reaches `PB_Draw` only because it
`BL`s it directly inside the arm. **Scoped negative:** indirect, computed, and
data-installed callbacks are blind spots — a data-installed SNAP2 drawer (the
very mechanism §2 proves for the menu nodes) would not appear in this graph.

**Candidate-table spot-checks (T-376 §6.3, grades as in the report):**

- **B/C/D live-config source:** selector callers exactly
  `[0x4022AAFC, 0x404B25B0]`; `0x4022AAFC ∈ callees(0x40208CB0)` (C reaches
  the selector through it); B is `[0x412C3728] = 0x4022AAFC` directly, D is the
  direct `0x404B25B0` caller. All read live `psViewEffect` (§2.3). Review-only
  column: **FAIL** (shared menu/FilmCamMode nodes) — as tabled.
- **E (playback):** `PB_Draw` callers `{FUN_4041AB6C (A), 0x4046017C,
  0x40562460}`; `0x40562460` calls the converter directly (real PB context).
  Review-only **FAIL** (playback) — as tabled.
- **F (BT pairing menu):** `0x404E05DC` calls the FSIM drawer with `r1=0`
  (`mov @0x404E05F4`) → fixed PRO. Review-only **FAIL** — as tabled.
- **G (`dosd` debug):** `mov r1,#9 @0x4066D05C` before `BL 0x4043B580
  @0x4066D060` (index 9, not PRO). Debug-only — as tabled.
- **H (OSD menu icon):** `FUN_402297E0` callees contain no FSIM/FT1/selector/
  converter. Menu OSD — as tabled.
- **Boot column for A (index-only observation, PROVISIONAL for update):**
  `FUN_4041AB6C` index callers are
  `[0x4041ab6c (self), 0x40421250, 0x40422f28, 0x40425898]` — all inside the
  APP slice (none is first-stage code). This is a statement about the *indexed*
  callers; the APP update-menu path was not traced (T-376 §6.3 row A grades
  update PROVISIONAL). The validator does not upgrade boot/update beyond that.
- **Completeness note (see §9):** raw `BL` sites to the FSIM drawer are
  `0x404E0184` + `0x404E0600` (F) + **`0x4066D990` (owner `FUN_4066C888`)**,
  the last a live-object draw (`r1 = [r4,#0xC]` when `[r4,#8]==0`) not listed
  in T-376 §6.3 (A–H). The set is already graded PROVISIONAL (C376-14); this
  omission is disclosed, not closed.

**Check 4 verdict: PASS (scoped).** Scoped exactly as in §0: indexed,
depth-8, direct-edge closure; data-installed callbacks are the stated blind
spot.

---

## 5. Check 5 — Lead's integration inference — PASS (conditional)

**The inference.** The owner's 2026-12-07 result (Classic Negative set as the
current config → shoot → lever → sub-LCD showed **PROVIA**) excludes the B/C/D
live-config family for the review symptom, because B/C/D would draw the live
config's icon (Classic Negative ≠ index 0).

**Byte premises, confirmed:**

- B/C/D all route through selector `FUN_4022A5A4`, which reads live
  `psViewEffect` (`0x40D65418`, §2.3): B installs `0x4022AAFC` at
  `[0x412C3728]`; C installs `0x40208CB0` (which calls `0x4022AAFC`) at
  `[0x412C3D8C+0x20]`; D calls `0x4022A5A4` directly. No converter, no
  `[buf+0x1A0]` gate, no zeroed buffer anywhere in that chain.
- Classic Negative maps to a **nonzero** FSIM index in the selector/drawer
  domain: jump table `@0x4022A5EC[5] = 0x4022A65C` (`mov r1,#5` → FSIM tail);
  the FSIM drawer's index-5 pool resolves to
  `A:\RO_RES\PNG\FIC\FSIM\CNEG.PNG`; index 0 resolves to
  `A:\RO_RES\PNG\FIC\FSIM\PRO.PNG`. So a live CNEG config draws CNEG (idx 5),
  not PRO (idx 0). (The two domains agree on 5 for CNEG; the byte table's
  `table[0x82+i] = i` identity (§1.3) keeps the PB path in the same domain.
  The pointer-table order at `0x40B957C0` is a different listing and is not
  used here.)
- Candidate A draws PRO regardless of live config (its gate fails on the
  local zeroed buffer, §1).

**The two conditions (stated at every use of "excluded").** The inference is
valid **conditional** on:

> (i) the 2026-12-07 owner observation as stated (Classic Negative as the
> current config → shoot → lever → Provia; normal playback correct), **and**
> (ii) **psViewEffect stability** — the live config is not reset to 0 on the
> review path before the B/C/D draw reads it (no contrary bytes found; the L2
> arm writes no psViewEffect field in the inventoried stores — its stores are
> the `0x40D65424`-object bytes and post-draw `sp` argument blocks, §1.4).

If (ii) failed (a review-entry reset to 0), B/C/D would draw Provia despite
the CNEG current config and the observation would be consistent with B/C/D as
well as with A. The observation is also a single photograph / single session /
single current-config setting — adequate as owner-reported evidence, but not
replicated; treat it as such. Neither condition is a byte the validator can
further prove statically: (i) is owner-reported, (ii) is an absence ("no
contrary bytes found"), which is why this check is graded as a conditional
inference and not as a byte proof.

**Check 5 verdict: PASS as a conditional inference.** The byte premises hold;
the conclusion follows on the joint condition (observation ∧ stability) and
fails with it.

---

## 6. Check 6 — Diff honesty — PASS

**Own hashing (independent of `tests/t376-diff-app.py`).**

| Version | FPUPDATE.DAT size (hex) | SHA-256 (own) |
|---|---|---|
| 1.20 | `0x9c2478a` | `a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9` |
| 1.30 | `0x9c0ce6a` | `72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b` |
| 2.00 | `0x9e1d66a` | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |

APP slices read directly from the containers:
`[0x8EA3D20,0x9C23320)` len `0xD7F600`,
`[0x8E83D20,0x9C0B920)` len `0xD87C00`,
`[0x8FE3D20,0x9E1C120)` len `0xE38400` — deltas **+0x8600** (1.20→1.30) and
**+0xB0800** (1.30→2.00). Version-specific `0x413B5B94`-slot raw-word counts
reproduced exactly: 1.20 `0x4130F6DC` = **945**, 1.30 `0x41317D1C` = **944**,
2.00 `0x413B5B94` = **943** (raw-word equality over the APP bytes; supports
the version-specific slot address, §6.1 of the diff report).

**Protected regions byte-identical in all three versions (own reads):**
first stage P1 `[0x200,0xA2C00)` `4bdcdb060c89…`; HDR1 `[0xA2C00,0xA3C00)`
`561cf7699f39…`; HDR2 `[0xA3C00,0xA3D20)` `69edc5231a03…`; DRAMPAR3V
`97cc52ee2732…` (each version's own DRAMPAR offset). The NAND reserved-block
header (inside HDR1/HDR2) is therefore unchanged. This is the standing-rule
check, confirmed.

**Changed-region maps (reproduction, not re-derivation).**
`tests/t376-diff-app.py appmap` was re-run (read-only; deterministic):
1.20→1.30: 217 64 KiB blocks, sampled identity **80.17%**
(11,373,661/14,187,520 lower bound), 69 deltas `+0x0…+0x854C`, 48 changed
regions; 1.30→2.00: 228 blocks, **61.69%** (9,198,697/14,910,464), 108 deltas
`−0x29490…+0xF2DFC`, 67 changed regions. Numbers reproduce. The validator did
*not* re-derive the content-defined-chunking map with an independent
implementation — the map is therefore reproduced, and its honesty rests on
(a) this reproduction, (b) the report's own stated limits (candidate regions;
piecewise-constant delta; permuted/in-block-inserted blocks over-report;
relocated constants count as changed; 1.30→2.00 explicitly coarse with large
negative jumps from section re-ordering), and (c) the cross-check method
(string-anchored local identity for 1.20→1.30, not block-delta trust).

**Caveats present, no causality invented:** the diff report states the coarse /
candidate language (`"candidate list, not a precise diff"`, `"Treat as a
candidate list only"`), grades every release-note mapping PROVISIONAL/UNKNOWN,
and closes with "does not name a function that implements the film lever
review". The validator verified that language is present; no byte range is
promoted to "implements" an item.

**Check 6 verdict: PASS.**

---

## 7. Scope, blind spots, and what was not checked

- 49.65% of the slice remains outside every index record after the fix.
  "Unindexed" never proves "not code" (D1's whole lesson). Every negative in
  this report is scoped to the searched range/pattern/tool as stated.
- Index `callers`/`callees` are direct `BL`/`BLX(imm)` only. Tail-`B`, `BX`/
  `BLX Rn`, table dispatch (e.g. the 27-entry table reached by
  `FUN_404E3BAC`), and runtime pointers are blind spots. The L2 mechanism
  avoids them by being a direct `BL` (with entry/exit branch checks and the
  branch-into-block scan).
- BFS covers indexed functions only (unindexed owners dropped). A data-installed
  SNAP2 drawer is the stated blind spot (§4).
- Boot/update: only the indexed callers were checked; the APP update-menu path
  was not traced (PROVISIONAL). The `FUN_4020E240` node-layout reading
  (`+0x5BC = node+0`) is PROVISIONAL; store addresses/values are CONFIRMED.
- PB-slot vocabulary: the converter resolves `*(0x40E0F514+8) = *(0x40E0F51C)`
  (§1.2). T-342 §4's still-vs-video slot split (`0x40E0F520` still vs
  `0x40E0F51C` video-parser/editor) vs T-343's dereferenced label is **not
  reconciled here** — the gate-failure mechanism does not depend on it (the
  buffer's unset gate decides the draw), but the fix's input slot does, and
  the lead must reconcile before a fix copies from "`+0x5E`" (see F6 of the
  retrospective).
- Not re-derived: the content-defined-chunking map itself (reproduced, §6);
  the Ghidra-layer variance between the old and fresh exports (`15b044ae…` vs
  `9c201ad9…`); anything requiring the Silego source→key map, the physical
  lever, or a live session.

---

## 8. Validator defect log (this task's own drafts — all fixed before delivery)

The validator's three scripts initially failed 4 + 1 + 1 checks respectively
(with two further latent defects caught in review). Each was a validator-side
test defect — no T-376 verdict depended on them — and all were fixed and
re-run to 147/147 before `d15529a`. Recorded so the fixes can be inspected,
per the project's "audit the test itself" rule:

1. **`t378_candidateA` — PRO.PNG slice compare.** Compared 9 bytes against an
   8-byte literal. Fix: substring check (`b"PRO.PNG" in …`). Cosmetic.
2. **`t378_candidateA` — P2 synthetic `strb` word.** Hardcoded `0xE5C3302C`
   does not encode `strb r3,[sp,#0x2EC]`. Fix: `0xE5CD32EC` (verified by
   capstone: `strb r3,[sp,#0x2EC]`).
3. **`t378_candidateA` — P4 "no MOVW/MOVT at all" was false.** The arm does
   contain `movw r2,#0x156 @0x4041CE30` (post-draw). The check was reframed to
   imm16 halves of `0x413B5B94` (`0x5B94`/`0x413B`), with a synthetic
   `movw r0,#0x5B94` positive control — which itself needed two fixes:
   the word `0xE30A5B94` encodes `movw r5,#0xAB94`, not `#0x5B94`
   (correct: `0xE3050B94`), and the operand-type test used the literal `3`
   (`ARM_OP_MEM`) instead of `ARM_OP_IMM`, making the imm16 collection
   vacuously empty (a passed-but-meaningless check). Both fixed; the
   reframed P4 now collects `[0x156]` and passes non-vacuously.
4. **`t378_candidateA` — callee-audit range.** `[0x4041CD28,0x4041CD7C)` was
   expected to contain only `memcpy` + OSD BLs, but includes the memset BL
   itself. Fix: expected list `[memset, memcpy, 0x402294C0, 0x402294B0]`.
5. **`t378_q2_index` — `+0x18` pool arithmetic (the substantive one).** The
   draft expected pool `0x4020F158` (= `0x4021C958`) and announced a T-376
   correction. Re-derivation: `0x4020E788+8+0x9CC = 0x4020F15C`, whose word is
   `0x412C3708` (node self) — **T-376 §6.2.2 was right; the validator was
   wrong.** The check was corrected to `(0x412C3708, 0x4020F15C)` and passes.
   (`t378_q2_index.py`'s committed header comment still carries the draft's
   stale `0x4021C958` line — see §9.)
6. **`t378_snap2_diff_inference` — `sorted(… or {} … .get("va"))` with
   `None`.** The raw-FSIM owner set included the unindexed site `0x404E0184`,
   crashing the sort. Fix: filter `None` out (owners reported as
   `{0x404E05DC, 0x4066C888}`).

---

## 9. T-376 defects (minor; none changes a verdict)

1. **t273 failure count.** §1.7 reports t273 as "1 (by inspection, not re-run)"
   (`code_fraction == 0.384725`). The actual re-run shows **2** FAILs
   (V5 `code_bytes_union` *and* V5 fraction; lines 776/779). Update paths in
   §3.1. (Recorded also in the `t378_q2_index` check name so the correction
   survives in tool output.)
2. **Diff report L2-arm VA label.** The 1.30→2.00 region table lists "the L2
   arm `[0x4041C884,0x4041CB00)`", and §6's cross-check table repeats
   `[0x4041C884,…]`. `0x4041C884` is the `0xF000002C` arm head (a different
   message); the L2 (`0xF0000015`) arm is `[0x4041C8CC,0x4041D08C)` (§1). The
   changed-region overlap conclusion ("inside `[0x40400000,0x40449000)`")
   is unaffected — both addresses sit in that region.
3. **Candidate-set completeness.** §6.3 (A–H) omits `FUN_4066C888`'s FSIM call
   `@0x4066D990` (`r1 = [r4,#0xC]` when `[r4,#8]==0`; FT1/third arms follow in
   the same block). The set is already graded PROVISIONAL (C376-14); the
   validator discloses the omission in §4 rather than closing it. The
   `ViewOsdSubDrawFilmSimulatio` path through `FUN_4066C888`'s `dosd` case
   (T-376 §1.5/§6.2.4) is the same dispatcher family (`FUN_4066C888` itself
   has 0 index callers — reached indirectly).
4. **Two wordings.** (a) The review report's arm scan range
   `[0x4041C8CC,0x4041D08C)` is end-exclusive and so excludes the final `b`
   word at `0x4041D08C` — irrelevant to every negative pattern (a `b` cannot
   be a `0x29`/`0x413B5B94` store); the validator scanned to the same boundary
   and independently enumerated the `b`. (b) Follow-up §6.2.4's
   "`0x40445250 → 0x402111C0`" reads as a call site; it is caller→callee
   (`BL @0x40445320`; the `FUN_402297E0` call site is `BL @0x402108C8`).
   Neither affects any grade. A stale draft comment in `t378_q2_index.py`'s
   header (the `0x4021C958` line, §8 item 5) should be removed on next touch
   of that file — recorded here, not edited (rules: report, do not repair
   others' files; the header is this task's own file but the fix is cosmetic
   and left to the lead).

**End of restored sections. §§0–2 stand as committed in
`research/validation/T-378.md`; this file restores the remainder. The
single best remaining unknown stands as in §0: which UI message the physical
film lever produces (`MSG_KEY_L2` vs `MSG_KEY_SNAP2`).**
