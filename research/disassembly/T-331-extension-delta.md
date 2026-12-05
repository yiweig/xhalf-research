# T-331 — the extension session `[0x5000,0x10000)`: driver delta, gates and plan materials

> **STATUS: INVESTIGATOR EVIDENCE, PLAN + DRIVER DELTA + GATES ONLY.**
> Emulator/static only. **No live run; nothing sent to any camera; no USB device
> was opened; the camera was not contacted.** The corrected m4c2 image is reused
> **byte-identical** (`80f4f0ac…`); the pinned broken m4c (`76a9fef7…`) stays the
> negative control; the tool is unchanged. No Linear/Notion write; no commit (the
> lead commits after re-running the gates). Pending the independent validation
> and the owner's explicit go for the extension.

Task: **T-331 (XHF-557)**, prepare the extension session `[0x5000,0x10000)`.
Inputs: the T-326 report + gates (`e2b5b0e`), the T-329 validation (`bbdfcf4`), the
session records (`18e40a3`, the runbook section 67, `research/disassembly/T-326-readback-provenance.json`),
the T-323 plan + its addenda, and the post-session fail-closed driver
(`9cd3506f…`).

ID-series rule observed: pre-X Failures are spelled out in full ("Failure F107",
"Failure F108", "Failure F109", "Failure F110"); Findings in the colliding range
are qualified ("Finding F102", "Finding F109", "Finding F110").

## 0. Headline

1. **The extension arithmetic is exact and the equality case is legal.**
   `0x10000 - 0x5000 = 0xB000 = 45,056 = 128 x 0x160` — **128 rounds**, not ~44.
   `arg0 = 0x5000 + k*0x160` for k = 0..127, all `arg1 = 0x160`; the last round
   `[0xFEA0,0x10000)` ends **exactly at the page boundary**. The in-image bound
   `arg0 + 0x160 <= 0x10000` is **inclusive**: `cmp r3,r0` at equality sets
   Z=1,C=1 and `bhi` (C=1 and Z=0) is **not taken** — the equality **PASSES**.
   `0xFEB0` (and every start past the last grid point) is **REFUSED** in-image
   with state 0xE0 and no table write. Both are proven from the image's own
   bound words, by hand-decoded flags, by capstone, and by execution (§3).
2. **The driver delta is implemented and fail-closed.** `--range hi` selects the
   extension; the completed lo sweep stays available (`--range lo`, the default)
   and its capture/readback targets are never rewritten. `SESSION_APPROVED =
   False` **and** the new `SESSION_APPROVAL_SCOPE = None` hold `--run` for **both**
   ranges, with **and without** the owner flag (rc 2, no USB). The extension
   writes **new** files only: `t326-pa0-tail-hi-<date>.txt` and
   `t326-pa0-readback-hi-<date>.bin`; the readback path is gated by a pure,
   deterministic 45,056-byte renderer and a refusal to clobber existing evidence.
3. **All gates green: 239 checks, 0 FAIL**, exit 0, two **byte-identical** runs
   (stdout sha256 `a4a04eef…`). The new coverage: the S4 emulation of **all
   128** requests (128/128 exact), the bound-equality proof, the canary over the
   extension (including the final equality window), **6/6** new Failure-F107
   read-mutants biting, the full 128-round dry run (**32,643 commands**, twice
   byte-identical), and the storage renderer (45,056 B; 20,128 B for lo's declared
   overlap). The pre-existing 159 checks are retained in the same file (the
   driver pin moved pin-only).
4. **Still PLAN ONLY.** The go sequence repeats for the extension: the lead's
   plan addendum #3 → the independent validation → the owner's explicit go +
   the day-of card attestation → the lead sets `SESSION_APPROVED = True` **and**
   `SESSION_APPROVAL_SCOPE = "hi"` → the guarded 128-round read.
   **Nothing past `0x10000` is requested**: that is the page boundary, where a
   1-MiB section descriptor (a different risk class) would begin.

## 1. Provenance (the gate re-hashes every pin; fail closed)

| Item | SHA-256 | State |
|---|---|---|
| Tool `tools/h12/sidc-payload.py` | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` | **unchanged** (not edited) |
| The pinned broken m4c (107 w / 428 B) | `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` | **unchanged**; negative control |
| The corrected m4c2 image (105 w / 420 B) | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` | **byte-identical reuse** (no image change) |
| Builder `scripts/disassembly/t326_m4c2_image.py` | `47f8661007541a8c9bdd9b60a46ee34bac71fae4a0aca3aaddc7da60bcc5aad8` | **unchanged** |
| Shared `scripts/disassembly/t289_cprime_image.py` | `4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b` | **unchanged** |
| Driver `scripts/disassembly/t323_pa0_tail_probe.py` | `13b912645b8e711bc4c2217fd5ec5525661c4904e08b77a2a9c7ed74c25b9957` | **new** (this delta; from `9cd3506f…`) |
| Gates `scripts/disassembly/t326_pa0_tail_gates2.py` | `cbabd76fda98d6ac00a42bd48b8dc729111badc3fd5408127256e7f58982a5db` | **new** (extended in place; from `3a1fe9da…`) |
| The pre-existing 11 pinned images (tool constants) | m4 `2f583e99…`, m4i `93beb5c8…`, m2 `f394cb07…`, m2s `40837405…`, m2w `108d1ad9…`, T-249 `10ef7121…`, m1 `d5e0e2a6…`, s1s `b139e2f1…`, A6 `8cb23727…`, read-out `66e37acf…`, m4c `76a9fef7…` | all re-hash to the recorded values (gate A7) |

Source byte ranges below are **image word indices** (word *i* at `A + 4i`,
`A = 0x40E4EF10`) and **PA/VA ranges, end-exclusive**. The update container is
never treated as a flat CPU image; only the pinned 105-word program is executed,
in the S4 model, on emulator-only paths.

## 2. The corrected arithmetic and the grid (plain words)

- **The span.** `0x10000 - 0x5000 = 0xB000`. In decimal, `45,056`.
- **The round length.** The image's length is fixed `0x160` (352); `arg1` is
  unused and unread (the T-326 decision, unchanged). `45,056 / 352 = 128`
  **exactly** — there is no partial round and therefore **no shift** and **no
  overlap**.
- **The grid.** `arg0 = 0x5000 + k*0x160`, k = 0..127; every `arg1 = 0x160`.
  First round `[0x5000,0x5160)`; round 33 `[0x7C00,0x7D60)`; last round
  **`(0xFEA0, 0x160)` → `[0xFEA0,0x10000)`**, ending exactly at the page
  boundary. The union is exactly `[0x5000,0x10000)` with no gap.
- **The equality.** The last round's end equals the bound: `0xFEA0 + 0x160 ==
  0x10000`. The image's `arg0 + 0x160 <= 0x10000` is therefore exercised at
  **equality** and passes (§3). The next grid point, `0xFEB0`, is past the page
  and is refused.
- **The scope line.** `[0x5000,0x10000)` is the remainder of the **same 64-KiB
  PA-0 large page** whose `[0,0x5000)` prefix is live-proven readable (the
  0x5615 Normal WB-WA mapping). Anything at or beyond `0x10000` is a **different
  risk class** (a 1-MiB section descriptor); the driver refuses an end > 0x10000
  and `check_extension()` refuses any change that leaves the page.

## 3. The bound-equality proof (from the image's bound words)

The image (words 17–20, sha-pinned; `add` end in `r3`, page in `r0`):

```
w17  E3A00801  mov r0, #0x10000      ; the page bound (rotate 8 -> 0x00010000)
w18  E2813E16  add r3, r1, #0x160    ; end = arg0 (r1) + the FIXED 0x160
w19  E1530000  cmp r3, r0            ; SUBS r3 - r0 (flag-setting, Rd = none)
w20  8A000044  bhi store             ; unsigned HIGHER: C == 1 AND Z == 0
```

1. **Mechanical decode** (gate M5–M7): `decode_imm(w17) == 0x10000`; `w18` is
   `ADD rd=3, rn=1, imm=0x160`; `w19` is `CMP rn=3, rm=0`; `w20`'s condition
   field is **0x8 (`HI`)** and its branch target recomputes to
   `A + 0x168 = 0x40E4F078` = the `store` label (the refusal path).
2. **Hand-computed ARM flags** (gate M8, a second implementation, not the
   emulator): for `CMP r3, r0` the carry is `C = (r3 >= r0)` unsigned and
   `Z = (r3 == r0)`.
   - equality, `r3 = r0 = 0x10000` → `(N,Z,C) = (0,1,1)` → `HI = C and not Z`
     **false** → the branch is **not taken** → the read proceeds.
   - `r3 = 0x10010` (`arg0 = 0xFEB0`) → `(0,0,1)` → `HI` **true** → refusal.
3. **A second decoder** (gate M8b): capstone independently yields
   `mov r0, #0x10000` / `add r3, r1, #0x160` / `cmp r3, r0` / `bhi 0x40e4f078`.
4. **Execution of the real bytes** (gate M9–M11):
   - `canary_case(W, 0xFEA0, 0x160)` **PASSES**: 88/88 words copied in order,
     the three markers, `RES_COUNT = 88`, the checksum, `L1[0]` restored and
     verified, **0 destination writes at or past `OUT+0x1A0`**, and a decoy
     planted at **PA `0x10000`** is **not read** (`no_overread`).
   - `arg0 ∈ {0xFEB0, 0xFF00, 0x10000}` → state **0xE0**, `l1_writes == 0`,
     `RES_COUNT == 0`, sentinels intact, no abort: the refusal happens **before
     any table write**.
   - The pinned broken m4c at the equality window: **0/88** (negative control).
5. **The driver's own grid guard** (gate M12–M17): accepts the 128-round grid and
   refuses (a) a last round starting at `0xFEB0`, (b) a dropped round (gap),
   (c) a non-`0x160` round, (d) a grid starting before `0x5000` (an overlap with
   the completed sweep), (e) any range end past `0x10000`.

**Why the equality had to be tested explicitly:** the previous gates only
exercised starts up to `0x4EA0`; the extension's last round is the first request
whose end is *equal* to the bound. A `<` instead of `<=` (a `bhs`/`bcs` bound, or
an off-by-one addend) would refuse the last round and silently leave the final
0x160 bytes unread. The mutants in §5 (addend, page, base, arg0 field) each flip
the verdict, so the equality is not accidentally true.

## 4. The driver delta (`scripts/disassembly/t323_pa0_tail_probe.py`)

- **Two ranges, one body.** `RANGES = {"lo", "hi"}`; `--range {lo,hi}` (default
  **lo**). `execute_session(..., chunks=...)` and `vehicle_adequacy(..., sel)` take
  the selection; the legacy module names (`START`, `END`, `CHUNKS`,
  `SHIFTED_FINAL`, `PLAN_SHORT_ROUND`, `OUT_TXT`) are preserved, so the lo plan,
  the lo capture format and every existing gate keep working.
- **The lo sweep is immutable.** `RANGES["lo"]["out_bin"] is None`; the driver
  never rewrites the 2026-12-05 readback. The default mode is `--plan` (prints
  and sends nothing).
- **The extension writes NEW files.**
  `firmware/extracted/t326-pa0-tail-hi-<date>.txt` (the raw capture) and
  `firmware/extracted/t326-pa0-readback-hi-<date>.bin` (the exact 45,056-byte
  union). **Both are git-ignored; commit only reports and hashes, never the
  bytes.** The live path refuses (rc 2, before arming) if either output path
  already exists — evidence is never clobbered.
- **The readback renderer** (`_render_readback`) is pure and deterministic: every
  byte must be written exactly once; a declared overlap must agree word-for-word;
  a missing round or a disagreeing duplicate raises `ValueError`. It is gated
  offline on the stub's 128 records (R4–R8) and on the lo overlap (R9).
- **The same safety stack.** The pre-flight pins, the S4 emulation, the ABI gate,
  the `.brn` guard + C-3 re-guard, the per-round P0 strict free-head check, the
  sentinel rule (a surviving sentinel = **NOTHING COPIED (ANOMALY)**, never
  zeros), the restore-verify, and the n==2 no-op are unchanged in shape.
- **A NEW approval slot.** `SESSION_APPROVED = False` and
  `SESSION_APPROVAL_SCOPE = None`. The 2026-12-05 go covered **lo only**; the
  extension needs its own dated go. `--run` refuses rc 2 with **and** without
  `--i-understand-this-is-owner-gated`, for both ranges, and the refusal precedes
  `_load_writer()`/`Link(` in source order (gate Q11/Q12/Q15/Q18; J14 for the
  `SESSION_APPROVED` order).
- **`check_extension()`** (called in every mode) enforces: `HI_START == END` (no
  gap between the sessions), `HI_END == 0x10000` (the page boundary),
  `HI_END - HI_START == 128*0x160`, the last round ends at the boundary, and the
  grid tiles the range.

## 5. The gates — every result (239 checks, 0 FAIL, two byte-identical runs)

Command: `python3 -I scripts/disassembly/t326_pa0_tail_gates2.py`
(exit 0; stdout sha256 `a4a04eefd4c5f3ef4e446d939902708acf78a193f99259054128e77cf6c7bf82`).
The gate was **extended in place** (the sealed 159-check coverage stays in the
same file; the driver pin moved pin-only with a dated comment). Two runs are
`cmp`-identical.

| Section | Checks | Result |
|---|---|---|
| A pins (tool, broken m4c, 11 images, builder, driver, plan, capture) | 10 | all green (`A1` driver `13b91264…`, `A7` 11/11 re-hash) |
| B the corrected image static facts (unchanged) | 30 | green, incl. `B0` 105 w / 420 B `80f4f0ac…` |
| C the lo S4 emulation of all 58 requests | 4 | `C1` **58/58**, the 72-word overlap agrees |
| D the refusal paths (0xE0/0xE0/0xE2/0xE2/0xE2/0xE4/0xE3/0xE5) | 9 | all reachable; no table write |
| E the n==2 no-op | 2 | 12 steps, no MMU/CP15 event |
| F the lo canary + mutants + negative control | 14 | 88/88 ×5; both mutants fail; broken m4c 0/88 |
| G the ABI gate | 4 | `abi_gate_current()` empty; `t300-abi-gates` 13/13; sentinels intact |
| H the lo Failure-F107 read-mutants | 53 | **26/26 bite** |
| I the t306 suite + controls (re-run) | 2 | **145/145** properties; **20/20** controls bite |
| J the lo dry run + fail-closed `--run` | 21 | 14,793 commands; `--plan` twice identical; rc 2 with/without flag |
| K the sentinel rule (lo) | 4 | broken image → NOTHING COPIED; corrected overwrites |
| L the lo grid/coverage | 6 | union exactly `[0x160,0x5000)` |
| **M the extension grid + bound equality** | **19** | arithmetic, tiling, words, hand flags, capstone, equality PASS, past-grid REFUSED, 6 grid-guard mutants refused |
| **N the extension S4 emulation** | **6** | **128/128** exact; union `[0x5000,0x10000)`; first/last words; no read at PA 0x10000; the n==2 no-op and the mode/L1[0] refusals at an extension request |
| **O the extension canary** | **10** | 88/88 ×4 windows incl. the equality window; mutants fail there too; broken m4c 0/88 |
| **P the extension Failure-F107 read-mutants** | **16** | **6/6 bite** (addend, page, **base r1→r2**, arg0 field, copy source, grid end) |
| **Q the 128-round dry run** | **20** | 32,643 commands; `--plan --range hi` twice byte-identical; `--run --range hi` rc 2 both ways; lo unchanged |
| **R the storage renderer + sentinel (hi)** | **9** | 45,056 B exact; deterministic; incomplete/overlap refused; lo 20,128 B |

Key lines (verbatim from the run):

```
ok   M1 the corrected arithmetic: 0x10000-0x5000 == 0xB000 == 128 x 0x160  [0xb000 == 0xb000]
ok   M8 the hand-computed ARM flags: bhi(0x10000,0x10000)=False (Z=1,C=1); bhi(0x10010,0x10000)=True -- the equality is INCLUSIVE
ok   M9 THE EQUALITY CASE: [0xFEA0,0x10000) PASSES -- 88/88 in order, sum, restore, no destination write at or past 0x10000  [copied 88/88 dest 88 past 0]
ok   M10 a start past the last grid point (0xFEB0 / 0xFF00 / 0x10000) is REFUSED in-image: state 0xE0, no table write, sentinels intact
ok   N1 all 128 extension requests: exact in-order copy, RES_COUNT/RES_SUM, L1[0] restored and verified, every write in-window, the tool's sweep PASS  [128/128]
ok   O canary THE FINAL EQUALITY WINDOW [0xFEA0,0x10000): 88/88 in order, first/middle/last markers, sum, count, restore
ok   P SUMMARY: 6/6 Failure-F107 read-mutants bite
ok   Q3 the extension command count is the pinned value (32643 = 3 + 128 x 255)  [32643]
ok   R4 the extension readback is the exact 45,056-byte [0x5000,0x10000) union  [45056 B]
ok   R9 the lo readback renderer: 58 rounds -> the exact 20,128-byte union (the declared 0x120 overlap written once)  [20128 B]
GATE: PASS -- 239 checks, 0 FAIL
```

**The Failure-F107 gate on every new selecting compare/load.** The extension's
selecting compare is `cmp r3, r0` with `r3 = arg0 + 0x160`; the values it *reads*
are the page constant `0x10000` (w17), the addend `0x160` (w18), the base `r1`
and the arg0 field `[r12,#8]` (w13), plus the loop's copy source (w58) and the
driver's grid end. Each mutation is executed on the real image and **flips the
verdict** (P1–P6):

- addend `0x160 → 0x164`: the equality request is refused (flip);
- page `0x10000 → 0xFF00`: the equality request is refused (flip);
- **base `r1 → r2` (the required address/base mutant)**: the real image refuses
  `0xFEB0`; the mutant accepts it (r3 = 0xE0+0x160) and then fault-reads past the
  page — the **refusal verdict flips**;
- arg0 field `[r12,#8] → [r12,#0xC]`: the real image refuses `0xFEB0`; the mutant
  reads arg1 = 0x160, accepts, and fault-reads — flips;
- copy source `[r12,#8] → [r12,#0xC]` at w58: the real image copies the equality
  window; the mutant copies from 0x160 — data mismatch;
- the driver's grid-end predicate: true on the real grid, false on the shifted
  object.

**What the new checks do NOT cover (scoped negatives).** The S4 model executes
the pinned 105-word program only; it does not prove what the camera's memory
*contains* beyond the boundary — that is the session's question. "No read at PA
0x10000" is scoped to the emulated image/page model (PA 0x10000 is absent from
the page model; every round completes abort-free). The live page layout is the
T-319/Finding F109-mapped 64-KiB `0x5615` page, not a new observation.

## 6. The dry run (summary)

- **The extension session body**, against the recorded stub: **128 rounds**,
  first `0x5000`, last `0xFEA0`, **32,643 commands** (`3` guard + `128 × 255`; the
  per-round command count is identical to the lo session's 255). Two traces
  `cmp`-identical (trace sha256 prefix `928dd448…`).
- **`--plan --range hi`**: prints **every** command (32,643 `CMD` lines; 32,928
  output lines), completes 128/128, the vehicle-adequacy canaries PASS
  (the first window and **the final `[0xFEA0,0x10000)` equality window**), and the
  plan is **byte-identical twice** (stdout sha256
  `df8ed897836c442429464273e48ce308daa4a2c20dfaf3c309fac8492512b3b9`). The plan
  writes nothing (no CAPTURE/READBACK line).
- **`--plan --range lo`** (and the default, no argument): unchanged —
  14,793 commands, Round 58, the excluded short round recorded; twice identical
  (stdout sha256 `90de2d2d58bea6be5893fa33000870e6c89307092bda4bd1648f202caf3b2241`).
- **`--run --range hi`**: rc **2** with the owner flag ("NOT owner-approved …
  no USB device opened") and rc **2** without it. `--run` (lo) also rc 2. No USB
  path is reached in plan mode (the `--run` refusals precede `_load_writer`).

## 7. The storage proposal (for the owner's approval in the plan — **NOT executed**)

- **The readback**: `firmware/extracted/t326-pa0-readback-hi-<date>.bin` —
  **45,056 bytes** (0xB000), the exact `[0x5000,0x10000)` little-endian union,
  tiled once (no overlap in this grid). **Git-ignored.** The first union
  (`t326-pa0-readback-2026-12-05.bin`, 20,128 B, sha `cc959fe0…`) is **immutable**;
  the driver never rewrites it and refuses to clobber any existing output.
- **The raw capture**: `firmware/extracted/t326-pa0-tail-hi-<date>.txt`
  (git-ignored; the same field layout as the lo capture, with per-round
  state/count/sum/magic/obs_L1/CPSR/L1_post/chunk-sum and the hex data rows).
- **The committed provenance** (to be written after the live session, not now):
  `research/disassembly/T-326-readback-hi-provenance.json`, with: the component
  and PA range; the image/builder/driver/tool shas; the session id and the
  owner's go + card attestation; all 128 `(arg0, arg1)` pairs with per-round
  state/count/sum/sentinel count/obs_L1/CPSR/L1_post; the file size and SHA-256;
  and the note that there is no overlap in this grid.
- **Commit only reports and hashes, never the bytes.** The gate proves the
  renderer's exactness and determinism offline (R4–R9); it does not write the
  binary.

## 8. Re-pins and lead-owned pin moves

| Pin | Old | New | Action |
|---|---|---|---|
| `t326_pa0_tail_gates2.py` `DRIVER_SHA256` | `9cd3506f…` | `13b91264…` | **moved here** (pin-only; A1 green) |
| `t326_pa0_tail_gates2.py` file itself | `3a1fe9da…` | `cbabd76f…` | extended in place (the 159 old checks retained + 80 new) |
| `tests/t329-validation.py` `PINS["gates"]` | `8c3e9518…` | — | **stale** → the T-329 suite now exits 2 at its gates pin (observed) |
| `tests/t329-validation.py` `PINS["driver"]` | `725a779c…` | — | **stale** (would also exit 2) |
| `tests/t325-validation.py` driver pin | `03eeeb38…` | — | already stale/adjudicated by T-329; leave |
| `research/disassembly/T-326-readback-provenance.json` driver/gates strings | historical | — | **not edited** (the session record) |

**Lead-owned decision.** Per the T-329 adjudication precedent, `tests/t329-validation.py`
is a **sealed historical record** and must **not** be re-pinned in place. The
dated re-pin is a **new** T-331 validator suite (written by the independent
validator, pinning `13b91264…` / `cbabd76f…` and the new gates), not an edit to
T-329. No `tools/` or `tests/` file was edited by this task.

## 9. The plan materials (for the lead's addendum #3) and the pre-declared outcomes

**Session parameters.** Range `[0x5000,0x10000)`; **128 rounds**, all
`arg1 = 0x160`, `arg0 = 0x5000 + k*0x160` (k = 0..127); the last round
`(0xFEA0,0x160)` ends exactly at `0x10000`; no shift, no overlap; union exactly
`[0x5000,0x10000)`. Vehicle: the corrected m4c2 image `80f4f0ac…` (unchanged).
Driver `13b91264…`; gates `cbabd76f…`. Stop at the first ANOMALY, refusal or
NOTHING COPIED; no blind retries. The `.brn` rule stays absolute; the day-of card
attestation is required.

**The go sequence.** Plan addendum #3 → the independent validation (one validator
at a time) → the owner's explicit go with the pre-declared decode + the day-of
card attestation + the owner at the camera → the lead sets
`SESSION_APPROVED = True` and `SESSION_APPROVAL_SCOPE = "hi"` (dated comment) →
the guarded 128-round read → the lead resets both to fail-closed and commits the
capture hash, the readback hash and the provenance JSON (never the bytes).

**The pre-declared outcomes** (the lead folds the T-330 census's referenced-target
map in when it lands; the census runs in parallel):

- **valid A32 at any census-referenced entry ⇒ code** — record it; **no further
  extension without the owner's go** (`0x10000` is the page boundary; anything
  beyond needs a section descriptor, a different risk class);
- **zeros with the sentinel overwritten ⇒** the code ends within/at the low
  window (the sentinel rule distinguishes "copied zeros" from "nothing copied");
- **non-zero non-code ⇒ INCONCLUSIVE** — record and stop;
- **a refusal ⇒ REFUSED** — stop;
- **a hang ⇒ FAIL, battery out** (volatile; nothing persistent is written).

The decode rule at a referenced entry: decode the word as A32; a coherent
prologue/instruction sequence at the census entry supports "code"; an all-zero
word at the entry (with the sentinel overwritten) supports "no code there". The
census map supplies the address list; the word-level judgement uses the shared
`xhalf` A32 decoder where available, and a word that does not decode is recorded
as non-code rather than guessed at.

## 10. Pre-handoff self-check

1. **Bytes/operands and address ranges.** The bound words are re-decoded
   mechanically (`decode_imm` + bit fields) and by capstone; all ranges are
   end-exclusive `[start,end)`; the last round's end is exactly `0x10000`; the
   grid/invariants are checked independently of the driver's own guard (M1–M7,
   N1–N4).
2. **Branch target and actual CFG path.** `w20`'s target recomputes to the
   `store` label (`0x40E4F078`); the equality path goes *through* the gate and
   loop (88 copies), not to `store`; the past-grid path goes *to* `store` with
   `r2 = 0xE0` and zero L1 writes. Verified by execution, not source order.
3. **Source → destination value/length flow and runtime pointer gaps.** The
   image reads `[r12,#8]` (arg0) and computes a fixed `+0x160` end; no external
   pointer is dereferenced; the destination is `OUT+0x40`, 88 words. The readback
   renderer enforces exact coverage and overlap agreement. The *live* execution
   and the live page contents remain the session's question — this report does
   not claim them.
4. **One credible alternative interpretation.** "The equality passes only
   because the emulator's C flag is wrong." Addressed by the hand-computed ARM
   `CMP` semantics (`C = Rn >= Rm` unsigned, `Z = equality`; `HI = C and not Z`),
   a second decoder (capstone), and the mutant battery that changes the read
   values and flips the verdict. A second alternative — "the last round silently
   reads past the page" — is addressed by the absent PA `0x10000` in the page
   model (any read there aborts) and the decoy at PA `0x10000` never reaching the
   data.
5. **Label and stop condition.** This is a **PASS for the delta** (the task's
   stop condition: gated green + plan materials delivered). It is **not** a
   verdict on the extension's contents and **not** the live go. No image change
   was needed. No gate was weakened; the four needed fixes were mechanical
   (the `def run_live(mod` search string in J14, the uppercase "EXCLUDED" text in
   Q13, the O7 detail string, and the new M8b check); all were re-run to green
   twice.

## 11. What remains unresolved, and the single best next step

- **Unresolved:** whether `[0x5000,0x10000)` holds code at runtime (the
  session's question); the T-330 census's referenced-target list (parallel); the
  independent validation of this delta; the owner's two decisions (the storage
  path and, if ever wanted, a first-class `use_m4c2_image()` — recommended
  deferred).
- **The single best next step:** hand this delta to the independent validator
  (one validator at a time) with the exact commands in §5; on a PASS, the lead
  writes the T-323 plan addendum #3 from §9 and brings the plan and the storage
  proposal to the owner for the extension go. Nothing sends until that go.

---

**Claim IDs.** E1 (the arithmetic/grid: PASS), E2 (the inclusivity of the bound:
PASS), E3 (the equality case executes and copies 88/88: PASS), E4 (past-grid
starts are refused with 0xE0 and no table write: PASS), E5 (the 128-request S4
emulation: PASS 128/128), E6 (the driver delta is fail-closed for both ranges and
writes only new paths: PASS), E7 (the 128-round dry run is deterministic and
complete: PASS, 32,643 commands), E8 (the readback renderer is exact and
deterministic: PASS, 45,056 B), E9 (no image change / no tool change: PASS).

**Artifacts.**
- `scripts/disassembly/t323_pa0_tail_probe.py` sha256
  `13b912645b8e711bc4c2217fd5ec5525661c4904e08b77a2a9c7ed74c25b9957`
- `scripts/disassembly/t326_pa0_tail_gates2.py` sha256
  `cbabd76fda98d6ac00a42bd48b8dc729111badc3fd5408127256e7f58982a5db`
- this report.
- Commands: `python3 -I scripts/disassembly/t326_pa0_tail_gates2.py`
  (239/239, twice identical); `python3 -I scripts/disassembly/t323_pa0_tail_probe.py --plan --range hi`
  (32,643 commands, twice identical); `python3 -I scripts/disassembly/t323_pa0_tail_probe.py --plan`
  (the unchanged lo plan).
