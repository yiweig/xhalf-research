# T-455 — DESIGN ONLY: the C1 draw-reroute (XHF-701)

> **Status: DESIGN ONLY — NO BUILD. Nothing has been created under `build/`, no
> APP byte has been changed, no payload exists from this task, no camera/USB/live
> work, no Linear writes.** The design is emulation-validated offline
> (`scripts/patches/t455_c1_emulation.py`, **76 PASS, 0 FAIL**) per the T-379
> discipline. It is **not** presented as working: one residual is carried
> (R1 layer visibility), closed live on the patched draw at the combined
> RAM-test + observation sitting (§3); R2's risk is closed by construction
> (the mode-byte gate, §4). A stock-camera free observation cannot observe
> ghosting and closes nothing; it is not a substitute for the RAM-test
> observation.

> **Rev notes (signoff):** the T-456 fold (`0x886==5` gate, 53-word cave /
> 216 B) is in above. The plan-critic's signoff edits E1–E5 are applied
> below (§§2–4, §6(c), §7): R1 sequencing, the two-photo verification
> protocol (T-379 §9 in C1 form), the shared-screen reframe, the canonical
> build chain, and the two gloss fixes. No bytes change in this pass.

**Task:** T-455 (Linear XHF-701, team XHF), patch-engineer, 2026-12-16.
**Inputs (hash-verified in-script):** APP slice `80350bd2…d923` (14,910,464 B);
T-453 C1 spec; T-454 viability (`396bc16`: C1 VIABLE, C2 dead, 427/427);
T-379 cave/stack/emulation conventions; T-340 mechanism + FSIM drawer index
table; T-451 live fold (photo `fam 0x8000 / bf 0x0800` → CNEG; owner PROVIA
observation). All ranges `[start, end)`, end-exclusive.

**Verdict: DESIGNED-VIABLE (static + emulation) with one stated residual (R1).**
Two corrections to T-453's byte budget: the gate's screen read
`ldrh r1,[r0,#0x1008]` is encodable only in register-offset form (LDRH has an
8-bit immediate), so the cave is **53 words (212 B) and the total 216 B**
(site word + cave), not 196 B. The cave still fits the 396 B pad (184 B pad
remainder). The **T-456 fold** adds the `0x886==5` mode-byte gate (+4 words);
it risk-closes R2 (a mismatch falls back to stock; the value is observed at
the RAM test, not known offline). Everything
else is exactly the T-453 §5.1 shape.

---

## 1. The design (site, shape, gate, lr, stack)

### 1.1 Site and mechanics

- **Site:** `[0x4020F76C, 0x4020F770)` — the stock `b 0x402093CC`
  (`0xEAFFE716`), the FSIM-preview tail of the dispatcher `0x4020F70C`.
  The frame is already popped before it (`pop {r3,r4,r5,lr}` @`0x4020F768`,
  word `0xE8BD4038`): at the site `lr` **is** the caller's return address and
  `r0`/`r1`/`r2` hold the stock tail-call arguments. One-word trampoline
  `b 0x40E38274` (T-379 pattern; no code-scoped branch into the site).
- **Cave:** `[0x40E38274, 0x40E38274+212)` — 53 words, trailing-zero pad
  (all-zero, outside every indexed range, no literal refs, no code-scoped
  branches in; re-verified). Layout: `push {r0,r1,r2,lr}` (saves the caller's
  `lr` and the stock args) → screen/PB gate → on pass: `sub sp,#0x1A8`;
  `[sp+0xC0]=0`; `[sp+0x1A0]=0x29` (the T-379 marker, into scratch); `r0=1`,
  `r1=sp`; `BL PB_DrawFilmSimuFilter (0x405621D4)`; `add sp,#0x1A8`;
  `pop {r0,r1,r2,lr}`; `bx lr`. On any refusal: `pop {r0,r1,r2,lr}`;
  `b 0x402093CC` — byte-identical stock path (register/lr state as at the
  site, asserted by decode + emulation).
- **Changed bytes:** site word (4 B) + cave (212 B) = **216 B total**.
- **Register budget:** cave writes `{r0,r1,r2,ip}` only (capstone-proven
  write-set; `r3` never written, `r4–r11` never written). `sp` sub/add
  balanced (440 B frame = 16 push + `0x1A8`, 8-aligned, fits the 3840 B
  `ViewRealTimeThread` stack with ~1800 B worst-case logged — T-454 §8).
  `lr` is saved/restored around the single `BL` (the mandatory discipline;
  sentinel-proven by the abstract interpreter, §5).
- **Stack accounting:** thread chain 520 B before `PB_Draw`
  (48 `ViewRealTimeThread` + 32 `DrawPreviewInfoEx` + 440 cave), PB draw
  +24 B, leaf +56 B; even +0x500 callee allowance ≈ 1800 B < 3840 B.

### 1.2 The gate (refusals leave stock exactly as stock)

Pass iff **all** of: `ldrh [0x40E65950+0x1008] == 0x2050` (ViewSnapOneHold
screen ID); `pb = *(0x40E0F514+8) != 0`; `(pb>>20) == 0x413` (mapped L1
section, checked before any `[pb+…]` deref); `ldrh [pb+6]` ∈ the converter's
non-advanced family set `{0x8000, 0x310, 0x500, 0x501, 0x502, 0x503}`
(T-379 §2.3); **`ldrb [*(0x40E0F514)+0x886] == 5`** (the T-456 mode-byte
gate, +4 words — without it a mismatch would take `PB_Draw`'s tail to the
main-screen drawer; with it, a mismatch is the known stock fallback). Any
failure → stock fallback (no store, no call). `+0x5C` is
never read (dead gate, T-379 §2.3). PB index `>0x28` is *not* gateable here —
it is converter behaviour, modelled as a divergence (§5), not a refusal.

---

## 2. The shared-screen reachers (stated plainly, never silently absorbed)

Screen `0x2050` is **not lever-only** (T-454 §7, direct branches). C1 reroutes
**every** screen-`0x2050` FSIM preview draw that passes the PB gate:

| Reacher family | Path | Behaviour change through C1 |
|---|---|---|
| `FUN_4046E554` with `r4=0x2050` | screen-change → `DrawPreviewInfo(1,4,0)` | The lever-review draw itself (the fix's target) |
| `FUN_4046E554` `0x2051→0x2050` | store `0x2050` → `DrawPreviewInfo(1,4,0)` | Review entry via the `0x2051` transition — same screen, same reroute |
| `FUN_4041F930` arms `F0000022`/`F4000035`/`F4000060` | → `DrawPreviewInfo(1,4-or-1,0)` | Message-driven preview draws reroute when PB passes |
| Screen-`0x2051` handler (`0x40417E6C`) | messages `F0000046/47` → store `0x2050` + post `F4000035` | Post-capture/transition reacher — reroutes |
| Second `0x2051→0x2050` arm (`0x404D8784`) | same posting | reroutes |
| Flash arm `F0000046` (current screen `0x2050/0x2051`) | re-enters reachers 1–2 | reroutes (gated by the runtime screen ID) |
| Direct `BL 0x4020F70C` from the message dispatcher (`0x4041CDCC`) | preview dispatch while `0x2050` active | reroutes when the gate passes (found in this design's reacher census) |

**Assessment (a behaviour change beyond the bug report — stated, not judged;
the owner's accept/reject at the sitting-2 Tier-3 go is the decision, with the
readings below in hand):** the patch exceeds the reported bug ("when the lever
reviews the previous image") for every post-capture and transition draw below.
The engineer judges the whole-`0x2050` scope acceptable; **the owner decides**
lever-only vs whole-`0x2050` at the go. The readings split as:
- **Post-capture preview.** After a still capture, `pb` holds the just-parsed
  photo (the `FUN_404470BC` parse), so a reroute there shows that photo's sim
  — *intended-fresh* (the fix's intent).
- **Transitions (`F4000035` etc.).** `pb` holds the last-opened photo's parse;
  the draw shows a real photo's sim rather than the live config — but if `pb`
  is *stale* relative to the previewed photo, the same code shows the wrong
  photo's sim — *stale* (T-379 §6(b2); T-448 proved stale is the default
  persistent state, not an edge case). A future plan grades a post-capture
  draw against this split: fresh = intended, stale = failure — "any reroute
  is benign" must not be the standing reading.
- **Exclusions (gate properties):** non-`0x2050` screens are byte-excluded
  (`0x2010`/`0x2100` arms store no `0x2050`; capture handlers `0x2060/0x2061`
  never store it); mode-`0xa` callsites exit before the FSIM tail;
  `FUN_40421250`'s normal order has a non-`0x2050` screen at its preview
  calls (reentrancy while already `0x2050` is a stated caveat). The live
  shooting view runs on screen ID **`0x2010`** (the dominant stored ID — 12
  store sites, incl. the capture-handler returns to live; dispatcher branch
  `movw #0x2010 @0x404d88c4` — best-supported reading of the store census,
  PROVISIONAL name, byte-pinned exclusion mechanism since the gate compares
  the ID itself) and therefore never enters the site.

### 2.4 Verification protocol (T-379 §9 in C1 form — the freshness premise is
assumed, not proven, and needs its own falsifier)

The fix's behaviour claim assumes `pb` holds the *reviewed* photo's parse at
the draw. For the L2 path T-379 earned a parse-before-draw order proof; for
the SNAP2 path the record maps the *draw* chain but no parse-before-draw
order (the T-375 negative stands), and the single-photo check is INCONCLUSIVE
by construction (stale-pb and live-config coincidence stay open). The
mandatory two-photo protocol (rides the same combined RAM-test sitting):

1. **Two photos back-to-back with different sims** (both MakerNote families
   `[pb+6]`/`[pb+0x5E]` confirmed in-scope pre-go; canonical `0x8000`
   families at minimum; AR/advanced named separately), **including a
   live-config-mismatch photo** (live selector ≠ photo sim).
2. **The lever review of the SECOND photo.**
3. **Pre-declared readings:** the second photo's own sim shown = the fresh
   parse (the fix works in that case); **the FIRST photo's sim shown = the
   stale parse (the fix is FALSIFIED — it draws the wrong sim)**; still
   Provia = patch inert / fell back / wrong path — report, INCONCLUSIVE for
   mechanism; **band-only / no-icon on an advanced photo = the stated
   converter-faithful divergence** (PB index out of range, or the mode gate
   fell back) — expected per scope, not a failure, and the scope limit must
   be stated (which photos the patch claims to fix and which it knows it
   does not). This is the **only observation that can falsify the fix while
   every current offline check passes**.

---

## 3. R1 — the layer `0x13..0x10` visibility (static attempt, carried residual)

**What the bytes prove.** Stock `0x402093CC` programs `(0,4,0,4)` + the band
(`0x401FB8B0`, rect `0x1e0 × 0x70`) **identically on each of five layer
buffers** selected in sequence `[0x14, 0x13, 0x12, 0x11, 0x10, 0x13]`
(6 selects / 5 color calls / 6 bands), then draws the strip into layer
`0x14`. The PB drawer executes the **same program once** (layer `0x14`).
Per-layer framebuffers exist (the band addresses through the layer byte,
`0x401FB8B0`'s `[0x412C3690-0xFAC + layer]` indexing). So the only difference
is: stock (re)writes identical band content into the `0x10–0x13` buffers;
C1 leaves whatever previous draws left there.

**Why it stays UNKNOWN.** Visibility depends on (a) whether layer `0x14` is
composited opaque over the band region, and (b) whether stale content in the
`0x10–0x13` buffers would show through. The compositor's ordering and the
fill's opacity are not in the held bytes (the band program's bytes are
proven; their composite effect is not). This is T-454's caveat, carried —
not resolved by guessing.

**Closer (combined RAM-test + observation sitting — NOT a free stock look):**
ghosting is a property of the *patched* draw, so it closes only on a patched
draw at the combined RAM-test + owner-observation sitting (patch-payload build
→ validation → critic → Tier-3 go → observation), before the mod image build.
A stock-camera free observation cannot observe ghosting and closes nothing; it
is not a substitute for the RAM-test observation. (R2 is risk-closed by
construction, §4.)

---

## 4. R2 — RISK-CLOSED by construction (the T-456 `0x886==5` gate)

`PB_DrawFilmSimuFilter` requires `[*(0x40E0F514)+0x886] == 5`; otherwise it
tails to the **main-screen** playback drawer `0x40508FB0` (`0x4056222C` →
pop → `b`). The review-context value was never observed (T-451's PB block
was `0x60` B; `0x886` is beyond it), so the observation-first path could not
close this residual. The folded gate checks `==5` before the call: on a
mismatch the patch takes the stock tail — the known fallback — instead of
the unknown bad draw. It strictly dominates: gated-pass is identical to
ungated (the gate passes exactly when `PB_Draw` would sector the sub-screen
tail anyway); gated-fail is stock. The RAM test at review now closes R2 by
construction (fires = was 5; falls back = was not). The owner observation is
needed only for R1 ghosting (patched draw) — one combined RAM-test +
observation sitting.

Advanced-index divergences (converter-faithful, bounded): PB index
`0xD..0x28` → leaf band-only (no icon) vs stock's always-icon; index
`>0x28` → no draw at all. These need AR/advanced-band photos to observe and
are stated, not shipped lightly.

---

## 5. Emulation (T-379 pattern; 76 PASS, 0 FAIL, post-fold)

`scripts/patches/t455_c1_emulation.py` — reproduce:
`.venv/bin/python3 scripts/patches/t455_c1_emulation.py`.

- **Byte re-derivation:** slice hash/size; site word + `B` target; the
  pre-site `pop {r3,r4,r5,lr}` (frame-popped, `lr` = caller return);
  dispatcher prologue/pool; clamp; screen-VA arithmetic + screen-arm words;
  converter pool/slot/gate; PB mismatch tail (`0x40562A0 → 0x40508FB0`) and
  draw tail (`→ 0x402294D4`); `cmp #0x28` ceiling; the 4 direct reachers of
  `0x4020F70C`; the `mov r2,#0xf00` stack word.
- **Assembly & decode:** clang-assembled cave **53 words** (212 B; 216 B with
  the site word — the one-word LDRH-register delta from the 48-word estimate
  plus the T-456 `0x886` gate's 4 words); capstone decodes all 53;
  `BL(47)→PB_Draw`, `B(52)→0x402093CC`, site `B`→cave recomputed from
  `CAVE_VA`; exact words (`movw 0xE3050950/0xE3012008`, register-form
  `ldrh`, the `ldr base / ldrb #0x886 / cmp #5 / bne` gate at words
  10–13); write-set `{r0,r1,r2,ip}`; exactly one `BL`; `lr` push/pop + `sp`
  sub/add balanced; 440 B frame < 3840 B, 8-aligned; cave fits 396 B.
- **Cave safety:** outside indexed ranges; last indexed function ends at the
  cave start; 396 zero bytes; no literal refs; no code-scoped branches into
  site or cave.
- **lr sentinel (abstract interpreter over the cave's op subset):** exit `lr`
  == entry sentinel on the pass path; the **no-save mutant** (exit `lr` =
  BL-return into cave) and the **BL-clobber-unrestored mutant** both break
  the sentinel (bites); the fallback `pop {r0,r1,r2,lr}` before the stock
  tail is asserted from the decode.
- **Behaviour:** stock Provia reproduced (`live6=0 → PRO`, clamp `>9`,
  AR-from-live-`+3`); the owner photo (`0x8000/0x0800`) → patched **CNEG**
  against stock PRO (the bug→fix pair); canonical equality for every
  photo-sim vs the live selector naming it (I = 1,2,3,4,5,6,7 + 12/9 SE);
  fallbacks (non-`0x2050` screen, `pb=0`, wild section, wrong family,
  unmatched bitfield, **mode `0x886!=5` → stock fallback (gated)**);
  advanced `0xD` → band-only; ordering spot-checks (preview `n+1` strip
  column; the raw-C2 `I=12` OOB column — the dead class re-confirmed).
- **Mutants that bite (address/base):** marker `0x29→0x2A` → `NODRAW_PB`
  divergence; family `0x8000→0x8001` → stock; the mode-comparator
  `cmp #5→#6` mutant bites on a valid capture; the two `lr` mutants;
  hand-encoded word checks cover the screen/PB bases.

**What emulation does not prove:** on-camera behaviour, layer visibility
(R1), the update-menu separation (see §6), and any user-visible layout
beyond the bounded divergences listed.

---

## 6. Failure modes (mandatory table)

What it changes: the source of the screen-`0x2050` FSIM preview draw —
photo-recorded sim via the firmware's own converter instead of the live
selector (reset/unset → Provia). What it preserves: every non-`0x2050`
draw (live shooting view included), the first stage (UPD bytes), the NAND
reserved-block header, the image size.

| # | Failure | Consequence | Recovery |
|---|---|---|---|
| (a) | **R1 resolves against C1** (lower layers visible) | Ghost/stale pixels in the band region. Cosmetic/visible, bounded to `0x2050` preview draws; boot and USB unaffected. (Mode-byte failure now falls back to *known* stock behaviour by construction — no unknown draw.) | Stock revert (update menu) — a power cycle does **not** fix a flashed patch (persistent, stated plainly). |
| (b) | **Gate wrong on a shared reacher** (post-capture/transition with stale `pb`) | A photo's stale sim shown instead of the live-config icon. Cosmetic; same scope as (a). | Stock revert. |
| (c) | **Corrupted trampoline/cave** | UI draw fault/hang **on `0x2050` preview draws only** (boot: CONFIRMED-scoped — the site is UI-thread preview code long after boot and cannot stop the APP before USB/PTP; update-menu separation: PROVISIONAL, T-379 §4.3 carried — a non-caller check against the `DrawPreviewInfoEx`/`0x4020F70C` call set is a Tier-0 filler before the sitting-2 plan, not a design gate). | Stock revert from the update menu (conditionally — only if the menu path does not enter this site). |
| (d) | **Verifier miscomputed** (builder error) | Update rejected at APP load; no APP init (T-336 §5). | Rebuild with recomputed sums. **If ever flashed: no APP init → update menu unreachable → H13 (first-stage load-failure class), not menu reflash.** |
| (e) | **Boot-loop class** (T-402 framing) | Corruption of loader-domain bytes (load blocks/header) → boot loop; H13 covers only first-stage load failure, **not** an APP that loads then crashes. C1 touches no loader-domain bytes (cave is inside the APP image; the builder recomputes the verifier inputs). | H13 for the (d) class only; otherwise stock revert. |
| (f) | **Cave contention** | Same 396 B pad as T-379/T-448 designs (216 B here; 124/176 B alternatives). | Design alternatives, not co-shipped. |

Disable-without-reflashing: **no** (flashed APP change; the mitigations are
the gate, the fallbacks, and the stock revert).

---

## 7. Verdict and next steps

**Verdict: DESIGNED-VIABLE** — the C1 draw-reroute is byte-complete,
emulation-validated (76/76), and gate-bounded, with exactly one open
residual (R1 layer visibility), closed live on the patched draw at the
combined RAM-test + observation sitting (patch-payload build → validation →
critic → Tier-3 go → observation), before the mod image build. A
stock-camera free observation cannot observe ghosting and closes nothing;
it is not a substitute for the RAM-test observation. If R1 fails, C1 is dead
as drawn — not forced. The T-456 gate risk-closes R2 by construction (the
RAM test at review is decisive: fires = was 5; falls back = was not; the
value itself remains offline-unknown).

**Grades proposed (lead promotes):** C1 mechanics **CONFIRMED** (bytes +
emulation); visual equivalence for canonical indices **PASS (static)**;
layer visibility **UNKNOWN (R1)**; PB-mode risk **risk-CLOSED BY
CONSTRUCTION (gated; T-456)** — the gate decides the mode byte in hardware at the RAM
test; the **value remains offline-unknown**; "this fixes the lever review"
**PROVISIONAL** until R1 closes and the two-photo RAM test (§2.4) runs.

**The canonical build chain (tiers stated; a chain that omits a gate
licenses a step it does not):**

1. **Patch-payload build** — Tier 1 (lead + validator sign-off); the
   builder fails closed unless the stock cave bytes are all zero; payload
   hash pinned.
2. **RAM-test session** — **Tier 3** (first live use of a new payload class):
   its own Tier-0 design (trigger-state design: the two-photo protocol of
   §2.4, incl. the live-config-mismatch photo and in-scope pre-confirmation)
   → independent validation → plan-critic → **Tier-3 go on the exact
   payload/driver hashes**, with the standing statutes (`.brn` guard,
   day-of attestation, owner at the camera, 3600 s kill, new log,
   fail-closed after). Live success closes R2 by construction (fires = was
   5) and R1 by observation — one combined sitting.
3. **Mod image build** — Tier 1: the F117 stock `FPUPDATE.DAT` round-trip
   proof recorded **first**, the backdoor-verifier sum + first-stage load
   sum recomputed over the built image, the first-stage bytes and NAND
   reserved-block header never touched, the built image's diff checked
   byte-for-byte against the declared 216 B (any other diff = build defect)
   and the `lr`-sentinel + address/base mutants re-run on the built image.
4. **Owner signing** (offline step; the inverse the lead records).
5. **Independent-validator flash-readiness review on the exact signed image
   hash** (signing changes the container — the patch hash pins the payload,
   the image hash pins the flash), T-402 framing headline-first.
6. **Merged sitting-2 plan + Tier-3 go on the exact image hash**, carrying
   §2.4's protocol and the E3 owner-choice framing (whole-`0x2050` scope
   accepted or rejected, fresh/stale readings stated).

"Any camera-side change voids the go" (go-pinning rule) applies at (2) and
(6).

**Single best next step:** the independent validator's delta re-check on the
final 216 B form (T-456's corrections carried), then the plan-critic, then
the combined RAM-test + observation sitting as step (2) above. No live work
until that go; the camera stays off and stock.

---

*Offline, design-only. The lead owns canonical grades and the Linear record.*
