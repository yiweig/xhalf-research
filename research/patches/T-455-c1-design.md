# T-455 — DESIGN ONLY: the C1 draw-reroute (XHF-701)

> **Status: DESIGN ONLY — NO BUILD. Nothing has been created under `build/`, no
> APP byte has been changed, no payload exists from this task, no camera/USB/live
> work, no Linear writes.** The design is emulation-validated offline
> (`scripts/patches/t455_c1_emulation.py`, **73 PASS, 0 FAIL**) per the T-379
> discipline. It is **not** presented as working: two residuals are carried
> (R1 layer visibility, R2 the PB mode byte), each closed by the owner's free
> screen observation before any build (§§3–4).

**Task:** T-455 (Linear XHF-701, team XHF), patch-engineer, 2026-12-16.
**Inputs (hash-verified in-script):** APP slice `80350bd2…d923` (14,910,464 B);
T-453 C1 spec; T-454 viability (`396bc16`: C1 VIABLE, C2 dead, 427/427);
T-379 cave/stack/emulation conventions; T-340 mechanism + FSIM drawer index
table; T-451 live fold (photo `fam 0x8000 / bf 0x0800` → CNEG; owner PROVIA
observation). All ranges `[start, end)`, end-exclusive.

**Verdict: DESIGNED-VIABLE (static + emulation) with two stated residuals.**
One correction to T-453's byte budget: the gate's screen read
`ldrh r1,[r0,#0x1008]` is encodable only in register-offset form (LDRH has an
8-bit immediate), so the cave is **49 words (196 B) and the total 200 B**
(site word + cave), not 196 B. The cave still fits the 396 B pad (200 B left).
Everything else is exactly the T-453 §5.1 shape.

---

## 1. The design (site, shape, gate, lr, stack)

### 1.1 Site and mechanics

- **Site:** `[0x4020F76C, 0x4020F770)` — the stock `b 0x402093CC`
  (`0xEAFFE716`), the FSIM-preview tail of the dispatcher `0x4020F70C`.
  The frame is already popped before it (`pop {r3,r4,r5,lr}` @`0x4020F768`,
  word `0xE8BD4038`): at the site `lr` **is** the caller's return address and
  `r0`/`r1`/`r2` hold the stock tail-call arguments. One-word trampoline
  `b 0x40E38274` (T-379 pattern; no code-scoped branch into the site).
- **Cave:** `[0x40E38274, 0x40E38274+196)` — 49 words, trailing-zero pad
  (all-zero, outside every indexed range, no literal refs, no code-scoped
  branches in; re-verified). Layout: `push {r0,r1,r2,lr}` (saves the caller's
  `lr` and the stock args) → screen/PB gate → on pass: `sub sp,#0x1A8`;
  `[sp+0xC0]=0`; `[sp+0x1A0]=0x29` (the T-379 marker, into scratch); `r0=1`,
  `r1=sp`; `BL PB_DrawFilmSimuFilter (0x405621D4)`; `add sp,#0x1A8`;
  `pop {r0,r1,r2,lr}`; `bx lr`. On any refusal: `pop {r0,r1,r2,lr}`;
  `b 0x402093CC` — byte-identical stock path (register/lr state as at the
  site, asserted by decode + emulation).
- **Changed bytes:** site word (4 B) + cave (196 B) = **200 B total**.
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
(T-379 §2.3). Any failure → stock fallback (no store, no call). `+0x5C` is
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

**Assessment (the honest behaviour-change statement):**
- **Post-capture preview — benign, arguably desirable.** After a still
  capture, `pb` holds the just-parsed photo (the `FUN_404470BC` parse), so
  the reroute draws *that photo's actual film sim* instead of the live
  selector's value — exactly the fix's intent, and more correct than stock
  for the post-shoot review context.
- **Transitions (`F4000035` etc.) — benign.** `pb` holds the last-opened
  photo's parse; the draw shows a real photo's sim rather than the live
  config. Cosmetic only if stale-relative-to-the-previewed-photo.
- **Exclusions (gate properties):** non-`0x2050` screens are byte-excluded
  (`0x2010`/`0x2100` arms store no `0x2050`; capture handlers `0x2060/0x2061`
  never store it); mode-`0xa` callsites exit before the FSIM tail;
  `FUN_40421250`'s normal order has a non-`0x2050` screen at its preview
  calls (reentrancy while already `0x2050` is a stated caveat). The live
  shooting view does not enter this site.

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

**Closer (free, before any build):** the owner's screen observation with a
canonical CNEG/AR photo on the review screen — confirm the icon is the
photo's sim and that no leftover pixels/ghosting from the omitted bands
appear. The same observation closes R2 (§4) if the icon appears.

---

## 4. R2 — `PB_DrawFilmSimuFilter`'s mode byte (`[0x886]!=5` tail)

`PB_DrawFilmSimuFilter` requires `[*(0x40E0F514)+0x886] == 5`; otherwise it
tails to the **main-screen** playback drawer `0x40508FB0` (`0x4056222C` →
pop → `b`). The L2 arm sets that byte; playback callers have it set; the
review-context value was **not captured** (T-451's PB block was `0x60` B;
`0x886` is beyond it) — so on the C1 path it is runtime-unknown. If it is not
5 at the review moment, the reroute draws the wrong screen's element instead
of the sub-screen icon (exhibited in emulation as `MAIN_DRAWER`).
**Refinement candidate (not in the spec'd gate):** add `0x886==5` to the
gate (+4 words → 53-word cave, 216 B total) so the patch falls back to stock
instead. **Closer:** the same owner screen observation (threshold: icon
appears on the sub-screen).

Advanced-index divergences (converter-faithful, bounded): PB index
`0xD..0x28` → leaf band-only (no icon) vs stock's always-icon; index
`>0x28` → no draw at all. These need AR/advanced-band photos to observe and
are stated, not shipped lightly.

---

## 5. Emulation (T-379 pattern; 73 PASS, 0 FAIL)

`scripts/patches/t455_c1_emulation.py` — reproduce:
`.venv/bin/python3 scripts/patches/t455_c1_emulation.py`.

- **Byte re-derivation:** slice hash/size; site word + `B` target; the
  pre-site `pop {r3,r4,r5,lr}` (frame-popped, `lr` = caller return);
  dispatcher prologue/pool; clamp; screen-VA arithmetic + screen-arm words;
  converter pool/slot/gate; PB mismatch tail (`0x40562A0 → 0x40508FB0`) and
  draw tail (`→ 0x402294D4`); `cmp #0x28` ceiling; the 4 direct reachers of
  `0x4020F70C`; the `mov r2,#0xf00` stack word.
- **Assembly & decode:** clang-assembled cave **49 words** (196 B; 200 B with
  the site word — the one-word delta from the 48-word estimate, because the
  LDRH immediate cannot reach `0x1008` and needs the register form);
  capstone decodes all 49; `BL(43)→PB_Draw`, `B(48)→0x402093CC`, site `B`→cave
  recomputed from `CAVE_VA`; exact words (`movw 0xE3050950/0xE3012008`,
  register-form `ldrh`); write-set `{r0,r1,r2,ip}`; exactly one `BL`; `lr`
  push/pop + `sp` sub/add balanced; 440 B frame < 3840 B, 8-aligned; cave
  fits 396 B.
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
  unmatched bitfield → stock; advanced `0xD` → band-only; mode `0x886!=5` →
  main-drawer tail exhibited); ordering spot-checks (preview `n+1` strip
  column; the raw-C2 `I=12` OOB column — the dead class re-confirmed).
- **Mutants that bite (address/base):** marker `0x29→0x2A` → `NODRAW_PB`
  divergence; family `0x8000→0x8001` → stock; the moves above plus the two
  `lr` mutants; hand-encoded word checks cover the screen/PB bases.

**What emulation does not prove:** on-camera behaviour, layer visibility
(R1), the `0x886` runtime state (R2), the update-menu separation (see §6),
and any user-visible layout beyond the bounded divergences listed.

---

## 6. Failure modes (mandatory table)

What it changes: the source of the screen-`0x2050` FSIM preview draw —
photo-recorded sim via the firmware's own converter instead of the live
selector (reset/unset → Provia). What it preserves: every non-`0x2050`
draw (live shooting view included), the first stage (UPD bytes), the NAND
reserved-block header, the image size.

| # | Failure | Consequence | Recovery |
|---|---|---|---|
| (a) | **R1/R2 residuals resolve against C1** (lower layers visible; mode byte wrong) | Ghost/stale pixels in the band region, or the wrong screen's drawer. Cosmetic/visible, bounded to `0x2050` preview draws; boot and USB unaffected. | Stock revert (update menu) — a power cycle does **not** fix a flashed patch (persistent, stated plainly). |
| (b) | **Gate wrong on a shared reacher** (post-capture/transition with stale `pb`) | A photo's stale sim shown instead of the live-config icon. Cosmetic; same scope as (a). | Stock revert. |
| (c) | **Corrupted trampoline/cave** | UI draw fault/hang **on `0x2050` preview draws only** (boot/menu unaffected — the site is UI-thread preview code long after boot; the APP cannot be stopped before USB/PTP). | Stock revert from the update menu (update-menu separation PROVISIONAL — same caveat as T-379 §4.3). |
| (d) | **Verifier miscomputed** (builder error) | Update rejected at APP load; no APP init (T-336 §5). | Rebuild with recomputed sums. **If ever flashed: no APP init → update menu unreachable → H13 (first-stage load-failure class), not menu reflash.** |
| (e) | **Boot-loop class** (T-402 framing) | Corruption of loader-domain bytes (load blocks/header) → boot loop; H13 covers only first-stage load failure, **not** an APP that loads then crashes. C1 touches no loader-domain bytes (cave is inside the APP image; the builder recomputes the verifier inputs). | H13 for the (d) class only; otherwise stock revert. |
| (f) | **Cave contention** | Same 396 B pad as T-379/T-448 designs (200 B here; 124/176 B alternatives). | Design alternatives, not co-shipped. |

Disable-without-reflashing: **no** (flashed APP change; the mitigations are
the gate, the fallbacks, and the stock revert).

---

## 7. Verdict and next steps

**Verdict: DESIGNED-VIABLE** — the C1 draw-reroute is byte-complete,
emulation-validated (73/73), and gate-bounded, with exactly two open
residuals (R1 layer visibility, R2 the PB mode byte), each closed by the
owner's **free screen observation** (canonical CNEG/AR photo, review screen,
his eyes: icon correct + no ghosting) **before any build**. If the
observation fails either residual, C1 is dead as drawn and the candidates
(`0x886`-gated gate refinement, mode-`0x886` pre-set design) are re-scoped —
not forced.

**Grades proposed (lead promotes):** C1 mechanics **CONFIRMED** (bytes +
emulation); visual equivalence for canonical indices **PASS (static)**;
layer visibility **UNKNOWN (R1)**; PB mode at review **UNKNOWN (R2)**;
"this fixes the lever review" **PROVISIONAL** until R1/R2 close and the
mandatory RAM test runs.

**Single best next step:** the independent validator runs the 73-check suite
+ the R1/R2 review, then the plan-critic, then the owner observation — the
build gates after all three, with the flash-readiness review and the Tier-3
go on the exact patch hash. No live work until then; the camera stays off
and stock.

---

*Offline, design-only. The lead owns canonical grades and the Linear record.*
