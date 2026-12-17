# T-448 — DESIGN ONLY: the identity-independent drawer-side fix (XHF-694)

> **Status: DESIGN ONLY — NO BUILD. Nothing has been created under `build/`, no
> APP byte has been changed, no payload exists from this task, no camera/USB/live
> work, no Linear writes.** This document is the evaluation the lead asked for:
> T-340's byte-pinned drawer-side option, fully designed and emulation-tested,
> honestly compared against T-379's conditional call-site fix. It is **not**
> presented as working. Its verdict (§7) is **NOT VIABLE** on the held bytes —
> the context gate cannot be made safely at the drawer, and the task's stop
> condition fires explicitly.

**Task:** T-448 (Linear XHF-694, team XHF), patch-engineer, 2026-12-16.
**Withdrawn premise, stated plainly:** T-340's Option B as written patches the
`[+7]` read at `0x4022A6F4` inside `FilmFilterSubLcdDrawer` — after T-343's
correction, that read feeds the **FT1-filter** branch (`[+9]==1`), not the
film-sim branch. The design below is the **re-derived** option (§1): the same
idea re-sited to the FSIM branch (`[+6]` read at `0x4022A5DC`). Even re-sited,
it is not viable (§§3–4), because the context gate — the crux the brief names —
has no safe discriminator in the held bytes.

**Inputs (hash-verified in-script via `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL** (inherited) |
| Prior findings | T-340 (mechanism + Option B), T-343 (FT1/FSIM correction + slot split), T-344 (draw-site boundary), T-376/T-378/F120 (Candidate A + 147/147 validation), T-379 (conditional fix + 109/109 emulation), T-385/T-447 (identity unobtainable offline) |

All ranges are `[start, end)`, end-exclusive. **Offline evidence:**
`scripts/patches/t448_drawerside_emulation.py` — **88 PASS, 0 FAIL** (exit 0;
exit non-zero on any failure). Reproduce:
`.venv/bin/python3 scripts/patches/t448_drawerside_emulation.py`.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| Re-derivation (T-340 Option B → FSIM branch) | Bytes confirmed; as-written `[+7]` site is the FT1 branch (wrong drawer for film sim — T-343). Re-sited site `0x4022A5DC` (`ldrb r2,[r3,#6]`, `0xE5D32006`) feeds the FSIM jump table `0x4022A5EC`. §1 | **CONFIRMED (bytes)** |
| Candidate mechanics (D1 patch) | 1-word trampoline at `0x4022A5DC` → 43-word cave at `0x40E38274` (172 B) permitting the firmware's own converter; clang-assembled, capstone-decoded, branch-target-checked; write-set `{r0,r1,r2,ip}` + balanced `sp`/`lr`. §2 | **CONFIRMED (mechanics)** |
| Emulation | Stock Provia reproduced; patched follows all 7 bitfield pairs + 5 early families; fallbacks leave stock; **3 live-contamination cases diverge from stock** (the gate failure, exhibited numerically). §4 | **88/88** |
| The context gate | No safe review/live discriminator exists in the held bytes (§3): pb-only gate contaminates live/menu draws (stale pb); entry-`lr` aliases menu≡review-via-callback; current-view enumeration incomplete; `PB_Draw`-internal gate is safe but doesn't cover the selector chain. | **REFUTED (as a flashed patch)** |
| Verdict | **NOT VIABLE** — the drawer-side option dies as a flashed, identity-independent, live-safe patch. The identity/mode question remains a build gate. §7 | — |

**One sentence for the lead:** the drawer-side conversion mechanics work
(88/88), but the patch cannot tell a review draw from a live draw at the
drawer — the only gate the bytes offer (a populated PB struct) is a *stale*
photo's struct in live/menu contexts too, and every alternative discriminator
(`lr`, current view, draw-state) is either clobbered, aliased, or unenumerated;
so the honest negative stands and T-379's conditional design remains the only
flashed-fix candidate.

---

## 1. The re-derivation: what T-340's drawer-side option actually is

### 1.1 T-340 Option B as written (and why it is re-sited, not discarded)

T-340 §5.2: in `FilmFilterSubLcdDrawer`, just before the mapping, override the
source byte with the photo value when `bFilmSimulationModeTagExist` is set;
read site `0x4022A6F4` (`E5D33007`, `ldrb r3,[r3,#7]`), mapping
`0x4022A6F8..0x4022A7E0`. T-343 §3.1 corrected the drawer identity: the
function at `0x4022A5A4` is a **selector** over `psViewEffect` fields, and the
`[+7]` read at `0x4022A6F4` is on the **`[+9]==1` (FT1-filter)** branch — it
tail-calls the FT1 drawer `0x402298E0` (`b @0x4022A9EC`), not the film-sim
drawer. Patching there would change filter icons, not the film sim. The
**FSIM branch** is `[+9]==0`:

```
0x4022A5C0  ldrb r4,[r3,#9]     ; nMenuFilmFilter
0x4022A5C4  cmp  r4,#0
0x4022A5C8  bne  0x4022A6DC     ; !=0 -> FT1/third branches
0x4022A5CC  ldrb r1,[r3,#6]     ; nFilmSimulationSelect (logging copy)
0x4022A5DC  ldrb r2,[r3,#6]     ; <-- FSIM-branch functional read (T-448 site)
0x4022A5E0  cmp  r2,#9
0x4022A5E4  ldrls pc,[pc,r2,lsl#2]  ; jump table 0x4022A5EC (10 entries)
```

The table (asserted in the test) routes `0..7 → r1=0..7`, `8 → nested [+3]
switch (8..0xB)`, `9 → 0xC`, `>9 → return (no draw)`; every index block sets
`r0=1, r1=index, r2=0`, pops `{r3,r4,r5,lr}` and tail-calls the FSIM drawer
`0x402294D4` (`b @0x4022A634`). The value source is the **live**
`nFilmSimulationSelect` — correct for live/menu draws, Provia-by-default
(`index 0 → PRO.PNG`) when unset. This is the drawer T-340 meant, correctly
identified now.

### 1.2 The photo side (unchanged from T-379, re-verified here)

The converter `FUN_40561F64` dereferences `pb = *(0x40E0F514+8) =
*(0x40E0F51C)` (pool `0x405621C8 = 0x40E0F514`; `ldr r2,[r3,#8]`
@`0x40561F74`), reads `[pb+6]` (family), `[pb+0x5E]` (bitfield) and writes
the icon index to `[buf+0x1A0]` — but only after the gate
`[buf+0x1A0]==0x29` (@`0x40561F64`). The still parser
(`FUN_4055D75C`) writes tag `0x1003 → [pb+6]`, `0x1401 → [pb+0x5E]` into the
**same** `*(0x40E0F51C)` (pool `0x4055E2EC`; T-379 §1, re-checked in the
test). The brief's preference — *permit* this converter rather than copy its
logic — is therefore implementable at the selector: the patch supplies a
scratch buffer with the `0x29` marker, calls the converter, and forwards the
resulting index to the FSIM drawer. That is candidate D1 (§2).

### 1.3 Caller inventory (the shared-path census)

Direct `BL`/`B` edges to exact entries plus data-word census (test asserts
all of them; direct-edge census only — indirect/computed are a stated blind
spot):

| Target | Direct edges | Data words |
|---|---|---|
| Selector `0x4022A5A4` | `BL @0x4022AB30` (from `FUN_4022AAFC`, menu chain), `BL @0x404B0108`, `BL @0x404B26FC` (FilmCamMode family) | none |
| Wrapper `0x4022AAFC` | `BL @0x40208D20` (from `FUN_40208CB0`) | `0x4020F168` (node `+0x20` registration, T-376) |
| FSIM leaf `0x402294D4` | `B @0x4022A634` (selector), `B @0x4056226C` (`PB_Draw`), `BL @0x404E0184`, `BL @0x404E0600` (fixed index-0 menu callbacks), `BL @0x4066D990` (debug) | none |

So the selector is reached by the menu chain and FilmCamMode — the "live"
draws that must stay byte-untouched — and hypothetically by the review node
(unlocated; T-344 boundary). The L2 arm never reaches the selector (it calls
`PB_Draw` directly); the SNAP2 arm reaches neither in the direct graph
(T-376 Q1). No site is evidenced reached by *both* arms.

---

## 2. Candidate D1: the re-sited drawer-side patch

### 2.1 Semantics

At the FSIM-branch read `0x4022A5DC` (trampoline → cave):

1. Execute the relocated `ldrb r2,[r3,#6]` (so the stock stream's `cmp r2,#9`
   still sees the live value on the fallback path).
2. `pb = *(0x40E0F514+8)`; gate on `pb!=0`, `(pb>>20)==0x413` (mapped L1
   section, descriptor `0x41315406`), `[pb+6]` in the converter's
   non-advanced family set `{0x8000, 0x310, 0x500, 0x501, 0x502, 0x503}` —
   the same gate shape T-379 validated (§2.3 there). On any failure: branch
   back to `0x4022A5E0` with `r2` = live value — **stock, byte for byte**.
3. On pass: `push {lr}; sub sp,#0x1AC`; zero `[buf+0xC0]`, store the `0x29`
   marker at `[buf+0x1A0]`; `BL 0x40561F64` (the firmware's own converter —
   no copied logic); `ldrb r1,[buf+0x1A0]` (converter index; default 0 if
   unmatched, exactly as stock PB_Draw behaves); restore `sp`/`lr`; `r0=1`;
   `B 0x4022A62C` (stock `mov r2,#0; pop {r3,r4,r5,lr}; b 0x402294D4`).

The advanced path (`[pb+0x48]!=0`) is converter-faithful when the family
passes: indices `0xD..0x28` reach the FSIM leaf, which draws nothing for
`>0xC` (honest divergence from stock Provia — the test exhibits it; same
scope note as T-379 §2.3).

### 2.2 Bytes and mechanics (T-379 pattern)

- **Changed bytes:** site word `[0x4022A5DC,0x4022A5E0)` (1 word:
  `0xE5D32006` → `B cave`) + cave `[0x40E38274,0x40E38274+172)` (43 words:
  relocated load + gate + converter call + branch back). **Total 176 B**,
  vs T-379's 124 B (1 word + 30 words). Image size unchanged (backdoor
  verifier recompute still required, §5).
- **Cave:** the same trailing-zero `[0x40E38274,0x40E38400)` (396 B) T-379
  selected — re-verified here (all-zero, outside every indexed range, last
  indexed function ends exactly at the cave start, no literal refs, no
  code-scoped branches in). **Contention note:** the two designs are
  alternatives; they cannot ship together in this cave. A builder would need
  a second pad (none was searched for in this task — recorded as open).
- **Register budget at `0x4022A5DC`:** `r3` (`psViewEffect`) live (case-8
  reads `[r3,#3]`; fallback `cmp` needs `r2` only) — preserved; `r4`/`r5`
  callee-saved — untouched; `r2` is the stock load's destination (dead before
  the site) — written by the relocated load; `r0/r1/ip` dead scratch.
  Write-set proven from the capstone decode: **`{r0,r1,r2,ip}`**, `sp`
  sub/add `0x1AC` balanced, `lr` push/pop balanced around the single `BL`
  (the converter). The patch is straight-line + one `BL` with `lr` saved —
  AAPCS-clean by construction.

---

## 3. The context gate: the crux, and why it cannot be made safely

The brief's requirement: *live-context draws must be byte-untouched; only the
review/playback context may read the photo's `+0x5E`.* Candidate gates,
each examined against the bytes:

| # | Gate | Verdict | Why |
|---|---|---|---|
| G1 | **pb gate only** (D1 as built: non-null + section + family) | **UNSAFE** | `pb` is a single global written by file-open parsers and **not cleared on live/menu entry** (no such writer exists in the held bytes; T-379 §6(b2) already accepts stale-passing even on the L2 path). In live/menu contexts a *stale* photo's `pb` passes the gate → the patch draws the photo's sim instead of the live selection. The emulation exhibits 3 divergences (§4). Violates the hard requirement. |
| G2 | G1 + "live index must be 0" | **UNSAFE** | Live Provia selection (`[+6]=0`) with a stale non-Provia `pb` still diverges (case 1, §4). No conjunct on live values separates "live Provia chosen" from "review defaulted to Provia" — they are the same bytes. |
| G3 | **Entry-`lr`** (capture at selector entry; known-live returns `{0x4022AB34, 0x404B010C, 0x404B2700}`) | **UNSAFE** | At the branch point `lr` is already clobbered (log `BL`s @`0x4022A5B8`/`0x4022A5D4` — bytes asserted). Entry capture is possible only via an entry trampoline, but the menu path reaches the selector through the node `+0x20` callback `FUN_4022AAFC` dispatched by `blx` — a review node using the *same* callback aliases the menu return `0x4022AB34` exactly (mutant `lr-alias`). Indirect dispatchers' returns are unenumerated. |
| G4 | **Current-view node** (`[0x413B5B94]` vs known menu nodes) | **INCOMPLETE** | Known film-menu nodes (`0x412C3728`, `0x412C3D8C`) can be blacklisted, but live-view and review node addresses are unknown — the whitelist half cannot be written from held bytes. Any "else → photo" rule re-opens G1 for unenumerated live paths. |
| G5 | **Draw-state byte** (`[*(0x40E0F514)+0x886]==5`, the `PB_Draw` precondition) | **UNPROVEN** | The byte is set by the L2 arm; no writer was found that makes it review-only, and the selector never reads it. Relying on it would be a guess, not a design. |
| G6 | **`PB_Draw`-internal marker gate** (permit converter inside `PB_DrawFilmSimuFilter` when `[buf+0x1A0]!=0x29`) | **SAFE but not identity-independent** | Playback callers already carry the marker (untouched); L2's zeroed buffer gets permitted. But the selector chain never reaches `PB_Draw` (T-376 Q1: SNAP2 doesn't either) — so this fixes exactly the paths T-379 already fixes and leaves the identity question untouched. It is T-379 generalized to the dispatcher, not a drawer-side identity-free fix. |
| G7 | **Leaf-`lr`** (at `0x402294D4`) | **UNSAFE/INCOMPLETE** | The leaf's 5 known edges have distinct `lr`s, but review-via-selector aliases menu `lr` (G3), and G1/G2's stale-`pb` problem is unchanged for the selector chain. |

The pattern is structural, not a matter of trying harder: at every site the
bytes offer either a *photo-presence* signal (stale in live contexts) or a
*caller-identity* signal (aliased or unenumerated). The discriminator the
brief requires — *this draw is the review* — is the review mode/node identity,
which is unlocated (T-344 boundary) and is precisely the class of fact the
live instrument exists to supply. **The context gate cannot be made safely at
the drawer on the held bytes.**

---

## 4. The emulation proof (offline, no build)

`scripts/patches/t448_drawerside_emulation.py` — **88 PASS, 0 FAIL**. What it
proves:

- **Byte re-derivation:** slice hash/size; selector slot pool (`0x40D65418`),
  `[+9]`/`[+6]`/`[+7]` read sites; site word `0xE5D32006`; jump table
  `0x4022A5EC` (10 entries) and nested table `0x4022A69C`; the three tails
  (FSIM/FT1/third); converter pool/slot/gate/`+0x5E` read; still-parser pool;
  the 3-BL selector caller inventory + the `FUN_4022AAFC` registration data
  word `0x4020F168`; the leaf's 2 tail + 3 BL edges; the two log `BL`s that
  clobber `lr` before the branch point.
- **Assembly & decode:** clang-assembled patch is 43 words (172 B);
  capstone (second decoder) decodes all 43 with the designed mnemonics;
  relocated word equals stock; hand-derived words match (`movw 0xE30F0514`,
  `movt 0xE34400E0`, `ldr 0xE5900008`, marker `strb 0xE5C011A0`);
  `BL(36)→0x40561F64`, `B(41)→0x4022A62C`, `B(42)→0x4022A5E0`, site `B`→cave
  (all recomputed from the loaded `CAVE_VA`); write-set `{r0,r1,r2,ip}`;
  exactly one `BL`, `lr`/`sp` balanced; cave fits 396 B.
- **Cave safety:** outside indexed ranges, trailing-zero, no literal refs,
  no code-scoped branches into site or cave; L1 section `0x413` mapped.
- **Emulation — stock vs patched:** stock reproduces live mapping
  (`0→Provia`, `5→CNEG`, `9→0xC`, nested, `>9→no draw`); patched follows the
  converter for all 7 pairs (`0x120→2, 0x200→1, 0x600→3, 0x700→7, 0x800→5,
  0xA00→6, 0xB00→4`) and all 5 early families (`0x310→0xC, 0x500→8,
  0x501→0xA, 0x502→9, 0x503→0xB`); fallbacks leave stock (pb=0, wrong
  families, wild section, unmatched bitfield); advanced-intersect
  (`fam∈set, [pb+0x48]≠0, code 0x100000`) → converter `0xD` → leaf no-draw
  (divergence exhibited, not hidden).
- **The gate failure, numerically (the NOT VIABLE evidence):**
  live Provia(`[+6]=0`) + stale `pb(bf=0x200)` → **patched 1 vs stock 0**;
  live CNEG(`5`) + stale `pb(bf=0x200)` → **1 vs 5**;
  live CNEG(`5`) + stale `pb(bf=0xB00)` → **4 vs 5**. Every case is a live
  draw that stock gets right and D1 gets wrong.
- **Mutants that bite (address/base discipline):** section `0x413→0x414`
  refuses valid `pb`; family `0x8000→0x8001` refuses; marker `0x29→0x2A`
  makes the converter early-return (`r1=0x2A` → leaf no-draw); slot
  `0x40E0F514→0x40E0F520` refuses the valid case; converter offset
  `+0x5E→+0x5C` flips `0→1`; `BL`-target corruption detected; the
  T-340-as-written `[+7]` site does not feed the FSIM branch; the `lr`-alias
  (`0x4022AB34` menu ≡ review-via-callback) shows the `lr` gate cannot split.

**What emulation does not prove:** on-camera behaviour, L1-descriptor
behaviour at runtime, the SNAP2 routing, and — decisively — any safe
discriminator (none exists to emulate; §3 is the negative). The converter
model transcribes the same partial advanced table as T-379 (four plain
immediates); other advanced values are out of scope and stated as such.

---

## 5. Failure modes (D1, had it been built — stated for the record)

What it changes: one stack buffer word's worth of state per invocation plus
the icon index on the gated path; the site word and the cave bytes in the
flashed image. What it preserves: `r3–r11`, `sp`, `lr` (net), the stock
streams on every fallback, the first stage and the NAND header (untouched).

| # | Failure | Consequence | Recovery |
|---|---|---|---|
| (a) | **Gate wrong (the §3 case, expected not merely possible)** | Live/menu sub-screens show the last photo's sim instead of the current selection — a visible regression on healthy paths. | **Reflash stock** (the fallback cannot detect it). A power cycle does **not** recover a flashed patch — stated plainly. |
| (b) | **Stale-passing in review** (T-379 §6(b2)) | Previous photo's sim shown. | Reflash stock; two-photo verification would catch it, but the live regression (a) fires first. |
| (c) | **Corrupted trampoline/cave** | Misdraws/hangs **on menu/FilmCamMode draws** (broader blast radius than T-379's L2 arm). Camera still boots (UI-time code). | Reflash stock from the update menu (conditional on the update-menu trace, still PROVISIONAL per T-379 §4.3). |
| (d) | **Verifier miscomputed** | Rejected at APP load; no APP init (T-336 §5). | Rebuild with recomputed sums. **If ever flashed, the update menu is unreachable — H13, not menu reflash.** H13 covers only this load-failure class. |
| (e) | **Cave contention** | D1 and T-379 cannot coexist in the 396 B pad (their combined 292 B also exceeds slack discipline and risks overwriting indexing assumptions). | Alternatives only; a second pad would need its own search. |
| (f) | **Advanced-index no-draw** | Photos with `fam∈set ∧ [pb+0x48]≠0` show no icon vs stock Provia (exhibited). | Scope statement (same as T-379); reflash or accept. |

**Boot separation:** D1 executes only inside UI draw code reached long after
boot; a mistake here cannot stop the APP before USB/PTP comes up. **H13 is
not claimed** for this class except the verifier-load failure (d).
**Disable-without-reflashing: no** — this is a flashed APP change, not a
card-gated behaviour (same plain statement as T-379 §2.5).

---

## 6. Comparison vs T-379 (the honest table)

| Axis | T-379 (conditional call-site fix) | T-448 D1 (drawer-side, re-sited) |
|---|---|---|
| Patch site | L2 arm window `0x4041CD50` (1-word trampoline) — review path *if* L2 is the lever | Selector FSIM read `0x4022A5DC` (1-word trampoline) — menu/FilmCamMode/hypothetical-review |
| Changed bytes | 1 + 30 words = **124 B** (cave 120 B) | 1 + 43 words = **176 B** (cave 172 B; includes a `BL` + stack buffer) |
| Paths touched | L2 arm only (message-triggered; boot/update separation evidenced, update PROVISIONAL) | Every selector FSIM draw: IQ film menu, film-sim menu, FilmCamMode — **healthy live paths included** |
| Live-draw safety | Untouched by construction (the arm already ran the parse for *this* photo) | **Violated** (stale `pb` contaminates live/menu draws; §4 three cases) |
| Risk classes | Stale-passing (wrong sim, review only); cave/verifier (standard flashed class) | Live regression (wrong sim on menu/FilmCamMode sub-screens) **plus** stale-passing, **plus** converter-call stack/`lr` surface, **plus** advanced no-draw |
| Identity-dependence | **Explicitly conditional on L2** (identity closes the build gate) | Would be identity-independent *iff* gated; the gate is unmakeable → **not viable in either world** (fails live even if the routing is kind) |
| Emulation | 109/109 (mechanics + behaviour) | 88/88 (mechanics + behaviour + exhibited gate failure) |
| Residual risk after emulation | OQ-2 (identity), OQ-3 (update menu) | The gate itself (§3) — **no design tweak within held bytes removes it** |

The decisive asymmetry: T-379's site is *naturally* review-scoped (the arm
ran the parse for this photo before the draw — the one path where `pb` is
fresh and the draw is Provia-by-bug), while D1's site is *shared* (the brief's
own premise), and sharing is exactly what makes the gate necessary and, on
these bytes, impossible.

---

## 7. Verdict and recommendation

**Verdict: NOT VIABLE.** The drawer-side option — with or without re-siting
from T-340's `[+7]` read to the FSIM `[+6]` read — cannot be turned into a
flashed patch that is simultaneously identity-independent and live-safe,
because no review/live discriminator exists at the drawer in the held bytes.
The task's stop condition ("the context gate cannot be made safely at the
drawer → report the honest negative") is met by §§3–4.

**Recommendation (stated as mine; the decision is the owner's):**
1. **Close the drawer-side option.** Do not build D1. Its mechanics are
   emulatable (88/88) but its gate is refuted; further work here has
   diminishing value unless the live instrument supplies a discriminator.
2. **Keep T-379 as the only flashed-fix candidate**, still gated on OQ-2
   (lever identity) and OQ-3 (update-menu trace) as its document states.
3. **The identity/mode question remains the build gate.** The resolver is
   T-344's route **(i)**: an owner-gated, read-only H12 round at the
   lever-review moment (active view/mode identity + the draw registration) —
   it supplies the one missing fact (which draw, in which context) that both
   T-379's site confirmation and any drawer-side gate require. The free
   manual discriminator (T-344 route (ii)) remains worth doing first.

**What would change the verdict:** a held-byte or live-observed discriminator
that is set in the review context and provably unset in live/menu contexts
(e.g., a mode byte with a complete writer census, or a current-view node set
that is enumerable and review-distinct). Absent that, any drawer-side patch
trades "always Provia in review" for "wrong sim in live" — a worse bug.

**Grades proposed (lead promotes):** re-derivation (selector bytes, caller
inventory) **CONFIRMED**; D1 mechanics **CONFIRMED**; D1 gate safety
**REFUTED** (live contamination demonstrated); "a flashed identity-independent
drawer-side fix is viable on held bytes" **REFUTED → NOT VIABLE**.

**Handoff:** design doc `research/patches/T-448-drawerside-design.md`;
emulation `scripts/patches/t448_drawerside_emulation.py` (88/88).
Strongest sections: §1 (the byte re-derivation corrects T-340's site with
T-343's own evidence) and §3 (the gate table — every alternative is named
and refuted, not just omitted). Weakest: the stale-`pb` premise in G1 rests
on "no clearing writer found in the held bytes" (scoped negative, same class
as T-379 §6(b2)); a live observation of `pb` in live view would harden or
overturn it — but overturning it would then have to survive G3/G4, which are
independent. **No build has been performed and none is authorised by this
document.**

---

*Offline, design-only. The lead owns canonical grades and the Linear record.*
