# T-346 — the lever-review read-only H12 round: the PLAN (route (i), owner decision 2026-12-07 §B)

**Task:** T-346 (Linear `XHF-580`) · **Author:** research lead · **Date:** 2026-12-07
**Status: PLAN PLUS VALIDATION ONLY.** No live run without the owner's explicit go plus the
day-of card attestation, with the owner at the camera. No patch-engineer work on the fix.
Nothing in this document has been executed against the camera.

> **Dated amendment 2026-12-07 (from T-347, XHF-581 — the validation's prescribed fixes;
> the pre-amendment document is sealed at commit `9041956`, SHA `5eea3867…`):**
> (1) §1(b)'s S36 citation now specifies the **card-pop** trigger (the zero-pop's own
> proofs ran in the idle/connected session states; the (b) joint is correspondingly
> wider, and the hand-checks remain the tighter test); (2) §5's vehicle table corrects
> the m4c SHA citation and adds the m4/m4i/m2w rows (all **No** — the STOP conclusion is
> unchanged and strengthened). The validation's overall verdict on the pre-amendment
> document: **PASS — sound to hand to the owner for the go/route decision.**

**Inputs:** the owner's direction 2026-12-07 (§A the observations, §B the decision, the
pre-declared outcomes, the vehicle rule); Finding F118 (XHF-579) and its evidence
(T-340/T-342/T-343/T-344 sealed reports, T-345 validation); the H12 runbook
`research/runbooks/h12-live-session-log.md` (S1–S68); the validated tool
`tools/h12/sidc-payload.py` (SHA-256 `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3`)
and the pinned vehicle images (checkpoint 3 §6.1/§6.2); checkpoint 3 §3.1 (the H12
capability and its limits).

---

## 0. The one missing fact, and what this round would decide

Finding F118 leaves exactly one runtime fact unnamed: **which code the lever-review state
calls to draw the sub-LCD film-sim icon** (the owner observes Provia = index 0 there). The
owner's 2026-12-07 observation set (§A) already settles the *mechanism variant*: with the
photo taken in Classic Negative AND the live config Classic Negative, the lever review
still shows Provia — the draw reads neither the photo's `+0x5E` nor the live config; it
defaults to index 0. Route (ii) is done. What route (i) adds: (1) the instrument
confirmation of the still slot's content at the review moment — deciding **fix variant 1**
(the value is parsed but unused → route it) vs **variant 2** (never parsed → also fetch
tag `0x1401` at review time); and (2) if the capture chain permits, the draw call-site
itself.

## 1. Gate 0 — can the round see the lever-review state at all? (blocking)

Each item: the held evidence, the grade, and the stated owner hand-check where one
applies. **Gate 0's honest bottom line: (a) and (c) are shown up to a hand-check each;
(b) cannot be DIRECTLY shown without the armed round itself — the composed argument and
its one untested joint are stated below, and the owner judges whether it suffices.**

### (a) The camera can be in lever review while connected over USB/PTP — PROVISIONAL, one hand-check from direct

- **Held evidence (prior session logs):** live rounds have run with the camera in
  non-USB-screen UI states. S36 (T-274, 2026-12-02): the round ran after "reinsert, boot
  **to the shooting screen**, USB" — the arming, the trigger and the reads all worked with
  the camera on its shooting screen, not the USB black screen (runbook §36). S21
  (2026-11-30): a card event was processed mid-session with "**the screen unchanged**"
  (runbook §21). The PTP stack is a USB service of the running APP; the lever review is
  another UI state of the same APP. No held evidence shows any UI-mode gate on the PTP
  stack or on the traced trigger chain.
- **Not shown:** the lever-review state specifically — no prior round ran during it.
- **The owner hand-check (zero risk, ~1 minute, no host tooling):** with the cable
  attached and the host connected, enter lever review. Confirm (i) the review state
  engages and persists long enough for a round (and whether it is hold-to-view or
  latched), and (ii) the host still sees the camera (the connection stays up). If the
  review state cannot coexist with the connection, Gate 0 fails here and route (iii)
  follows.

### (b) The trigger (zero-pop GetObjectInfo) fires the hook in that state — PROVISIONAL by composition; one named untested joint

- **Held evidence:** the zero-pop trigger is live-proven 25/25 (T-282 the pilot;
  T-272 rounds 2–24; T-283 the count confirmation) — an ordinary `0x1008` on a JPG
  handle fires the armed hook and payload, with the slot restored and verified every
  round (runbook §39/§40). The trigger chain is static-traced (T-280/T-282): the 0x1008
  request → the PTP file layer → `FileDentry2FileID` → the k=1 slot → the armed hooks.
  **Nothing in the traced chain reads a UI-mode word.** *(Amended 2026-12-07 per T-347:
  the prior sentence cited S36 here, but S36 proved the **card-pop** trigger in the
  shooting-screen state — not the `0x1008` zero-pop. The zero-pop's own live proofs ran
  in the states of those sessions (idle/connected, per the runbook), so the (b) joint is
  correspondingly wider: no zero-pop round is proven in a non-USB-screen UI state. The
  S36 card-pop proof still supports (a) — the machinery runs in a normal UI state — and
  the plan's hand-checks exercise the `0x1008` path in lever review directly, which is
  the tighter test.)*
- **The one untested joint:** whether the lever-review state specifically leaves the
  PTP→VFS path serving (and the k=1 pool precondition intact). This cannot be shown
  directly without an armed round in that state — the round being planned IS that test.
- **The owner hand-check (precondition only):** in lever review, have the host do an
  ordinary PTP listing (0x1007/0x1008 requests, no arming) while watching the screen —
  if ordinary PTP traffic is served during review, the trigger's own path is exercised
  up to the (unarmed) hook.
- **The fail-closed mitigation:** the round's own pre-flight (P0/P0b: the pool state,
  the JPG-handle sweep, the baseline checks) runs BEFORE any arm; if the review state
  disturbs the pool or the request path, the pre-flight refuses and nothing is touched.
  If the arm proceeds and the trigger does not fire, the payload never runs, the slot
  restores, and the round reports REFUSED/INCONCLUSIVE — route (iii) then follows with
  zero camera-side cost.

### (c) Firing it does not leave lever review before the capture — PROVISIONAL-strong, one hand-check from direct

- **Held evidence:** the 0x1008 GetObjectInfo is a small info query; the 25/25 zero-pop
  rounds record no UI interaction from it. The S21 card event (a far larger disturbance)
  left the screen unchanged. **The one known counter-case is distinguished, not hidden:**
  the 0x9041 large object-receive WRITE displayed a transfer-progress bar (runbook,
  the 0x5153 size notification engaging the APP-side receive UI) — that is a size-notified
  bulk receive, a different operation class from an info query; the round uses no such
  write.
- **The owner hand-check:** in lever review, watch the screen while the host performs the
  ordinary PTP listing from item (b) — if the review state survives ordinary PTP traffic,
  it survives the trigger.

**Gate 0 verdict:** passable, with (a) and (c) made direct by the two hand-checks, and
(b) accepted as a composed argument whose test is the first armed round itself, fail-closed.
**If the owner judges any item insufficient after the hand-checks: stop; route (iii) is
the path, with the RAM test doubling as discovery.**

## 2. The pre-declared outcomes (owner, 2026-12-07, verbatim) and their fix mappings

1. **`+0x5E` holds the photo's Classic Negative code** → the value is parsed, but the
   lever draw does not use it. Fix: route through `FUN_40561F64`/`FUN_405621D4` under
   Finding F118's binding conditions (preset `[image+0x1A0] = 0x29`; presence decided by
   tag-read success or `[+6]`/`+0x5E` content, never `+0x5C`; keep the caller's null
   guard).
2. **`+0x5E` is zero or stale (the previous photo's)** → the lever path never parses.
   Fix: also fetch tag `0x1401` via the existing still parser.
3. **The draw callback is named** → record it as the call site for the patch.
4. **Anything else** → report as observed, with no inferred fix.

Expected values for the outcome comparison (from the validated map, T-345 §3): the
`+0x5E` bitfield codes decode via `0x120→2, 0x200→1, 0x600→3, 0x700→7, 0x800→5,
0xA00→6, 0xB00→4` under the `[+6]==0x8000` gate; the CNEG icon sits at sub-LCD table
index 7 (`0x40B957C0`, `FIC\FSIM\*.PNG`, index 7 = CNEG) — the decision rule is
icon-based: whichever code the captured `+0x5E` decodes to, per the validated map, must
select the CNEG icon for outcome 1 to hold. `+0x5C` is expected to read **0** for stills
(the parser writes it unconditionally — T-345 §2), so `+0x5C` is captured as evidence,
never used as a gate.

## 3. The capture list (each item: address, how resolved, grade)

| # | Item | Address | How the address was resolved | Grade |
|---|---|---|---|---|
| 1a | The active OSD layer byte | `[0x40D7BCE0+0x14]` = `0x40D7BCF4` | `FUN_401FF9D4`'s literal (`ldr r3,[pc,#4]` → `0x40D7BCE0`; `strb r0,[r3,#0x14]`) — T-343 §3.1 | CONFIRMED (address) |
| 1b | The current view descriptor | **not pinned in held bytes** | T-344 §Q2: the descriptor pointer is "loaded from a global" whose identity is the named unknown; the round attempts it from captured neighbors, best-effort | UNKNOWN (Phase-2, conditional) |
| 1c | The draw callback the small screen uses | **not pinned in held bytes** | same as 1b; the boundary finding F118/C344-5 | UNKNOWN (Phase-2, conditional; outcome 3 may fail closed) |
| 2 | The still slot `*(0x40E0F51C)`: `+6`, `+0x48`, `+0x4C`, `+0x5C`, `+0x5E` | the pointer variable `0x40E0F51C`, then the object it names | `FUN_4055D75C`'s pool literal (`pool @0x4055E2EC = 0x40E0F51C`, `r3=[r6]`) — T-343 §4.1, validated T-345 P1 | CONFIRMED (address + fields) |
| 3a | The display-struct pointer | `0x40E0F514+8` | `FUN_40561F64`'s `ldr r2,[r3,#8]` with `r3=0x40E0F514` — T-343 §4.1, validated T-345 P5 (equals `*(0x40E0F51C)`) | CONFIRMED |
| 3b | `[image+0x1A0]` (the entry-gate field) | the image struct — **base not pinned** | `FUN_40561F64` takes the image as `r0` from its caller (T-345 §3); the caller's register source is a Ghidra-name-level blind spot | UNKNOWN (Phase-2, conditional) |
| 4 | The still-history slot `0x40E0F520`: `+0x5C`, `+0x5E` | the pointer variable `0x40E0F520`, then its object | the dump's pool literal (`pool @0x4068388C = 0x40E0F520`) — T-343 §4.1, validated T-345 P5 (a distinct slot) | CONFIRMED |
| 5 | The live film-sim config value | the `psViewEffect` global `0x40D65418`, then the object's `+7` (`nXFilterSelect`) | `FilmFilterSubLcdDrawer`'s literal (`0x4022AADC`) — T-340 §3.2; the FilmCamMode Start/Exit drawers read the same field (T-344 side observation) | CONFIRMED (address); PROVISIONAL (that `+7` carries the live film-sim rather than only the FT1-filter selection — captured either way, interpreted against the bytes) |

All five items are read-only captures; no slot, flag or pointer is written by the round.

## 4. The round design

### 4.1 The session protocol (the owner at the camera; the confound control)

1. **The fresh-photo control (removes the stale-parse confound):** the owner takes a
   FRESH photo with Classic Negative as the current film sim and **does not view it via
   normal playback first**. Optionally, immediately before, the owner views a DIFFERENT
   (Provia) photo via normal playback once — that populates the still slot with a known
   stale value (Provia's code), so a later `+0x5E` reading "Classic Negative" proves the
   LEVER PATH parsed it, and a reading "Provia/zero" proves it did not.
2. **The idle baseline round (R0):** one round with the camera idle (no review) capturing
   the same anchor window as R1 — the deltas then show what the review state changes.
3. **Each review round:** the owner enters lever review (press — or hold, per the
   hand-check (a) result), confirms the review photo is on the main screen, then signals
   the host operator; the driver runs one fail-closed round (pre-flight → arm → ONE
   zero-pop 0x1008 → capture → restore → verify); the owner confirms the review state
   never left.

### 4.2 The round list (one 0x160-byte window per round; the window must not cross a page)

| Round | State | Window | Captures |
|---|---|---|---|
| R0 | idle | `[0x40E0F500, 0x40E0F660)` | the three slot pointers (anchor baseline) |
| R1 | review | `[0x40E0F500, 0x40E0F660)` | `0x40E0F514+8`, `0x40E0F51C`, `0x40E0F520` — the anchor set |
| R2 | review | the still object `[obj, obj+0x160)` (window auto-shifted to stay page-contained and keep `+0x5E` in view) | **`+6`, `+0x48`, `+0x4C`, `+0x5C`, `+0x5E` — the decisive capture** |
| R3 | review | the still-history object (from `0x40E0F520`'s pointer) | its `+0x5C`, `+0x5E` |
| R4 | review | `[0x40D7BC80, 0x40D7BDE0)` | the active layer byte `0x40D7BCF4` + the OSD neighbors |
| R5 | review | `[0x40D65400, 0x40D65560)` | the `psViewEffect` pointer `0x40D65418` |
| R6 | review | the effect object (from R5's pointer) | `+7` (`nXFilterSelect`) + neighbors — the live config |
| R7 | review | `[0x40E0F500, 0x40E0F660)` again | **the bookend: the anchor stability check** |
| R8+ | review | conditional (Phase 2) | only if R1–R6 yield a stable global pointing at the view descriptor / image struct; otherwise not run |

Rounds are separate triggers: the owner re-enters lever review before each. The owner's
eyes on the review screen at each trigger moment are the primary state witness.

### 4.3 What could change between rounds, and how the plan detects it

- **The slot pointers** (heap objects) — detected by the R1 vs R7 bookend (and against the
  R0 idle baseline). If they moved, the state is not stable across review entries; the
  captures still stand per-round, and the report says so.
- **The still object's content** — captured once (R2) during an active review; the
  fresh-photo control (§4.1) makes its interpretation unambiguous regardless of timing.
- **The per-entry heap objects (the view descriptor, the image struct)** — expected to be
  recreated per review entry; pointer-following across separate entries is unsound for
  them. **Named limit:** Phase 2 (items 1b/1c/3b) is best-effort; if the descriptor
  pointer cannot be resolved from a STABLE global captured in R1–R6, outcome 3 fails
  closed (reported as not achieved by this round) and route (iii) covers the call-site.
- **The active layer byte and the live config** — expected stable; R4/R6 are single
  captures during review, compared against the R0 baseline where applicable.

## 5. The vehicle — the verdict: STOP, new payload code is required

**The owner's vehicle rule:** prefer the existing validated read vehicle and drivers,
with no new payload code; if new code is truly required, stop and say why.

**The held tooling, enumerated (every validated read capability, with its constraint):**

| Capability | Constraint (in the image or the op) | Covers the capture list? |
|---|---|---|
| Op `0x1027` direct window read/write | the fixed window `[0x40E4DF02, 0x40E5DF11)` only | **No** — the targets are `0x40D65xxx`–`0x40E1xxxx`, below the window |
| The m4c continuation image (mode 4; the tool's pinned m4c-class words; `80f4f0ac…` is T-326's pinned vehicle per checkpoint 3 §6.2, not the tool's image — citation amended 2026-12-07 per T-347) | the read start parameterized but **page-bound to `[0, 0x10000)`** (`mov r0,#0x10000`; cmp/bhi refuse outside) | **No** — the targets are far above `0x10000` |
| The m4 / m4i / m2w image classes (T-347's added enumeration) | fixed-recipe rounds (the m2w whitelist loop, the m4/m4i fixed reads — none takes an arbitrary Normal address outside its own bounds) | **No** |
| The memread-c image (mode 2, T-261) | `--src/--len` within the F88-measured **64-KB page at `0x3F000000`** | **No** |
| The m2s strap image (mode 2, T-300, SHA `40837405…`) | the **four-entry whitelist baked into the image words** (`0x10004054`/`0x100040B4`/`0x10001300`/`0x10001304`) | **No** |
| Modes 0/1/3 (CP15 snapshot, L1 dump, l1s sparse) | fixed recipes, no arbitrary address | **No** |

**Conclusion: new code is truly required.** The capture list sits outside every validated
read capability. The natural shape is an m2s-class mode-2 image whose whitelist carries the
capture addresses (or an equivalent page-window image for the `0x40D6xxxx–0x40E1xxxx`
region), built by the **patch-engineer** with the **full gate set** (S4 emulation, the
canary copy test, the ABI write-set gate, and **address/base mutants** — per the owner's
2026-12-04 mutant rule, the whitelist/page-bound compares must be shown to fail on
address/base mutants, not only on value mutants), then independently validated, then the
owner's explicit go. **That is a separate decision for the owner (the direction says so);
this plan stops here and does not build it.**

**No driver delta is implemented** — gated by the same stop. Its spec, for the eventual
authorization: a t272-style thin driver importing only the validated functions from
`tools/h12/sidc-payload.py` (`Link`, `_ZpLinkIO`, `go_zeropop_run`, the C-3 `.brn` guard
plumbing, `SESSION_APPROVED=False` by default, refusing `--run` without the owner's go),
driving the round list of §4.2 with the window auto-shift rule, the R0/R7 anchors, and the
restore-verify after every round.

## 6. The standing live rules (restated; all apply to any eventual round)

The owner's explicit go plus the day-of card attestation (no `.brn` of any name;
`EnablePTPAP.txt` at the root), the owner at the camera · no ops `0x1021–0x1026` · no
writes to window offsets `[0x000, 0x400)` · quit Image Capture and Photos, stop `icdd` ·
the driver fail-closed before and after (`SESSION_APPROVED=False`) · every touched slot
restored and verified · the payload rules of checkpoint 3 §3.1 (AAPCS/C-4, the cache
recipe, the COLDDATA no-write window) · nothing past `0x10000` (the m4c class stays inside
its page; the NEW image's own bounds are the patch-engineer's to prove).

## 7. The stop rules

- **Gate 0 fail (any of (a)–(c), after the hand-checks):** stop; report; route (iii).
- **The vehicle stop (reached in §5):** the plan reports it; the owner decides — either
  authorize the patch-engineer read payload (a separate decision, with the full gate
  set), or take route (iii).
- **During any eventual round:** the pre-flight refusing (pool/state anomaly), a non-PASS
  verdict, a moved anchor between bookends, or the review state leaving mid-round →
  restore, verify, stop, report. The first armed round doubles as the (b) test; a
  non-firing trigger costs nothing (nothing runs, the slot restores).

## 8. What this plan does NOT do

No live run; no payload built; no driver written; no patch, image or flash; no new film
sims, aspect ratios or raw; nothing past `0x10000`, no RawCBoot, no UART. The plan is
preparation and evidence only.

## 9. For the independent validator (T-347)

Validate THIS document against its sealed SHA: (1) Gate 0's evidence citations — that
the runbook sections say what §1 claims (S36 the shooting-screen round; S21 the
screen-unchanged card event; the 25/25 zero-pop record; the 0x9041 progress-bar case and
its size-notification distinction); (2) the capture list's address resolutions against
the sealed reports and the APP bytes (every `pool @…` literal; the slot identities; the
field offsets); (3) the vehicle table against `tools/h12/sidc-payload.py` (each
capability's constraint as stated — the 0x1027 window, the m4c page bound, the memread-c
page, the m2s whitelist words); (4) the round design's internal consistency (the windows,
the page-crossing rule, the anchor/bookend logic, the fresh-photo control's validity);
(5) that no step of the plan writes anything the standing rules forbid. Return
PASS/FAIL/INCONCLUSIVE per item with evidence; do not promote anything.
