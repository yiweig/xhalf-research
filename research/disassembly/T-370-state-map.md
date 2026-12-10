# T-370 — the state map of the draw-dispatch slots (XHF-604)

**Task:** XHF-604 (`T-370`), `disassembly-analyst`. **Date:** 2026-12-09.
**Mode:** static, offline, read-only. **No camera, no USB, no live work, no
design, no Linear write.** The lead integrates this result.

**Inputs (hash-verified in-script, not via the shared tooling):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL**; physical load UNKNOWN |
| Tools | capstone 5.0.7 (repo `.venv`), `xhalf.py` (hash-pinned loader + literal index) |

**Script:** `tests/t370_writers.py` (new). `--check` → **13 word/pool asserts +
27-table literal-pool + 3 census asserts pass**. It re-reads the exact
instruction words and pool values it cites and re-runs the writer census for
the three named targets. All ranges `[start, end)`, end-exclusive.

**Prior reports used (not re-derived where settled):** T-363 Part 1
(`research/disassembly/T-363-dispatch-structures.md`), T-363 Part 2
(`research/patches/T-363-data-pointer-design.md`), T-366
(`research/validation/T-366.md`), T-340/T-342/T-343/T-344 (lever chain), and
the T-367 capture `research/captures/t367-snapshot-2026-12-09.log`.

---

## 0. Verdict summary

| Q | Answer | Grade |
|---|---|---|
| **1. Who writes `0x413B5B94`, and when?** | **68 store sites** (51 indexed functions + 8 unindexed sites). The slot is a **current-view node pointer**: **52 sites do `*slot = (*slot)->[node+0x14]`** (advance/pop), **12 sites set it to a value** (push from an argument / clear), **2 sites set a default node `0x413CB274`**, and **1 site clears it to 0** — `FUN_40469B18`, whose own name string is **`PBMainMenuReturnToMain`**. No boot/init writer was found in the searched classes. | **CONFIRMED (bytes)**; **PROVISIONAL** for "all writers are UI/per-view" |
| **2. When are `0x413D2014` (elem 4) and `0x413D2180` (elem 25) filled?** | Each is written **exactly once**, by **`FUN_404E3C80` (`CommBtPairMenuInit`)**: `0x413D2014 ← 0x404E05DC` (`str r0,[r4,#0x3EC]` @`0x404E3D84`) and `0x413D2180 ← 0x404E014C` (`str r3,[r4,#0x558]` @`0x404E4060`). The fill is called from **`EnterBtPairMenu`** and **`CommBluetoothMenuInit`** → **per Bluetooth-pairing/Bluetooth-menu entry, not boot**. Both callbacks draw the generic `FIC\FSIM` icon at **constant index 0** (Provia), not the photo's film sim. A USB-mode read is therefore **not meaningful for review**. | **CONFIRMED (bytes + caller edges)**; **PROVISIONAL** "only these callers" |
| **3. A persistent structure leading to the lever-review sub-LCD FSIM draw?** | **No persistent *draw* anchor found.** The `0x404E40A8` block is **not an indexed table — it is the 27-word literal pool consumed individually by `FUN_404E3C80`**. The genuinely persistent structures (`0x40D65418 → psViewEffect 0x40E65930`; `0x40E0F51C → PB-info 0x413DA2D4`) are **value** anchors (live `nXFilterSelect` / photo `usFilmSimulationMode`), not draw anchors. T-344's "runtime-registered review draw" boundary stands. | **CONFIRMED-scoped** for the named structures; the review draw link stays **UNKNOWN** |
| **4. Is everything useful per-view?** | **Yes.** The draw site and its slot are per-view state. A review-time read would need `[0x413B5B94]` plus `[[0x413B5B94]+0x20]` captured *while the review screen is active*. **No trigger design is proposed** (owner-parked). | conclusion |

---

## 1. Q1 — who writes `0x413B5B94`, and when

### 1.1 Search method and scope

`0x413B5B94` is **outside the image** (`≥ 0x40E38400`) → **BSS/RAM**, so its
runtime writers are code, not initialised data. Three search classes over the
whole slice `[0x40000000, 0x40E38400)`:

| Class | Result |
|---|---|
| direct literal-pool load of `0x413B5B94` | **1705** load sites |
| nearby-base literal load (pool value in `[0x413B4B94, 0x413B6B94)`, then `base+const`) | **569** loads |
| `MOVW`/`MOVT` pair constructing a value in that window | **0** |

For each candidate load the script tracks the loaded register forward with
capstone (simple `ADD`/`SUB`/`ORR` immediate, plain `MOV rX,rY` aliasing;
`bl` drops caller-saved `r0-r3/r12` but keeps callee-saved bases) and records
any `STR/STRB/STRH` whose effective address is the slot. **68 store sites**
result. The declared blind spots are in §5.

### 1.2 The store census (CONFIRMED bytes)

Class histogram of the 68 sites:

| Class | Count | Meaning |
|---|---|---|
| `ADVANCE(node+0x14)` | **52** | `*slot = (*(*slot) + 0x14)` — move down a linked node chain |
| `ARG/undef-in-block` | **12** | value from a function argument or an earlier def (push/set; heterogeneous — see below) |
| `literal` | **2** | `*slot = 0x413CB274` (a default node) |
| `CLEAR(0)` | **1** | `*slot = 0` |
| `strb` | 1 | a store whose value register's last write was a byte store (classifier artefact; not a distinct semantic) |

Representative instruction bytes (all re-read by `--check`):

```
; ADVANCE pattern — FUN_402088AC @0x402088C0..D8 (also FUN_404531D0, FUN_404E22BC, ... x52)
402088D0  E5923000  ldr  r3,[r2]        ; r2 = &slot ; r3 = *slot
402088D4  E5933014  ldr  r3,[r3,#0x14]  ; r3 = (*slot)->[+0x14]
402088D8  E5823000  str  r3,[r2]        ; *slot = (*slot)->[+0x14]

; PUSH/SET pattern — FUN_40451368 @0x40451374..84
40451374  ldr  ip,[pc,#0xb8]            ; ip = 0x413B5B94
4045137C  ldr  r4,[ip,#8]               ; save old *slot
40451384  str  r0,[ip,#8]               ; *slot = r0 (argument)

; DEFAULT-NODE pattern — two sites (see §1.3)
405BCE30  ldr  r3,[pc,#0x294]           ; r3 = 0x413B5B94
405BCE34  ldr  r2,[r3]                  ; r2 = *slot
405BCE38  ldr  r4,[r2,#8]               ; r4 = (*slot)->[+8]
405BCE3C  cmp  r4,#0
405BCE40  bne  0x405BCF20
405BCE44  ldr  r2,[pc,#0x284]           ; r2 = 0x413CB274
405BCE48  str  r2,[r3]                  ; *slot = 0x413CB274

; CLEAR pattern — FUN_40469B18 "PBMainMenuReturnToMain" @0x40469B68..70
40469B68  E3A04000  mov  r4,#0
40469B70  E5834000  str  r4,[r3]        ; *slot = 0   (r3 = 0x413B5B94)
```

### 1.3 Interpretation: the slot is a *current-view node pointer*

The dominant `ldr r3,[r2] / ldr r3,[r3,#0x14] / str r3,[r2]` triple (52 of 68
sites) is unambiguous: **the slot holds a pointer to a node, and the writer
replaces it with the node's `+0x14` link.** The same node layout is what
`FUN_404E3BAC` dispatches: `[node+0x20]` = draw callback, `[node+8]` = id
(`ldrh`), `[node+0x28]` = argument (T-363/T-366, re-read here). The 12
`ARG/undef` sites install a node supplied in a register (a *push*); at least
one of them (`FUN_4020F23C` @`0x4020F354`, `str r5,[r3]` with `r5=0`) is a
second **clear-to-zero** on a "return/reset" path, so the class is
heterogeneous and is not needed to resolve Q1. The site the classifier marks
`CLEAR` is `FUN_40469B18`, whose literal-pool string is **`PBMainMenuReturnToMain`**.

**Population context (PROVISIONAL):** every sampled writer's caller set lies
in view/menu code — `ViewMenu…` (`0x4020xxxx`), playback/menu handlers
(`0x4046xxxx`, `0x4047xxxx`), `CommBtPair…` handlers (`0x404Exxxx`), and
`0x405Bxxxx`/`0x405Cxxxx`. The clear fires on *return to main*, i.e. on view
exit. No store site's containing function is a boot/init function. **The slot
is therefore per-view/per-mode state that is pushed on view entry and
advanced/cleared on view exit — not a boot-populated table.**

**Why the live NULL is consistent:** in USB mode no shooting/playback/review
view node is pushed, so the slot is 0. That is exactly what the 2026-12-09
capture saw (`[0x413B5B94]=0x00000000`). It is **not** a refutation of the
slot's role; it is the expected value of "no active view".

**Alternative explanations considered:** (a) the slot could be a *menu stack*
whose `+0x14` is the parent pointer rather than a list successor — either way
it is dynamic per-view state, so the conclusion is unchanged; (b) a writer
could reach the slot through a base returned from a callee or another global,
which the literal/`MOVW` classes cannot see — a scoped blind spot (§5).

**Grade:** the **store bytes, the 52 advance sites, the clear site and the
default-node sites are CONFIRMED**. The **"all writers are UI/per-view, none at
boot"** generalisation is **PROVISIONAL** (the 8 unindexed store sites and the
`ARG` class are not caller-traced, and a callee-passed base is a blind spot).

---

## 2. Q2 — when are `0x413D2014` and `0x413D2180` filled

### 2.1 Each slot has exactly one writer (CONFIRMED bytes)

`0x413D2014` and `0x413D2180` are **outside the image** → BSS/RAM. There is **no
literal reference to either address** (`locate refs` → no matches); they are
reached only as `0x413D1C28 + offset`. The writer census for each returns
**exactly one store**:

| Slot | Offset | Store | Value |
|---|---|---|---|
| `0x413D2014` (elem 4) | `+0x3EC` | `0x404E3D84  E58403EC  str r0,[r4,#0x3EC]` | `0x404E05DC` (via the `E59F0334` load at `0x404E3D7C`, pool `0x404E40B8`) |
| `0x413D2180` (elem 25) | `+0x558` | `0x404E4060  E5843558  str r3,[r4,#0x558]` | `0x404E014C` (via the `E59F30AC` load at `0x404E4058`, pool `0x404E410C`) |

Both stores are in **`FUN_404E3C80` (`CommBtPairMenuInit`)**, which loads
`r4 = 0x413D1C28` from the pool at `0x404E409C` (`0x404E3C84  E59F4410`). This
matches T-366's correction that `+0x558` is element 25's live slot, not padding.

### 2.2 The fill is per-menu-entry, not boot (CONFIRMED caller edges)

`FUN_404E3C80`'s direct callers are:

* `FUN_404E4114` — its own name string is **`EnterBtPairMenu`**
  (`"EnterBtPairMenu, premode =0x%02X"`); its callers are
  `FUN_4021A8C4` (**`ViewMenuHandlerPairing`**) and `FUN_404E41D8`
  (**`CommBtPairConfirmMenuHandler`**).
* `FUN_404E66B4` — its own name string is **`CommBluetoothMenuInit`**.

So the two slots are written when the **Bluetooth pairing / Bluetooth menu is
created**, and only then. They are not boot-populated. Because they hold
**fixed code pointers** in BSS, once the BT menu has been entered they persist
until overwritten — but their presence says only "the BT menu was opened at
least once since boot", nothing about the current view.

### 2.3 The callbacks are fixed-Provia draws, not the review draw

Both callbacks call the generic FIC/FSIM icon drawer `0x402294D4`
(strings `A:\RO_RES\PNG\FIC\FSIM\*.PNG`) with a **constant index**:

```
0x404E05DC (elem 4):   0x404E05F4 mov r1,#0 ; 0x404E05F8 mov r0,#1 ; 0x404E0600 bl 0x402294D4
0x404E014C (elem 25):  0x404E0178 mov r1,#0 ; 0x404E0180 mov r0,#1 ; 0x404E0184 bl 0x402294D4
```

The index is always 0. `0x402294D4` maps its index through a `cmp r4,#0/#1/…`
chain whose first resource (index 0) is `A:\RO_RES\PNG\FIC\FSIM\PRO.PNG`
(loaded at `0x402295CC` from pool `0x402296B0` = `0x40B2354A`; index 1 = `VE.PNG`,
then `AT`, `CC`, `RE`, `CNEG`, `NNEG`, `ER`, `AR_S`, `AR_Y`, `AR_R`, `AR_G`).
So elem 4 and elem 25 draw a **fixed Provia (PRO) icon inside the Bluetooth-pairing UI**.
They are *not* the film-lever review's photo-derived film-sim draw. T-363's
label "FSIM-preview" is accurate only in the narrow sense "calls the FSIM
icon drawer"; the "review" connotation is wrong.

### 2.4 Would a USB-mode read of these slots be meaningful?

**No, not for the review question.** A USB-mode read would return:

* `0x413D2014` = `0x404E05DC` **only if** the BT-pairing menu had been entered
  since boot, else `0x00000000`.
* `0x413D2180` = `0x404E014C` under the same condition, else `0x00000000`.

Both outcomes are consistent with the camera being in USB mode (no BT menu),
and neither tells you anything about the film-lever review draw. **The rank-2
read would not answer the question it was proposed to answer.**

**Grade:** bytes and caller edges **CONFIRMED**; "only these callers / never at
boot" is **PROVISIONAL** (indirect/registered callers are a blind spot).

---

## 3. Q3 — is there a persistent anchor? (stretch)

### 3.1 `0x404E40A8` is the fill's literal pool, not an indexed table (CONFIRMED)

The 27 words at `[0x404E40A8, 0x404E4114)` (27 × 4 B)
are loaded **individually** by `FUN_404E3C80`: **27** `ldr rX,[pc,#imm]` sites
whose pool slot lands on a distinct table word, and **each loaded value equals
its table index** (`t370_writers.py --check` verifies this). Example:
`0x404E3CC8  ldr r3,[pc,#0x3D8]` → pool `0x404E40A8` = `0x404E3BAC` (index 0);
`0x404E3D7C  ldr r0,[pc,#0x334]` → pool `0x404E40B8` = `0x404E05DC` (index 4).
There is no base-indexed dispatch over this block (consistent with T-344's "no
held reference to the base"); it is read-only literal data consumed by the fill
and copied into BSS `0x413D1C28` **per BT-menu entry**. It is not a persistent
registry.

### 3.2 Persistent *value* anchors exist; persistent *draw* anchors do not

| Anchor | Initial/populated by | What it holds | A USB-mode read returns |
|---|---|---|---|
| `0x40D65418` → `psViewEffect` (`0x40E65930`, BSS struct) | **in-image initialised data**: `[0x40D65418]=0x40E65930`; re-asserted by `FUN_40218224` (`ViewMenuReturnToMain`), `FUN_4021A654` (`ViewMenuFilmSimuFilterHandler`), `FUN_4046E5C0` (`IS_FILM_AUTO/MANUAL_MODE`) | live `nXFilterSelect` at `+7` (the value `FilmFilterSubLcdDrawer` maps; 0 → Provia) | `0x40E65930`; `[+7]` = current/stale selector (likely 0) |
| `0x40E0F51C` / `0x40E0F520` → PB-info (`0x413DA2D4`, BSS struct) | **in-image initialised data**: `[0x40E0F51C]=0x413DA2D4`; written by the MakerNote tag-`0x1401` parser (T-340) | photo `usFilmSimulationMode` `+0x5E`, flag `+0x5C` | `0x413DA2D4`; `+0x5E` = last photo's film sim (if any) |

These are genuine **cross-mode persistent anchors** (the pointer slots are in
the image's initialised data, so they are valid from boot; the pointed-to
structs are BSS). But they carry **values**, not draw selection. Neither
selects or contains the small-screen draw, and the film-lever → drawer link
remains **UNKNOWN** (T-340/T-344). The only code that actually *calls* the
generic FSIM drawer `0x402294D4` is per-view (`0x404E05DC`/`0x404E014C` in the
BT descriptor, `PlaybackOsdMainDrawIconFilmFilterType`, the sub-LCD selection
`FUN_405621D4`, the `dosd` debug sink) — not a persistent registry.

**Grade: CONFIRMED-scoped** for the table-is-literal-pool finding and for the
two persistent *value* anchors (words/pools read directly). **No persistent
draw anchor is CONFIRMED**; the negative is scoped to the classes in §5.

---

## 4. Q4 — conclusion: everything useful is per-view

**Plainly: the draw slots are per-view state.** The current-view node pointer
`0x413B5B94` is pushed on view entry, advanced on view exit and cleared on
return-to-main; the BT-descriptor slots are filled only on BT-menu entry; the
`0x404E40A8` block is the fill's literal pool. There is no boot-time or
mode-independent structure that both survives a mode switch and encodes the
lever-review sub-LCD film-sim draw.

**If a review-time read were ever approved, the live structure at that moment
would be:** the current-view node reachable from `0x413B5B94` — i.e. read
`[0x413B5B94]` to get the node, then `[node+0x20]` (the active draw callback),
`[node+8]` (id) and `[node+0x28]` (arg). That is the only confirmed data-pointer
draw dispatch; the secondary live structure is the OSD layer context
`0x40D7BCE0` (`+0x14` = active layer, T-363). Because the review draw is
runtime-registered (T-344), **whether the review actually uses any of these is
UNKNOWN**, and only a read captured *while the review screen is visible* could
settle it.

**No trigger is designed here.** The owner has parked the review-time one-shot
read (a new risk class); this report states only *what* would have to be live,
not how to arm it.

---

## 5. Negatives, limits and blind spots

* **Writer-census negatives are scoped:** over the whole APP slice
  `[0x40000000, 0x40E38400)`, using (A) direct literal-pool loads, (B)
  nearby-base (`±0x1000`) literal loads with immediate `ADD`/`SUB`/`ORR`, and
  (C) adjacent `MOVW`/`MOVT` pairs, then a capstone register-tracked store.
  **Blind spots:** a base loaded from another global; an address returned by a
  callee or passed on the stack; `MOVW/MOVT` + register (non-immediate)
  arithmetic; stores inside callees; Thumb/other instruction modes; any stage
  outside the APP slice. "No boot writer found" means "none in these classes".
* **Index coverage:** the function index covers 38.5 % of slice bytes and
  records direct `BL`/`BLX(imm)` edges only. 8 of the 68 slot stores lie
  outside indexed extents; the caller counts for the fill functions are a
  **lower bound** (indirect/registered callers are not recorded).
* **BSS contents are runtime facts:** `0x413B5B94`, `0x413D1C28`, `0x413CB274`,
  `0x40E65930`, `0x413DA2D4` are not in the image; only their *writers* and the
  *static pointer initialisers* (`0x40D65418`, `0x40E0F51C`) are visible here.
  The T-367 capture supplies one runtime value (`0x413B5B94 = 0`).
* **`0x413CB274` (the default node):** its `+0x20` (draw-callback) slot is not
  written by any store in the searched classes (I scanned the node base and
  `0x413CB294`), so it is **UNKNOWN**; it is BSS, so it is 0 unless written by a
  mechanism outside the classes. Do not assume it is a drawable node.
* **`0x402294D4` index mapping:** index 0 = `FIC\FSIM\PRO.PNG` (Provia) is
  confirmed here by the `cmp r4,#0` chain and the resource load at `0x402295CC`;
  what matters for Q2 is that the **index passed is a constant**, so the drawn
  icon cannot be photo-derived.

---

## 6. Self-check

1. **Bytes/operands/ranges.** Every cited word and pool value is re-read by
   `--check` (`E58403EC`, `E5843558`, `E3A04000`, `E5834000`, the three advance
   words, all pools). Ranges are `[start, end)`.
2. **Branch/CFG.** The advance and clear patterns are straight-line sequences
   in the same basic block; the `bl` handling follows AAPCS callee-saved bases.
   No branch-target claim is made beyond the caller edges from the index.
3. **Value/length flow.** The stored values (`0x404E05DC`, `0x404E014C`,
   `0x413CB274`, 0) are traced to their literal-pool or `mov` definitions. The
   `ARG` class is explicitly left unresolved rather than guessed.
4. **Alternative interpretation.** The slot as a *menu stack* (parent at
   `+0x14`) vs a *linked list* (next at `+0x14`) is stated; both give per-view
   state. The "FSIM-preview" relabel is offered as a correction, not a reversal.
5. **Label fit.** CONFIRMED is used only for re-read bytes/pools and exact
   caller edges; PROVISIONAL for state-population generalisations; the review
   draw link stays UNKNOWN (T-344).

---

## 7. Handoff

**Per-question grades:** Q1 — store bytes/patterns **CONFIRMED**, "UI/per-view,
not boot" **PROVISIONAL**; Q2 — bytes + caller edges **CONFIRMED**, exclusivity
**PROVISIONAL**; Q3 — table-as-literal-pool and value anchors
**CONFIRMED-scoped**, no persistent draw anchor (**CONFIRMED-scoped negative**);
Q4 — conclusion.

**What changed for the lead:**
* Rank 1 (`0x413B5B94`) is a generic **current-view node pointer**, not a
  small-screen-specific slot. It is NULL in USB mode because no view is active;
  this is consistent with, not evidence against, rank 1.
* Rank 2 (`0x413D2014` / `0x413D2180`) is a **Bluetooth-pairing menu**
  descriptor filled per menu entry; its callbacks draw a **fixed Provia** FIC/FSIM
  icon. A USB read of it would not answer the review question.
* `0x404E40A8` is the fill's **literal pool**, not a dispatch table.

**Remaining uncertainty:** (i) whether any writer reaches `0x413B5B94` through
a callee-passed or globally-loaded base (blind spot); (ii) the default node
`0x413CB274`'s draw callback; (iii) the review draw's runtime registration
(T-344, unchanged).

**Single best next experiment:** the *free* manual discriminator from T-344
§6(ii) — set a non-Provia film sim as the **current** config, shoot, press the
lever; if the small screen shows the current config the drawer reads the live
config, if it still shows Provia the review resets/uses 0. It needs no payload
and narrows the patch semantics. Do **not** design a review-time trigger (owner
parked).

*Offline, read-only. The lead owns the canonical grades and Linear
integration.*
