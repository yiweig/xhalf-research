# T-397 — the SNAP2 re-hunt: the arm is a notification handler; no SNAP2-specific film drawer found

**Task:** XHF-633 (`T-397`), the execution of the T-390 design under the owner's Tier-0 approval,
after T-394's H2-negative. **Date:** 2026-12-11. **Owner:** disassembly-analyst. **Mode:**
offline, read-only; no camera/USB, no build, no Linear writes. The design's budget, stop
predicates, positive controls and outcome space are used as written.

**Inputs (hash-verified in-script):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2…d923` |
| Stock container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c6629…5d68` |
| Index | `research/tooling/firmware-2.00-app-index.json` (rebuilt, T-376) |
| Tools | capstone 5.0.7, `xhalf.py`, `locate.py` |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t397_snap2_rehunt.py --check`
→ **50 checks, 0 failures**. All ranges are `[start, end)`, end-exclusive. The script
hash-checks the container and the APP before reading.

**Prior record:** T-390 design @ `c6200dd`, its critique @ `40f0bbc`; T-394 H2-negative
(`0xF0000015` not stored or computed in the searched P6 classes); T-376 §2/§6 (the L2 arm,
the candidate set, the `[node+0x20]` mechanism); T-383/T-384 (the Silego negative);
T-385/T-386 (the input paths and the wire form).

---

## 0. The answer in one paragraph

**The `MSG_KEY_SNAP2` arm is a notification/OSD handler, not a construction or draw site.**
Its branch-derived extent is `[0x40420460, 0x40420F94)` — far beyond the assumed 0x600-byte
window — with 72 `BL` sites (44 distinct callees), and **none of the five known film drawers is
called in the arm body**. The arm's raw closure reaches the drawers only through **generic UI
dispatchers** sharing `0x40400D50`: the `PB_DrawFilmSimuFilter` hit is the **L2 arm's** direct
call reached through `FUN_4041AB6C`, and the `subLcdSelector` hit is the **FilmCamMode
live-config** chain. The review-view constructor `SnapOneHold_Create`'s closure (depth 7, 336
functions) reaches **none** of the five drawers. The installer census is valid (it recovers the
two known nodes and the five `FUN_405BE2DC` callbacks) and finds **no SNAP2-reachable
film-drawer node**; the key-engine census finds only the FocusRing pair `0xF000001A`/`0x1B`,
and no engine instance configures a review-space id. **Outcome (iv) arm-is-notification**, with
the scoped negative (v) over the searched classes. **T-379: no re-site evidence; keep-L2 as the
only named candidate (no build).** The SNAP2 drawer is not named, and the double-draw question
is moot until one is.

---

## 1. Method and provenance

- **Sub-hunt 1 (centrepiece):** arm extent from the dispatcher's branch structure; arm-body
  raw scan; raw callee closure (depth 8) over indexed and unindexed bodies; producer-condition
  writers; the gate signal.
- **Sub-hunt 2 (targeted):** the object-relative offset-difference census with the
  positive-control gate; the node table; reachability from the SNAP2 arm; the value filter.
- **Sub-hunt 3:** the engine-instance census; the review-space test.
- **Sub-hunt 4:** the conditional value-source filter (caller context first, then drawer body;
  the joint condition; the stability search).

The script implements the arm CFG walk, the raw body walker, the index-caller chains, the
installer positive controls and the container census. The BFS closure was run for the analysis
and the key chains are asserted through the fixed index's caller edges (fast and deterministic);
the script's own body walker reproduces the `SnapOneHold_Create` depth-7 closure (336 functions,
no target).

---

## 2. Sub-hunt 1 — the SNAP2 arm's construction chain

### 2.1 The extent (not the assumed 0x600-byte window)

The dispatcher is `FUN_4041F930`:

```
0x4041F97C  E350021F  cmp  r0,#0xF0000001
0x4041F980  1A00062E  bne  default
0x4041F984  EA0002B5  b    0x40420460      ; the SNAP2 arm
```

A CFG walk from `0x40420460` over the function's two main ranges
(`[0x4041F930,0x4042074C)` ∪ `[0x40420850,0x40421250)`; the 4-byte `0x4022DD58` chunk is a
shared epilogue) visits **652 instructions**, `[0x40420460,0x40420F94)`. The arm extends
through the `0x40420Axx–0x40420F90` blocks that the design's earlier `[0x40420460,0x40420600)`
look-up did not see — the F3 critique's predicted risk was real.

### 2.2 The arm-body scan: no direct film-draw call

The 72 `BL` sites (44 distinct callees) include `0x4044520C` (`DrawPreviewInfo`, `0x404204CC`),
`0x4040A6E0` (`ViewMain_Snpa1_AFC_Monitor_ThreadInit`, `0x4042054C`), `0x40400D50` (the generic
UI handler, `0x40420B3C`), `0x4053F274`/`0x4053F294`, `0x4049F840`, `0x40247F00`,
`0x4024B014`, `0x404BCA68`, etc. **None is `0x405621D4`, `0x40561F64`, `0x402294D4`,
`0x4022AAFC` or `0x4022A5A4`.** The arm writes state bytes (`strb r2,[r3,#0x4C]` @`0x404208D4`)
and copies `0x214` bytes between fixed BSS buffers `0x413BB100 → 0x413B9D54`
(`0x404208B8–C4`); it is an OSD/state notification, not a draw.

### 2.3 The raw closure: two generic chains, both through `0x40400D50`

The arm's callee closure reaches the known drawers only through **shared UI dispatchers**:

| Route | Chain (index-verified caller edges) | What the final call is |
|---|---|---|
| **L2 route** | `0x40400D50` → `0x404DB31C` → `0x40425898` → `0x4041AB6C` → `0x405621D4` | `FUN_4041AB6C`'s **L2 arm** direct draw (`BL` @`0x4041CD7C`), i.e. the L2 path, not a SNAP2 draw |
| **FilmCamMode route** | `0x40400D50` → `0x404BB734` → `0x404B25B0` → `0x4022A5A4` | the **FilmCamMode live-config** drawer (`psViewEffect`), not the photo path |

The first chain is the BFS's `PB_Draw` hit: the SNAP2 arm calls `0x40400D50`, which eventually
calls the L2 dispatcher; whether `PB_Draw` runs depends on the **L2** message, not the SNAP2
message. The second chain is the FilmCamMode screen, not the review view. **Neither is a
SNAP2-specific draw.**

### 2.4 The review-view constructor reaches none of the five drawers

`SnapOneHold_Create` (`0x404A04F8`) has 23 direct callees. A raw closure to depth 7 visits
**336 functions** and **reaches none of the five drawers** (`0x405621D4`, `0x40561F64`,
`0x402294D4`, `0x4022AAFC`, `0x4022A5A4`). The constructor writes state bytes at
`[*(0x40D65424)+…]` (`+0x59`, `+0x5C`, `+0x5D`, `+0x61`, `+0x62`, `+0x63`, `+0x65`, `+0x9A`,
`+0x9B`) and calls view/OSD helpers (`0x40201300`, `0x40441BCC`, `0x402C4C14`, `0x40246110`,
`0x4029AD98`, `0x4049BD18`, `0x4049DCD4`, `0x4049D448`, `0x404A0484`, `0x4049D470`), but it
does not reach the known film draws.

### 2.5 The producer-condition writers

| Condition | Writers | What sets it |
|---|---|---|
| `FUN_40203BD8() ∈ {2,0x1C,0x1D}` (field `[0x412C3018+0x14]`) | `0x40203BCC` (`FUN_40203BC8`), `0x4020561C` (`FUN_402055E4`) | The mode setter `FUN_40203BC8` is called from `0x40255038`, `0x402555E8`, `0x40255914`, `0x4060CE18` (OSD/view handlers); `FUN_402055E4` is called from `0x40207B60` (`SilegoSensor_Init`) — a default/init value. **No input thread writes it directly.** |
| `[*(0x40D6541C)+0xE8] == 3` (object `0x40E667A8`) | `0x40494E3C` (`FUN_40494D4C`, string `"SetupMenuQuickViewHandler"`), `0x4068146C` (`FUN_40680E4C`, playback) | **QuickView menu / playback**, not a lever thread. The `==3`/`!=3` both-post nuance is T-386 §5's. |
| `Q[0x48]` (`Q = *(0x40D65430)`) | `0x40215550` (`FUN_402153D4`, `"ViewVideoIsoHandler"`), `0x40215718` (`FUN_4021559C`, `"ViewMenuIsoHandler"`) | **ISO/video menu handlers**, not a lever thread. |

**Gate signal:** the candidate review-only gate signal is the mode field
`[0x412C3018+0x14]`, but its writers are OSD/view handlers and a Silego-init default, not a
lever-specific input. The table therefore does **not** name a lever-coextensive gate.

**Conclusion:** the arm is a **notification/OSD** handler. The construction of the
`ViewSnapOneHold` state happens at the producer/view-manager side (`SnapOneHold_Create` at the
four call sites), and that constructor reaches none of the known film drawers. **Outcome (iv).**

---

## 3. Sub-hunt 2 — the registered-drawer census

### 3.1 The positive control (the census is valid)

The object-relative offset-difference census (`str <code-ptr>,[rObj+disp]` kept iff the same
object has a code-pointer store at `disp−4` and/or `disp−0xC`/`disp−8`; MOVW/MOVT in the first
pass) recovers **both known nodes**:

| Node | Drawer store | Dispatcher store | Handler store |
|---|---|---|---|
| `0x412C3708` (`0x412C314C+0x5BC`) | `str r2,[r4,#0x5DC]` @`0x4020E7D8` = `0x4022AAFC` | `+0x5D8` @`0x4020E7CC` = `0x402121E4` | `+0x5E0` @`0x4020E7E4` = `0x4021C8F0` |
| `0x412C3D8C` (`0x412C314C+0xC40`) | `str r3,[r4,#0xC60]` @`0x40211FAC` = `0x40208CB0` | `+0xC5C` @`0x40211FA0` = `0x40211EC0` | `+0xC64` @`0x40211FB8` = `0x4021A654` |

The five `FUN_405BE2DC` callbacks are recovered from its literal pool:
`0x405A7E98` (`0x405BE3AC`), `0x4059F178` (`0x405BE3B8`), `0x4059F110` (`0x405BE3BC`),
`0x405A5454` (`0x405BE3C0`), `0x405A5878` (`0x405BE3C4`), stored at `[node+0x20]`
(`0x405BE308`/`0x405BE364`). **The positive-control gate passes; the census is valid over the
classes searched.**

### 3.2 The census result

The triple-filter census (`disp−4`, `disp`, `disp+4` all code pointers) yields **191 node
candidates**. The film-drawer subset is exactly the two known menu nodes (`0x412C3708` →
`0x4022AAFC`, `0x412C3D8C` → `0x40208CB0`). The other candidates are UI view-node families
(`0x413B5C28`, `0x413B7828`, `0x413CA9F8`, `0x413D1C28`, `0x413C1108`, …) with non-film
drawers (`0x4045xxxx`, `0x4047xxxx`, `0x404Dxxxx`, `0x404Exxxx` UI draws).

**No SNAP2-reachable node installs a film drawer.** The two film-drawer nodes are the *menu*
constructors `FUN_4020E240`/`FUN_40211F40`; the SNAP2 arm's closure does not include them on a
SNAP2-specific edge (it reaches the L2 dispatcher and the FilmCamMode drawer, §2.3). A
**MOVW/MOVT first pass** finds 63 code-pointer pairs and 4 stores, none at a `[node,#0x20]`
field with a `disp−4` dispatcher; the MOVW/MOVT class contributes **no additional installer**.
The census is therefore **complete over the object-relative offset-difference + MOVW/MOVT
classes searched**; a drawer installed by a computed/table base outside those classes is a
blind spot (the 191 candidates include `base=None` entries and the `0x413xxxxx` families not all
resolved).

### 3.3 The value filter on the found candidates

| Candidate | Route | Caller context | Value source | Joint-condition verdict |
|---|---|---|---|---|
| **A** L2 arm direct `BL 0x405621D4` @`0x4041CD7C` | L2 route (§2.3), not SNAP2 | **zeroed local** (0x1AC-byte buffer) | photo PB info `*(0x40E0F51C)+0x5E` via `FUN_40561F64`; gate `[buf+0x1A0]==0x29` fails | **Candidate on the L2 path**; not a SNAP2 candidate. This is the known F118 draw. |
| **D** FilmCamMode `FUN_404B25B0 → FUN_4022A5A4` | FilmCamMode route (§2.3) | none (selector reads the live object) | live `psViewEffect[+9]/[+6]/[+7]` | **Excluded** under the joint condition: the owner's 2026-12-07 Classic-Negative observation (one photo) + `psViewEffect` stability would have shown CNEG's index 5; the design's joint condition is stated, and the one-photo caveat applies. |
| **B/C** menu nodes `0x412C3708`/`0x412C3D8C` | menu constructors | menu | live `psViewEffect` | **Excluded** (same joint condition); not SNAP2-reachable on a strong edge. |

**No SNAP2 candidate survives.** The conditional filter is not compressed: A is a *photo-derived*
candidate on the L2 path; D/B/C are *live-config* and excluded only given the joint condition
(observation ∧ stability, stability not directly observed; one photo). The normal-playback
contrast is the photo class's justification: normal playback is correct on the same photo, so
the PB slot holds the still values at draw time; a photo-sourced draw explains both
observations, a live-config draw explains neither.

---

## 4. Sub-hunt 3 — the key-engine census

| Instance | Base | Configured ids | Evidence |
|---|---|---|---|
| FocusRing thread | `0x40E7ABE0` | `0xF000001A` / `0xF000001B` (+ long-press `0xF000003A`/`0x3B`) | `FUN_40158E3C` stores at `+0x234`/`+0x230`/`+0x238`/`+0x23C` (`0x40158EBC/EC8/EE0/EE4`) |
| Second input thread (`FUN_40124754`) | `0x40E7AE3C` (`0x40E7ABE0+0x25C`) | **not located** in the searched classes | `add r0,r4,#0x25C` @`0x40124760`; `bl 0x401241C0`/`0x40124330` @`0x40124764/6C` |

**Review-space test:** the set `{0xF0000001, 0xF4000030, 0xF4000031}` is **not configured by
any engine instance** in the searched classes. The three SNAP2 posts are non-engine
(`0x4029B028` mode/state, `0x4041E47C` own-arm re-post, `0x4040EE74` QuickView/menu state). The
FocusRing pair is the positive control, not a target.

**Scoped negative:** over the literal-base engine instances, no instance configures a
review-space id. Blind spots: a computed/MOVW-MOVT base; a stored id from a computed value; the
second instance's config (not located).

---

## 5. The outcome and the T-379 implication

**Outcome (iv) — arm-is-notification**, with the scoped negative (v) over the searched classes:

- The `MSG_KEY_SNAP2` arm is an OSD/state notification handler; it constructs nothing and draws
  nothing.
- The arm's only routes to the known film drawers are the generic L2 dispatcher and the
  FilmCamMode live-config chain; neither is a SNAP2-specific draw.
- The review-view constructor `SnapOneHold_Create` reaches none of the five drawers.
- The installer census is valid (positive control passes) and finds no SNAP2-reachable
  film-drawer node; the only film-drawer nodes are the menu nodes, excluded by the joint value
  filter.
- The key-engine census finds only the FocusRing pair; no engine posts a review-space id.

**T-379 implication:** **no re-site evidence.** There is no named SNAP2 drawer to re-site to.
The L2 site remains the only named candidate; its lever identity is still UNKNOWN (and the H2
negative strengthens the L2-dead hypothesis but does not prove it). **Keep-L2-as-only-candidate
(no build).** The double-draw interaction is moot until a SNAP2 drawer is named; if one is, the
design's statement applies (two patched draws can both fire/conflict/double-draw; a shared-node
patch gated on the review mode is a third site, not a second). A re-site, if ever proposed,
requires a new Tier-3 proposal; T-379's safety case does not transfer.

---

## 6. Scoped negatives, limits and blind spots

- **Arm body:** raw words over the true extent; no direct call to the five known drawers. Blind
  spots: indirect `BX`/`BLX Rn`, a computed target, a drawer outside the five, other instruction
  modes.
- **Raw closure:** depth 8; the film-drawer hits are the two generic chains. Blind spots:
  deeper chains, indirect dispatch, unindexed bodies the walker's heuristic missed.
- **Constructor closure:** depth 7, 336 functions; no target. Blind spots: deeper, indirect.
- **Installer census:** valid over the object-relative offset-difference + MOVW/MOVT classes;
  the 191 triple candidates include unresolved bases and non-view structs. A drawer installed by
  a computed base or a table index outside the classes is not excluded.
- **Engine census:** literal-base instances; no review-space id. Computed/MOVW-MOVT bases and
  the second instance's config are blind spots.
- **Value filter:** the joint condition (observation ∧ stability) is not directly observed; the
  observation is one photo/one session. A live-config drawer could be the review's draw only if
  a stability failure exists; none was found on the candidates' paths, but the review path
  itself does not reach them.
- **The lever identity** remains UNKNOWN; no sub-hunt here decides it.

---

## 7. Self-check and handoff

1. **Bytes/operands/ranges.** Every cited word is asserted by
   `scripts/disassembly/t397_snap2_rehunt.py --check` (50/50); the arm extent and call counts
   are recomputed; the container and APP are hash-checked; ranges are `[start,end)`.
2. **Branch/CFG.** The arm extent is a CFG walk from the dispatcher's `b 0x40420460`; the two
   generic chains are index-caller edges; the `SnapOneHold_Create` closure is a raw body walk.
3. **Value flow.** The `FUN_405BE2DC` callbacks are resolved from its literal pool; the two
   known node triples are read from the stores; the engine pair is read from the init.
4. **Alternative interpretation.** The strongest alternative is a **non-known drawer** on the
   SNAP2 path (a sub-LCD draw not in the five-target set), or a data-installed callback outside
   the census classes; both are stated as blind spots.
5. **Label fit.** The arm-is-notification result is CONFIRMED for the direct edges and the
   searched classes; the "no SNAP2 drawer" is CONFIRMED-scoped over those classes; the lever
   identity remains UNKNOWN.

**Report:** `research/disassembly/T-397-snap2-rehunt.md`.
**Script:** `scripts/disassembly/t397_snap2_rehunt.py` (`--check`, 50 checks, 0 failures).
**Commit:** (recorded by the lead after commit.)

**Headline:** the SNAP2 arm is a **notification/OSD handler** (`[0x40420460,0x40420F94)`, 72 BL
sites, no direct film draw); its only routes to the known drawers are the **L2 dispatcher**
(`0x40400D50 → 0x404DB31C → 0x40425898 → 0x4041AB6C → 0x405621D4`) and the **FilmCamMode
live-config** chain (`0x40400D50 → 0x404BB734 → 0x404B25B0 → 0x4022A5A4`); the review-view
constructor and the valid installer census find **no SNAP2-specific film drawer**. **T-379:
keep-L2 as the only named candidate; no build; no re-site evidence.** The double-draw question
is moot until a SNAP2 drawer is named.

**Single best remaining experiment:** a **live UI-queue capture** of the first message word at
the service-1 receive (or at `FUN_4041AB6C` entry) while the owner presses the lever — the only
way to decide L2 vs SNAP2 now that the static held-bytes routes are exhausted. Alternatively, a
static **non-known-drawer hunt** in the review OSD pass (the blind spot this hunt names), but
that is a new design and should go through the plan-critic.
