# T-340 — the film-lever playback bug: where the small screen's film-sim value comes from

**Task:** XHF-572 (`T-340`). **Date:** 2026-12-06. **Owner:** disassembly-analyst.
**Mode:** static, offline, read-only. **No patch was written; no payload was built; no
device was touched.** The independent validation (T-341) follows.

**Inputs (hash-verified at run time by `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Index | `research/tooling/firmware-2.00-app-index.json` (27,683 records; direct `BL`/`BLX(imm)` only) |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL**; physical address UNKNOWN |
| Tools | capstone 5.0.7 (repo venv), `xhalf.py` (hash-pinned loader), `locate.py` |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t340_filmsim.py --check`
(0 failures against the pinned slice). Address/word helper:
`scripts/disassembly/t340_dis.py`; MOVW/MOVT/ADR census:
`scripts/disassembly/t340_addrrefs.py`.

All ranges below are `[start, end)`, **end-exclusive**. "VA" is image-local; the file
offset is `VA − 0x40000000`.

---

## 1. Result summary

| Deliverable | Result | Grade of the core claim |
|---|---|---|
| **(a)** lever→playback path + small-screen draw + argument source | **INCONCLUSIVE** — the small-screen drawers and their argument sources are located, but the lever event→UI-state link is not statically followable from the held bytes. Exact stop point in §3. | UNKNOWN (link); CONFIRMED (drawer internals) |
| **(b)** where the photo's film sim is recorded + an existing reader | **PASS** — Fuji MakerNote tag `0x1401` → PB EXIF-info field `usFilmSimulationMode` (`+0x5E`), flag `bFilmSimulationModeTagExist` (`+0x5C`); the normal-playback main-screen FSIM drawer is located. One sub-link (the exact instruction feeding that drawer) stays PROVISIONAL. | CONFIRMED (recording/fields/drawer); PROVISIONAL (field→drawer edge) |
| **(c)** root cause | **PROVISIONAL** — the leading hypothesis is supported mechanically at the drawer, but the lever-state linkage is unresolved. Falsifiers in §5. | PROVISIONAL |
| **(d)** fix options | **Delivered, conditional** — ranked options with exact read/mapping byte ranges, preserve/failure-mode analysis, and the stock fallback. The minimal call-site option is blocked on (a); the drawer-side option is byte-pinned. | — |

**One-line answer.** In every held path that draws a *sub-screen* film-simulation icon, the
value comes from `psViewEffect->nXFilterSelect` — the **live view-effect selector** (byte
`+7`), not the photo — and the drawer maps any value outside `0x10..0x23` (including an
unset/zero byte) to **0 = Provia**. The photo's own film sim is recorded in the Fuji
MakerNote as tag `0x1401` and surfaced as `usFilmSimulationMode` (`+0x5E`, flag `+0x5C`),
which the sub-screen drawer never reads. That is the mechanism that makes the small screen
show Provia; the unresolved link is *which* lever state calls the drawer.

---

## 2. Deliverable (b) — where the photo's film sim is recorded, and the known-correct reader

This is the cleanest part of the result and is independent of the lever-state question.

### 2.1 Recording: Fuji MakerNote tag `0x1401` (Fuji `FilmMode`)

`PB_VideoParse` (entry `0x4054547C`, file `0x54547C`) walks the MakerNote tag list. Its
`0x1401` arm is:

```
40545994  E3012401  movw  r2,#0x1401            ; tag 0x1401 (Fuji FilmMode)
40545998  E1560002  cmp   r6,r2
4054599C  1A00000D  bne   0x405459D8            ; not this tag
405459A0  E59F3288  ldr   r3,[pc,#0x288]         ; r3 = &PB_info-global (file pool @0x40545C30)
405459A4  E28AA006  add   r1,sl,#6               ; source = tag value in MakerNote buffer
405459A8  E5930000  ldr   r0,[r3]                ; r0 = *(0x40E0F51C) = PB info struct
405459AC  E3A02002  mov   r2,#2                   ; two bytes
405459B0  E280005E  add   r0,r0,#0x5E             ; dest = PB_info+0x5E
405459B4  E0851001  add   r1,r5,r1
405459B8  E58D3004  str   r3,[sp,#4]
405459BC  EBEB0C72  bl    0x40008B8C             ; memcpy(dst=PB_info+0x5E, src, 2)
405459C0  E59D3004  ldr   r3,[sp,#4]
405459C4  E28AA00A  add   sl,sl,#0xA
405459C8  E5932000  ldr   r2,[r3]
405459CC  E3A03001  mov   r3,#1
405459D0  E5C2305C  strb  r3,[r2,#0x5C]           ; bFilmSimulationModeTagExist = 1
```

So tag `0x1401` is copied as a **16-bit value** into `PB_info + 0x5E`, and the flag byte
`PB_info + 0x5C` is set to 1. The adjacent arms identify the field family: `0x1201` →
`+0x4C` (colour effect), `0x1431` → rating (`+0x168`), `0x1442` → `+0x190`.

The *field names and offsets* are proven a second way, by the PB debug dump
(`FUN_4068302C`, `0x4068302C`): its `[PB EXIF MAKERNOTE_INFO]` block loads the format
strings `"\x1b[36m bFilmSimulationModeTagExist:%u"` (`0x40CE7ADD`) and
`"\x1b[36m usFilmSimulationMode:0x%04X"` (`0x40CE7B07`) and then reads
`ldrb r1,[r3,#0x5C]` (`0x4068342C`) and `ldrh r1,[r3,#0x5E]` (`0x4068343C`). The dump's
struct pointer is `*(0x40E0F520)`; the parser writes `*(0x40E0F51C)+0x5E`. Both are BSS
pointer slots 4 bytes apart (likely still-image vs video PB-info objects of the same
layout); the **same type/offsets are confirmed by both the writer and the dump**, while the
exact alias between the two pointer slots is **PROVISIONAL**.

The writer side is corroborated by the MakerNote *update* path
(`FUN_4055D4xx` region): `strh r8,[r3,#0x5E]!` (`0x4055D8CC`) then an EXIF tag-writer call
with `movw r2,#0x1401` (`0x4055D8D4`) and `strb r8,[r6,#0x5C]` (`0x4055D8EC`).

**Claim C340-4 (CONFIRMED):** the photo's film sim is the Fuji MakerNote tag `0x1401`, a
2-byte value, held in the playback EXIF-info struct at `+0x5E` (`usFilmSimulationMode`)
with the existence flag at `+0x5C` (`bFilmSimulationModeTagExist`).

**Not established:** the numeric encoding of tag `0x1401` versus the UI selector enum
(see §5.3). `PB_VideoParse` copies the raw 2 bytes; it does not convert.

### 2.2 The normal-playback main-screen drawer (the known-correct reader)

`PlaybackOsdMainDrawIconFilmFilterType` (entry `0x40508FB0`, file `0x508FB0`; own-name
string at `0x40BBFD1A`) is the playback main-screen film-sim icon drawer. It maps its
second argument (the film-sim index) to the `ICON_MAIN\PLAY\ICO_MAIN_PLAY_FSIM_*` family:

| index | draw-site | resource (file offset) |
|---|---|---|
| 0 | `0x40509038` | `ICO_MAIN_PLAY_FSIM_PROVIA.PNG` (`0x40BC1680`) |
| 1 | `0x40509044` | `ICO_MAIN_PLAY_FSIM_VELVIA.PNG` (`0x40BC16BB`) |
| 2 | `0x40509198` | `ICO_MAIN_PLAY_FSIM_ASTIA.PNG` (`0x40BC16F6`) |
| 3 | `0x405091A0` | `..._CC.PNG` (`0x40BC1730`) |
| 4 | `0x405091A8` | `..._REALA.PNG` (`0x40BC1767`) |
| 5 | `0x405091B0` | `..._CNEG.PNG` (`0x40BC17A1`) |
| 6 | `0x405091B8` | `..._NNEG.PNG` (`0x40BC17DA`) |
| 7 | `0x405091C0` | `..._ETERNA.PNG` (`0x40BC1813`) |
| 8 | `0x405091C8` | `..._ACROS_STD.PNG` (`0x40BC184E`) |
| 9 | `0x405091D0` | `..._ICO_SUB_FSIM_ACROS_YE.PNG` (`0x40BC188C`) |
| 10 | `0x405091D8` | `..._ICO_SUB_FSIM_ACROS_R.PNG` (`0x40BC18D6`) |
| 11 | `0x405091E0` | `..._ICO_SUB_FSIM_ACROS_G.PNG` (`0x40BC191F`) |
| 12 | `0x405091E8` | `..._SEPIA.PNG` (`0x40BC1968`) |

Its static callers are `0x405622A4` (production, inside `FUN_405621D4`) and `0x4066F104`
(inside the debug OSD command handler `FUN_4066C888`). The resource table and the
index=0→Provia mapping are **CONFIRMED**; the exact instruction that supplies the
photo's `usFilmSimulationMode` to this drawer is **PROVISIONAL** — the drawer and the field
are both located, but I did not isolate the value-transfer instruction in this pass.

> The `PATORONE_FSIM_*` family at `0x404324xx` (in
> `ViewOsdMainDrawFilmCameraModeGetFilmImgRes`) and the `FIC\FSIM\*.PNG` family at
> `0x402295xx` are *different* UI families (FilmCameraMode main image and liveview menu),
> not normal playback. They map the live `nXFilterSelect`, not the photo field.

---

## 3. Deliverable (a) — the lever path and the small-screen draw

### 3.1 The physical film lever is a Silego input, and its event consumer is the stop point

The lever is read by **`FUN_401F03A4`** (`0x401F03A4`, file `0x1F03A4`), whose own log
string is `"Film Lever Data check"` (`0x40B18A5E`). It polls/decodes Silego lever data and
returns a direction code in `r6` (`0x401F06A8 mov r0,r6`). Its only decoded callers are:

| caller | role | link |
|---|---|---|
| `0x405E2980` in `FUN_405E2954` | Silego device callback (`"Init process for Silego Ring."`) | **DIRECT** (`bl 0x401F03A4`) |
| `0x40523A4C/0x40523A60/0x40523A74` | **debug** command handler (logs `"Film Lever rsl: %d"`) | DIRECT, debug-only |

The callback's result path is:

```
405E2980  EBF03687  bl    0x401F03A4           ; lever direction
405E2984  E59F30A4  ldr   r3,[pc,#0xA4]         ; r3 = 0x40F12590 (Silego state base)
405E2988  E3500000  cmp   r0,#0
405E298C  05830034  streq r0,[r3,#0x34]        ; store lever index
405E2994  E3500010  cmp   r0,#0x10
405E2998  03A02002  moveq r2,#2
405E299C  13A02001  movne r2,#1
405E29A0  E5832034  str   r2,[r3,#0x34]         ; 0/1/2 state
```

`[0x40F12590 + 0x34]` (file `0xF12590 + 0x34`) is the **lever event index**. I scanned the
142 literal-reference sites of `0x40F12590` and the `+0x34` accesses in
`[0x405D0000,0x405E3000)`; the value is consumed inside the Silego/input driver
(`0x405D93xx`, `0x405E0Axx`), but **no direct call, call table, or literal pointer from
that driver to a UI mode or to either sub-LCD film-sim drawer was found**. The next hop is
an indirect task/queue dispatch (the driver posts an event; the UI task consumes it).

**Link types for (a):**
1. physical lever → Silego registers → `FUN_401F03A4`: **DIRECT** (I/O read; the call at
   `0x405E2980` is DIRECT).
2. `FUN_401F03A4` return → `[0x40F12590+0x34]`: **DATA FLOW** (`0x405E29A0`).
3. `[0x40F12590+0x34]` → UI event / mode selection: **UNKNOWN** (first-unfollowable point).
4. UI mode → sub-LCD draw call: **UNKNOWN**.

**First-unfollowable point (INCONCLUSIVE):** the consumer of the lever event index
`[0x40F12590+0x34]`. The relevant object is the input/UI event dispatch (likely a
runtime-registered function-pointer table or a message queue). It is not reachable by
direct `BL`/`BLX(imm)`, LDR-literal, MOVW/MOVT or ADR from the driver in the held slice.
**What would resolve it:** (i) the UI event-dispatch registration table (find the writer of
the handler pointer that consumes the Silego event), or (ii) an owner-gated live observation
that correlates a lever press with a mode-entry log.

### 3.2 The two small-screen film-sim drawers (located, with their argument sources)

Both drawers that put a film-simulation icon on the sub-screen were located. Neither is
statically reachable from the lever event, but their argument provenance is exact.

**(i) `FilmFilterSubLcdDrawer` — entry `0x4022A5A4` (file `0x22A5A4`).**

- Prologue: `ldr r5,[pc,#0x52C]` (`0x4022A5A8`, word `0xE59F552C`) → pool `0x4022AADC` =
  **`0x40D65418`**; `ldr r3,[r5]` (`0x4022A6F0`, word `0xE5953000`) loads the
  `psViewEffect` pointer. So the drawer reads `*(0x40D65418)` = `psViewEffect`.
- It logs `psViewEffect->nXFilterSelect:%u` from `ldrb r1,[r3,#7]`
  (`0x4022A6E4`, word `0xE5D31007`) and maps the **byte at `psViewEffect+7`**:
  `cmp r3,#0x10` (`0x4022A6F8`), `moveq r4,#0` (`0x4022A6FC`), … and the catch-all
  `movne r4,#0` (`0x4022A7E0`). The mapping is `0x10→0, 0x11→0, 0x12→2, 0x23→3,
  0x13→4, 0x14→5, …, 0x22→0x13`; **any other value, including 0/unset, maps to 0**.
- The mapped index drives the sub-LCD icon draw: it indexes a stack copy of the 14-entry
  table and tail-calls `0x402298E0` (`0x4022A9EC`, word `0xEAFFFBBB`) with
  `r0=1, r1=index, r2=0`.
- Callers (direct, whole-slice census): `0x404B26FC` inside **`FilmCamModeDrawer`**
  (`0x404B25B0`), `0x404B0108` inside a FilmCameraMode ExitConfirm wrapper, and
  `0x4022AB30` (a sibling). **All real-UI callers are the FilmCameraMode family.**
- **It never reads the PB MakerNote struct or `usFilmSimulationMode`.** Its only data
  source is `psViewEffect`.

**(ii) `ViewOsdSubDrawFilmSimulatio` — entry `0x4043B580` (file `0x43B580`).**

- Takes the film-sim index in `r1`; clamps `cmp r5,#0xD` (`0x4043B6A0`, word `0xE355000D`)
  and `movhi r5,r4` (`0x4043B6A4`, word `0x81A05004`) with `r4=0`, i.e. **index > 13 →
  index 0**; then `ldr r2,[r5,#-0x38]` (`0x4043B6B0`) reads the 14-entry table and
  tail-calls `0x401FF348` with `(6, 0x53, resource)` (`0x4043B6C4`).
- The 14-entry table is at **`0x40B957C0`** (file `0xB957C0`), index 0 = **`FIC\FSIM\PRO.PNG`
  = Provia**; index 1 VELVIA, 2 ASTIA, 3 CC, 4 RE, 5 NEHI, 6 NEST, 7 CNEG, 8 NNEG,
  9 ER, 10 EB, 11 AR_S, 12 MONO, 13 SE.
- Its **only** direct caller in the whole slice is `0x4066D060` inside `FUN_4066C888`
  (the debug OSD command handler, `"*******command:dosd %d*******"`), with `r1` hardcoded
  to `9` (`mov r1,#9` at `0x4066D05C`). No LDR-literal, MOVW/MOVT or ADR reference to the
  function address exists anywhere (whole-slice census), so it is not registered in a data
  table; production reachability is **UNKNOWN** and most likely **debug-only**.

**Consequence.** If the lever path's small-screen film-sim draw is either of these, its
value is not the photo's film sim:
- `FilmFilterSubLcdDrawer` reads the live `nXFilterSelect` and defaults anything outside
  `0x10..0x23` (including 0) to **Provia**;
- `ViewOsdSubDrawFilmSimulatio` takes an explicit index and clamps >13 to **Provia**.
Both have a built-in **Provia fallback**, which is exactly what the owner observes. But
neither is connected to the lever event in the held bytes.

### 3.3 Why this is not "the lever state is FilmCameraMode" (a negative result)

`FilmCamModeDrawer` (`0x404B25B0`) calls `ViewOsdMainDrawFilmCameraModeMain`
(`0x404341C4`, at `0x404B26F0`) and, when its first argument is nonzero,
`FilmFilterSubLcdDrawer` (`0x404B26FC`). `ViewOsdMainDrawFilmCameraModeMain` is a pure
OSD counter/number drawer (it uses the `FILMMODE` counter PNGs and the `0x401FB8B0`
rectangle/number helper; it draws **no photograph**). So the FilmCameraMode main screen is
the **film counter**, not "the photo", and FilmCameraMode is **not** a positive match for
the owner's "main screen just shows the photo". It remains the only *located* real-UI path
to a sub-screen film-sim drawer, so it is the leading **candidate**, not a proven one.

---

## 4. Deliverable (c) — root cause

**Claim C340-8 (PROVISIONAL):** in the film-lever "show last photo" path, the small-screen
film-sim icon is produced by a sub-screen drawer fed from the **live view-effect selector**
(`psViewEffect->nXFilterSelect`, byte `+7`) rather than from the photo's recorded film sim
(`usFilmSimulationMode`, `+0x5E`). In the review state that selector is unset/0, and the
drawer's `else → 0` mapping (or the `>13 → 0` clamp) renders **Provia** for every photo.
The photo's correct value exists and is readable (tag `0x1401` → `+0x5E`), which is why
normal playback's main screen shows the right sim.

**Instruction evidence supporting the mechanism (all CONFIRMED at the drawer):**
- `FilmFilterSubLcdDrawer` reads only `psViewEffect` (`0x4022A6F0`/`0x4022A6F4`) and maps
  unmatched values to 0 (`0x4022A7E0`); it never reads `+0x5C/+0x5E`.
- `ViewOsdSubDrawFilmSimulatio` clamps >13 to 0 (`0x4043B6A0/A4`).
- The photo's field is written by the tag-`0x1401` parser (`0x405459BC`, `0x405459D0`) and
  named in the dump (`0x4068342C/3C`).

**Why not CONFIRMED:** the lever-state→drawer link (§3.1 step 3–4) is UNKNOWN. The
mechanism is proven *conditionally*: **if** the lever path calls either located drawer,
the value cannot be the photo's film sim and the Provia fallback is forced. The lever state
that does so was not isolated.

**Falsifiers (what would show C340-8 is wrong):**
1. The lever path's sub-LCD draw is a *third* function that reads
   `*(PB_info)+0x5E` (or a photo-derived field) — then the located drawers are irrelevant.
2. The lever path never calls `FilmFilterSubLcdDrawer`/`ViewOsdSubDrawFilmSimulatio` and
   uses the normal-playback FSIM drawer (`PlaybackOsdMainDrawIconFilmFilterType`) — then
   the display should already be correct and the bug is elsewhere (e.g., the photo field is
   not populated at capture).
3. `psViewEffect->nXFilterSelect` is shown to hold the *photo's* sim at lever time (not 0),
   which would make the drawer display the correct sim.
4. A live test: set a non-Provia film sim as the **current** config, take a photo with it,
   then press the lever immediately. If the small screen shows the current config (not
   Provia), the mechanism is "reads the live config"; if it still shows Provia, the lever
   state resets the selector to 0 or hardcodes 0. Either variant is consistent with "the
   drawer does not read the photo field", but the two have different minimal fixes.

---

## 5. Deliverable (d) — fix options (ranked by size and risk; no patch written)

### 5.0 One prerequisite and one shared constraint

**Prerequisite (UNKNOWN, must be resolved before any fix):** the numeric correspondence
between MakerNote tag `0x1401` (`usFilmSimulationMode`, 16-bit) and the drawer's selector
enum (`nXFilterSelect` uses `0x10..0x23`; the icon table uses `0..13`). The parser copies
the raw 2 bytes. A fix must not assume `tag_value == nXFilterSelect`; if a conversion is
needed, it must be verified against a known photo (tag value ↔ displayed sim).

**Shared constraints for every option:**
- **Do not touch the backdoor checksum region.** Per checkpoint 3 §3.5 / T-336, the
  in-slice verifier covers `[0x40E37C00,0x40E38274)` (the `0x674`-byte bootstrap blob),
  `[0x10004054,0x10004056)` and `[0x1F0,0x200)`. All candidate patch sites
  (`0x4022A6F4`, `0x4022A7E0`, `0x404B26FC`, `0x40508FB0`) are **outside** those ranges.
- **First stage (UPD) is untouched by definition** (an APP-only change), but the
  **container's 32-bit additive sum at `0x1FC`** must be recomputed by the builder if the
  APP is repackaged into `FPUPDATE.DAT` (checkpoint 3 §3.4).
- **Callee-saved registers.** `FilmFilterSubLcdDrawer` saves `{r3,r4,r5,lr}` and returns
  via `pop {r3,r4,r5,pc}` (`0x4022A630`); any inserted code must preserve `r4`, `r5`,
  `lr`, the stack pointer and the `psViewEffect` pointer in `r5`. `FilmCamModeDrawer`
  saves `{r4,r5,r6,lr}`.
- **Post-handoff crash = boot loop.** H13 (checkpoint 3 §3.3 S2) covers only a first-stage
  **load** failure; an APP that faults after a clean handoff reboots into the same APP. A
  mis-encoded branch or a bad pointer dereference in a patch can therefore brick the
  running APP with no card-path recovery. This is the dominant risk for every option.

### 5.1 Option A — smallest **call-site** fix (recommended once (a) is resolved)

At the lever path's sub-LCD draw call, replace the argument source: pass the photo's
`usFilmSimulationMode` (when `bFilmSimulationModeTagExist != 0`) instead of
`psViewEffect->nXFilterSelect`; else fall back to the stock value.

- **Exact bytes:** the call site is **UNKNOWN** (blocked on (a)). The two candidate call
  sites are `0x404B26FC` (`FilmCamModeDrawer` → `FilmFilterSubLcdDrawer`, file `0x4B26FC`)
  and `0x4066D060` (debug → `ViewOsdSubDrawFilmSimulatio`, file `0x66D060`). The
  drawer-side read/mapping to preserve is `0x4022A6F0..0x4022A7E0`
  (file `0x22A6F0..0x22A7E0`).
- **Preserve:** the caller's `r0`/`r1` conventions; `r4-r8/sb/sl/fp/lr` around the call;
  the `psViewEffect` struct (read-only).
- **Failure modes:** wrong index → wrong icon (cosmetic, recoverable by power cycle); wrong
  struct pointer/offset → possible data-abort after handoff → boot loop (H13 S2);
  clobbering `r5` in `FilmFilterSubLcdDrawer` breaks the subsequent `[r5]` loads.
- **Stock fallback:** yes — gate on `+0x5C`; if the tag is absent, keep the current value,
  which reproduces stock behaviour exactly.

### 5.2 Option B — drawer-side patch with tag-exists gate (byte-pinned, larger risk)

In `FilmFilterSubLcdDrawer`, just before the mapping, override the source byte with the
photo value when the flag is set:

```
; read site to replace/augment: 0x4022A6F4 (file 0x22A6F4)
; mapping it feeds:             0x4022A6F8..0x4022A7E0 (file 0x22A6F8..0x22A7E0)
p  = *(volatile uint32_t *)0x40E0F51C;   ; or 0x40E0F520 (still-image slot)
if (*(uint8_t *)(p + 0x5C))              ; bFilmSimulationModeTagExist
    sel = *(uint16_t *)(p + 0x5E);       ; usFilmSimulationMode (tag 0x1401)
else
    sel = *(uint8_t *)(*(uint32_t *)0x40D65418 + 7);  ; stock nXFilterSelect
```

- **Exact bytes:** the read is `0x4022A6F4` (`E5D33007`, file `0x22A6F4`); the mapping
  entry is `0x4022A6F8..0x4022A7E0` (file `0x22A6F8..0x22A7E0`). The extra load/branch
  needs a code cave or a short trampoline; the cave address must be chosen by the builder
  (do not overwrite another function's extent).
- **Preserve:** `r4`, `r5`, `lr`, `sp`; do not disturb the 14-entry table copy at
  `0x4022A7E8`; keep the tail call to `0x402298E0`.
- **Failure modes:** the tag-0x1401 encoding may not equal `nXFilterSelect`, so this can
  show the wrong icon (prerequisite §5.0); a wrong pointer slot (`0x40E0F51C` vs
  `0x40E0F520`) may read an unrelated object; a fault after handoff → boot loop (H13 S2).
- **Stock fallback:** yes — the `+0x5C` gate falls back to the existing `[psViewEffect+7]`
  path when the tag is absent, exactly as stock.
- **Scope cost:** this changes the *liveview/FilmCameraMode* sub-LCD too (the same drawer
  is used there). If `usFilmSimulationMode` is stale while shooting, the sub-LCD could show
  the last photo's sim instead of the current selection. **This is the main reason Option A
  is preferred.**

### 5.3 Option C — largest: reuse the normal-playback FSIM drawer on the sub-screen

Replace the lever path's sub-LCD draw with `PlaybackOsdMainDrawIconFilmFilterType`
(`0x40508FB0`, file `0x508FB0`) or its 14/13-entry tables, driven by the photo's
`usFilmSimulationMode`. This reuses the known-correct playback mapping.

- **Exact bytes:** the insertion site is UNKNOWN (blocked on (a)); the drawer entry
  `0x40508FB0` and the PLAY/FSIM table sites `0x40509038..0x405091E8` are known.
- **Preserve:** the sub-LCD draw ABI; the icon layer/type constants `(6, 0x53)` vs
  `(0x11e, slot, resource)` differ between the two drawers, so the layer/slot arguments
  must be re-derived.
- **Failure modes:** largest attack surface; wrong layer constants → invisible or misplaced
  icons (cosmetic) or a fault; a post-handoff fault → boot loop.
- **Stock fallback:** only if the new path explicitly falls back to the old drawer when the
  tag is absent.

**Ranking.** Option A (call-site, stock fallback) is smallest and safest **once (a) is
resolved**. Option B is the fallback when the call site cannot be isolated; it is byte-pinned
but touches the shared liveview drawer. Option C is the cleanest semantics but the largest
and riskiest.

---

## 6. Evidence index (exact VAs / file offsets)

| Item | VA | File offset | Evidence |
|---|---|---|---|
| Lever check | `0x401F03A4` | `0x1F03A4` | `"Film Lever Data check"` |
| Silego callback | `0x405E2954` | `0x5E2954` | calls `0x401F03A4` at `0x405E2980`; stores at `0x405E29A0` |
| Lever event slot | `[0x40F12590+0x34]` | `0xF12590+0x34` | `str r2,[r3,#0x34]` |
| `FilmFilterSubLcdDrawer` | `0x4022A5A4` | `0x22A5A4` | reads `psViewEffect+7`; maps `0x10..0x23`; else 0 |
| `psViewEffect` pointer slot | `0x40D65418` | `0xD65418` | loaded at `0x4022A5A8`/`0x4022A6F0` |
| `FilmFilterSubLcdDrawer` draw | `0x4022A9EC` | `0x22A9EC` | `b 0x402298E0` |
| `FilmCamModeDrawer` | `0x404B25B0` | `0x4B25B0` | calls drawer at `0x404B26FC` |
| `FilmCameraMode` main | `0x404341C4` | `0x4341C4` | counter/number drawer (no photo) |
| `ViewOsdSubDrawFilmSimulatio` | `0x4043B580` | `0x43B580` | clamp >13→0; 14-entry table |
| FSIM icon table | `0x40B957C0` | `0xB957C0` | 14 × `FIC\FSIM\*.PNG`; [0]=PRO |
| `PlaybackOsdMainDrawIconFilmFilterType` | `0x40508FB0` | `0x508FB0` | PLAY/FSIM table; [0]=PROVIA |
| Playback call site | `0x405622A4` | `0x5622A4` | production caller |
| `PB_VideoParse` | `0x4054547C` | `0x54547C` | tag `0x1401` → `+0x5E` |
| tag-`0x1401` read | `0x40545994`–`0x405459D0` | `0x545994`–`0x5459D0` | `memcpy` 2 B → `+0x5E`; flag `+0x5C`=1 |
| PB EXIF-info dump | `0x4068302C` | `0x68302C` | field names/offsets at `0x4068342C/3C` |
| PB-info globals | `0x40E0F51C`, `0x40E0F520` | `0xE0F51C`, `0xE0F520` | parser vs dump pointer slots (alias PROVISIONAL) |
| Backdoor checksum range | `[0x40E37C00,0x40E38274)` | `0xE37C00..0xE38274` | T-336 §3.4; patches are outside |

---

## 7. Negative results, limits and blind spots

- **Scoped negatives.** "No direct caller" means: over the whole aligned A32 slice, direct
  `B`/`BL`/`BLX(imm)` targets, LDR-literal pool words, and MOVW/MOVT/ADR word-level scans
  did not resolve the lever event to a UI mode or to either drawer. Blind spots: `BX`/
  `BLX Rn` (computed targets), table-dispatched indirect calls, runtime-registered
  function pointers, Thumb, and any stage outside the APP slice. The index itself records
  only direct `BL`/`BLX(imm)` edges and covers 38.5 % of bytes, so "0 callers" is never
  "never called".
- **`ViewOsdSubDrawFilmSimulatio` is probably debug-only.** Its sole static caller is the
  `command:dosd` debug handler with a hardcoded index 9, and its address appears in no
  literal table. Do not build a production claim on it without an indirect-target proof.
- **The two PB-info globals** (`0x40E0F51C` parser, `0x40E0F520` dump) are 4 bytes apart;
  the same field layout is confirmed by both, but their runtime aliasing is not. A fix
  must pick the right slot.
- **The tag-`0x1401`→selector encoding is not established.** This is the main technical
  gap for any fix.
- **`FilmCamModeDrawer`'s main screen is a counter, not a photo.** This is why the
  FilmCameraMode candidate does not cleanly match the owner's description; the lever state
  may be a different mode that reuses the drawer.

---

## 8. Self-check

1. **Bytes/operands/ranges** — every asserted word and table is checked by
   `t340_filmsim.py --check` (0 failures); ranges are `[start,end)` and end-exclusive.
2. **Branch targets** — `bl 0x401F03A4` from `0x405E2980`: word `0xEBF03687`,
   `imm24<<2 = 0x3C0DA1C`, signed → `−0x3F25E4`, target `0x405E2988 − 0x3F25E4 =
   0x401F03A4`; capstone and the raw word agree. The tail-call targets
   `0x402298E0`/`0x401FF348` come from the decoded `B` words.
3. **Value flow** — tag `0x1401` → `PB_info+0x5E` (2-byte `memcpy`), flag `+0x5C`;
   `nXFilterSelect` (`+7`) → mapping → icon index. Runtime pointer gaps: `psViewEffect`
   (`0x40D65418`) and the two PB-info slots are data-flow targets, not proven live values.
4. **Alternative interpretation** — the lever state could be a mode other than
   FilmCameraMode, or the drawer could be a third function; both are stated as
   falsifiers, not ruled out.
5. **Label fit** — (a) is INCONCLUSIVE because the lever→UI link is UNKNOWN; (b) is PASS
   with one PROVISIONAL edge; (c) is PROVISIONAL because the mechanism is conditional on
   the unresolved link. No PASS is claimed beyond the scripted checks.

---

## 9. Handoff

**Claims:** C340-1…C340-8 (§1–§4). **Grades proposed** (lead promotes): C340-1, -2, -3,
-4, -5 CONFIRMED; C340-6 PROVISIONAL; C340-7 UNKNOWN/INCONCLUSIVE; C340-8 PROVISIONAL.

**Report:** `research/disassembly/T-340-film-lever-smallscreen-filmsim.md`.
**Scripts:** `scripts/disassembly/t340_filmsim.py` (`--check`), `t340_dis.py`,
`t340_addrrefs.py`.

**Remaining uncertainty:** the lever-event consumer; the tag-`0x1401`↔selector encoding;
the still-image PB-info alias.

**Single best next experiment:** resolve the lever event consumer statically — find the
writer of the function pointer that consumes `[0x40F12590+0x34]` (the Silego/input task's
event registration) and follow the UI mode it selects, then read the sub-LCD draw call in
that mode. If that is not in the held bytes, the fallback is an owner-gated live
observation (set a non-Provia config, shoot, press the lever) to distinguish "reads the
live config" from "reset/hardcoded 0".
