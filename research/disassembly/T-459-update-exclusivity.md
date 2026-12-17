# T-459 — update-menu exclusivity closure for the C1 site/cave: **CLOSED**

**Task:** XHF-706 (`T-459`, team XHF). **Date:** 2026-12-17. **Role:** disassembly-analyst. **Mode:** static, offline, read-only. No camera, USB, flash, execution, build, Linear/Notion write, or firmware bytes committed.

**Question (falsifiable, from the held bytes):** does any path in the firmware-update flow (menu entry → staging → verify → version compare → confirm/cancel screens → flash engine → post-update termination/reboot) enter the C1 site `0x4020F76C` (the FSIM preview tail, patched to `b 0x40E38274`) or the cave `0x40E38274`? Can the patched code's own calls reach or interfere with the update path? Does the update flow ever satisfy the C1 gate (screen `0x2050` + PB section/family set + PB-mode byte `== 5`)?

**Inputs / reproduction:**

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (verified by `xhalf.load_slice("app")`, fail-closed) |
| C1 design | T-455 `research/patches/T-455-c1-design.md` at `d9b91c0` / `bc5ff82`: site `0x4020F76C` → cave `0x40E38274` (53 words / 212 B; 216 B with site); gate screen `0x2050`, `pb=*(0x40E0F514+8)`, `(pb>>20)==0x413`, `ldrh [pb+6]∈{0x8000,0x310,0x500,0x501,0x502,0x503}`, `ldrb [*(0x40E0F514)+0x886]==5`; pass calls `PB_DrawFilmSimuFilter 0x405621D4`, any refusal tails stock `0x402093CC` |
| Update-path maps | T-404 `research/disassembly/T-404-corrupted-gate-map.md` (SetupBootFwUpdate refusal/staging/verify/version order); T-405 `T-405-install-verifier-map.md` (Linux AbilityWiFi RSA verifier, outside the APP); T-406 `T-406-flash-handoff-map.md` (post-confirm chain + CardUpdate engine); T-402 plan `research/plans/2026-12-13-t402-flash-plan-rev4.md`; T-431 `T-431-confirm-cancel-census.md`; T-435 `T-435-button-card-census.md` |
| Screen-state / context | T-450 `T-450-h12-read-targets.md`; T-454 `T-454-osd-ordering-map.md`; F119 / Checkpoint 4 (CodeSentry region context); Failure X125 (`XHF-705`, RAM-test route retired; flashed path direction) |
| Task script | `scripts/disassembly/t459_update_exclusivity.py` — SHA-256 `499c28fb411034e4537e6936fb5c06cbb63eb4a4b47febd05695359918ab2085` |
| Reproduction | `.venv/bin/python3 -u scripts/disassembly/t459_update_exclusivity.py --check` → **119 PASS, 0 FAIL** (exit 0); slice hash/size mismatch prints `BLOCKED`, exit 2 |

All ranges are `[start, end)`, end-exclusive. VAs use the repository's PROVISIONAL image-local mapping `VA = 0x40000000 + APP file offset`; BSS slots (`>= 0x40E38400`) are runtime addresses outside the image. T-425 was inspected and is the T-424 RAM-sweep refusal diagnosis (REQ-clobber ownership), not the firmware-update menu path; it has no bearing on this closure.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **Update-flow census vs site/cave** | **CLOSED for the update-flow actions.** No update-flow action segment's direct-call closure (all conditional branches, switch tables resolved, known indirect callback edges added) contains `0x4020F76C`, `0x40E38274`, or any preview-chain function (`0x4020F70C`, `0x402093CC`, `0x402296E0`, `0x402294D4`, `0x405621D4`, `0x40561F64`, `0x4020A164`, `0x4020A37C`, `0x402D75B0`, `0x404BE688`, `0x4044520C`). Whole-slice direct-branch and literal scans find zero branches/pointers to site or cave; the only direct callers of `0x4020F70C` are `{0x4041CDCC, 0x404BE70C, 0x404BE85C, 0x404BE9E0}` and of `0x404BE688` is `0x4044A1B0` — none in any update-flow action closure. §1–§2 | **CLOSED (static bytes + closures)** |
| **Screen-state / gate exclusivity** | Update-flow screens are **`0x3000`** (SetupMenu), **`0x3140`** (BootFwUpdate offer), `0x3002` (stub handler), and adjacent USB/exit transitions `0x8000` / `0x2000` / `0x1006`; none is `0x2050`. Update-action closures contain **no `movw #0x2050`**, no literal `0x2050`, no screen-`0x2050` store site (`0x404183F8`, `0x40418484`, `0x40422D9C`) and no screen-`0x2050` writer function (`0x40417E6C`, `0x40421250`). The C1 gate's first condition (`screen == 0x2050`) is false for every update-flow state; PB state is not relied on (update-action closures reference no PB block slot `0x40E0F51C`, PB object `0x413DA2D4`, or mode byte `0x40E667A2`; only the PB base pointer is read in UI-para dispatch at `0x404510B8`). §3 | **CONFIRMED (bytes)** |
| **Reverse check (patched code vs update path)** | Patched-code closure (`PB_DrawFilmSimuFilter 0x405621D4`, converter `0x40561F64`, FSIM drawer `0x402294D4`, stock tail `0x402093CC`, `0x402296E0`, `0x402D75B0`, `0x401FA4E8`, `0x401FA5F4`; 211 functions / 12,670 instructions / 25 indirect sites) contains **no update-flow entry or instruction**, no update-state / screen-slot / PB-gate literal, no screen-`0x2050` store, and no `movw #0x2050`. Any refusal path takes stock `0x402093CC`; the gate cannot pass in any update-flow state. §4 | **CONFIRMED (bytes + closure)** |
| **Exit boundary** | The update handler has a menu-close/reset arm (`F0000012`/`F0000032` at eStage 1 or 8): `0x404991E0 → 0x40492EA4 → ViewMenuReturnToMain 0x40218224 → EnterUIViewGroup 0x404250A4`; EnterUIViewGroup stores screen **`0x2000`** at `0x40425628` before its ViewCreate call at `0x404256A4` and never enters `0x2050`. This is an **exit from the update flow to normal capture UI**, not an update action; any later normal-UI preview draw is outside the update flow and gate-false. §5 | **CONFIRMED (bytes); scope boundary stated** |
| **Verdict** | **CLOSED** — the update-flow path never enters the site or cave; the stock `2.00.06` reflash remains reachable under all C1 behaviors (worst case: wrong/cosmetic content on screen-`0x2050` draws only). **No stop-condition entry found.** §6–§7 | **PASS / CLOSED** |

**One sentence for the lead:** the update flow (SetupMenu version-up item, BootFwUpdate offer handler, staging/verify/version gate, confirm/cancel screens, CardUpdate flash engine, post-update termination, and the WiFi-OTA variant) never calls the preview chain or stores screen `0x2050`, every update screen is in `{0x3000, 0x3140, 0x3002, 0x8000, 0x2000, 0x1006}` (never `0x2050`), and the patched cave/stock-tail closure reaches no update entry or update state — so update-menu exclusivity is **CLOSED** and the gating condition for the flashed C1 image build is met.

---

## 1. C1 site, cave, and the only entry edges (stock bytes)

| Fact | Evidence (script-asserted) |
|---|---|
| Site word stock `b 0x402093CC` | `[0x4020F76C,0x4020F770) = 0xEAFFE716`, branch target `0x402093CC`; preceding `pop {r3,r4,r5,lr}` at `0x4020F768` (`0xE8BD4038`); dispatcher prologue `push {r3,r4,r5,lr}` at `0x4020F70C` (`0xE92D4038`) |
| Cave stock is zero pad | `[0x40E38274,0x40E38400)` = 396 zero bytes; `0x40E38274` outside indexed function ranges; last indexed function ends at `0x40E38274` |
| No direct/pointer entry | Whole-slice A32 any-cond + Thumb-2 BL/BLX direct-branch scan to `0x4020F76C` = `[]`; to `0x40E38274` = `[]`; literal words equal to either = `[]` |
| Site entry is fallthrough from `0x4020F70C` | Direct BL/BL/BLX-imm callers of `0x4020F70C` = exactly `{0x4041CDCC (FUN_4041AB6C), 0x404BE70C, 0x404BE85C, 0x404BE9E0 (DrawPreviewInfoEx 0x404BE688)}`; direct caller of `0x404BE688` = `0x4044A1B0` |
| Gate operands | Screen slot `[0x40E65950+0x1008]` = `0x40E66958`; stock router reads it at `0x404DB324/28`; stock screen-`0x2050` compare `movw r6,#0x2050` @`0x4046E320`; PB base `0x405621D8` pool `0x40E0F514`; PB slot initialisers `[0x40E0F514]=0x40E65F1C`, `[+4]=1`, `[+8]=0x413DA2D4`; mode read `ldrb r3,[r3,#0x886]` @`0x40562220`, `cmp r3,#5` @`0x40562224`, `movne r0,#1` @`0x40562228`; PB mode byte VA `0x40E65F1C+0x886=0x40E667A2`; `PB_DrawFilmSimuFilter` calls converter `0x40561F64` @`0x40562214` and tails FSIM leaf `0x402294D4` @`0x4056226C` |

The T-455 design patched site is `b 0x40E38274` (the stock site word replaced) and the cave executes the screen-`0x2050` gate before anything else; any refusal pops and branches stock `0x402093CC`. The stock-slice facts above tie the design's gate constants to the actual slot/PB/mode instructions.

---

## 2. Update-flow census: every segment, every function class checked

The script walks each action root with A32 direct branches, conditional paths, switch tables resolved, and fixed indirect edges (`0x40498CD8→0x4047B580`, `0x404C06B8→0x404C04D4→0x4058E314`, `0x400BBF50→0x400BC404` for sel `0x16`). Each segment reports closure size and zero intersection with the preview chain.

| Segment | Roots / update-flow functions | Closure (funcs / insns / indirect sites) | Preview-chain hits |
|---|---|---:|---:|
| Menu entry | `SetupMainMenu_Enter 0x404928F0`, wrapper `0x4049A8B0`, `SetupMenuBasicInit 0x4048A88C` | 30 / 3,464 / 5 | **0** |
| Item creator / dialog | `SetupMenuVersionUpCreator 0x4048680C`, dialog builder `0x40486608` | 60 / 2,739 / 6 | **0** |
| Drawer dispatch + all stages | `SetupMenuVersionUpDrawer 0x4047B580` → `0x4058E380`, `0x4058E69C`, `0x4058E990`, `0x4058EBD0`, `0x4058EFCC`, `0x4058F254`, `0x4058F9FC` (`0x405ACB88` close icon) | 435 / 29,426 / 99 | **0** |
| Handler state 1 (staging + verify + version compare) | `0x40498E48`: copy `0x401316B8`, verify `0x40583FC0→0x404CA1DC`, version gate `0x40485F08`, parse `0x405AE6E4` | 777 / 49,408 / 205 | **0** |
| Handler state 2 (confirm) | `0x40499024`: second version gate, stage 3 transition | 130 / 6,939 / 20 | **0** |
| Handler state 3 (install + post-update) | `0x404990A8`: install wrapper `0x40485D00`, post-update wait/power path `0x40125138`, `0x401251B4` | 549 / 27,420 / 252 | **0** |
| Cancel path | `0x40498CD8` (`F6000033`), `0x40479A34` cancel, `0x4047CDEC` return, `0x4058F9FC` CancelDrawer | 483 / 30,476 / 106 | **0** |
| BootFwUpdate offer handler | `0x4048A278` (sets screen `0x3140`), `0x4048A2F0` (event `F6000031`), `0x405AE02C` (copy+verify+parse) | 772 / 46,891 / 279 | **0** |
| Verify / version chain | `0x40583FC0`, `0x404CA1DC`, `0x40485F08` | 435 / 28,365 / 108 | **0** |
| Install wrapper | `0x40485D00`, `0x405AEDAC`, `0x405ADE18`, helpers `0x405F94B4`, `0x405F94C0` | 384 / 22,731 / 213 | **0** |
| Flash engine | `0x405F9B04`, `0x405F9794`, `0x405F8FDC`, `0x405EFDDC`, `0x405EF114`, `0x405F99F4` | 7 / 714 / 105 | **0** |
| Post-update termination | `0x40125138`, `0x401251B4` (`[SP5K_POWER_OFF]` path → `0x4004186C`) | 147 / 6,603 / 19 | **0** |
| WiFi-OTA variant | `0x404869CC`, `0x40486BE0` (calls `0x40485D00`) | 928 / 54,647 / 325 | **0** |

Sanity checks: state-1 closure contains `0x40583FC0` and `0x40485F08`; state-3 contains `0x40485D00`; install wrapper contains `0x405ADE18`; boot offer contains `0x405AE02C`; drawer closure contains all seven stage drawers. The switch tables used by the walker were re-asserted from bytes: state table `0x40498E34` = `[0x40498E48,0x40499024,0x404990A8,0x404992E0,0x404991C4]`; drawer table `0x4047B604` = `[0x4047B628,0x4047B630,0x4047B638,0x4047B640,0x4047B650,0x4047B620,0x4047B648]`; `0x4049A8B0 -> 0x404928F0`.

**Load-bearing map re-checks against the slice:** `SetupMainMenu_Enter` sets screen `0x3000` (`0x4049292C/34`); `BootFwUpdate` offer sets `0x3140` (`0x4048A2B4/BC`); router `0x404D7D08..` dispatches `0x3002→0x4048A274`, `0x3140→0x4048A2F0`, `0x3000→0x4049A2C8`; BootFwUpdate handler staging/verify/parse matches T-404; the install wrapper calls `0x405ADE18` and the CardUpdate engine chain matches T-406; state-3 success calls `0x40125138`/`0x401251B4`; cancel/confirm handlers match T-431; refusal-screen attach/detach states match T-435. T-405's AbilityWiFi verifier is Linux-side (outside the APP slice) and cannot execute APP site/cave code.

---

## 3. Screen-state and PB-state census (why the gate cannot pass in the update flow)

- **Screen-ID slot:** `[0x40E65950+0x1008] = 0x40E66958` (BSS). The stock screen gate compares it to `0x2050` (`0x4046E320/324`); the C1 cave performs the same first comparison.
- **Update-flow screen states and stores (all script-asserted):**
  - SetupMenu entry: `0x40492920` loads `0x40E65950`, `0x4049292C mov r1,#0x3000`, `0x40492930 movw r2,#0x1008`, `0x40492934 strh r1,[r3,r2]`.
  - BootFwUpdate offer screen: `0x4048A2B0` loads `0x40E65950`, `0x4048A2B4 mov r1,#0x3140`, `0x4048A2B8 movw r3,#0x1008`, `0x4048A2BC strh r1,[r2,r3]`.
  - Update router: `0x404D7D08..0x404D7D50` reads `0x40E66958` and dispatches `0x3002`, `0x3140`, `0x3000` (none `0x2050`); `0x4048A274` is a `bx lr` stub.
  - Adjacent USB attach from the refusal state (T-435 re-asserted): mode leaves SetupMenu (`0x404D5D58/5C` zeroes the screen ID) then `0x405C9C2C mov r1,#0x8000`, `0x405C9C38 strh`; detach/exit lands `0x2000` (`0x40425620/28`) or `0x1006` (`0x40576930/38`).
  - **No update-action closure contains `movw #0x2050`, no loaded literal `0x2050`, no screen-`0x2050` store instruction (`0x404183F8`, `0x40418484`, `0x40422D9C`) and no screen-`0x2050` writer function (`0x40417E6C`, `0x40421250`).** The update screen set is `{0x3000, 0x3140, 0x3002, 0x8000, 0x2000, 0x1006, 0x0000 on leave}` — all `!= 0x2050`.
- **PB state:** PB initialisers are static (`[0x40E0F514]=0x40E65F1C`, `[+8]=0x413DA2D4`); PB object fields are BSS/RAM and may hold stale prior-photo data during the update flow. The closure therefore does **not** assume PB is zero: update-action closures reference no PB block slot (`0x40E0F51C`), no PB object (`0x413DA2D4`) and no mode byte (`0x40E667A2`); the only PB-base literal in the union is `0x404510B8` (`UI-para dispatch` reading `[0x40E0F514]`), not `+8` or `+0x886`. Even if stale PB family/mode fields would satisfy those predicates, the screen-ID condition alone rejects every update-flow state.
- **C1 fallback:** any refusal in the cave pops `{r0,r1,r2,lr}` and branches stock `0x402093CC` (the site's original target), so even a hypothetical entry on a non-`0x2050` screen yields stock behavior.

---

## 4. Reverse check: patched code's own calls cannot reach or interfere with the update path

- **Patch closure roots:** `PB_DrawFilmSimuFilter 0x405621D4`, converter `0x40561F64`, FSIM drawer `0x402294D4`, stock tail `0x402093CC`, `0x402296E0`, `0x402D75B0`, `0x401FA4E8`, `0x401FA5F4`; closure = **211 functions / 12,670 instructions / 25 indirect sites**.
- **No update entry/state:** zero intersection of closure functions **and executed instruction addresses** with `UPDATE_ENTRIES` (menu entry, creator/drawer/handler, state bodies, cancel/confirm callbacks, BootFwUpdate offer, staging, verify, version gate, install wrapper, request builder, engine, post-update, WiFi-OTA). Loaded literals contain none of `{0x40E65950, 0x40E66958, 0x40E6696F, 0x413B7828, 0x413B874C, 0x413E1440, 0x413E4AC0, 0x40E0F51C, 0x413DA2D4, 0x40E667A2}`; no screen-`0x2050` store instruction and no `movw #0x2050`.
- **Gate state incompatibility:** the cave's first predicate is `screen == 0x2050`; all update-flow screen values are disjoint. PB family set and mode byte can never make the gate pass on an update screen. The pass branch (`sub sp,#0x1A8`; marker `0x29`; `PB_DrawFilmSimuFilter(1,sp)`) is therefore unreachable from any update state; the fallback is stock `0x402093CC`.
- **No update-state write:** the patch closure contains no update-flow entry/globals; its effects are the OSD layer/RAM draws and the PB converter reads already mapped in T-454/T-455. It has no file, NAND, engine, or screen-ID write path.

---

## 5. Exit/reset boundary (stated plainly, scoped)

The handler `SetupMenuVersionUpHandler 0x40498A3C` has a menu-close/reset event arm (`0x404991E0` for `F0000012`/`F0000032`, only when `(ePreStg=0,eStage=1)` or `(ePreStg=1,eStage=8)`): it clears the error/UI state, calls `0x40492EA4` (`SetupMainMenu_Leave 0x40492CF0`, then tail `b 0x40218224` `ViewMenuReturnToMain`). `ViewMenuReturnToMain` calls `EnterUIViewGroup 0x404250A4` at `0x402188E0`; `EnterUIViewGroup` stores screen **`0x2000`** at `0x40425620/28` and only afterwards calls ViewCreate `0x40422F28` at `0x404256A4`. (T-435's detach/enter transitions likewise target `0x2000`/`0x1006`.)

- This arm **exits the update flow to normal capture UI**; it is not one of the update actions (staging/verify/compare/confirm/cancel/flash/post-update) and never writes screen `0x2050`.
- A broad static closure of this exit arm does contain normal-UI preview functions (4,876 functions / ~386k instructions); that is post-exit normal UI, not the update path. At the moment of exit the screen mode is `0x2000`, and the cave gate is false; any later normal live-view draw through the site takes the stock `0x402093CC` fallback.
- If the lead reads "reachable" as including normal UI after deliberately leaving the update menu, that is normal UI reachability, not update-flow entry; the update actions themselves have zero preview-chain hits. The gate's screen condition still prevents the patched pass path in all non-`0x2050` live-view/normal-UI contexts.

---

## 6. Scoped negatives, blind spots, alternative interpretations

1. **Unresolved indirect calls:** the update-action closure union contains **1,742** indirect sites (function-pointer tables, `blx reg`, `ldr pc`). Explicit indirect edges used by the executed update path were resolved (`0x40498CD8→0x4047B580`, `0x404C06B8→0x404C04D4→0x4058E314`, `0x400BBF50→0x400BC404` sel `0x16`); the remaining are generic UI/OS/engine helpers. Scope: no direct branch/call/literal targets the site/cave or preview chain in any update-action closure; no update-action closure contains a screen-`0x2050` writer or `movw #0x2050`; a hidden indirect call into a gate-failing preview path would still take stock `0x402093CC` (screen gate false), so it cannot change update behavior. This is a bounded negative, not an exhaustive resolution of every indirect call in the firmware.
2. **Linux-side verify:** T-405's `AbilityWiFi` verifier runs on the Linux core/rootfs and does not execute APP code; it cannot enter APP site/cave, and it returns its verdict via IPC as mapped in T-404/T-405.
3. **Runtime values:** screen ID, PB fields and mode byte are runtime BSS values; no live values are claimed. The argument uses the update-flow store census (screens `0x3000`/`0x3140`/exit `0x2000` etc.) and the gate's screen predicate; stale PB data is explicitly allowed and cannot override the screen predicate.
4. **Corrupted-cave failure mode:** T-455 §6(c) notes a corrupted trampoline/cave would fault on site entry; the update actions never enter site/cave, so the update menu/flash path is not exposed. The exit arm leads to normal UI under screen `0x2000`; any normal-UI cave execution there would be gate-false (stock tail), outside update-flow exclusivity.
5. **No contradiction with validated findings:** F119/Checkpoint 4 concern CodeSentry region 0 and the flashed image route; this task does not touch region bytes or question F119. The T-404/T-405/T-406/T-431/T-435 maps were re-checked at their load-bearing instructions and match the current APP slice. The T-455 C1 design's cave bytes are not re-assembled here (design is frozen at `d9b91c0`); the closure checks the stock slice plus the design's gate/refusal semantics.

---

## 7. Claims, grades, next step

- **T-459-C1:** The update-flow action census (menu entry, item creator/dialog, all seven stage drawers, handler states 1–3, cancel path, BootFwUpdate offer handler, verify/version chain, install wrapper, CardUpdate flash engine, post-update termination, WiFi-OTA variant) has **zero preview-chain entry/instruction** and never enters `0x4020F76C`/`0x40E38274`. **CONFIRMED (static bytes/closures; script 119/119).**
- **T-459-C2:** Update-flow screens are `0x3000`/`0x3140`/`0x3002` (+ adjacent `0x8000`/`0x2000`/`0x1006`), never `0x2050`; no update-action closure contains a screen-`0x2050` writer, `movw #0x2050`, or literal `0x2050`. **CONFIRMED (bytes).**
- **T-459-C3:** The patched closure (PB_Draw / FSIM drawer / stock tail) reaches no update-flow entry or update-state literal and cannot satisfy the screen gate in any update state; fallback is stock `0x402093CC`. **CONFIRMED (bytes/closure).**
- **T-459-C4:** The handler exit/reset arm leaves to normal UI via `EnterUIViewGroup` (screen `0x2000`), not into the update path; any post-exit normal-UI preview execution is gate-false. **CONFIRMED (bytes); boundary scope stated.**

**Remaining uncertainty:** unresolved indirect sites (1,742 in update closures; bounded by direct-scan + screen-gate argument), unobserved runtime screen/PB/mode values (not needed for the store-census conclusion), and the T-455 R1 layer-visibility residual (unrelated to update-menu exclusivity; carried by T-455).

**Single best next step:** independent validation of this closure (re-derive the segment closures and gate/screen census on the same APP slice), then — on the validator's pass — proceed to the Tier-1 C1 mod image build on the T-402 two-file scheme, with the build's own round-trip/diff/verifier checks and the subsequent owner signing / flash-readiness review. No live work, build, signing, or flash is performed or licensed by T-459.

---

### Handoff self-check

1. **Bytes/operands/ranges:** every cited word/instruction/slot is asserted by `t459_update_exclusivity.py --check` (**119 PASS, 0 FAIL**) on the hash-verified APP slice; all ranges end-exclusive; screen/PB/cave addresses checked; site/cave branch/literal scans are whole-slice and scoped.
2. **Branch/CFG:** switch tables `0x40498E34`/`0x4047B604` and all segment roots verified; closures follow conditional branches and direct calls; preview-chain intersection is checked against both function-entry and instruction-address sets; the 1,742 unresolved indirect sites and the exit/reset boundary are explicitly disclosed rather than hidden.
3. **Source→destination/value flow:** gate slots/PB initialisers/mode byte verified from bytes; update screen stores verified; the cave's refusal fallback to stock `0x402093CC` and the patched closure's no-update-entry/no-update-state result are checked; no runtime value is assumed.
4. **Alternative interpretation:** the exit/reset arm's normal-UI closure and stale-PB runtime possibility are stated; the closure does not claim exhaustive indirect resolution or whole-program proof; the scope is the update-flow actions + gate-state separation.
5. **Labels/stop conditions:** **CLOSED** fits the demonstrated update-action isolation and gate-state census; no update-flow entry into site/cave was found; no slice mismatch, no validated-finding contradiction, and no stop condition fired. Bytes remain out of git; only this report and the task script are committed.

**Script:** `scripts/disassembly/t459_update_exclusivity.py` (`119 PASS, 0 FAIL`; hash-gated, read-only).
