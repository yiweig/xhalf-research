# T-454 — OSD strip `0x41317AC4` ordering vs the FSIM drawer: **C1 VIABLE**, C2 still dead

**Task:** XHF-700 (`T-454`). **Date:** 2026-12-16. **Mode:** static, offline, read-only. No camera, USB, live work, build, Linear writes, or firmware modification.

**Question (falsifiable):** map `ViewMenuOsdSubFilmMenuDraw 0x402296E0`'s OSD strip object `0x41317AC4` (12-slot resource/item order, layout geometry, selector indexing) against the FSIM drawer `0x402294D4` and `psViewEffect[+6]`/`+3`, then decide: (C1) whether the T-453 C1 reroute (`0x4020F76C -> PB_DrawFilmSimuFilter`) draws the same film-sim icon/layout; (C2) whether the preview-selector and FSIM index domains admit a total translation; what shared-screen-`0x2050` reachers exist; and whether the `0x1A8` scratch frame fits `ViewRealTimeThread`'s stack.

**Inputs / reproduction:**

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`, loaded fail-closed through `xhalf.load_slice("app")` |
| Script | `scripts/disassembly/t454_osd_ordering_map.py` |
| Reproduction | `.venv/bin/python3 -u scripts/disassembly/t454_osd_ordering_map.py --check` → **427 PASS, 0 FAIL** (exit 0). Hash/size mismatch prints `BLOCKED` and exits 2 |
| Tools | repository `scripts/analysis/xhalf.py` (hash gate, address translation, `branch_target`, literal-pool decoder), capstone 5.0.7 ARM A32 little-endian; aligned-address direct `B/BL` scans for xref counts |
| Prior map | T-453 (`research/disassembly/T-453-snap2-resite-map.md`, `scripts/disassembly/t453_snap2_resite.py`), T-340/T-343/T-344/T-379, T-451 live fold |

All ranges are `[start, end)`, end-exclusive. VAs are the repository's PROVISIONAL image-local mapping `VA = 0x40000000 + file_offset`. A failed check is a `FAIL`; arithmetic or branch facts below are mechanically checked by the script.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **C1 visual/layout equivalence** | **C1 VIABLE** for canonical indices 0..12: stock `0x402093CC -> 0x402296E0 -> 0x401FA4E8` and PB `0x405621D4 -> 0x402294D4 -> 0x402ACFC4` select from the **same FSIM PNG family/order**, draw into the **same target buffer** `[0x412c516c+0x23c]`, with the **same rect** (`stride 0x1e0`, `height 0x280`, enabled byte 1, alpha `0x64`), **same dest** (`x=0x45`, `y=0x280-0-0x68=0x218`), **same layer `0x14`** band/color sequence, and same fallback structure. The stock path additionally executes layers `0x13,0x12,0x11,0x10,0x13`; whether those are visible/redundant under layer `0x14` is UNKNOWN (remaining visual caveat). §5 | **PASS / C1 VIABLE (static); live visual check outstanding** |
| **C2 selector-domain translation** | **C2 DEAD / not resurrected.** Preview selector `n∈0..9` maps to strip column `n+1`; FSIM drawer index `I∈0..12` maps to the same canonical icon list only with a non-identity AR block (`n=8` uses live `psViewEffect[+3]`; `I=8..11` are explicit AR_S/Y/R/G; `n=9` is I=12). Raw C2 writing `I` into `[0x412c5458]` (selector domain) misdraws `I=8..11` and is OOB for `I>=11`; there is no total valid translation in the specified patch. §6 | **FAIL / C2 DEAD** |
| **Shared screen `0x2050` reachers** | Screen `0x2050` is not lever-only: **five definite reacher families** reach C1 (live screen-`0x2050` draw; `0x2051→0x2050` in `FUN_4046e554`; message arms `F0000022`/`F4000035`/`F4000060` → `DrawPreviewInfo(1,4-or-1,0)`; screen `0x2051` message handler `0x404d7e7c → 0x40417e6c`, messages `F0000046/F0000047` → set screen `0x2050` + post `F4000035`; plus a second `0x2051→0x2050` arm at `0x404d8784`). Several other callsites are excluded by the screen gate (`0x2010`, `0x2100`, mode `0xa`, pre-transition `FUN_40421250`). §7 | **CONFIRMED (direct bytes/branches); gate behavior depends on runtime screen ID** |
| **`0x1A8` stack headroom** | **PASS / fits comfortably.** `ViewRealTimeThread` gets a `0xF00`-byte (3840 B) stack from `FUN_40041138`/`0x4000C378`. Measured static frames on the C1 chain: thread 48 B + `DrawPreviewInfoEx` 32 B + cave 440 B (`push 16 + sub 0x1A8`) = 520 B before `PB_Draw`; PB draw adds 24 B then tail-branches to `0x402294D4` (56 B). Even a generous `0x500`-byte callee allowance gives ~1800 B < 3840 B (>~2 KB remaining; ~3.2 KB before callees). Frame sizes stay 8-byte aligned. §8 | **PASS (static frame accounting); interrupts/ticks not enumerated** |

**One sentence for the lead:** the C1 reroute is statically viable as a same-icon/same-rectangle/same-layer-0x14 redraw using the photo's PB-derived FSIM index (with lower-layer clears and advanced-index/no-icon behavior as the bounded differences), C2's raw converter-index override is still dead on a confirmed domain mismatch, screen `0x2050` is shared by post-snap/transition paths that will also hit C1, and the 440-byte cave frame fits the 3840-byte `ViewRealTimeThread` stack.

No contradiction with prior validated findings was found; the T-453 conclusion that neither candidate is a pure T-379 permission re-site still stands (C1 is a new draw-reroute design, now statically viable).

---

## 1. OSD strip object `0x41317AC4`: 12 slots and their order

`0x402CEAF8` builds the BSS strip state at `0x41317AC4` (`c.pool(0x402CEAFC, 0x41317AC4)`):

```
0x402CEAF8  ...
0x402CEB10  ldr  r3,[pc,#...]        ; pool -> 0x40B37EC0 (12-word resource table)
0x402CEB3C  str  r3,[r4,#0x10]       ; cached live psViewEffect[+3]
0x402CEB40  cmp  r3,#3
0x402CEB44  ldrls pc,[pc,r3,lsl #2]  ; live AR slot jump table @0x402CEB4C
0x402CEB4C  ... 4 entries: 0x402CEB5C, 0x402CEB64, 0x402CEB6C, 0x402CEB74
0x402CEB5C  pool AR_S (0x40B2363F)    ; live +3 = 0
0x402CEB64  pool AR_Y (0x40B2365F)    ; live +3 = 1
0x402CEB6C  pool AR_R (0x40B2367F)    ; live +3 = 2
0x402CEB74  pool AR_G (0x40B2369F)    ; live +3 = 3
0x402CEB78  str  r3,[sp,#0x2c]        ; stack table index 9 = slot 9
0x402CEB84  movw r5,#0x1008
0x402CEB8C  str  r3,[r4,#8]           ; +0x08 = 0x68 height
0x402CEB90  str  r5,[r4,#4]           ; +0x04 = 0x1008 width (12 * 0x156)
0x402CEBA0  str  r0,[r4]              ; +0x00 = allocated pixel buffer
0x402CEBE8  strb r3,[r5,#0xc]         ; +0x0C = loaded flag
```

Table `0x40B37EC0` (12 words, strings verified):

| Column | Pointer | Resource | Icon |
|---:|---:|---|---|
| 0 | `0x40B236BF` | `A:\RO_RES\PNG\FIC\FSIM\SE.PNG` | SE (wrap/previous) |
| 1 | `0x40B2354A` | `...\PRO.PNG` | PRO |
| 2 | `0x40B23569` | `...\VE.PNG` | VE |
| 3 | `0x40B23587` | `...\AT.PNG` | AT |
| 4 | `0x40B235A5` | `...\CC.PNG` | CC |
| 5 | `0x40B235C3` | `...\RE.PNG` | RE |
| 6 | `0x40B235E1` | `...\CNEG.PNG` | CNEG |
| 7 | `0x40B23601` | `...\NNEG.PNG` | NNEG |
| 8 | `0x40B23621` | `...\ER.PNG` | ER |
| 9 | `0x40B2363F` (base) | `...\AR_S.PNG` | **AR_live** (overwritten by live `+3` jump table) |
| 10 | `0x40B236BF` | `...\SE.PNG` | SE |
| 11 | `0x40B2354A` | `...\PRO.PNG` | PRO (wrap/next) |

The live AR slot is also refreshed by `0x402D75B0` before the stock draw: `movw r2,#0xc06` (9 × `0x156`), `bl 0x402ACFC4` @`0x402D761C`; `str r4,[r5,#0x10]` @`0x402D7620`. The AR_Y/R/G source table is `0x40B39EB8 - 0xEEC = 0x40B38FCC` (entries `0x40B2365F/0x40B2367F/0x40B2369F`). The 12-column strip is `12 × 0x156 = 0x1008` wide, `0x68` high, and the pixel allocation/memset length is `0x1008 × 0x68 × 4 = 0x1A0D00` (`movw`/`memset` @`0x402CEB84..0x402CEBA4`).

---

## 2. Canonical preview selector → strip column

`0x4020A164` reads the live `psViewEffect` pointer from `[0x40D65418]` (`0x4020A16C` pool), reads `[+9]` @`0x4020A178`, and for menu type 0 (`[+9]==0`, the FSIM path) reads `[+6]` @`0x4020A234`; it stores the normalized selector `n` into `[0x412C5458]` (`0x4020A368..0x4020A36C`). `0x4020A37C` calls it (`bl 0x4020A164` @`0x4020A3C0`), loads `[0x412C5458]` (`0x4020A3C4`), computes `n+1` (`add r2,r2,#1` @`0x4020A3CC`), multiplies by the layout width `0x156` (`movw r3,#0x156` @`0x4020A3A0`; `mul r2,r3,r2` @`0x4020A420`), and stores `[0x412C5454] = 0x156 × (n+1)` (`0x4020A424..0x4020A428`).

Because column 0 is a wrap SE, the canonical selector range `n=0..9` maps to **column `n+1`**:

| Selector `n` (`psViewEffect[+6]`) | Column `n+1` | Icon drawn |
|---:|---:|---|
| 0 | 1 | PRO |
| 1 | 2 | VE |
| 2 | 3 | AT |
| 3 | 4 | CC |
| 4 | 5 | RE |
| 5 | 6 | CNEG |
| 6 | 7 | NNEG |
| 7 | 8 | ER |
| 8 | 9 | AR_live (from live `psViewEffect[+3]`: AR_S/Y/R/G) |
| 9 | 10 | SE |

`0x4020F70C` clamps live `[+6] > 9 → 0` @`0x4020F750..0x4020F75C` before tail-branching `0x402093CC` @`0x4020F76C`.

---

## 3. Stock draw path `0x402093CC → 0x402296E0`

- `0x402093CC` chooses layer `0x14` (`mov r0,#0x14` @`0x40209438`, `bl 0x401FF9D4` @`0x4020943C`), then executes **6** `bl 0x401FF9D4` layer selects in sequence **`[0x14, 0x13, 0x12, 0x11, 0x10, 0x13]`**, **5** color calls to `0x402A4458` with args `(0,4,0,4)`, and **6** band calls to `0x401FB8B0` (`r3=0x70`, stack `[0]=0x1e0`, `[4]=0`, `[8]=0`; e.g. `0x40209464..0x40209478`). It then calls `0x402D75B0` @`0x402095B0` (refreshes AR slot at strip x `0xc06`), loads the layout offset `[0x412C5454]` into `r0` (`0x402095B4..0x402095BC`), and calls `0x402296E0` @`0x402095C4`.
- `0x402296E0` (`push {r4,r5,lr}`) selects layer `0x14` again (`0x40229750/54`), builds the same rect: `[sp+0x10]=target buffer from [0x412c516c+0x23c]`, `[sp+0x14]=0x1e0`, `[sp+0x18]=0x280`, `[sp+0x1c]=1` (`0x4022970C..0x40229748`), stack args for `0x401FA4E8`: width `0x156`, height `0x68`, source x = `r5` (layout offset), source y = 0 (`0x40229758..0x4022976C`), destination `x=0x45` (`0x40229778`), destination y derived inside `0x401FA4E8`: `y = 0x280 - r2(0) - height(0x68) = 0x218` (`rsb r6,r2,#0x280` @`0x401FA528`, `rsb r6,sl,r6` @`0x401FA52C`), alpha `0x64` (inside `0x401FA4E8`). Direct path `bl 0x401FA4E8` @`0x4022977C`; fallback (buffer absent) `bl 0x401FA5F4` @`0x402297B4` with the same `0x68/0x156` and `x=0x45` values.

---

## 4. PB / FSIM drawer `0x405621D4 → 0x402294D4`

- `PB_DrawFilmSimuFilter 0x405621D4` pushes 6 regs, calls converter `0x40561F64` @`0x40562214` (requiring the `0x29` marker and producing the PB index at scratch `+0x1A0`), reads `[scratch+0x1a0]` @`0x4056221C`, checks `<=0x28` @`0x40562230`, maps through table `0x40BD5984` (+0x82 identity 0..12; T-453 §4) and tail-branches `0x402294D4` @`0x4056226C` (`r1 = mapped icon index`, `r2=0`). In mode mismatch (`[0x886]!=5`) it exits at `0x4056222C` before the drawer. For index `>0x28` it returns at `0x40562234`.
- `0x402294D4` selects layer `0x14` (`0x40229508/0C`) and executes **only one** background band pair: `0x402A4458(0,4,0,4)` @`0x40229520` and `0x401FB8B0(0,0,0; 0x70; stack 0x1e0,0,0)` @`0x40229544` (same arguments as stock's layer-0x14 band; concrete insns `0x40229510..0x40229544`). Then `r5 = ([0x412c516c+0x23a] != 0) ? 0x68 : 0` (`0x4022954C..0x40229558`).
- **Index table (r4 = r1 from PB):** `r4=0..12` selects `PRO, VE, AT, CC, RE, CNEG, NNEG, ER, AR_S, AR_Y, AR_R, AR_G, SE` (`0x4022955C..0x402295C8`, pools `0x402295CC..0x40229624`, strings verified); `r4=12` via `0x402295C0`; `r4>12` falls to `0x402295C8 b 0x40229694` → `add sp,#0x28; pop {r4,r5,r6,pc}` (draws the layer-0x14 band only, no icon).
- **Destination geometry:** direct path (when `[0x412c516c+0x23c] != 0`) builds rect `[sp+0x10]=target buffer`, stride `0x1e0`, height `0x280`, enabled `1`, alpha `0x64` (`0x40229628..0x40229664`), calls `0x402ACFC4(rect, flag=r5, x=0x45, icon=r4)` @`0x4022967C`; inside `0x402ACFC4`: `y = [rect+8](0x280) - flag - [icon+0x86](height 0x68)` (`0x402ACFF8..0x402AD004`), i.e. `y=0x218` when flag=0. Fallback (buffer absent) `0x401FF348 -> 0x402ACD64`, where `0x402ACE08/0x402ACE0C` computes the same `y = 0x280 - height - flag` and `0x402ACE34` sets alpha `0x64`.
- **Flag `[0x412c516c+0x23a]`:** only writer in the slice is `0x402294B0` (`strb r0,[r3,#0x23a]` @`0x402294B4`, pool `0x412c516c` @`0x402294B0`), whose only direct caller is the L2 arm at `0x4041AB6C` (`0x4041CD70` sets `1` before `PB_DrawFilmSimuFilter`, `0x4041CD84` restores `r6`). The draw path reaches the setup only when `r6==0` (`subs r6,r0,#0` @`0x4041CD14`, `beq 0x4041CD28`, error arm `b 0x4041F86C` @`0x4041CD24`), so the restore writes 0. On the screen-`0x2050`/C1 path flag=0 → `y=0x218`.

---

## 5. C1 equivalence result — **C1 VIABLE** (bounded)

**Same:**
- Same resource family/order: stock strip table `0x40B37EC0` columns 1..10 match FSIM drawer indices 0..8,12 (see §1/§4); the only multi-resource slot is the AR family (preview column 9 uses live `+3`; drawer uses indices 8..11 explicitly).
- Same target buffer slot `[0x412c516c+0x23c]` (stock `0x4022970C`, PB `0x4022962C`).
- Same rectangle geometry: stride `0x1e0`, height `0x280`, enabled byte 1, alpha `0x64`, `x=0x45`, `y=0x218` when flag=0; same direct/fallback shapes; same layer `0x14` select and identical layer-0x14 band/color instructions (`0x402A4458(0,4,0,4)` + `0x401FB8B0(...,0x70; 0x1e0,0,0)`).

**Differences / caveats (all bounded):**
1. **Extra lower-layer sequence:** stock `0x402093CC` executes `0x13,0x12,0x11,0x10,0x13` in addition to layer `0x14` (6 bands/5 color calls); PB drawer draws only layer `0x14` (1 band/1 color call). Whether those lower layers are visible or pure clears under layer `0x14` is **UNKNOWN**; this is the remaining visible-equivalence risk. Static bytes prove the extra calls exist, not that they change pixels.
2. **Icon selection source:** stock selects the strip column from live `psViewEffect[+6]` (and live `psViewEffect[+3]` for AR); C1 selects the PB converter's photo-derived index mapped through `0x40BD5984` (identity 0..12). This is the intended lever-fix behavior; for canonical photo indices 0..12 the icon family/order/geometry match. For a PB index `>12` (advanced conversion), `0x402294D4` draws the band only (`0x40229694`), whereas stock always draws a live-selector icon; this is an advanced-path divergence, not a canonical equivalence failure.
3. **AR color:** stock column 9 refreshes from live `+3` just before drawing (`0x402D75B0`); PB index 8..11 chooses AR_S/Y/R/G explicitly from the photo's converter output. Same four AR PNGs; different selection source (photo vs live). For non-AR sims no difference.

**Verdict:** **C1 VIABLE** — statically the C1 reroute draws the same icon family at the same coordinates/size/target/layer with the same layer-0x14 band; the only unexplained visual delta is the stock extra layers `0x13..0x10`, which must be confirmed visually before deployment. This is a static viability verdict, not a claim of on-device behavior; the screen-`0x2050` gate shares post-snap/transition paths (§7) and live verification remains required.

---

## 6. C2 domain map — **C2 DEAD**

Domains (verified from the two tables):

| Index | Preview selector `n` (strip column `n+1`) | FSIM drawer `I` |
|---:|---|---|
| 0 | PRO | PRO |
| 1 | VE | VE |
| 2 | AT | AT |
| 3 | CC | CC |
| 4 | RE | RE |
| 5 | CNEG | CNEG |
| 6 | NNEG | NNEG |
| 7 | ER | ER |
| 8 | AR_live (`psViewEffect[+3]` → 8/9/10/11) | AR_S |
| 9 | SE | AR_Y |
| 10 | — (column 11 = PRO wrap if written) | AR_R |
| 11 | — (column 12 OOB) | AR_G |
| 12 | — (column 13 OOB) | SE |
| 13..0x28 | — | (FSIM drawer `0x402294D4` >12 exits 0x40229694 band-only) |

Forward preview→FSIM: `n=0..7 → I=n`; `n=8 → I=8+live(+3)` (8..11); `n=9 → I=12`. Reverse FSIM→preview selector: `I=0..7 → n=I`; `I=12 → n=9`; `I=8..11 → n=8` only with matching live AR color (not unique/injective); `I=13..0x28` has no preview column.

Raw C2 stores converter index `I` into `[0x412c5458]`, which `0x4020A3C4/0x4020A3CC/0x4020A420` treats as selector `n` to compute `x = 0x156 × (I+1)`:

- `I=0..7`: column `I+1` → same icon (identity only).
- `I=8`: column 9 → `AR_live` (live AR color, not necessarily `AR_S`).
- `I=9`: column 10 → `SE` (should be `AR_Y`).
- `I=10`: column 11 → `PRO` wrap (should be `AR_R`).
- `I=11`: column 12 → `x=0x156×12=0x1008` = strip width → OOB source read (should be `AR_G`).
- `I=12`: column 13 → `x=0x156×13=0x1122` > width → OOB (should be `SE`).
- `I=13..0x28`: column 14+ → OOB.

There is no total valid translation in the specified C2 cave; **C2 is DEAD as written.** A different patch adding an explicit FSIM→selector translation table could be designed, but that is a new redesign, not a resurrection of C2, and would inherit the same screen gate/stack caveats.

---

## 7. Shared-screen-`0x2050` reachers to C1 (site `0x4020F76C`)

C1 site is inside the FSIM branch of `0x4020F70C`; it is reached whenever a `DrawPreviewInfoEx` mode 4 or mode 1 draw passes `0x404BE75C` (mode 1 sets `[+0x13]` and continues @`0x404BE72C/0x404BE730`; mode 4's `bne` at `0x404BE738` falls through; mode `0xa` exits to `0x4042FB08` @`0x404BE758` and never reaches C1). The cave additionally gates screen ID `[0x40E65950+0x1008] == 0x2050`, `pb != 0`, `pb` section `0x413`, and family `{0x8000,0x310,0x500,0x501,0x502,0x503}`.

**Definite reachers (screen-`0x2050` is established on the path):**

1. **`FUN_4046e554` with `r4=0x2050`:** `movw r6,#0x2050; cmp r4,r6; beq 0x4046E488` (`0x4046E320..0x4046E328`) → `DrawPreviewInfo(1,4,0)` @`0x4046E4E8`.
2. **`FUN_4046e554` with `r4=0x2051`:** branch chain `0x4046E364/0x4046E36C/0x4046E370 -> 0x4046E38C`; sets screen `0x2050` at `0x4046E3A0` (`strh r6,[r2,r3]`), calls `0x40442F7C` @`0x4046E3A4`, then all continuations converge on `0x4046E488`/`0x4046E4E8` → `DrawPreviewInfo(1,4,0)`.
3. **`FUN_4041F930` message arms to `0x4041FF94`:** message IDs `F0000022` (base `F0000034 - 0x12`, `0x4041F9A8..0x4041F9C0`), `F4000035` (pool `0x4041FA08`, `beq 0x4041FF94` @`0x4041FA10`), `F4000060` (base `F40000C4 - 0x8E + 0x2A`, `0x4041FA64..0x4041FA8C`). Arm `0x4041FF94` calls `DrawPreviewInfo` @`0x40420168` with `(r0=1, r1=4 if [*(0x40D65428)+0x13]==0 else 0x4043D614()=1, r2=0)`; both mode 4 and mode 1 continue to `0x404BE75C` → `0x4020F70C` → C1.
4. **Screen-`0x2051` message handler → `0x2050` + `F4000035`:** display tick `0x404DB31C` dispatches screen high-nibble 2 (`and r3,ip,#0xf000`; `cmp ip,#0x2000`; `beq 0x404DB39C` → `b 0x404D7E7C` @`0x404DB3A0`); in `0x404D7E7C`, screen `0x2051` (`0x404D8C5C..0x404D8C64`) tail-branches `0x404D8EE4 -> 0x40417E6C` (`0x404D8EF4`). Handler `0x40417E6C` accepts messages `F0000046`/`F0000047` (`ldr F0000047`, `sub #1`, `cmp`, `bhs 0x40418440`), and `0x40418440` sets screen `0x2050` (`0x4041847C..0x40418484`) and posts `F4000035` (`0x40418488`, `bl 0x4006F330` @`0x40418498`), which reaches arm 3.
5. **Second in-handler `0x2051→0x2050` transition:** the same `0x404D7E7C` screen-`0x2051` handler arm at `0x404D83D8 -> 0x404D8784` checks screen `0x2051` (`0x404D8784..0x404D8794`), stores screen `0x2050` (`0x404D87D4..0x404D87DC`), and posts `F4000035` (`0x404D87EC`, `bl 0x4006F330` @`0x404D87F0`).
6. **Flash arm in `FUN_4041F930`:** message `F0000046` (base `F0000047 + 0x21 - 0x22`; `0x4041F9E0..0x4041FA04`) enters arm `0x40420FBC`; it loads the current screen ID (`ldrh r0,[r2,r3]` with `r3=0x1008` @`0x40421040`) and calls `FUN_4046e554` @`0x40421044`. If current screen is `0x2050`/`0x2051`, this re-enters into definite reachers 1/2; otherwise the screen gate excludes.

**Conditional (screen-gated) reachers:**
- Four direct callers of `FUN_4046e554` all load current screen `[0x40E65950+0x1008]` before the call: `0x4021F654`, `0x4041F080` (ViewMain `FUN_4041AB6C`), `0x40421044` (above), `0x404BC300` (`FUN_404BB734`). They reach C1 if invoked while current screen is `0x2050`/`0x2051`; otherwise gate excludes.
- `FUN_4046e554 r4=0x2010` (`0x4046E338 -> 0x4046E3A8`) and `r4=0x2100` (`0x4046E388 -> 0x4046E498`) reach `DrawPreviewInfo(1,4,0)`/`0x4046E4E8` but do not store screen `0x2050` (screen stays `0x2010`/`0x2100`), so the C1 screen gate excludes them.

**Excluded by inspection (no C1):**
- `FUN_40421250` (`ViewMain_Process_Snap1Key`) has `DrawPreviewInfo` calls at `0x40421478` (`r1=0xa`), `0x40421C7C` (mode 4/1), and `0x40422148` (`r1=0xa`); its screen-`0x2050` store is later at `0x40422D90/0x40422D9C`. Normal-order execution therefore has a non-`0x2050` screen at those calls; reentry while already `0x2050` would pass the gate, so this is a reentrancy caveat, not a normal path.
- Capture message-handler blocks (`0x4040B06C` for screen `0x2060`, `0x40412EF8` for screen `0x2061`, etc.) contain `DrawPreviewInfo` sites but their dispatch enters from screens `0x2060`/`0x2061` and they contain no screen-`0x2050` store; the screen gate excludes. (A `movw ...,#0x2050` scan of `0x4040B000..0x40424000` finds only `0x404183E8`, `0x4041847C`, `0x4042275C`, `0x40422D90`, and no literal `0x2050` pool word in that range; the two `0x40417E6C`-handler stores at `0x404183E8`/`0x4041847C` are covered by reacher 4, and `0x40418440` posts `F4000035`.)
- Mode-`0xa` callsites (`0x404204CC`, `0x4041FB68`, etc.) exit via `0x404BE758 -> 0x4042FB08` (MFGuide), not `0x4020F70C`; they never reach C1 regardless of screen.

**Interpretation:** the C1 screen-`0x2050` gate is strong for the live review state but **not lever-only**: the post-snap/transition path (especially `F0000046/47` in the `0x2051` handler setting `0x2050` then posting `F4000035`, and `F4000035` itself) will run C1 whenever the PB gate passes (newly parsed photo). If the desired behavior is "show the photo's film sim on the `0x2050` screen", those extra entry points are behaviorally consistent; if the patch is meant to be lever-only, this is an unresolved scope risk.

---

## 8. Stack headroom for the `0x1A8` scratch frame

- `ViewRealTimeThread 0x40449DD8` is created by `FUN_40444D60` through `FUN_40041138`/`0x4000C378`; the wrapper sets stack size `0xF00` (`mov r2,#0xf00` @`0x4004114C`, `str r2,[sp,#4]` @`0x40041150`); the allocator rounds (`add r0,r6,#0x3f` @`0x4000C388`) and stores the TCB stack fields (`0x4001F980`, `0x4001F990`, `0x4001F99C`). **0xF00 = 3840 B.**
- Static frames on the C1 path: `ViewRealTimeThread` `push {r4,r5,r6,r7,r8,sl,lr}` + `sub sp,#0x14` = 28+20 = **48 B**; `DrawPreviewInfoEx 0x404BE688` push 8 regs = **32 B**; `0x4020F70C` push 4 regs (16 B) is popped at `0x4020F768` before the tail site `0x4020F76C` (so 0 at entry to the C1 cave); C1 cave `push {r0,r1,r2,lr}` (16 B) + `sub sp,#0x1A8` (424 B) = **440 B**; before `PB_Draw` depth = **520 B**. `PB_DrawFilmSimuFilter 0x405621D4` push 6 regs = 24 B, popped before tail to `0x402294D4` (`0x40562268`), which pushes 4 regs + `sub sp,#0x28` = 56 B; nested helpers (e.g. `0x40004064` 32 B + `0x40020050` 36+0x74=152 B; `0x401FB8B0` 36+0x44=104 B; `0x402ACFC4` 24 B / `0x402AC694` 36+0x14=56 B; `0x402AC874` 32 B) fit easily within a generous 0x500-byte allowance.
- Worst-case static total with 0x500 callee allowance = 520 + 0x500 = **1800 B < 3840 B** (≥2040 B headroom; 3112 B remaining on the logged path at 520+208). Frame sizes are 8-byte multiples (`48`, `32`, `440` including the 16-byte push; `0x1A8` itself is 8-aligned) and the cave preserves `lr` (push/pop `{r0,r1,r2,lr}`) and the caller's `r0-r3`? The cave restores `{r0,r1,r2,lr}` but `r3` is caller-saved/volatile; PB_Draw may clobber `r0-r3`, which is consistent with T-453's register/stack discipline (no callee-saved writes). `0x1A8` scratch covers the `+0x1A0` marker byte (scratch end `+0x1A8` exclusive; 7-byte margin).
- **Verdict: PASS** for static stack fit; interrupts/tick handlers and any deeper logging path are not exhaustively enumerated, so this is not a live-stack proof.

---

## 9. Small function/data index examined

Direct aligned-A32 `B/BL` site counts are shown for scope only (indirect/computed calls are blind spots; index attribution may merge multi-range records).

| Address | Tentative role | Key evidence | Confidence | Direct B/BL sites |
|---:|---|---|---|---:|
| `0x41317AC4` | OSD strip state object (BSS) | `0x402CEAF8` `+0x00` buffer, `+0x04=0x1008`, `+0x08=0x68`, `+0x0C` flag, `+0x10` live AR cache | CONFIRMED bytes | — (data) |
| `0x402CEAF8` | Build strip from `0x40B37EC0` + live AR jump table | 12-slot copy, table index 9 overwrite, `0x1A0D00` allocation | CONFIRMED bytes | 3 |
| `0x402296E0` | Stock `ViewMenuOsdSubFilmMenuDraw` | layer `0x14`, rect `0x1e0×0x280`, `x=0x45`, `y=0x218`, source x from `[0x412C5454]` | CONFIRMED bytes | 2 |
| `0x402093CC` | Stock preview film-sim drawer (layer sequence) | `[0x14,0x13,0x12,0x11,0x10,0x13]`, 6 bands/5 colors, calls `0x402D75B0`/`0x402296E0` | CONFIRMED bytes | 3 |
| `0x402294D4` | FSIM drawer | index table 0..12, layer `0x14`, same band/rect, y flag `[+0x23a]` | CONFIRMED bytes | 5 |
| `0x405621D4` | `PB_DrawFilmSimuFilter` | converter `0x40561F64`, index `<=0x28`, table `0x40BD5984` identity, tail to `0x402294D4` | CONFIRMED bytes | 3 |
| `0x4020F70C` | Preview-info film-sim dispatcher | clamps `[+6]>9→0`, FSIM tail `0x4020F76C`; mode 4/1 entry from `0x404BE75C` | CONFIRMED bytes | 4 |
| `0x4020A164` | Live selector normalizer | reads `[0x40D65418]` (`psViewEffect`), `[+9]`, `[+6]`; stores `[0x412C5458]` | CONFIRMED bytes | 4 |
| `0x4020A37C` | Layout offset calculator | `n+1` × `0x156` → `[0x412C5454]`; calls `0x4020A164` | CONFIRMED bytes | 6 |
| `0x4044520C` | `DrawPreviewInfo` entry | called from `0x4046E4E8`, `0x40420168`, etc. | CONFIRMED bytes (T-453) | 58 |
| `0x4046E554` | Screen-key handler | `0x2050`/`0x2051` branches → `DrawPreviewInfo(1,4,0)`; `0x2010`/`0x2100` branches gate-excluded | CONFIRMED bytes | 4 |
| `0x4041F930` | Screen-`0x2050` message handler | message arms `F0000022`/`F4000035`/`F4000060`/`F0000046`; calls `DrawPreviewInfo`/`FUN_4046e554` | CONFIRMED bytes | 5 |
| `0x404D7E7C` | Screen/message switch block | screen-`0x2051` handler dispatch; set screen `0x2050` + post `F4000035` arms | CONFIRMED bytes | 1 |
| `0x404DB31C` | Display tick dispatcher | screen high-nibble `0x2000` → `0x404D7E7C` | CONFIRMED bytes | 2 |
| `0x40449DD8` | `ViewRealTimeThread` | stack `0xF00` from wrapper; calls `DrawPreviewInfoEx` @`0x4044A1B0` | CONFIRMED bytes | 0 (thread entry) |

---

## 10. Falsifiable claims, uncertainties, next experiment

- **T-454-C1:** Strip `0x41317AC4` is 12 columns of `0x156×0x68` built from table `0x40B37EC0` with slot 9 replaced by the live `psViewEffect[+3]` AR PNG; canonical selector `n=0..9` reads column `n+1`; the canonical icon sequence equals the FSIM drawer list with only the AR block expanded 1→4. **CONFIRMED (bytes/table strings).**
- **T-454-C2:** Stock preview and PB drawer draw the same icon family/order, same target buffer `[0x412c516c+0x23c]`, same `0x1e0×0x280` rect, `x=0x45`, `y=0x218`, layer `0x14` band/color, and same fallback structure; stock additionally executes layers `0x13..0x10` and selects from live state while C1 selects from PB converter output. **C1 PASS/VIABLE (static); extra-layer visibility UNKNOWN.**
- **T-454-C3:** Raw C2 converter-index→selector write misdraws I=8..11 and is OOB for I≥11; no total valid translation in the specified patch. **C2 FAIL/DEAD.**
- **T-454-C4:** Screen `0x2050` is shared by the `0x2051→0x2050` handler paths and `F4000035`/`F0000046` message paths, all of which can reach C1 when the PB gate passes; this is confirmed by direct branches/bytes, while the runtime incidence (which user action sends `F0000046/47` or `F4000035`) is **PROVISIONAL/UNKNOWN**. **CONFIRMED for path existence, scope question open.**
- **T-454-C5:** `ViewRealTimeThread` stack is 3840 B; C1 static chain uses ~520 B before `PB_Draw`, ~1800 B with a generous 0x500 callee allowance; 0x1A8 scratch fits with `lr` preserved and 8-byte alignment. **PASS (static accounting).**

**Remaining uncertainty / alternative interpretation:** (i) the extra stock layers `0x13,0x12,0x11,0x10,0x13` could be visually required (e.g. to erase a prior icon or draw a border); static bytes cannot show visibility where the layer compositor may hide lower layers; (ii) PB mode gate `[0x886]==5` and the converter's live output index are runtime state not captured in T-451 (which had no converter call); (iii) advanced PB indices `0xD..0x28` draw no icon in `0x402294D4` while stock always draws a live selector; (iv) screen `0x2050` reentrancy/phase timing (whether `F4000035` arrives while the screen ID is already `0x2050` or the display handler runs it next tick) is not fully timed.

**Single best next experiment:** a small static (or emulator) draw-comparison test: capture the OSD layer-0x14 pixel output (or inspect the layer compositor) for stock `0x402093CC` vs PB `0x402294D4` on the same `0x413DA2D4`/canonical icon, specifically checking whether the omitted `0x13..0x10` layer operations alter visible sub-LCD pixels; if that cannot be resolved statically, the smallest live observation is one owner-reviewed screen-`0x2050` draw with a canonical CNEG/AR photo to confirm the icon and the absence of leftover pixels, without changing firmware (no build/live work authorized by T-454).

---

### Handoff self-check

1. **Bytes/operands/ranges:** all claims are asserted against the hash-verified APP slice by the script (`427 PASS`); instruction words, pool values, branch targets, and end-exclusive arithmetic (`0x156*12=0x1008`, `0x1008*0x68*4=0x1A0D00`, `y=0x280-0x68=0x218`) were mechanically decoded; string checks verify the PNG family names.
2. **Branch/CFG path:** C1 site `0x4020F76C` is followed through the FSIM tail, mode 4/1 reachability, and each reacher is branch-target checked; screen-gate exclusions and mode-0xa exits are asserted. Directed-CTF/indirect calls remain blind spots.
3. **Source→destination flow:** the strip table/index→column→x offset→rectangle→buffer flow is tracked at instruction level; the `0x1A8` scratch offsets and frame arithmetic are explicit; no runtime pointer is assumed beyond annotated runtime IDs (`psViewEffect` pointer contents, screen ID, PB slot).
4. **Alternative interpretation:** extra stock layers and runtime PB gate/index are listed as alternative explanations for visual divergence; C2's raw index could be redesigned with a translation table, which is explicitly called a different patch; C1 is labeled static viability, not live proof.
5. **Labels/stop condition:** `PASS/C1 VIABLE`, `FAIL/C2 DEAD`, `PASS` stack fit, and `UNCONFIRMED` runtime incidence fit the demonstrated evidence; no slice mismatch or validated-finding contradiction occurred; no stop condition was triggered.

**Script:** `scripts/disassembly/t454_osd_ordering_map.py` (`427 PASS, 0 FAIL`; hash-gated, read-only).
