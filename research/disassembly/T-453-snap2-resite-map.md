# T-453 — the SNAP2/ViewSnapOneHold re-site hunt: screen 0x2050 draw path mapped; no pure T-379-shaped re-site

**Task:** XHF-699 (`T-453`). **Date:** 2026-12-16. **Mode:** static, offline, read-only. No camera, USB, live work, build, or Linear writes; no firmware byte was modified or committed.

**Question (falsifiable):** after T-451's live readout (`+0x9D=0`, `+0x9B=1/+0x9A=0`, owner observation PROVIA with Classic Neg set), map the SNAP2/ViewSnapOneHold lever-review path's actual sub-screen film-sim draw and identify converter-permission re-site candidate(s) for a T-379-shaped fix, with an honest byte/shared-path/failure comparison.

**Inputs (hash-verified by the script where applicable):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (via `xhalf.load_slice("app")`, fail-closed) |
| T-451 captures (local, git-ignored) | `build/t451-baseline.bin` and `build/t451-post.bin`, both 284 B, SHA-256 `1ed6e2e4da1bda7ef52a2a6801d2a0d2a5cb1ab330253d46afbecf7963fc25e0`, baseline == post |
| T-451 provenance | `build/t451-baseline-provenance.json` SHA-256 `f75a43c497c2f063c2f7b1aac186a7ec87b5f6dcdaa68a93974c103777c85956`; `build/t451-post-provenance.json` SHA-256 `d70da3e8ea2391bcf17550f73f79e8fffef4c6c213f39cb97ee597733fe0f2b4` |
| T-451 log / validation / build | `research/sessions/logs/t451-session-2026-12-16.log` SHA-256 `771e407caedd1cc5df08e7153e008dbfc1c0a6e0cc8d5d426f08491bb1561bb2`; `research/validation/T-451.md` SHA-256 `37a00d5c7b51ac33563ad45910f29c9da0525457da03b98bd6a3b7aa9a409dc0`; `research/patches/T-451-h12-round-build.md` |
| Prior record | T-342/T-343/T-344/T-340; T-376/T-378; T-379 (`research/patches/T-379-lever-fix-design.md`, SHA-256 `7eba10abb71f30cd393302d141b3d6c94a1e51afe52fc0c39456408bc500a52e`); T-448 (`research/patches/T-448-drawerside-design.md`, SHA-256 `3ac1478732c41154d334772b1ba10479d325b434155e7684cd913fa8e67578e1`); T-450 (`research/disassembly/T-450-h12-read-targets.md`, SHA-256 `8a140ee6295de6715d1dfb3c79cf4763d02ad1b2785163b490ce2af90ff7aa45`) |
| Tools | `xhalf.py` hash-pinned loader/decoders, capstone 5.0.7, `FunctionIndex` (disassembler layer), clang ARM assembler only for the design-only candidate word-list derivation (the committed script uses the frozen words and re-decodes them) |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t453_snap2_resite.py --check` → **170 PASS, 0 FAIL** (exit 0) in this workspace (includes the local T-451 snapshot byte checks; absent snapshots print a NOTE and do not fail the static checks). A slice hash/size mismatch prints `BLOCKED` and exits 2. All ranges are `[start, end)`, end-exclusive; VAs are the repository's PROVISIONAL image-local mapping `VA = 0x40000000 + file_offset`.

---

## 0. Verdict summary

| Item | Result | Grade |
|---|---|---|
| **Screen identity** | Screen ID **`0x2050`** is ViewSnapOneHold: the screen-ID dispatcher reads `[0x40E65950+0x1008]` and at `0x404D8DB4..0x404D8DB8` compares against `0x2050` (`movw r3,#0x2020; add r3,#0x30`), branching to `0x404D8E8C`, whose tail `b 0x4041F930` enters the handler that logs `UIMode_ViewSnapOneHold`. §1 | **CONFIRMED (bytes)** |
| **SnapOneHold_Create → view node / `[node+0x20]`** | **Not supported by the bytes.** `SnapOneHold_Create` writes P24 `+0x9A=0`/`+0x9B=1` and other state fields, stores **no code pointer**, has no literal `0x413B5B94` in its body, and its direct callees exclude the node pusher/`ViewCreate`/`EnterUIViewGroup`/`LeaveUIViewGroup`. No node registration is needed by the mapped draw path. This agrees with T-344 Q2/T-376 §6/T-397 §2.4/T-450 T2; it corrects the task's working assumption that `SnapOneHold_Create` builds the draw node. §2 | **CONFIRMED (body + direct-callee scope)** |
| **Draw path** | On entering screen `0x2050`, the screen-change handler `FUN_4046e554` sets `(1,4,0)` and calls `DrawPreviewInfo 0x4044520C` (`BL` @0x4046E4E8). Event bit `0x1000` wakes `ViewRealTimeThread 0x40449DD8`, which calls `DrawPreviewInfoEx 0x404BE688` with `(1,4,0)` @0x4044A1B0. Mode 4 reaches `0x4020F70C` (`View_PreviewInfoFilmSimulationFilter`) through the `r6!=2` branch (`BL` @0x404BE9E0; alternate `[+0xe9]!=0` `BL` @0x404BE85C). `0x4020F70C` dispatches on live `psViewEffect[+9]`; for FSIM (`0`) it clamps live `psViewEffect[+6]` >9→0 and tail-branches `0x402093CC` @0x4020F76C, which calls `0x402D75B0` (FSIM sub-icon from live `psViewEffect[+3]`) and `0x402296E0` (`ViewMenuOsdSubFilmMenuDraw`) using a layout offset derived by `0x4020A37C`/`0x4020A164` from live `psViewEffect[+6]`. §3 | **CONFIRMED (bytes/branch path); lever-message identity PROVISIONAL per task premise** |
| **Converter on the SNAP2/ViewSnapOneHold path** | **None.** Whole-slice direct branch sites to `PB_DrawFilmSimuFilter 0x405621D4` are exactly `{0x4041CD7C (L2 arm), 0x4046036C, 0x40562930}`; converter `FUN_40561F64` callers are `{0x40562214, 0x40562624}`. None lies in any mapped preview-path function. There is **no existing marker-gated converter call on the path** to re-site a pure T-379 marker store into. §4 | **CONFIRMED-scoped (direct branch classes)** |
| **Re-site verdict** | **NOT VIABLE as a T-379-shaped converter-permission re-site.** Two design-only alternatives are quantified: **C1** (196 B, site `0x4020F76C`, reroute to `PB_DrawFilmSimuFilter`) is a **new draw replacement**, not a permission patch; **C2** (200 B, site `0x4020A3C0`, override `[0x412C5458]`) fails on an unproven selector/index domain. Compared with T-379 (124 B, L2 direct, live-contra-indicated) and T-448 (176 B, drawer-side, dead context gate), neither candidate is a drop-in re-site. §5 | **FAIL / NOT VIABLE as pure re-site; C1 conditional-only design** |
| **T-451 live fold** | Baseline and post are byte-identical. R1 view slot `*[0x413B5B94]=0`; layer word `[0x40D7BCF4]=0x15` (O-3, not the FSIM 0x14/0x13 pattern); P24 slot `0x40E65D88`. R2 PB slot `[0x40E0F51C]=0x413DA2D4`. R4 PB family `+0x6=0x8000`, bitfield `+0x5E=0x0800`, advanced `+0x48=0`, `+0x4C=0`, `+0x5C=0`. R5 P24 `+0x9D=0`, `+0x9B=1`, `+0x9A=0`, `+0x5D=1`, `+0x59=0`, `+0x62=0`. §6 | **CONFIRMED (bytes); S-1 markers pre-existing, not press evidence** |

**One sentence for the lead:** the ViewSnapOneHold screen (`0x2050`) draws its film-sim preview through the live-selector preview-info path (`DrawPreviewInfo(1,4,0) → DrawPreviewInfoEx → 0x4020F70C → 0x402093CC → 0x402296E0`), not through a `SnapOneHold_Create`-built node and not through the PB converter; therefore there is no existing converter-permission site on this path, and the closest candidate (C1, 196 B) is a new `PB_DrawFilmSimuFilter` reroute whose visual equivalence and stack cost remain unvalidated.

---

## 1. Screen ID 0x2050 = ViewSnapOneHold (the entry anchor)

The UI screen ID word is at `[0x40E65950+0x1008]` (`0x40E66958`, BSS). The screen-key dispatcher block at `[0x404D7E7C,0x404D8F8C)` (index attribution: the merged multi-range record `FUN_404db31c`; the block itself has a proper prologue at `0x404D7E7C`) reads it at `0x404D8C50..0x404D8C58`:

```
0x404D8C50  ldr  r2,[pc,#0x70]       ; pool -> 0x40E65950
0x404D8C54  movw r3,#0x1008
0x404D8C58  ldrh r1,[r2,r3]          ; r1 = screen ID
...
0x404D8DA4  movw r3,#0x2020
0x404D8DB0  add  r3,r3,#0x30         ; r3 = 0x2050
0x404D8DB4  cmp  r1,r3
0x404D8DB8  beq  0x404D8E8C
0x404D8E8C  mov  r0,r4
0x404D8E9C  b    0x4041F930           ; tail-dispatch: screen 0x2050 -> FUN_4041f930
```

`FUN_4041F930` is the key/message handler whose mode-log literals all name `UIMode_ViewSnapOneHold` (`0x4042047C`, `0x40420490`, `0x40420F84`: pool `0x40B900DE` = `"UIMode_ViewSnapOneHold"`; flash arms `0x4042118C`/`0x404211E4` pool `0x40B93628`/`0x40B93654`). Screen ID `0x2050` is also stored on the capture/entry paths:

- capture-finish block: `movw r1,#0x2050` @0x404183E8, `ldr r2,=0x40E65950` @0x404183F0, `movw r3,#0x1008` @0x404183F4, `strh r1,[r2,r3]` @0x404183F8;
- `ViewMain_Process_Snap1Key` block: `movw r1,#0x2050` @0x40422D90, `strh r1,[r3,r2]` @0x40422D9C;
- screen-switch block: `movw r1,#0x2050` @0x404D87D4, `strh r1,[r2,r3]` @0x404D87DC.

**Scope note:** this proves the *screen ID* mapping statically. The physical film lever's message ID remains PROVISIONAL from the T-342/T-451 record; T-451's gate-0 NULL did not capture the live view node.

---

## 2. `SnapOneHold_Create` does not build or push the draw node

`SnapOneHold_Create` (`0x404A04F8`, body `[0x404A04F8,0x404A08B8)`) writes the P24 markers exactly as T-450/T-451 use them:

```
0x404A0590  strb r0,[r3,#0x9a]   ; +0x9A = 0
0x404A0594  strb r4,[r3,#0x9b]   ; +0x9B = 1
```

It also writes `+0x62=1`, `+0x59=1`, `+0x63=0`, `+0x65=0`, `+0x5D=0`, `+0x61=0` (T-450 T5). The T-344 §3/T-376 §6.2 negative is reproduced in the T-453 script:

- no word in the body equals `0x413B5B94`;
- no code pointer (`0x40000000 <= w < 0x40E38400`) is stored as a literal/pool value in the body;
- the direct callees do not include `0x40451438` (view-node pusher), `0x40422F28` (`ViewCreate`), `0x404250A4` (`EnterUIViewGroup`), or `0x40425898` (`LeaveUIViewGroup`).

The `[0x413B5B94] -> [P] -> [P+0x20]` dispatch chain (T-450 T2) is a real mechanism for menu/view nodes, but it is **not** the mapped ViewSnapOneHold draw path. T-451's live `[0x413B5B94]=0` is consistent with a non-node draw path (and with the USB attach gate, T-450 §2). This is not a contradiction of a validated finding: T-344 Q2, T-376 §6.2, T-397 §2.4 and T-450 T2 all recorded no node/code-pointer build in this constructor.

---

## 3. The SNAP2/ViewSnapOneHold draw path (hop by hop)

All listed sites are re-read by `scripts/disassembly/t453_snap2_resite.py --check`.

### 3.1 Screen-change handler → `DrawPreviewInfo(1,4,0)`

`FUN_4046e554` entry is a 3-instruction wrapper (`0x4046E554..0x4046E55C`) into the body `[0x4046E1D8,0x4046E518)`:

```
0x4046E554  mov r1,r0
0x4046E558  mov r0,#1
0x4046E55C  b   0x4046E1D8
```

In the body, screen ID is in `r4` (`r1` → `r4` at `0x4046E200`). The `0x2050` arm:

```
0x4046E320  movw r6,#0x2050
0x4046E324  cmp  r4,r6
0x4046E328  beq  0x4046E488
0x4046E488  mov  r0,#1
0x4046E48C  mov  r1,#4
0x4046E490  mov  r2,#0
0x4046E494  b    0x4046E4E8
0x4046E4E8  bl   0x4044520C          ; DrawPreviewInfo(1, 4, 0)
```

### 3.2 `DrawPreviewInfo` → event bit `0x1000` → `ViewRealTimeThread`

`DrawPreviewInfo 0x4044520C` stores the three arguments into the event state and signals the real-time thread:

```
0x4044522C  strb r4,[r3,#0x50]       ; [0x413AD1A8+0x50] = 1
0x40445230  strb r5,[r2,#0x209]      ; [0x40E0676C+0x209] = 4
0x40445234  strb r6,[r3,#0x51]       ; [0x413AD1A8+0x51] = 0
0x40445238  bl   0x40444F2C          ; event producer (bit 0x1000)
0x40445240  b    0x4044505C          ; wait
```

`ViewRealTimeThread 0x40449DD8` tests event bit `0x1000` @0x4044A194 (`beq 0x4044A20C`), loads the three stored bytes and calls `DrawPreviewInfoEx 0x404BE688`:

```
0x4044A1A4  ldrb r0,[r3,#0x50]       ; 1
0x4044A1A8  ldrb r1,[r2,#0x209]      ; 4
0x4044A1AC  ldrb r2,[r3,#0x51]       ; 0
0x4044A1B0  bl   0x404BE688
```

### 3.3 `DrawPreviewInfoEx(1,4,0)` → preview-info film-sim dispatcher `0x4020F70C`

At `0x404BE688`, `r4=1`, `r5=4`, `r6=0`. The `r5==1` and `r5==0xa` special arms are not taken (`cmp r5,#1` @0x404BE724, `cmp r5,#0xa` @0x404BE734). The default path checks `[*(0x40D6541C)+0xE9]` and `r5==3` @0x404BE81C..0x404BE834:

- if the flag is zero (the default branch): at `0x404BE9BC` `cmp r6,#2`; `r6=0`, so it calls `0x4020A37C` @0x404BE9D0, reloads live `psViewEffect[+9]` and calls `0x4020F70C(psViewEffect[+9], 0xe)` @0x404BE9E0;
- if `[+0xE9] != 0` (or `r5==3`): the alternate block calls the same dispatcher at `0x404BE85C`.

Thus mode 4 **always reaches** `0x4020F70C` on either branch, though the site differs. This matters for candidate placement: a patch at `0x404BE9E0` alone covers only the `[+0xE9]==0` branch; a patch at the dispatcher FSIM tail (`0x4020F76C`) covers both.

### 3.4 `0x4020F70C` (`View_PreviewInfoFilmSimulationFilter`) and the live selector

```
0x4020F710  mov  r5,r0               ; r5 = psViewEffect[+9] (nMenuFilmFilter)
0x4020F72C  cmp  r5,#1               ; r5==1 -> FT1 path
0x4020F730  beq  0x4020F770
0x4020F734  blo  0x4020F744          ; r5==0 -> FSIM path
0x4020F738  cmp  r5,#2               ; r5==2 -> third path
0x4020F740  b    0x4020F8D4
0x4020F750  ldrb r2,[r3,#6]          ; live nFilmSimulationSelect
0x4020F754  cmp  r2,#9
0x4020F758  movhi r2,#0              ; >9 -> default 0 (PROVIA)
0x4020F75C  strbhi r2,[r3,#6]
0x4020F760  ldrb r0,[r3,#6]
0x4020F76C  b    0x402093CC          ; FSIM preview drawer
```

The other branches are `0x4020F7A0 -> 0x40209198` (FT1) and `0x4020F908 -> 0x40208D40` (third). The live selection reached by the FSIM branch is also mirrored into the layout globals by the `0x4020A37C` call that precedes `0x4020F70C`:

- `0x4020A37C` (`bl 0x4020A164` @0x4020A3C0; load `[0x412C5458]` @0x4020A3C4, `add #1` @0x4020A3CC; multiply by width `[r5]` @0x4020A41C..0x4020A420; store `[0x412C5454]` @0x4020A424..0x4020A428);
- `0x4020A164`: `ldrb r2,[psViewEffect+9]` @0x4020A178; for menu type 0 it loads `r2=[psViewEffect+6]` @0x4020A234 and stores it to `[0x412C5458]` @0x4020A368..0x4020A36C.

So the preview draw's selection geometry is derived from the **live** `psViewEffect[+6]`; when that is 0/unset the clamped/selected value is 0 → `PRO.PNG`/Provia. That is the T-340 mechanism on this path, now pinned to the ViewSnapOneHold screen entry path.

### 3.5 `0x402093CC` → `0x402D75B0` and `0x402296E0`

```
0x402095B0  bl   0x402D75B0          ; FSIM sub-icon; uses live psViewEffect[+3]
0x402095B4  ldr  r3,[pc,#0x20]       ; pool -> 0x412C5454
0x402095BC  ldrh r0,[r3]             ; layout offset from live selector geometry
0x402095C0  mov  r2,r7
0x402095C4  bl   0x402296E0          ; ViewMenuOsdSubFilmMenuDraw
```

`0x402296E0` is `ViewMenuOsdSubFilmMenuDraw` (`push {r4,r5,lr}` @0x402296E0; `mov r5,r0` @0x402296F0; OSD call `0x401FA5F4` @0x402297B4). It reads neither `[0x40E0F51C]` nor any converter output. The preview path uses OSD layers in the `0x14/0x13/0x12/0x11/0x10` sequence in `0x402093CC`; the T-451 captured layer word `0x15` is neither the FSIM `0x14` set at `0x40229508..0x4022950C` nor the `0x13` FT1/last-draw pattern (T-450 O-3: non-discriminating; many layer-0x15 callers exist).

### 3.6 Why the L2 direct site is not this path

The L2 arm's direct call at `0x4041CD7C` is a different draw: it zeroes a 0x1AC-byte stack context and calls `PB_DrawFilmSimuFilter` directly (T-376 §2). T-451's `[P24+0x9D]=0` means the L2 arm's open-result store did not run on the measured lever press; the ViewSnapOneHold screen path above does not invoke `PB_DrawFilmSimuFilter`. The two paths share only the final FSIM PNG family in the preview-info variant vs the PB drawer variant; they are not the same call site.

---

## 4. Converter attendance census (no existing converter-permission site)

Whole-slice direct branch scan (all aligned A32 words through `xhalf.branch_target`, class B/BL; indirect/computed callers are blind spots):

| Target | Direct sites | Containing context |
|---|---|---|
| `PB_DrawFilmSimuFilter 0x405621D4` | **3**: `0x4041CD7C`, `0x4046036C`, `0x40562930` | L2 arm (`0x4041CD7C`), `FUN_4046017C` (`PbMenuRatingOsdPhotoInfoDisp`), `FUN_40562460` (`PB_UpdatePhotoInfoDisp`) |
| converter `FUN_40561F64` | **2**: `0x40562214`, `0x40562624` | inside `PB_DrawFilmSimuFilter` and `PB_UpdatePhotoInfoDisp` |
| mapped path functions | **0** | `0x4046E1D8`, `0x4044520C`, `0x40449DD8`, `0x404BE688`, `0x4020A37C`, `0x4020A164`, `0x4020F70C`, `0x402093CC`, `0x402296E0`, `0x402D75B0` |

The converter gate is the T-379/T-343 word triple at `0x40561F64..0x40561F70`: `ldrb r3,[r0,#0x1A0]`; `cmp r3,#0x29`; `bxne lr`. `PB_DrawFilmSimuFilter` indexes its table at `0x40BD5984`: selector bytes `0x40BD5984+0xFD+0..12` are all `1` and icon map bytes `+0x82+0..12` are identity `0..12`; the FSIM drawer `0x402294D4` maps index 5 to `A:\RO_RES\PNG\FIC\FSIM\CNEG.PNG` (`0x402295F4` pool `0x40B235E1`) and index 0 to `PRO.PNG` (`0x402295CC` pool `0x40B2354A`). For the T-451 photo's family `0x8000`/bitfield `0x0800`, the converter's output is **5 = CNEG icon index** — but no converter call exists on the ViewSnapOneHold preview path to permit.

---

## 5. Re-site candidates and comparison

### 5.1 Candidate C1 — site `0x4020F76C` (FSIM preview tail) → `PB_DrawFilmSimuFilter(1, scratch)`

**Mechanism (design only).** Replace the 4-byte `b 0x402093CC` at `0x4020F76C` with `b 0x40E38274` (the 396-B trailing-zero cave). Cave at `0x40E38274`, 48 words = 192 B (site +4 B = **196 B total**):

1. Save `{r0,r1,r2,lr}` (`push {r0,r1,r2,lr}`).
2. Gate: screen ID `[0x40E65950+0x1008] == 0x2050`; `pb = *(0x40E0F514+8)` (`0x40E0F51C`) non-null; `(pb>>20)==0x413`; `ldrh [pb+6] ∈ {0x8000,0x310,0x500,0x501,0x502,0x503}` (T-379's non-advanced family set). Any failure restores `{r0,r1,r2,lr}` and tail-branches stock `0x402093CC` (byte-identical stock path).
3. Pass: `sub sp,sp,#0x1A8` (8-byte aligned; covers offsets `+0xC0` and `+0x1A0`); write `[sp+0xC0]=0`, `[sp+0x1A0]=0x29` (the converter-permission marker); `r0=1`, `r1=sp`; `bl 0x405621D4` (`PB_DrawFilmSimuFilter`); `add sp,sp,#0x1A8`; restore `{r0,r1,r2,lr}`; `bx lr`.
4. The callee runs the firmware's own converter (`FUN_40561F64`), whose output index is mapped by `PB_DrawFilmSimuFilter`'s table to the FSIM drawer `0x402294D4`; the marker store is the T-379 shape re-sited into a scratch context.

**Register/stack discipline:** cave uses `r0-r3,ip,lr` only; no write to `r4-r11`; stack sub/add `0x1A8` balanced; exactly one `BL` (PB_Draw); site B to cave and cave B fallback are within ARM ±32 MB (re-derived in script). Cave fits 396 B (`[0x40E38274,0x40E38400)` all-zero, outside every indexed range).

**Honest limits / shared-path risk:**
- **Not a permission-only re-site.** There was no converter call on the path; C1 introduces one and **replaces** the stock preview-info film-sim draw (`0x402093CC`'s multi-layer OSD sequence + `0x402D75B0` + `0x402296E0`) with `PB_DrawFilmSimuFilter`/`0x402294D4` (FSIM icon-only path). The visual/layout equivalence of those two OSD draw paths is **UNKNOWN**; stock may show a composite preview-info element that PB_Draw does not reproduce (or vice versa).
- **Context gate is strong but not proof of lever-only:** `0x2050` is the ViewSnapOneHold screen ID, but it is also reached after still capture (`0x404183E8`), via `ViewMain_Process_Snap1Key` (`0x40422D90`), and via the screen-switch block (`0x404D87D4`). A patch triggers on any `0x2050` FSIM preview draw (post-capture as well as a lever review). Whether all such uses want the photo's sim is plausible but not established by live data.
- **Stack risk:** allocating 0x1A8 bytes in `ViewRealTimeThread` (or whichever caller) requires its stack to have headroom; unverified statically.
- **Shared cave:** 196 B uses the same 396-B pad as T-379 (124 B) and T-448 (176 B); alternatives cannot be assumed independently safe to place together under the established cave discipline (196+124 = 320 B leaves 76 B; 196+176 = 372 B leaves 24 B).
- **Converter scope:** advanced path (`[pb+0x48]!=0`) is permitted converter-faithfully and can yield indices beyond 0xC; `PB_DrawFilmSimuFilter` table handles up to 0x28 but the FSIM leaf has behavior differences (T-379 §2.3 caveat carries; T-448 §2.1 exhibited the analogous divergence).
- **Failure modes if built:** wrong visual style (cosmetic but visible); stack pressure/fault; cave/trampoline corruption → UI draw fault/hang at review draws; verifier/update-menu recovery caveats are T-379 §6's (not re-proven here). No on-camera behavior is claimed.

### 5.2 Candidate C2 — site `0x4020A3C0` (`bl 0x4020A164`) → override `[0x412C5458]` with converter output

**Mechanism (design only).** Replace the 4-byte `bl 0x4020A164` at `0x4020A3C0` with `b 0x40E38274`. Cave 49 words = 196 B (site +4 B = **200 B total**): first `bl 0x4020A164` (run stock live normalization); gate screen `0x2050`, `pb!=0`, section `0x413`, family set; on pass allocate 0x1A8 scratch, set marker `0x29` at `+0x1A0`, `+0xC0=0`, call converter `0x40561F64`, load `[sp+0x1A0]`, restore sp, store the result to `[0x412C5458]`; branch back `0x4020A3C4` (the stock layout code then computes `[0x412C5454]` from the overridden value). Fallback branches to `0x4020A3C4` unchanged. Registers `r4/r5` preserved; stack balanced; cave fits 396 B.

**Why NOT VIABLE (the decisive negative):**
- The converter output is in the **FSIM drawer icon-index domain** (0 PRO, 1 VE, 2 AT, 3 CC, 4 RE, 5 CNEG, 6 NNEG, 7 ER, 8 AR_S, 9 AR_Y, 10 AR_R, 11 AR_G, 12 SE; §4), whereas `[0x412C5458]` is the **normalized live selector** domain consumed by `0x4020A37C`/`0x402093CC`/`0x402296E0` (0..9 for the FSIM branch; `0x4020F70C` clamps live `[+6] >9` to 0).
- The held bytes establish no translation between those domains. In particular the T-451 photo's `0x800` → converter index 5 does not prove that live selector index 5 maps to the same preview sub-menu item; the UI/tag writer mapping (T-340 Q2, PROVISIONAL on the capture writer) is not a proof of the preview sub-menu resource ordering. Feeding index 5/10/12 into the selector could draw the wrong film-sim element or no element.
- It is also not a pure permission re-site: it adds a converter call and a scratch marker solely to override a global; the stock preview path has no converter to permit.
- Shared-path gate and cave/stack risks are the same class as C1.

### 5.3 Comparison table (design-only; no build)

| Item | T-379 (L2 direct, reference) | T-448 (drawer-side, dead) | **C1** (preview tail → PB_Draw) | **C2** (selector override by converter index) |
|---|---|---|---|---|
| Site | `0x4041CD50` trampoline -> cave | `0x4022A5DC` (`ldrb r2,[r3,#6]`) | `0x4020F76C` (`b 0x402093CC`) | `0x4020A3C0` (`bl 0x4020A164`) |
| Total bytes (site + cave) | **124 B** (1 + 30 words) | **176 B** (1 + 43 words) | **196 B** (1 + 48 words) | **200 B** (1 + 49 words) |
| Cave | `[0x40E38274,0x40E38400)` 396 B | same | same | same |
| What changes | marker `[buf+0x1A0]=0x29` at a context already passed to `PB_DrawFilmSimuFilter` | drawer read → converter permission in scratch | replaces preview FSIM submenu draw with `PB_DrawFilmSimuFilter(1,scratch)` | overrides normalized selector global with converter output |
| Existing converter call? | **yes** (`0x4041CD7C` direct `PB_DrawFilmSimuFilter`) | **yes** (`PB_DrawFilmSimuFilter` via FSIM branch? design calls own converter in scratch) | **no** — introduces new PB_Draw call | **no** — introduces converter call |
| Context gate | L2 arm identity (live-contra-indicated: T-451 `+0x9D=0`) | no safe gate; stale `pb` contaminates live/menu (`UNSAFE`) | screen ID `0x2050` + `pb` section/family; review screen identity static, but `0x2050` also post-capture/snap paths | same screen/pb gate as C1 |
| Shared-path risk | L2 only (if L2; identity UNKNOWN) | high: live/menu/film drawer contaminated | medium: any screen-0x2050 FSIM preview draw is rerouted; stock visual/layout equivalence UNKNOWN; stack 0x1A8 | medium: same screen gate, stock visual retained **if** domain mapped; domain unproven/wrong |
| Failure modes | T-379 §6 | T-448 §4/§5 | wrong OSD shape/icon; stack; cave corruption; UI fault at review; no on-camera test | wrong film-sim element/index; cave/stack risks |
| Verdict | conditional design; L2 live-contra-indicated | **NOT VIABLE** | **NOT VIABLE as a pure T-379 re-site; C1 is a new draw-reroute candidate only, conditional on visual/stack validation** | **NOT VIABLE** (domain mismatch; no translation bytes) |

**Overall T-453 verdict:** **NOT VIABLE as a T-379-shaped converter-permission re-site** — the mapped SNAP2/ViewSnapOneHold path contains no converter invocation to permit; the two design-only alternatives are new interventions with larger footprints than both T-379 (196/200 B vs 124 B) and T-448 (vs 176 B), and the selector-domain alternative (C2) is additionally refuted by the domain evidence.

---

## 6. T-451 live evidence folded in (and its limits)

From `build/t451-baseline.bin` / `build/t451-post.bin` (both SHA-256 `1ed6e2e4…`, 284 B; R1 12 B + R2 16 B + R4 96 B + R5 160 B):

- R1: `*[0x413B5B94]=0`; `[0x40D7BCF4]=0x15` (layer O-3, non-discriminating); `[0x40D65424]=0x40E65D88` (expected P24 slot).
- R2: `[0x40E0F514]=0x40E65F1C`, `[0x40E0F518]=1`, `[0x40E0F51C]=0x413DA2D4`, `[0x40E0F520]=0x40E65F1C`.
- R4 PB block at `0x413DA2D4`: `+0x6=0x8000` (film-sim family), `+0x5E=0x0800` (T-451 photo's MakerNote parse), `+0x48=0`, `+0x4C=0`, `+0x5C=0` — parse state live; family/bitfield map via converter to index 5 = CNEG icon (not the draw source on the preview path).
- R5 P24 block at `0x40E65D88`: `+0x9D=0` (L2 open-result store never fired), `+0x9B=1`, `+0x9A=0` (SnapOneHold markers present in **both** baseline and post — pre-existing after the capture/snap flow, not press evidence), `+0x5D=1`, `+0x59=0`, `+0x62=0`.
- Baseline and post are byte-identical (all deltas zero). The owner's free observation (Classic Neg set, small screen read PROVIA) is consistent with the live selector/preview path clamping/unset 0 → `PRO.PNG`; `psViewEffect` itself was not captured by T-451, and the gate-0 NULL means the node callback (if any) was not captured either.
- **Grade of S-1 support:** PROVISIONAL on message identity and state-presence only; not a direct message-word capture. The L2 site is live-contra-indicated by `+0x9D=0`, not the SNAP2 path proven by the capture.

---

## 7. Self-check

1. **Bytes/operands/ranges:** every cited instruction word/pool/string is re-read by `t453_snap2_resite.py --check` (170 PASS, 0 FAIL); all ranges `[start, end)`, end-exclusive; cave `[0x40E38274,0x40E38400)` is 396 B all-zero and outside every indexed range.
2. **Branch/CFG/value flow:** screen-ID dispatch to `FUN_4041F930` is branch-target-checked (`0x404D8DB8 -> 0x404D8E8C -> b 0x4041F930`); the draw chain is checked hop-by-hop through `DrawPreviewInfo -> event 0x1000 -> ViewRealTimeThread -> DrawPreviewInfoEx -> 0x4020A37C/0x4020F70C -> 0x402093CC -> 0x402296E0`; the live selector `[0x40D65418] -> psViewEffect[+6] -> [0x412C5458] -> [0x412C5454] -> OSD draw` is followed; no converter call is attributed to the path.
3. **Runtime/pointer gaps:** `SnapOneHold_Create` does not install a code pointer/node; `[0x413B5B94]` is a runtime per-view slot and T-451 captured it NULL after USB attach (gate 0). The draw-path claim is static, not a claim that the physical lever's message identity is captured; the `0x2050` screen ID is static and the physical-message link remains PROVISIONAL.
4. **Alternative interpretation:** (i) the review draw might use the alternate `0x404BE85C` call (if `[+0xe9]!=0`) rather than `0x404BE9E0` — candidate C1 was therefore sited at the common FSIM tail `0x4020F76C`, covering both; (ii) the live `psViewEffect[+6]` could hold a non-zero value rather than 0 in review — the owner's PROVIA observation and T-340 mechanism are consistent with 0/unset, but T-451 did not capture psViewEffect; (iii) a view node callback somewhere outside the mapped direct path could also exist — the static map and the live gate-0 NULL do not exclude it; the report marks it UNKNOWN rather than claiming non-existence.
5. **Label fit:** `CONFIRMED` only for re-read bytes/branch targets and the no-converter-on-path direct-branch census; `PROVISIONAL` for the lever-message identity and the live-selector-reset interpretation; `NOT VIABLE` for the pure T-379-shaped re-site; candidate C1 is labeled design-only/conditional, not working; C2 is labeled NOT VIABLE.

---

## 8. Handoff

**Deliverables:**
- Report: `research/disassembly/T-453-snap2-resite-map.md` (this file).
- Deterministic script: `scripts/disassembly/t453_snap2_resite.py` (`--check`, 170 PASS / 0 FAIL in this workspace; hash-gated slice; optional T-451 local snapshots verified when present).

**Result/grades (lead owns canonical promotion/Linear):**
- T-453-C1: Screen `0x2050` is ViewSnapOneHold's screen-ID dispatch to `FUN_4041F930` — **CONFIRMED (bytes)**.
- T-453-C2: `SnapOneHold_Create` writes P24 markers but builds/pushes no view node and installs no code pointer — **CONFIRMED (body/direct-callee scope)**; corrects the task's assumed node chain; consistent with T-344/T-376/T-397/T-450.
- T-453-C3: The ViewSnapOneHold draw path is screen entry → `DrawPreviewInfo(1,4,0)` → event bit `0x1000` → `ViewRealTimeThread` → `DrawPreviewInfoEx(1,4,0)` → `0x4020F70C` → `0x402093CC` → `0x402296E0` (with layout/selection from live `psViewEffect[+6]` via `0x4020A37C`/`0x4020A164`) — **CONFIRMED (bytes/branch path)**; lever-message identity **PROVISIONAL**.
- T-453-C4: No `PB_DrawFilmSimuFilter`/converter call exists on that path; whole-slice direct callers are `{0x4041CD7C,0x4046036C,0x40562930}` / `{0x40562214,0x40562624}` — **CONFIRMED-scoped (direct branch classes)**.
- T-453-C5: No pure T-379-shaped converter-permission re-site exists. C1 (196 B, `0x4020F76C` -> `PB_DrawFilmSimuFilter` with marker `0x29`) is a new draw-reroute candidate only; C2 (200 B, `0x4020A3C0` selector override) is **NOT VIABLE** (icon-index vs live-selector domain mismatch) — **FAIL / NOT VIABLE as pure re-site**.

**Remaining uncertainty:** `psViewEffect[+6]` at the review moment (T-451 did not capture it; the owner's PROVIA observation supports 0/unset); the visual/layout equivalence of the stock `0x402093CC`/`0x402296E0` preview submenu draw vs `PB_DrawFilmSimuFilter`/`0x402294D4`; the thread stack headroom for C1's 0x1A8 allocation; whether screen `0x2050` is exclusively the lever-review state or also the post-capture display (static entry paths exist for both).

**Single best next static experiment:** map `ViewMenuOsdSubFilmMenuDraw 0x402296E0`'s OSD object `0x41317AC4` (resource/field layout and item ordering) against the converter/FSIM icon-order table and `psViewEffect[+6]` selector (0..9), which decides (a) whether the preview submenu displays the same icon family/order as the `0x402294D4` FSIM drawer (C1 visual equivalence) and (b) whether any translation makes C2 viable. If the submenu object is not statically resolvable, the next smallest live observation is one T-450-style read of `psViewEffect[+6]` at the review moment (currently uncaptured) plus a two-sim owner observation; no build or live work is authorised by this task.

*Offline, read-only; no Linear writes; no firmware bytes modified.*
