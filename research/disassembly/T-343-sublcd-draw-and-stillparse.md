# T-343 — the sub-LCD draw registration and the still-image film-sim parser

**Task:** XHF-576 (`T-343`, T-342's follow-up 2). **Date:** 2026-12-06.
**Owner:** disassembly-analyst. **Mode:** static, offline, read-only. **No patch, no
payload, no live work.**

**Inputs (hash-verified by `xhalf.load_slice`):**

| Artifact | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Size | 14,910,464 B (`0xE38400`) |
| SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Index | `research/tooling/firmware-2.00-app-index.json` (direct `BL`/`BLX(imm)` only) |
| VA mapping | `VA = 0x40000000 + file_offset` — **PROVISIONAL** |
| Tools | capstone 5.0.7 (repo venv), `xhalf.py`, `locate.py`; T-340's `t340_dis.py` |

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t343_check.py --check`
(0 failures). Ranges are `[start, end)`, end-exclusive.

---

## 1. Result summary

| Question | Result | Grade |
|---|---|---|
| **Q1** lever-review sub-LCD FSIM draw + argument source | **INCONCLUSIVE** — the sub-LCD draw mechanism (OSD layer selector + per-element dispatch) and both sub-LCD drawers are located, and the **known-correct display mapping** is now resolved, but the lever-review state's specific draw call was not found in the held bytes. Exact stop point in §3.4. | UNKNOWN (lever-review draw) / CONFIRMED (mechanism + mapping) |
| **Q2** still-image `+0x5E` parser + trigger | **PASS** — `PB_DirectRead_Fuji_MakerNote` (`0x4055E304`) → `FUN_4055D75C` reads tag `0x1401` into `*(0x40E0F51C)+0x5E`, called by the playback file-open orchestrator `FUN_404470BC` (still branch). The display reader `FUN_40561F64` reads the same slot and maps the bitfield to the icon index. | CONFIRMED |
| **Q3** diagnostic↔sensor register / slot identity | **PASS on the slot split; INCONCLUSIVE on the Silego register.** The functional parse+display slot is `*(0x40E0F51C)` = `*(0x40E0F514+8)`; the debug dump's `0x40E0F520` is a separate slot. The diagnostic lever check and the sensor thread share the Silego base `0x40FD14C4` but read different fields (`+8` buffer vs `+0x22C` source); the register identity is not in the held bytes. | CONFIRMED (slot) / UNKNOWN (register) |

**Headline.** The still-image film-sim path is now closed end to end: **capture tag
`0x1401` → `*(0x40E0F51C)+0x5E` → `FUN_40561F64` (bitfield→index) → `FUN_405621D4` →
icon drawer**. The normal-playback main screen is correct because it uses this path. The
lever-review bug is therefore **not** a missing parser or a missing mapping — both exist.
It is that the lever-review state's sub-LCD draw does not use them (or uses a different,
defaulting source).

---

## 2. Q2 — the still-image parser and the display mapping (PASS)

### 2.1 The trigger: playback file-open

`FUN_404470BC` (`0x404470BC`, file `0x4470BC`) is the file-open orchestrator. It branches
on the file-type word:

```
404471D8  E2103001  ands  r3,r0,#1
404471DC  0A000025  beq   0x40447278        ; 0 -> video branch
404471E0  E3A00A01  mov   r0,#0x1000
404471E4  E28D100C  add   r1,sp,#0xC
404471E8  EB045C45  bl    0x4055E304        ; PB_DirectRead_Fuji_MakerNote (still)
...
4044729C  EB03F876  bl    0x4054547C        ; PB_VideoParse (video)
```

So the **still** branch calls `PB_DirectRead_Fuji_MakerNote` (`0x4055E304`), and the
**video** branch calls `PB_VideoParse` (`0x4054547C`). This is the playback file-open path
that runs when an image is opened (normal playback, and any review that opens the file).

### 2.2 The still reader

`PB_DirectRead_Fuji_MakerNote` is a tail-call guard:

```
4055E304  E1D139B6  ldrh  r3,[r1,#0x96]      ; file-type word
4055E308  E3130001  tst   r3,#1
4055E30C  1A000003  bne   0x4055E320
4055E310  ...       (log "wrong type")
4055E320  EAFFFD0D  b     0x4055D75C          ; the MakerNote reader
```

`FUN_4055D75C` (`0x4055D75C`, file `0x55D75C`) walks the maker-note tags with the EXIF
tag operation `0x40538D5C` (a tag getter: `(handle, tag, len, dst)`). Its `0x1401` arm:

```
4055D89C  E59F6A48  ldr   r6,[pc,#0xa48]      ; r6 = 0x40E0F51C (slot)  [pool @0x4055E2EC]
4055D8A4  E5963000  ldr   r3,[r6]              ; r3 = *(0x40E0F51C) = PB info struct
4055D8AC  E1E385BE  strh  r8,[r3,#0x5e]!       ; zero the default; r3 += 0x5E
4055D8B0  E58D3000  str   r3,[sp]              ; dst
4055D8D4  E3012401  movw  r2,#0x1401           ; tag
4055D8D8  E3A03002  mov   r3,#2                ; 2 bytes
4055D8E0  EB...     bl    0x40538D5C           ; read tag 0x1401 into dst
4055D8EC  E5C6805C  strb  r8,[r6,#0x5c]        ; bFilmSimulationModeTagExist (default 0)
```

So the still image's film sim is read from MakerNote **tag `0x1401`** into
`*(0x40E0F51C)+0x5E` (`usFilmSimulationMode`), with `+0x5C` as the existence flag. This is
the same tag and the same functional slot the video parser uses; the two parsers converge
on one PB-info struct.

### 2.3 The display reader (the known-correct path)

`FUN_405621D4` (`0x405621D4`, file `0x5621D4`) is the OSD element dispatcher; it reads the
display index from `[r6+0x1A0]` (`ldrb r1,[r6,#0x1a0]`, `0x4056221C`) and dispatches to
`FUN_402294D4` (FSIM preview), `FUN_402298E0` (FT1 filter), `0x4022A338`, or
`PlaybackOsdMainDrawIconFilmFilterType` (`0x40508FB0`).

The index at `[+0x1A0]` is computed by `FUN_40561F64` (`0x40561F64`, called at
`0x40562214`):

```
40561F70  E59F3250  ldr   r3,[pc,#0x250]      ; r3 = 0x40E0F514  [pool @0x405621C8]
40561F74  E5932008  ldr   r2,[r3,#8]           ; r2 = *(0x40E0F51C) = PB info
40561F78  E5D23048  ldrb  r3,[r2,#0x48]        ; a mode flag
40561F8C  E1D230B6  ldrh  r3,[r2,#6]           ; film-type word
...       (0x310->0xC, 0x500->8, 0x501->0xA, 0x502->9, 0x503->0xB)
40561FE4  E3530980  cmp   r3,#0x8000           ; "film sim" family
40561FF0  E1D235BE  ldrh  r3,[r2,#0x5e]        ; usFilmSimulationMode
40561FF4  E3530E12  cmp   r3,#0x120            ; -> 2
40562000  E3530C02  cmp   r3,#0x200            ; -> 1
4056200C  E3530C06  cmp   r3,#0x600            ; -> 3
40562024  E3530B02  cmp   r3,#0x800            ; -> 5
...       (0xA00->6, 0xB00->4; default 0)
405621B8  E3A03000  mov   r3,#0               ; default index 0
405621C0  E5C031A0  strb  r3,[r0,#0x1a0]      ; store display index
```

So the display index is derived from `usFilmSimulationMode` (+0x5E) when the film-type word
is `0x8000`, else from `[+0x4C]` (a 32-bit advanced code, `0xNN0000` → indices `0xD..0x28`)
when `[+0x48] != 0`. This is the **tag-bitfield → icon-index conversion** the fix needs; it
already exists in the firmware (`FUN_40561F64`).

### 2.4 Value domain (decided from the bytes)

The tag `0x1401` value is a 16-bit **bit-pattern**, not the drawer's `0x10..0x23` selector
(T-342 Q2 confirmed). `FUN_40561F64` decodes:

| tag `0x1401` (`+0x5E`) | display index | drawer |
|---|---|---|
| `0x120` | 2 | `FUN_402294D4` / FSIM |
| `0x200` | 1 | FSIM |
| `0x310` | `0xC` | FSIM |
| `0x500` / `0x501` / `0x502` / `0x503` | 8 / 0xA / 9 / 0xB | FSIM |
| `0x600` / `0x700` / `0x800` | 3 / 7 / 5 | FSIM |
| `0xA00` / `0xB00` | 6 / 4 | FSIM |
| anything else (family gate fails) | 0 | default (Provia) |
| `[+0x4C]` = `0x100000..0x1B0000` (when `[+0x48]` set) | `0xD..0x28` | advanced/filter |

**Q2 is PASS.** The still parser (`PB_DirectRead_Fuji_MakerNote` → `FUN_4055D75C`) runs on
playback file-open and fills `*(0x40E0F51C)+0x5E`; the display (`FUN_40561F64` →
`FUN_405621D4`) reads it and maps it to the icon. The lever-review state, if it opens the
file through `FUN_404470BC`, has the correct value available.

---

## 3. Q1 — the sub-LCD draw registration (INCONCLUSIVE)

### 3.1 The mechanism: OSD layer/channel selector

The OSD library draws to an active **layer** selected by `FUN_401FF9D4` (`0x401FF9D4`):

```
401FF9D4  E59F3004  ldr   r3,[pc,#4]        ; r3 = 0x40D7BCE0
401FF9D8  E5C30014  strb  r0,[r3,#0x14]     ; active layer = r0
401FF9E4  ...       (read-back helper)
```

`ViewOsdSubDrawFilmSimulatio` (`0x4043B580`) sets layer `0x14` (`0x4043B5E0`) and draws the
**FSIM** family. `FUN_402298E0` (`0x402298E0`, the drawer `FilmFilterSubLcdDrawer` tail-calls)
sets layer `0x14` (`0x40229914`) and draws the **FT1 filter** family (`DY_S/HA_S/HI_S/LL_S/
LO_S/MI_S`). So layer `0x14` is the sub-screen layer, and the two drawers are:

| drawer | family | argument source |
|---|---|---|
| `ViewOsdSubDrawFilmSimulatio` `0x4043B580` | `FIC\FSIM\PRO/VE/AT/...` (film sim) | explicit `r1` index; clamps >13 → 0 |
| `FilmFilterSubLcdDrawer` `0x4022A5A4` → `FUN_402298E0` | `FIC\FT1\DY/HA/HI/...` (filter) | `psViewEffect->nXFilterSelect` (+7), mapped `0x10..0x23` → `0..0x13`, else 0 |

**Important correction to T-340:** `FilmFilterSubLcdDrawer` draws the **FT1 filter** icons,
not the film simulation. The film-sim sub-draw is `ViewOsdSubDrawFilmSimulatio`.

### 3.2 The registrations found

- `FUN_401FF9D4` is a direct-call layer setter (572 callers), not a callback registration.
- `ViewOsdSubDrawFilmSimulatio` (`0x4043B580`) has **no literal/table reference** and only
  one direct caller in the whole slice: the debug OSD command handler `0x4066D060`
  (with `r1=9` hardcoded). Production reachability is UNKNOWN (most likely debug-only).
- `FilmFilterSubLcdDrawer` (`0x4022A5A4`) has exactly three direct callers:
  `0x404B26FC` (`FilmCamModeDrawer`), `0x404B0108` (a FilmCamMode wrapper), `0x4022AB30`
  (a sibling). All are the FilmCameraMode family.
- A **draw-callback table** exists at `0x404E40A8` (function pointers, e.g.
  `0x404E40B8 = FUN_404E05DC`, which calls the FSIM preview `FUN_402294D4`). It is not
  referenced by a literal at its base; the dispatcher is a per-element `ldr pc`/`blx`
  path. This is the closest thing to a registration table found.
- The normal-playback FSIM display is a **per-element dispatch** (`FUN_405621D4`) reading
  `[image+0x1A0]`; it is not a registered callback.

### 3.3 What `SnapOneHold_Create` and the FilmCamMode handlers register

`SnapOneHold_Create` (`0x404A04F8`) has no literal-pool code pointers and no call to any
of the FSIM/FT1 drawers in its 1-hop graph (T-342). `FilmCamModeDrawer` (`0x404B25B0`)
calls `FilmFilterSubLcdDrawer` only when its first argument is non-zero; the call sites
that pass `r0=1` are the FilmCamMode **menu/quit key handlers**
(`FUN_404B3150`, `FUN_404B3B60`, `FUN_404B3F3C`) and `FilmCamMain` (`0x404BC1E4`,
`0x404BC41C`). They redraw the filter on the sub-LCD after a key event — not the film sim.

### 3.4 The stop point

The lever-review state's **FSIM** sub-LCD draw was not located. The first-unfollowable
point is the per-mode draw dispatch: the draw is a direct call inside the review mode (the
`FUN_405621D4` element dispatcher or a per-mode handler), and the mode's draw registration
is a runtime callback not reachable by direct `BL`/literal/`MOVW`/ADR from the held
anchors. The owner's "Provia" is consistent with **any** path that defaults to index 0:
- `FUN_40561F64` defaults to 0 when `[+6] != 0x8000` or the `+0x5E` code is unmatched;
- `FilmFilterSubLcdDrawer` maps `nXFilterSelect` outside `0x10..0x23` to 0;
- `ViewOsdSubDrawFilmSimulatio` clamps >13 to 0.

**What would resolve it (owner/hardware or a deeper decode):** the lever-review mode's draw
callback registration (the mode descriptor created by the review-mode creator), or a live
observation correlating one lever press with the OSD draw log. The display mapping itself is
no longer a blocker (§2).

---

## 4. Q3 — slot identity and the diagnostic↔sensor register

### 4.1 The slot split (PASS)

The functional parse+display slot is **`*(0x40E0F51C)`**:
- `FUN_4055D75C` uses `r6 = 0x40E0F51C` (`pool @0x4055E2EC`), `r3 = [r6]`.
- `FUN_40561F64` uses `r3 = 0x40E0F514`, `r2 = [r3,#8]` = `*(0x40E0F51C)`.
- `PB_VideoParse` also uses `0x40E0F51C` (`pool @0x40545C30`).

The debug dump uses **`0x40E0F520`** (`pool @0x4068388C`) for the `+0x5C/+0x5E` read, and
switches to **`0x40E0F514`** (`pool @0x406839A8`) for its second half. So T-342's
"0x40E0F520 vs 0x40E0F51C" question is resolved: **0x40E0F51C is the functional
parse+display slot; 0x40E0F520 is the dump's separate slot; 0x40E0F514 is the base whose
`+8` is the functional slot.**

### 4.2 The Silego register (INCONCLUSIVE)

Both the diagnostic lever check and the sensor thread use the **same device base
`0x40FD14C4`**:
- `FUN_401F03A4` loads `r3 = 0x40FD14C4` (`pool @0x401F06B4`), then `r4 = [r3,#8]` (a
  register-buffer pointer) and processes that buffer.
- `SilegoSensor_InterruptThread` reads `[0x40FD14C4+0x22C]` (`0x401F1568`) — the interrupt
  source field.

Same object, **different fields** (`+8` buffer vs `+0x22C` source). Whether the buffer at
`+8` and the source at `+0x22C` derive from the same Silego hardware register is not
decidable from the held bytes (the buffer fill is in the Silego I2C/SPI driver, not the
APP). **INCONCLUSIVE; the device-map artifact remains the resolver.**

---

## 5. Which fix option the evidence selects

**Q2 changes the picture.** The still parser and the bitfield→index mapping are both
present and correct. The bug is that the **lever-review sub-LCD draw** does not use them
(it defaults to 0 / reads the live `nXFilterSelect`).

- **Option A (call-site) is now the primary, and its target shape is concrete:** route the
  lever-review sub-LCD FSIM draw through the known-correct path — either
  `FUN_40561F64` (compute the index from `*(0x40E0F51C)+0x5E`) + `FUN_405621D4`/
  `FUN_402294D4`, or read `*(0x40E0F51C)+0x5E` and reuse `FUN_40561F64`. The conversion is
  already in the firmware; **no new domain mapping is required.** Exact bytes still depend
  on the lever-review call site (Q1 stop point).
- **Option B (drawer-side)** remains byte-pinnable (`FilmFilterSubLcdDrawer` read
  `0x4022A6F4`, mapping `0x4022A6F8..0x4022A7E0`) but is **not** the right drawer for the
  film sim (it draws FT1 filters). For the FSIM drawer, the patch point is
  `ViewOsdSubDrawFilmSimulatio` (`0x4043B580`) — also debug-only reach, so it does not
  help the production lever path.
- **Option C (reuse the normal-playback drawer)** is now viable: `FUN_405621D4` +
  `FUN_40561F64` is exactly the normal-playback path, and it reads the correct field.

**Recommended fix direction:** find the lever-review sub-LCD draw call (Q1 stop point) and
replace its argument computation with `FUN_40561F64(image_info)` (or with the
`*(0x40E0F51C)+0x5E` value + the existing mapping). Because the correct mapping is in the
firmware and defaults to 0, a **stock fallback is natural**: if the image info is null or
`+0x5C` is clear, keep the stock index-0 behaviour.

---

## 6. Evidence index (exact VAs / file offsets)

| Item | VA | File offset |
|---|---|---|
| OSD layer setter `FUN_401FF9D4` | `0x401FF9D4` / `0x401FF9D8` | `0x1FF9D4` / `0x1FF9D8` |
| layer byte base | `0x40D7BCE0` | — |
| `ViewOsdSubDrawFilmSimulatio` | `0x4043B580` | `0x43B580` |
| `FUN_402298E0` (FT1 filter drawer) | `0x402298E0` | `0x2298E0` |
| `FilmFilterSubLcdDrawer` | `0x4022A5A4` | `0x22A5A4` |
| `FilmCamModeDrawer` | `0x404B25B0` | `0x4B25B0` |
| draw-callback table | `0x404E40A8` (entry `0x404E40B8` = `FUN_404E05DC`) | `0x4E40A8` |
| playback file-open orchestrator | `0x404470BC` | `0x4470BC` |
| still branch / call | `0x404471D8` / `0x404471E8` | `0x4471D8` / `0x4471E8` |
| video branch / call | `0x4044729C` | `0x44729C` |
| `PB_DirectRead_Fuji_MakerNote` | `0x4055E304` | `0x55E304` |
| still reader `FUN_4055D75C` | `0x4055D75C` | `0x55D75C` |
| tag-`0x1401` read / default / flag | `0x4055D8AC` / `0x4055D8CC` / `0x4055D8EC` | `0x55D8AC` / `0x55D8CC` / `0x55D8EC` |
| functional slot | `*(0x40E0F51C)` = `*(0x40E0F514+8)` | — |
| dump slot | `0x40E0F520` | — |
| display mapping `FUN_40561F64` | `0x40561F64` | `0x561F64` |
| display dispatcher `FUN_405621D4` | `0x405621D4` | `0x5621D4` |
| normal-playback FSIM drawer | `0x40508FB0` | `0x508FB0` |
| Silego base | `0x40FD14C4` | — |

---

## 7. Negative results, limits and blind spots

- **Q1 negative (scoped).** No production direct caller of `ViewOsdSubDrawFilmSimulatio`
  other than the debug handler `0x4066D060`; no literal/table reference to its address;
  no `FilmFilterSubLcdDrawer` call outside the FilmCameraMode family. Search classes:
  direct `B`/`BL`/`BLX(imm)`, LDR-literal, MOVW/MOVT, ADR, raw word occurrences. Blind
  spots: `BX`/`BLX Rn`, runtime-registered callbacks, table dispatch by computed offset,
  and any stage outside the slice.
- **The draw-callback table at `0x404E40A8`** is the only registration-like structure
  found; its dispatcher was not resolved to the review mode.
- **The FT1-vs-FSIM distinction** corrects T-340: `FilmFilterSubLcdDrawer` is the filter
  drawer; `ViewOsdSubDrawFilmSimulatio` is the film-sim drawer.
- **Q3 register identity** is a hardware/driver property; the APP proves only the shared
  base and the different fields.

---

## 8. Self-check

1. **Bytes/operands/ranges** — every asserted word and pool value is checked by
   `t343_check.py --check` (0 failures); ranges are `[start,end)`.
2. **Branch targets** — the still/video branch (`0x404471D8`), the tag reads
   (`0x4055D8AC`/`0x4055D8CC`), and the display mapping (`0x40561FE4..0x405621C0`) were
   recomputed from the raw words and agree with capstone.
3. **Value flow** — tag `0x1401` → `*(0x40E0F51C)+0x5E` → `FUN_40561F64` index →
   `[image+0x1A0]` → `FUN_405621D4` → drawer. The slot split (`0x40E0F51C` functional vs
   `0x40E0F520` dump) is stated; runtime pointer writes are a named gap.
4. **Alternative interpretation** — the lever-review may not open the file through
   `FUN_404470BC`, and the "Provia" may be the FT1 filter default rather than the FSIM
   default. Both are stated as limits.
5. **Label fit** — Q2 is PASS on the asserted bytes; Q1 is INCONCLUSIVE for the stated
   registration reason; Q3 is PASS on the slot split and INCONCLUSIVE on the register.

---

## 9. Handoff

**Claims:** C343-1…C343-7. **Grades proposed** (lead promotes): C343-1 (still parser),
C343-2 (display mapping + value domain), C343-3 (slot split) **CONFIRMED**; C343-4
(lever-review sub-LCD draw) **UNKNOWN/INCONCLUSIVE**; C343-5 (FT1-vs-FSIM correction)
**CONFIRMED**; C343-6 (Silego register identity) **UNKNOWN**; C343-7 (fix direction)
**PROVISIONAL**.

**Report:** `research/disassembly/T-343-sublcd-draw-and-stillparse.md`.
**Script:** `scripts/disassembly/t343_check.py` (`--check`).

**Remaining uncertainty:** the lever-review draw callback registration; the Silego register
identity.

**Single best next experiment:** resolve the lever-review mode's draw registration — the
mode descriptor created by the review-mode creator (`SnapOneHold_Create` / the
`UIMode_ViewSnapOneHold` entry) — and read the sub-LCD FSIM call it makes. If that is not
in the held bytes, an owner-gated live observation (one lever press with the OSD draw log)
is the fallback.
