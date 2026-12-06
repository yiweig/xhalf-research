# T-342 — the film-lever event consumer: who really consumes the lever, which UI state, and the tag-0x1401 value domain

**Task:** XHF-574 (`T-342`, T-340's named follow-up). **Date:** 2026-12-06.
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

**Reproduction:** `.venv/bin/python3 -u scripts/disassembly/t342_lever.py --check`
(0 failures). All ranges are `[start, end)`, end-exclusive.

---

## 1. Result summary

| Question | Result | Grade of the core claim |
|---|---|---|
| **Q1** lever-event consumer → UI state → sub-LCD draw | **INCONCLUSIVE** — the real consumer chain is now located and the T-340 premise is corrected, but the **Silego interrupt-source → physical-lever mapping** is a hardware property absent from the APP, and the candidate UI state's sub-LCD draw is a registered callback not reachable at 1 hop. Stop point in §2.4. | CONFIRMED (chain to the UI queue); UNKNOWN (source→lever, sub-LCD draw) |
| **Q2** tag-`0x1401` value domain vs the drawer's `0x10..0x23` | **PASS** — the tag writer emits a **bitfield** (`0x120/0x200/0x600/0x700/0x800/0xA00/0xB00/0/−1`), **not** the `0x10..0x23` selector. A direct `+0x5E` read needs a conversion. | CONFIRMED (writer values); PROVISIONAL (that this is the capture writer) |
| **Q3** `0x40E0F51C` vs `0x40E0F520` | **PASS** — they are **distinct**, not aliases: `0x40E0F520` is the still-image PB-info slot the dump's `usFilmSimulationMode` reads use; `0x40E0F51C` is the video-parser/editor slot; `0x40E0F514` is the dump's second-half slot. | CONFIRMED |
| **Fix selection** | **None selected by the evidence.** Option B remains the only byte-pinnable fix, but the lever path does not justify it; Option A stays conditional on the unresolved source→mode link. | — |

**The headline correction to T-340.** `[0x40F12590+0x34]` is **not** a UI lever-event slot.
It is a field of the **Silego/UVC command-state struct**, written by the Silego device I/O
`FUN_405E2954` and read by the UVC message handler `FUN_405E2A44` as a command result /
debug status. The production film-lever path is a **separate** Silego *sensor* module:
`SilegoSensor_InterruptThread` (`0x401F1478`) → key code → UI queue `0xF40000C4`.

---

## 2. Q1 — the lever-event consumer

### 2.1 The T-340 slot is UVC command state, not a UI event (correction)

`FUN_405E2954` is the Silego device I/O routine, invoked by the **UVC message handler**
`FUN_405E2A44` (entry `0x405E2A44`, file `0x5E2A44`). That handler:

- takes a message id in `r0` (`r6`) and dispatches on it (`cmp r6,#0x1004/0x1006/0x1008/
  0x10E6…`, `0x405E2A90..`); the sub-command switch at `0x405E452C`
  (`ldr r3,[r4,#4]`) is reached from `0x405E2AF0` (`cmp r6,#0x1006; bhi 0x405E452C`) —
  i.e. **message `0x1007`** (PROVISIONAL on the exact id, from the binary-search shape);
- loads the state base `r4 = [0x405E3A50] = 0x40F12590` (`0x405E2A9C`);
- calls `FUN_405E2954(channel, param)` for commands `0x10`/`0x11`/`0x12`/`0x14`
  (`0x405E4644`, `0x405E4658`, `0x405E466C`, `0x405E4680`) and stores the result at
  `[state+0x10]` (`str r0,[r4,#0x10]`, e.g. `0x405E4650`);
- returns via `0x405E598C`, which calls `FUN_405E06EC(msg, result)` (`0x405E59A0`) to
  deliver the reply.

Inside `FUN_405E2954`, the lever check `FUN_401F03A4` is called only for channels 0–2 with
a non-zero parameter (`0x405E2980`), and the result is parked at `[0x40F12590+0x34]`
(`0x405E29A0`). The same field is also written by other Silego commands (e.g. the eye-sensor
command `FUN_405E1FF0` at `0x405E202C/0x405E203C`), and the reads I traced are
**debug/print paths** (`0x405E0A84`, `0x405E0DE4`, `0x405E1050` all feed `0x40004064`
printf). It is a **shared last-result/scratch field**, not a lever event delivered to the
UI. (Scope: the traced reads; the 68 `+0x34` sites were not all classified.)

### 2.2 The real production path: the Silego sensor interrupt thread

The 0x401F0xxx module is the **Silego sensor** driver, distinct from the UVC module:

- `FUN_401F10B8` (`0x401F10B8`, `"-- Config Interrupt callback & control thread"`)
  registers interrupt callbacks on the Silego sensor device at `0x40FD14C4`
  (`FUN_401F0A9C` for the main interrupt, `FUN_401F0E5C`, `FUN_401F09A8`, …).
- `FUN_401F0A9C` (`"SilegoSensor Interrupt"`, `"evSilegoSensor"`) sets the event flag
  `[0x40FD14C4+0x220]` and posts `0x40041138`.
- `FUN_401F1478` (`0x401F1478`, `"SilegoSensor_InterruptThread"`) is the **thread** that
  waits on event flags (`bl 0x4006E4A4`, `0x401F14A8`). On the lever flag (bit 4) it:
  1. reads the Silego interrupt source `[0x40FD14C4+0x22C]` (`0x401F1568`);
  2. maps it to a **key code** via `FUN_401F1210` (`0x401F1570`), whose jump table
     `0x401F121C` handles sources `0..0x12` (`cmp r0,#0x12; ldrls pc,[pc,r0,lsl #2]`)
     and stores `key` at `[global+6]` (`strb r2,[r3,#6]`, `0x401F1398`);
  3. stores the key at `[*(0x40D65428)+0x6C]` (`strb r0,[sl,#0x6C]`, `0x401F1580`);
  4. **posts the UI queue** `0xF40000C4` (`bl 0x4006F330`, `0x401F15E0`).
  A second lever path (bit 2) reads `[0x40FD14C4+0x234]`, maps it via `FUN_401F13B0`
  (table `0x40B18AF6` = `01 02 … 0D`, i.e. Silego value 2..0xE → key 1..0xD), and posts
  `r1 = key` to the same queue (`0x401F16AC`).

The debug handler that logs `"Film Lever rsl: %d"` / `"EV Lever rsl: %d"` /
`"APER Lever rsl: %d"` calls `FUN_401F03A4` with `r0 = 0/1/2` (`0x40523A4C/0x40523A60/
0x40523A74`), so **channel 0 = film lever, 1 = EV lever, 2 = aperture lever**. The sensor
thread does **not** call `FUN_401F03A4`; it uses the Silego interrupt source instead.

### 2.3 The UI queue and the candidate UI state

`0xF40000C4` is the **UI key/event queue**. Its literal-reference sites in the whole slice
are:

| site | containing function | role |
|---|---|---|
| `0x401F15D4` | `SilegoSensor_InterruptThread` | producer |
| `0x4041FA64` | `FUN_4041F930` | main key handler (`MSG_KEY_SNAP2`, `UIMode_ViewSnapOneHold`) |
| `0x4041ADB8` | `FUN_4041AB6C` | view/message handler (`MSG_UI_VIEW_SET_EV/APERTURE`, `MSG_KEY_SWITCH_VIDEO`) |
| `0x404B159C`, `0x404B3C2C`, `0x404B7AE0`, `0x404BB868` | `FUN_404B1538`, `FUN_404B3B60`, `FUN_404B7A5C`, `FUN_404BB734` | FilmCameraMode handlers |
| `0x4040F080`, `0x4040F41C`, `0x40411E00`, `0x40411E58` | unindexed | queue init / input task |

In `FUN_4041F930` (the main key handler), the `MSG_KEY_SNAP2` branch logs
`">>>> SNAP2 S"` and `"UIMode_ViewSnapOneHold"` (`0x40420468/0x40420484/0x40420490`),
then calls `0x4043C4D4`, `0x4023226C`, `0x4049F690`, `0x4044520C`. `UIMode_ViewSnapOneHold`
is the best textual match for the owner's "press the film lever to show the most recently
taken photo" (a transient hold-to-review state), and `SnapOneHold_Create`
(`FUN_404A04F8`, `0x404A04F8`) is its view constructor. But **this identification is
textual, not traced from a specific lever source** (see §2.4).

### 2.4 The stop point (INCONCLUSIVE) and what resolves it

Two gaps remain, and both are now precisely stated:

1. **The Silego interrupt-source → physical-lever map is not in the APP.** The thread
   reads `[0x40FD14C4+0x22C]` (a Silego register) and maps source `0..0x12` to key codes.
   Which source value is the film lever is a **device register-map property** (Silego
   firmware/datasheet), not an APP constant. The APP only proves channel 0 of
   `FUN_401F03A4` is the film lever in the *diagnostic* path; the sensor thread's source
   numbering is unreconciled with it.
2. **The candidate UI state's sub-LCD draw is a registered callback.** A 1-hop scan of
   `SnapOneHold_Create` (`0x404A04F8`) plus its direct callees and callers (27 functions)
   finds **no direct call to any of the three located film-sim drawers**
   (`FilmFilterSubLcdDrawer 0x4022A5A4`, `ViewOsdSubDrawFilmSimulatio 0x4043B580`,
   `PlaybackOsdMainDrawIconFilmFilterType 0x40508FB0`). The draw is therefore either a
   registered callback (indirect target) or deeper than 1 hop, or the lever review does
   not use these drawers at all.

**What would resolve it (owner/hardware artifact, not a proposal from me):** the Silego
sensor register map (or schematic) that names the film-lever interrupt source, or a live
observation (owner-gated) correlating one film-lever press with the UI mode/key log. With
the source value known, the key code and the UI mode are deterministic from the tables in
this report.

---

## 3. Q2 — the tag-`0x1401` value domain

`FUN_40537770` (`0x40537770`, called only from `FUN_40539A70`, a MakerNote
create/edit function with EXIF strings `"0100"/"0130"/"0300"` and AF-centre fields) maps a
small index `r2` to a 16-bit value and writes it as tag `0x1401`:

| `r2` | stored `strh` | source |
|---|---|---|
| 0 | `0xFFFF` | `0x405377A4` |
| 1 | `0x0000` | `0x405377AC` |
| 2 | `0x0200` | `0x405377B4` |
| 3 | `0x0120` | `0x405377BC` |
| 4 | `0x0600` | `0x405377C4` |
| 5 | `0x0700` | `0x405377CC` |
| 6 | `0x0800` | `0x405377D4` |
| 7 | `0x0A00` | `0x405377DC` |
| — | `0x0B00` | `0x405377E4` |
| — | value on stack | tag write `movw r3,#0x1401` at `0x40537814` |

**These are not the `0x10..0x23` selector.** `FilmFilterSubLcdDrawer` expects
`nXFilterSelect ∈ 0x10..0x23` and maps it to the icon index `0..0x13`; tag `0x1401` stores
a bit-pattern in the `0x0000..0x0B00` range (and `0xFFFF`). A direct `+0x5E` read therefore
**cannot** be dropped into the drawer; a conversion table would be required.

The one other tag-`0x1401` writer I found is a **clear path**: `FUN_4055D8xx` at
`0x4055D8CC` (`strh r8,[r3,#0x5E]!`) writes `r8 = 0` (set at `0x4055D8A0`) and sets
`[+0x5C] = 0` — i.e. it zeroes the field, not the capture value. So it does not establish
the domain either way; the table above is the positive evidence.

**Grade:** the writer's value set is **CONFIRMED** from the bytes; that it is the *capture*
writer (rather than an edit/filter path) is **PROVISIONAL** — it is the only non-zero
tag-`0x1401` writer found, in a MakerNote-create function.

---

## 4. Q3 — the `0x40E0F51C` / `0x40E0F520` split

One instruction-level check settles it:

- The PB dump `FUN_4068302C` loads `r4 = [0x4068388C] = 0x40E0F520` (`0x4068303C`) and reads
  `ldrb r1,[r3,#0x5C]` / `ldrh r1,[r3,#0x5E]` (`0x4068342C`/`0x4068343C`) — i.e. the
  `bFilmSimulationModeTagExist` / `usFilmSimulationMode` reads use the **still-image**
  slot `0x40E0F520`.
- The same dump later switches `r4 = [0x406839A8] = 0x40E0F514` (`0x406834E0`) and dumps a
  different struct (offsets `0x2B8`, `0x878`, `0x874`…).
- The parser `PB_VideoParse` writes `*(0x40E0F51C)+0x5E` (`r3 = [0x40545C30] =
  0x40E0F51C`, `memcpy` at `0x405459BC`), and the MakerNote editor uses the same
  `0x40E0F51C` slot.

So the three slots are distinct (consecutive BSS pointers), not aliases:
`0x40E0F514` = dump second half; `0x40E0F51C` = **video** parser/editor; `0x40E0F520` =
**still-image** PB info (the slot the `usFilmSimulationMode` dump reads). The tag-`0x1401`
parser I located in T-340 (`PB_VideoParse`) is the **video** path; the still-image parser
that fills `0x40E0F520` was not isolated. This refines — it does not retract — the T-340
claim that the still-image struct carries `usFilmSimulationMode` (the dump reads it there),
but the exact still-image parser remains a gap.

---

## 5. Which fix option does the evidence select?

**None, on the current evidence.** The lever path is now known to be the Silego sensor
interrupt thread, but:

- it does not enter either located sub-LCD drawer within 1 hop of the candidate UI state;
- the source→physical-lever map is a hardware property, so the UI mode is not pinned.

Therefore:
- **Option A (call-site, stock fallback)** remains the preferred *shape* once the
  source→mode link is known, but its byte addresses are still blocked.
- **Option B (drawer-side tag-exists gate)** remains the only byte-pinnable candidate
  (`0x4022A6F4` read + `0x4022A6F8..0x4022A7E0` mapping, file `0x22A6F4` /
  `0x22A6F8..0x22A7E0`), but it is **not justified** by the lever-path evidence and Q2
  shows it needs a tag→selector conversion anyway.
- **Option C (reuse `0x40508FB0`)** remains largest/riskiest.

**Prerequisite for any fix:** resolve (i) the Silego source value for the film lever and
(ii) the tag-`0x1401` → drawer-index conversion. Both are now sharply defined; neither is
a firmware-text patch question.

---

## 6. Evidence index (exact VAs / file offsets)

| Item | VA | File offset |
|---|---|---|
| UVC msg handler `FUN_405E2A44` | `0x405E2A44` | `0x5E2A44` |
| UVC state base `0x40F12590` | `0x405E3A50` (pool) | — |
| UVC cmd dispatch / result | `0x405E452C` / `0x405E4650` | `0x5E452C` / `0x5E4650` |
| `FUN_405E2954` lever store | `0x405E2980` / `0x405E29A0` | `0x5E2980` / `0x5E29A0` |
| Silego sensor callback | `FUN_401F0A9C` | `0x1F0A9C` |
| `SilegoSensor_InterruptThread` | `FUN_401F1478` | `0x1F1478` |
| thread: event get / key store / queue post | `0x401F14A8` / `0x401F1580` / `0x401F15E0` | `0x1F14A8` / `0x1F1580` / `0x1F15E0` |
| interrupt→key dispatch | `FUN_401F1210`, table `0x401F121C`, store `0x401F1398` | `0x1F1210`, `0x1F121C`, `0x1F1398` |
| key-map `FUN_401F13B0` / table | `0x401F13B0` / `0x40B18AF6` | `0x1F13B0` / `0xB18AF6` |
| UI queue handle | `0xF40000C4` | — |
| UI key handler | `FUN_4041F930` (`0x4041F930`) | `0x41F930` |
| view/message handler | `FUN_4041AB6C` (`0x4041AB6C`) | `0x41AB6C` |
| `UIMode_ViewSnapOneHold` log | `0x40420490` | `0x420490` |
| `SnapOneHold_Create` | `FUN_404A04F8` | `0x4A04F8` |
| tag-`0x1401` writer | `FUN_40537770`, tag write `0x40537814` | `0x537770`, `0x537814` |
| tag-`0x1401` clear path | `0x4055D8CC` | `0x55D8CC` |
| PB dump still slot | `0x40E0F520` (via `0x4068388C`) | — |
| PB dump second slot | `0x40E0F514` (via `0x406839A8`) | — |
| video parser slot | `0x40E0F51C` (via `0x40545C30`) | — |

---

## 7. Negative results, limits and blind spots

- **T-340 premise corrected.** `[0x40F12590+0x34]` is UVC command-state scratch; the
  production lever consumer is the Silego sensor interrupt thread. This is a *new* result,
  not a re-validation of T-340.
- **No located drawer in the SnapOneHold 1-hop graph.** Scope: `FUN_404A04F8` + its 23
  direct callees + 3 callers (27 functions), direct `B`/`BL`/`BLX(imm)` scan. Blind spots:
  `BX`/`BLX Rn`, registered draw callbacks, deeper calls, and any stage outside the slice.
- **The source→lever map is a device property.** The APP proves the *diagnostic* channel
  map (`0`,1,2 = Film/EV/Aper); it does not prove the sensor thread's interrupt-source
  numbering.
- **`UIMode_ViewSnapOneHold` is a textual match, not a traced one.** It is logged in the
  `MSG_KEY_SNAP2` branch; whether the film lever produces `MSG_KEY_SNAP2` is unknown.
- **Tag-`0x1401` capture writer is PROVISIONAL.** The only non-zero writer found is in a
  MakerNote create/edit function; the still-image parser is not isolated.

---

## 8. Self-check

1. **Bytes/operands/ranges** — every asserted word and pool value is checked by
   `t342_lever.py --check` (0 failures); ranges are `[start,end)`.
2. **Branch targets** — the `bhi 0x405E452C` (msg dispatch), `bl 0x4006E4A4`,
   `bl 0x4006F330`, and the `ldrls pc` jump tables were recomputed from the raw words and
   agree with capstone.
3. **Value flow** — Silego source → key table → `[global+6]` → `[*(0x40D65428)+0x6C]` →
   queue `0xF40000C4`; `psViewEffect`/PB-slot/data-flow targets are named, and the runtime
   pointer gaps are stated.
4. **Alternative interpretation** — the lever could map to a different UI key/mode than
   `MSG_KEY_SNAP2`; the tag could be an edit/filter value rather than the capture value.
   Both are stated as limits, not ruled out.
5. **Label fit** — Q1 is INCONCLUSIVE for the stated reason (hardware source map +
   registered draw); Q2/Q3 are PASS on the asserted bytes. No PASS is claimed beyond the
   scripted checks.

---

## 9. Handoff

**Claims:** C342-1…C342-7 (§1–§4). **Grades proposed** (lead promotes): C342-1, -2, -3,
-4, -6, -7 CONFIRMED; C342-5 UNKNOWN/INCONCLUSIVE; the tag-`0x1401`-is-the-capture-writer
sub-claim PROVISIONAL.

**Report:** `research/disassembly/T-342-lever-event-consumer.md`.
**Script:** `scripts/disassembly/t342_lever.py` (`--check`).

**Remaining uncertainty:** the Silego source→physical-lever map; the still-image
tag-`0x1401` parser; the SnapOneHold sub-LCD draw (registered callback).

**Single best next experiment:** obtain the Silego sensor register map (or, if unavailable,
an owner-gated live correlation of one film-lever press with the UI key/mode log). With the
source value, the key code and UI mode are deterministic from `0x401F121C` /
`0x40B18AF6`; only then can the sub-LCD draw be read out of the named mode.
