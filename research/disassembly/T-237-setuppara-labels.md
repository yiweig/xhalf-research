# T-237 — What the `0x1025` UI-default reset actually resets

**Task:** T-237 (`disassembly-analyst`, Linear XHF-410; closes T-232 N3). Static, read-only, offline. **Status:** investigative, **pending independent validation**; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t237_setuppara_labels.py` → **104 PASS, 0 FAIL**, exit 0 (exit 2 on slice hash/size mismatch or missing input; exit 1 on any FAIL). Two runs are byte-identical; `--check` prints only failures plus the result line. Script SHA-256 `9baca52630a19e75a37b0db37ed10337729af64cd07582e5431791ad481a6c77`.

## 0. Provenance and conventions

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed by `xhalf.load_slice("app")` on every run) |
| Address model | `VA = 0x40000000 + file offset` (**PROVISIONAL**; inherited, not re-proven here). The slice ends at `0x40E38400`; SetupPara (`0x40E667A8`) and BootPara (`0x40E6BC10`) live **above** it and are never read as image bytes. All ranges are end-exclusive half-open `[start, end)`. |
| Decoding | A32 little-endian. Every field access is re-decoded from the raw word by a local `field()` (single and extra transfers, immediate forms) and every branch target is recomputed with `xhalf.branch_target`. Capstone is **not** used, so there is no register-numbering dependency. |
| Inputs | T-232 report/script; brief constants. No Notion, no Linear writes, no legacy repo, no device. |

Grades: **DIRECT** (raw word plus mechanical decode), **DATA FLOW** (value/pointer flow through a resolved chain), **UNKNOWN**. Claim grades PASS / INCONCLUSIVE.

## 1. Verdict

**All four UNKNOWN offsets are named by the firmware itself.**

| SetupPara | Legacy dump label (`0x40675F18` ff.) | Modern dump label (`0x406805D0` ff.) | Reset value (ModelType 1) | Meaning of the written value |
|---|---|---|---|---|
| **+0x01** | `psSetup->nDateStyle` | — | **1** | **MDY** — month/day/year date order |
| **+0x02** | `psSetup->nHomeZone` | — | **6** | world-clock **home** area id 6 (id space 0..37, 14 = UTC±0) |
| **+0x03** | `psSetup->nVisitZone` | — | **6** | world-clock **local/visit** area id 6 |
| **+0x13** | `psSetup->nLanguage` | `nLanguage:[%u]` | **4** | Portuguese — **control**, matches T-232 |
| **+0x14** | `psSetup->bTV_PAL` | — | **0** | **NTSC** TV-out standard (1 = PAL) |

* `RESET_BRANCH = 0x40492434`, taken when `r0 != 0` (`4049236C E2507000 subs r7,r0,#0`, `40492378 1A00002D bne`). Only caller with `r0 = 1`: `0x404D9604` (T-232 C-chain, unchanged).
* **The reset writes far more than five fields.** Decoding `[0x40492434, 0x40492600)` finds **59 store instructions covering 46 distinct `(kind, offset)` pairs**, of which five are the ModelType-selected values above; the other 41 are fixed for every ModelType (§3).
* **The RTC default is inside SetupPara.** `+0x2A..+0x35` are six u16 (`Year, Month, Day, Hour, Min, Sec`), written with 2025/01/01 00:00:00 by the reset and re-written by `0x40041EB4`, inside the 0x120-byte `UISETUPO.BIN` record. **It persists.**

Two method facts make the labels usable rather than guessed:

1. The legacy dump reads **the same pointer slot** `0x40D6541C` (`40675F18 E59F44CC → 0x40D6541C`), so its labels apply to the same record the reset writes.
2. The modern dump has **no** `ldrb r1,[r3,#1/2/3/0x14]` (C3.1), i.e. the four offsets are genuinely absent from the modern field list — which is why T-232 N3 could not name them from the primary lead alone.

## 2. Offset-by-offset evidence

### 2.1 `+0x13 = 4` — control

`40680660 E5943000 ldr r3,[r4]` (r4 = `&0x40D6541C`), `40680664 E59F0610 ldr r0,=0x40CE58CA`, `40680668 E5D31013 ldrb r1,[r3,#0x13]`, `4068066C EBE60E7C bl 0x40004064`. String: `'nLanguage:\t\t[%u]\r\n'`. **DIRECT.**

### 2.2 `+0x01 = 1` — `nDateStyle`, value 1 = MDY

**Name (DIRECT):** legacy dump pairs `40675FC4 E5D31001 ldrb r1,[r3,#1]` with `40676418 → 0x40CE0E24` = `' \n   psSetup->nDateStyle = %d  \n'`.

**Value (DIRECT), two independent decoding sites that agree:**

| Site | Word | Behaviour |
|---|---|---|
| `0x40589304` date formatter | `40589318 E1D432BC` (`ldrh r3,[r4,#0x2c]` = month), `4058931C E1D4C2BE` (`ldrh ip,[r4,#0x2e]` = day), `40589320 01D422BA` (`ldrheq r2,[r4,#0x2a]` = year) | style 0 → `"%04d/%02d/%02d"` = Y/M/D; style 1 → `"%02d/%02d/%04d"` with `r2=month, r3=day, [sp]=year` (`40589340 01A02003`, `40589348 01A0300C`) = **M/D/Y**; style 2 → `r2=day, r3=month, [sp]=year` (`40589344 11A0200C`) = D/M/Y |
| `0x4059DC08` screen date builder | `4059DBF8 E59F323C → 0x40D6541C`, `4059DC08 E5D33001 ldrb r3,[r3,#1]`, compare with 1/2 at `4059DC10/1C` | 0 → (year, month, day) (`4059DC28/34`); 1 → (month, day, year) (`4059DC3C/48`); 2 → (day, month, year) (`4059DC54/60`) |

**Menu labels (DIRECT):** the three virtual-key callbacks are self-labelled and store the same item numbers — DMY → 2 (`4047828C E3A02002`, `40478294 E5832008`), MDY → 1 (`404782D8 E3A02001`, `404782E0 E5832008`), YMD → 0 (`4047831C E3A01000`, `40478328 E5831008`). A modern date/time apply also copies the UI style byte into `+1` (`4048066C E5C43001 strb r3,[r4,#1]`).

So the reset's `+0x01 = 1` selects **month/day/year**.

### 2.3 `+0x02 = 6`, `+0x03 = 6` — `nHomeZone` / `nVisitZone`, area id 6

**Name (DIRECT):** legacy dump pairs `+2` with `psSetup->nHomeZone` (`40675F84`) and `+3` with `psSetup->nVisitZone` (`40675FA4`).

**Role (DATA FLOW):** the pair is read together with the DST flags and the RTC at `40589924`–`40589948` (`ldrb ip,[r1,#6]; ldrb r2,[r1,#3]; ldrb r3,[r1,#2]; ldrb r1,[r1,#4]`) and passed to `0x404D12AC` = `RTCTimeZoneChange` (logs `uCurZone`/`uHomeZone`, words `E1D300B8` etc.). A touch handler writes `+2` from the selected UI item (`405C74E0 E5C21002 strb r1,[r2,#2]`) and `+4` as the home-DST flag (`405C7538 E5C34004`), matching `bHomeDLSave`.

**Value (id → UTC offset; DIRECT for the switch):** `0x4047D6C4` `SetupMenu_GetLondonTimeDiffFromArea` is a 38-way table switch on the id (`4047D6CC E3500025 cmp r0,#0x25`; `4047D6D0 979FF100 ldrls pc,[pc,r0,lsl#2]`; table at `0x4047D6D8`). Decoded entries:

| id | sign | hours | minutes | UTC |
|---|---|---|---|---|
| 0 | + | 12 | 0 | +12 |
| 6 | + | 7 | 0 | **+7** |
| 13 | + | 1 | 0 | +1 |
| 14 | + | 0 | 0 | 0 |
| 26 | − | 7 | 0 | −7 |
| 27 | − | 8 | 0 | −8 |

The sign byte is consumed by `0x4047DB58` (`4047DBC4 E5D16001` sign, `0x4047DBDC 006AA003` subtract when 0, `0x4047DBE0 108AA003` add when 1), so the switch's `sign=1, hours=7` is **UTC+7**.

**User-visible label of the +7 group (DATA FLOW):** the city table at `0x40E0F63C` is 33 records of 65 bytes, monotonic in UTC offset from `Midway` (−11) to `Tonga` (+13); record 25 is `'Bangkok, Jakarta\nHo Chi Minh'`. The UI indexes it by `(item & 0x1F) * 0x41` (`40589728 E0833303 add r3,r3,r3,lsl #6`, `4058972C E7DA2003 ldrb r2,[sl,r3]`).

**The city label is PROVISIONAL, not PASS.** The same byte could be a *name-table* index instead of a *diff-table* id: name record 6 is `'New York, Toronto, Lima'` (UTC−5). The two numbering spaces are demonstrably **not** the same (33 offset-ordered names vs 38 diff ids with extra quarter-hour entries), and the menu's item→stored conversion is `405C74E0` (a raw copy of `[0x413B5B94+8]`), so which space the stored byte belongs to is not resolved in this slice. The two candidate readings for the value are therefore:

* **(a) diff id 6 → UTC+7 → "Bangkok, Jakarta, Ho Chi Minh"** — what the time-diff code will compute;
* **(b) name index 6 → "New York, Toronto, Lima" (UTC−5)** — what the world-clock list would highlight if the item index is stored raw.

Reading (b) is the more plausible *factory default* for the same ModelType, because that same reset arm also selects **NTSC** and **MDY** (Americas-style). Reading (a) is what the time-zone math would apply. This inconsistency is a firmware-data observation, not a decode uncertainty: the switch and the copy are both pinned; which numbering the UI uses is UNKNOWN and is the single open item (§7 U2).

### 2.4 `+0x14 = 0` — `bTV_PAL`, value 0 = NTSC

**Name (DIRECT):** legacy dump `406760E0 ldr r0,=0x40CE106F` = `' \n   psSetup->bTV_PAL = %d  \n'`, `406760E4 E5D31014 ldrb r1,[r3,#0x14]`.

**Modern confirmation (DIRECT):** the TV-out diagnostic command writes exactly this field:

| Site | Word | Effect |
|---|---|---|
| `0x4067F9C0` | `E59F00A8 → 0x40CE4A72` | `'== Switch TV out format [1:NTSC 2:PAL] ==\n'` |
| `0x4067F9CC` | `E59F00A0 → 0x40CE4A47` | `'== Switch to NTSC ==\n'`; `4067F9DC E3A03000 mov r3,#0` |
| `0x4067F9E4` | `E59F008C → 0x40CE4A5D` | `'== Switch to PAL ==\n'`; `4067F9F4 E3A03001 mov r3,#1` |
| `0x4067F9F8` | `E5C23014` | `strb r3,[r2,#0x14]` (SetupPara) |
| `0x4067FA00` | `E5C2300D` | `strb r3,[r2,#0xD]` (BootPara mirror) |

So **0 = NTSC, 1 = PAL**. The reset arm sets `+0x14 = 0` for ModelType 1 (and for the default arm), `1` for ModelTypes 2/3/4 — a market video-standard default, and exactly the "PAL for Europe/Asia, NTSC otherwise" pattern.

The neighbouring `nHdmi` field `+0x15` is written by the same command (`4067F9A0 E5C32015`), which confirms the field order in this block.

### 2.5 What the reset does **not** write

`+0xFB`/`+0xFC` (`byHomeArea`/`byLocalArea`, the modern world-clock display fields) are **not** written by this branch (C10.7). The reset's zone write goes to the `+2/+3` fields only.

## 3. The complete reset store set

Derived by walking `[0x40492434, 0x40492600)` and decoding every store whose base was loaded from `[0x40D6541C]` (C6.2: 41 additional stores confirmed; 59 instructions total). Values below are the branch's constants; the ModelType-selected five are in §1.

| Offset | Width | Value | Label (source) | Where |
|---|---|---|---|---|
| +0x00 | b | 0 | `nPowerOnImage` (legacy) | `40492464` |
| +0x01 | b | **1 (MT1)** / 0 / 2 | `nDateStyle` (legacy, live) | `404925B0`, `4049252C/50/6C/94` |
| +0x02 | b | **6 (MT1)** / 27 / 13 | `nHomeZone` (legacy) | `404925B8`, … |
| +0x03 | b | **6 (MT1)** / 27 / 13 | `nVisitZone` (legacy) | `404925BC`, … |
| +0x04 | b | 0 | `bHomeDLSave` (legacy) | `404925F4` |
| +0x05 | b | 0 | `bInVisitZone` (legacy) | `404925F0` |
| +0x06 | b | 0 | `bVisitDLSave` (legacy) | `404925F8` |
| +0x07 | b | 1 | — | `40492468` |
| +0x08 | b | 2 | — | `40492450` |
| +0x09 | b | 2 | — | `40492454` |
| +0x0D | b | 1 | — | `40492480` |
| +0x0F | b | 1 | `beVrOn` (legacy) | `40492474` |
| +0x10 | b | 0 | `bMotionDetect` (legacy) | `40492478` |
| +0x11 | b | 2 | **`nAutoOffTime`** (both dumps) | `4049245C` |
| +0x12 | b | 0 | — | `40492490` |
| +0x13 | b | **4 (MT1)** | `nLanguage` (both dumps) | `404925A8`, … |
| +0x14 | b | **0 (MT1)** / 1 | `bTV_PAL` (legacy, live) | `404925C4`, `40492538` |
| +0x16 | b | 0 | — | `404925DC` |
| +0x2A..+0x34 | h ×6 | 2025,1,1,0,0,0 | RTC Year..Sec (modern dump) | `404924C0..E8` |
| +0x3B | b | 0 | `bUsrPOImgExist` (legacy) | `404925E8` |
| +0x3D | b | 1 | `bDigiZoom` (legacy) | `4049247C` |
| +0x3E | b | 0x31 (49) | `nMainMenuIdx` (legacy) | `40492448` |
| +0x3F | b | 0 | — | `40492460` |
| +0x41 | b | 1 | `bEyeFi` (legacy) | `40492488` |
| +0x42 | b | 1 | `bUsbCharge` (legacy) | `40492484` |
| +0x43 | b | 3 | **`nSound`** (modern dump) | `40492458` |
| +0x45..+0x47 | b | 0 | — | `4049248C/94/98` |
| +0x48 | w | 0 | `ulWelcomeFileId` (legacy) | `404925EC` |
| +0x4C..+0x4F | b | 0 | — | `4049249C..A8` |
| +0xD4/+0xD5 | b | 1 / 0 | — | `4049246C/70` |
| +0xD7..+0xDB | b | 1,0,0,1,1 | — | `404924C4..D4` |

Store sequencing (unchanged from T-232 except for completeness): store block → three `bl` to `0x404D3FB8/0x404D400C/0x404D4060` → RTC block + `0x40041AB4` → ModelType switch (`0x40125D58`, five arms) → `+0x04/+0x05/+0x06/+0x16/+0x3B/+0x48` → copy `+0x14` into BootPara+0xD → `bl 0x40127D00` (`SAVE_UpdateSetupPara`) → `bl 0x40127BFC` (`SAVE_UpdateBootPara`).

Named user-visible fields among the extras: `nAutoOffTime = 2`, `nSound = 3`, `nMainMenuIdx = 0x31`. The rest carry legacy names but no live menu binding was resolved in this task (out of the bounded scope: the brief asked only about the five plus the RTC question).

## 4. Is the RTC default in SetupPara and does it persist?

**Yes and yes. DIRECT.**

* Block: six u16 at `SetupPara+0x2A, +0x2C, +0x2E, +0x30, +0x32, +0x34`. The modern dump prints them with `'gsUI.CurRTC: %04d/%02d/%02d %02d:%02d:%02d'` (`40680628 E59F0618 → 0x40CE589E`), loading `[r0,#0x30]/[0x2C]/[0x2A]/[0x2E]/[0x32]/[0x34]` at `40680634..40680654` from `[0x40D6541C]`.
* Reset write: `404924BC E30037E9 movw r3,#0x7E9` (2025) → `strh [r0,#0x2A]`; 1 → `+0x2C`, `+0x2E`; 0 → `+0x30`, `+0x32`, `+0x34`; then `404924EC E280002A add r0,r0,#0x2A` and `bl 0x40041AB4` (RTC setter).
* `0x40041EB4` (`E92D401F`) prints `[RTC_DefaultTime] RTC time = …`, then writes `0x7E9` and `1,1,0,0,0` at `+0`, `+2`, …, `+0xC` of **the pointer it is passed** — the caller passes `SetupPara+0x2A`.
* Persistence: `+0x2A..+0x35` ⊂ `[0, 0x120)` and below the `+0x11F` checksum; `SAVE_UpdateSetupPara` (`0x40127D00`, entry `E92D40F7`) writes the whole 0x120-byte record to `B:\USER_RES\UISETUPO.BIN`. The RTC default therefore **does** live in `UISETUPO.BIN` and survives a power cycle.

Side note: the same arm also copies `+0x14` into BootPara+0xD (`404925E0 E5C4100D`) and then flushes BootPara with `0x40127BFC` → `UIBOOT00.BIN`, so the TV-standard default persists in *both* files.

## 5. Owner checklist (plain words)

For the ModelType = 1 (`REC+0xC4 = 1`) unit, one `0x1025 P1=1` reset the following. Please check on the camera:

| # | Setting | Reset to | Where to look |
|---|---|---|---|
| 1 | **Language** | **Portuguese** | Setup → language list (this is the reported symptom) |
| 2 | **Date format** | **Month/Day/Year** (e.g. 11/30/2026) | Setup → Date/Time → date style / format |
| 3 | **World-clock Home area** | area id **6** — the camera will show the time zone the firmware maps to that id; under the time-diff table that is **UTC+7 (Bangkok/Jakarta/Ho Chi Minh)**, under the list-index reading it is **New York/Toronto/Lima (UTC−5)**. *See note.* | Setup → World Clock → Home area |
| 4 | **World-clock Local (visit) area** | id **6**, same note as #3 | Setup → World Clock → Local |
| 5 | **TV out standard** | **NTSC** (PAL is the other option) | TV-out / HDMI-out setting, if present in this model's menu |
| 6 | **Sound volume (`nSound`)** | level **3** | Setup → Sound |
| 7 | **Auto power off time (`nAutoOffTime`)** | value **2** — menu options are Off/15 s/30 s/1 min/2 min/5 min; 2 is most likely **30 s** (PROVISIONAL) | Setup → Power management |
| 8 | **Clock** | **2025-01-01 00:00:00** | main display clock |
| 9 | Home/Local DST, in-visit flag | off (0) | World Clock |
| 10 | ~30 other UI fields (menu index, USB/eye-fi flags, sound volumes, display defaults) | see §3 | — |

**Note on #3/#4 (the one open item).** The reset writes the *same number* (6) to both area fields, and the firmware's own time-diff switch maps id 6 to UTC+7. But the same ModelType also selects NTSC video and month-first dates, which suggests an Americas default, and the world-clock city list has a *different* numbering in which index 6 is "New York, Toronto, Lima" (UTC−5). **The cheapest resolution is to open Setup → World Clock on the camera and read which city/zone is highlighted for Home.** That single observation decides between the two readings without any device write.

## 6. Claims

| ID | Claim | Grade |
|---|---|---|
| T237-1 | The reset branch `[0x40492434, 0x40492600)` contains 59 stores to the `[0x40D6541C]` record, 46 distinct (kind, offset) pairs; the five ModelType-selected values are +1=1, +2=6, +3=6, +0x13=4, +0x14=0 for ModelType 1 | **PASS**, DIRECT |
| T237-2 | `+0x13` is `nLanguage` (positive control, both dumps) | **PASS**, DIRECT |
| T237-3 | `+0x01` is `nDateStyle`; value 0 = Y/M/D, 1 = M/D/Y (MDY), 2 = D/M/Y. The reset's 1 is **MDY** | **PASS**, DIRECT (legacy dump label + two live decode sites + three self-labelled callbacks) |
| T237-4 | `+0x02` = `nHomeZone`, `+0x03` = `nVisitZone`; both consumed as time-zone ids by `RTCTimeZoneChange` / `0x4047E218`/`0x4047E398` (area→RTC helpers) → `0x4047D6C4` | **PASS** for the label and role (DIRECT/DATA FLOW) |
| T237-5 | Zone id 6 maps to **UTC+7** in `SetupMenu_GetLondonTimeDiffFromArea` (sign=+, 7 h, id 14 = UTC±0) | **PASS**, DIRECT |
| T237-6 | Which user-visible zone label the stored 6 produces: (a) UTC+7 "Bangkok, Jakarta, Ho Chi Minh" or (b) name index 6 "New York, Toronto, Lima" | **INCONCLUSIVE** — the two numbering spaces differ; see §5 note |
| T237-7 | `+0x14` is the TV-out standard: 0 = NTSC, 1 = PAL. The reset's 0 is **NTSC** | **PASS**, DIRECT (legacy label + modern `== Switch TV out format` command writing the same field) |
| T237-8 | The branch writes ~41 further fixed fields, including `nAutoOffTime (+0x11)=2` and `nSound (+0x43)=3` | **PASS**, DIRECT for the writes; menu meanings of those values are PROVISIONAL |
| T237-9 | The RTC default (2025-01-01 00:00:00) is written to `SetupPara+0x2A..+0x35`, inside the 0x120-byte `UISETUPO.BIN` record, and therefore persists | **PASS**, DIRECT |
| T237-10 | The reset does not write `byHomeArea`/`byLocalArea` (+0xFB/+0xFC) | **PASS**, DIRECT (negative in the decoded store set) |

## 7. Scoped negatives, blind spots, unknowns

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | The modern dump does not label +1/+2/+3/+0x14 | Linear scan of `[0x406805D0, 0x40680C60)` for `ldrb r1,[r3,#n]`; positive control finds +0x13 at `0x40680668` |
| N2 | `+0x14` is written by the reset branch and the TV-out command; no other writer appeared in the literal-anchored scan | 684 slot anchors, 600-byte window, straight-line base derivation, A32 only; a base passed in as a function parameter, a computed address, or Thumb code would be missed |
| N3 | `+0xFB`/`+0xFC` are not in the reset's store set | Direct decode of the branch; no claim about other writers |
| N4 | The zone-id/name-index question is not resolved | The menu's item→stored conversion was not traced into the list builder; `0x405C74E0` copies the item raw, but the list's item ordering vs the name table was not proven |
| U1 | Menu meaning of `nAutoOffTime = 2` and `nSound = 3` | Value→menu-item mapping not traced; likely 30 s (0-based Off/15/30 s) and volume level 3, both PROVISIONAL |
| U2 | Live effect of the reset's +2/+3 on the camera's displayed Home zone | Static only; depends on N4 |
| U3 | On-device execution of this branch | Static; T-232 N4 covers it (the language symptom is consistent) |

## 8. Proposed correction to T-232 N3 (for the lead to record)

> **N3 (was):** "The reset branch's other writes (`+1/+2/+3/+0x14`) are not identified by name — only the values are proven."
>
> **Corrected:** all four are named by the firmware. `+0x01 = nDateStyle` (value 1 = month/day/year), `+0x02 = nHomeZone`, `+0x03 = nVisitZone` (time-zone ids; id 6 maps to UTC+7 in the firmware's time-diff switch; the *displayed* city label remains open — see T-237 §5), `+0x14 = bTV_PAL` (0 = NTSC, confirmed by the modern `== Switch TV out format [1:NTSC 2:PAL] ==` command). N3 also understated the branch: it writes **59 stores / 46 distinct fields**, not five extras, including `nAutoOffTime = 2`, `nSound = 3`, and the RTC default. The reset is therefore broader than "language + four bytes".

## 9. Single best next experiment

**Read-only, no device write: open Setup → World Clock → Home area on the camera after a `0x1025 P1=1` round and note which city/zone is selected.** That resolves U2/N4 (whether the stored 6 is the diff id → Bangkok/UTC+7, or the list index → New York/UTC−5) in one observation and closes the last open item in this report. Statically, the equivalent bounded task is to trace the world-clock area list builder (the `r5 + r4*8` menu-entry array used at `0x40589720`) to its item→name-index assignment.

## 10. Reproduction

```
python3 -I scripts/disassembly/t237_setuppara_labels.py           # 104 checks
python3 -I scripts/disassembly/t237_setuppara_labels.py --check   # failures + result only
```

Check classes: slice hash/size and pointer-slot initialiser (C1); modern dump pairing with the +0x13/nLanguage positive control and 51 labelled offsets (C2); modern-dump negative for +1/+2/+3/+0x14 with an in-scan control (C3); legacy dump 19/19 offset→label pairs at the same slot (C4); `nDateStyle` value decode at both live sites plus the three self-labelled callbacks (C5); full reset store decode with the five ModelType=1 values and the switch table (C6); RTC block location, writer and 0x120-byte persistence (C7); zone-id switch decode for ids 6/13/14/26/27 and its two consumers (C8); 33-record city table and the +7/+1/−7/−8 groups (C9); negative controls (BootPara ≠ SetupPara, modern dump does not call the legacy dump, reset writes no +0xFB/+0xFC) (C10); and the TV-out command establishing 0 = NTSC / 1 = PAL for +0x14 (C11).

Pre-handoff check: (1) every word and range above is re-decoded by the script from the hash-verified slice, with ranges end-exclusive; (2) the reset path is followed through the actual branch words, and the MT=1 arm is read from the switch table, not from source order; (3) the address provenance of every store base is a load of `[0x40D6541C]` or a pointer derived from it, and the BootPara copy is kept distinct; (4) the best alternative reading for +2/+3 (list index vs diff id) is stated with a cheap discriminator, and the date-style and TV-standard conclusions each have a second, independent code anchor; (5) PASS/INCONCLUSIVE labels match what was demonstrated, and the zone-label claim is explicitly left INCONCLUSIVE rather than rounded up.
