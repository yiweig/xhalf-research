# T-377 — Where the settings-menu label strings live (string-location census)

**Task:** T-377 (Linear `XHF-612`) · **Owner:** disassembly-analyst · **Date:** 2026-12-11
**Mode:** offline, read-only. No camera, USB, live session, extraction, build, flash,
or Linear/Notion write. No firmware byte was executed.
**Script:** `python3 -I scripts/disassembly/t377_string_census.py` → **59 checks, 59 PASS, 0 FAIL**,
exit 0 (exit 2 on slice/container hash or size mismatch, exit 1 on any FAIL). Two runs are
byte-identical. Script SHA-256 `5b89ae68da554ceb69ed8d5004fca19b778a0616b2b307d80d9f03e3722d4516`.

> **Path deviation (permission, not preference).** The task prompt asked for
> `tests/t377-*.py`. This role's edit permission covers only `research/disassembly/*` and
> `scripts/disassembly/*`, so the script lives at `scripts/disassembly/t377_string_census.py`.
> The report path is as assigned.

---

## 0. Verdict

**Candidate A, as framed, does not exist.** The camera's settings-menu label text is **not** in
the 2.00 APP image at all. It lives in the update container's **resource volume A (P4,
`A:\RO_RES`)** as per-language UTF-16 text files:

```
A:\RO_RES\TXT\ENG.txt           37,524 B, UTF-16LE, 1,199 label entries
A:\RO_RES\TXT\offset_ENG.txt     7,188 B, 1,198 × "xxxx\r\n" offset records
```

with one such pair per UI language (`JAP`, `FRE`, `GER`, … `KAZ`, 34 files + the English
fallback). The APP contains only **text IDs**, the **file names**, and the **OSD text layer**
that resolves an ID through the offset table into the text file. A settings label is therefore
an edit inside P4 — the resource-volume path the owner explicitly declined — **not** an
in-place APP data edit.

Consequently the requested census / exclusivity proof / edit spec for an APP-resident label
stop here. §7 answers the follow-on question the brief asks (does an APP-rodata alternative
exist at all) and proposes the smallest APP-only substitute.

| # | Question | Answer | Grade | Where |
|---|---|---|---|---|
| 1 | Are the settings labels in the 2.00 APP rodata? | **No** — 0 occurrences of any of 9 exact labels (ASCII and UTF-16LE) in 14,910,464 B | **PASS** (scoped byte search) | §2.2 |
| 2 | Where is the label text? | `A:\RO_RES\TXT\<LANG>.txt`, resolved by ID through `offset_<LANG>.txt` | **PASS** (byte-exact) | §2.1–2.3 |
| 3 | How does a menu screen obtain its label? | drawer → `BL 0x401FA20C` → `0x401FA158` → `0x401F9C08` (id→offset) + `0x401F9E6C` (copy from `pg_bufTxtStringFix`) | **PASS** (instruction chain) | §2.3–2.4 |
| 4 | Is the text also on the boot/update path? | the *file pair* is loaded at boot (`Setup_SetLanguage_Thr` → `OSDLib_SetLanguage`) and the update screens draw through the **same** text entries | **PASS** (mechanism); draw-time sharing per entry is per-ID | §2.5 |
| 5 | Can candidate A be re-scoped inside the APP? | no APP-rodata **text**; a 2-byte APP-rodata **text-ID swap** is the nearest APP-only substitute — one clean candidate now fully specified | **PASS** (census); flash risk remains the owner's call | §7, §12 |

---

## 1. Provenance and conventions

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (re-verified by `xhalf.load_slice("app")` on every run) |
| 2.00 container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (re-hashed by the script) |
| Older containers | 1.20 `a130ceae…af2c9` 163,727,242 B; 1.30 `72d20d9c…9040b` 163,630,698 B (T-376 pins; re-hashed for the cross-version check) |
| Volume A (P4) | `[0x000A3D20, 0x078A3D20)`, 125,829,120 B (T-339 (XHF-571) container map, P4 row); FAT16 |
| FAT geometry | BPB at `0xA3D20`: 512 B/sector, 4 sectors/cluster (2048 B), 1 reserved, 2 FATs, 240 sectors/FAT, 512 root entries → data area `0xE3F20` (re-derived, C3) |
| Address model | `VA = 0x40000000 + APP file offset` (**PROVISIONAL**, repository convention); physical load address UNKNOWN |
| Ranges | absolute container offsets and VAs, half-open `[start, end)`, end-exclusive |
| Decoding | A32 little-endian; every pinned word is re-read from the slice and compared; every branch target is recomputed with `xhalf.branch_target` |

Grades: **DIRECT** (word/byte plus mechanical decode), **DATA FLOW** (resolved through a chain),
**UNKNOWN**. Claims are PASS / FAIL / INCONCLUSIVE.

---

## 2. The domain determination (the chain)

### 2.1 The label inventory is the volume text file

`A:\RO_RES\TXT\ENG.txt` is a FAT16 file at first cluster **55885**, 19 clusters, 37,524 bytes,
absolute container range **`[0x6E09720, 0x6E12F20)`** (C5, C7, C15). It starts with a UTF-16LE
BOM and decodes to **18,762 code units**, CRLF-separated, 1,199 entries (C9, C10).

It is not a debug string table: it is the UI text inventory, with icon tokens the renderer
substitutes (`{WORLD}`, `{ICO_TAB_QUAL_FDL}`, `{SPACE}`, `{TIMER 2}`, …). Exact entries include
(C14, absolute ranges from the script):

| Entry (exact line) | ENG.txt char | Container range |
|---|---|---|
| `USER SETTING` | `0xA81` | `[0x6E0AC22, 0x6E0AC3A)` |
| `SOUND SETTING` | `0xA8F` | `[0x6E0AC3E, 0x6E0AC58)` |
| `SCREEN SET-UP` | `0xAAE` | `[0x6E0AC7C, 0x6E0AC96)` |
| `POWER MANAGEMENT` | `0xAD2` | `[0x6E0ACC4, 0x6E0ACE4)` |
| `IMAGE QUALITY SETTING` | `0x9EB` | `[0x6E0AAF6, 0x6E0AB20)` |
| `DATE/TIME` | `0xCE2` | `[0x6E0B0E4, 0x6E0B0F6)` |
| `AUTO POWER OFF TEMP.` | `0x1954` | `[0x6E0C9C8, 0x6E0C9F0)` |
| `FIRMWARE UPDATE` | `0x1FC` | `[0x6E09B18, 0x6E09B36)` |
| `RESET ALL` | `0x519` | `[0x6E0A152, 0x6E0A164)` |

The same `A:\RO_RES\TXT\ENG.txt` exists in the 1.20 and 1.30 resource volumes (37,140 B at
`[0x63C8F20, …)` and 37,322 B at `[0x63CC720, …)` respectively) and still contains
`POWER MANAGEMENT` (C24). The *mechanism* is not a 2.00 novelty.

### 2.2 The APP contains none of it

Byte search of the whole hash-verified APP slice — exact case, both ASCII and UTF-16LE —
returns **0 hits** for `POWER MANAGEMENT`, `SCREEN SET-UP`, `SOUND SETTING`, `FIRMWARE UPDATE`, `USER SETTING`,
`DATE/TIME`, `AUTO POWER OFF TEMP.`, `IMAGE QUALITY SETTING`, `RESET ALL` (C16). A
case-insensitive sweep finds exactly two near-misses, both debug logs, not labels (C17):

* `0x40BD9537` = `"date/time [%d/%d/%d %d:%d:%d]"` (inside `FUN_405792C0`, a `printf` format);
* `0x40AE3927` = `"Reset All\n"` (inside a log/name blob, no code reference).

This is the decisive, renderer-independent result: **whatever draws the labels, the label bytes
are not in the APP image.**

### 2.3 The APP text layer: ID → offset table → text file

Four small functions, all self-labelled by their own strings, form the OSD text layer:

| VA | Role | Evidence |
|---|---|---|
| `0x401F86DC` | `OSDLib_SetLanguage(id)` wrapper | logs `"[OSD] %s [%u]"`; `BL 0x401F81A0` at `0x401F8754` |
| `0x401F81A0` | language-id → file-pair selector | `sub r0,r0,#1; cmp r0,#0x21; ldrls pc,[pc,r0,lsl#2]`; **34 arms** at `[0x401F81B0,0x401F8238)`; each arm loads `<LANG>.txt` + `offset_<LANG>.txt`. Arm index 1..34 = FRE, GER, SPA, POR, ITA, DUT, RUS, ARB, SCH, TCH, KOR, **JAP(12)**, … KAZ. The out-of-range path (`0x401F8238`) loads **ENG.txt + offset_ENG.txt** — English is the fallback, not a table arm (C18, C21, C22) |
| `0x401F8064` | offset-file loader | `mov r0,#6; mul r0,r0,r5` (6 × `0x4AF`), `str r0,[r6,#0x198]`; error string `"TXT Offset File Error."` |
| `0x401F80D0` | text-file loader | reads the file, `str r0,[r6,#0x19C]`; sibling error string `"TXT File Error."` |
| `0x401F9C08` | ID → offset/length | `ldr r3,[r3,#0x198]`; `mla r0,r6,r5,r0` with `r6 = 6`; parses `"%04x"`; `length = next − 2 − cur`. Strings `"%04x"`, `"** pg_TxtStringOffSetTable NULL"` |
| `0x401F9D48` | copy UTF-16 text at an offset | `ldr r3,[r3,#0x19C]`; `add r0,r3,r0,lsl#1`; string `"**pg_bufTxtStringFix NULL"` |
| `0x401F9E6C` | token-aware copy (`{`/`}` = `0x7B`/`0x7D`) | compares `r3,#0x7b` and `#0x7d`; string `"** 2 pg_bufTxtStringFix NULL"` |
| `0x401F9CD0` | counts an **ID list terminated by `0x4AC`** | `movw sl,#0x4AC`; `cmp r0,sl` |
| `0x401FA20C` → `0x401FA158` | text-draw entry (called by drawers) | `b 0x401FA158`; that body calls `0x401F9C08` (`0x401FA1C0`) and `0x401F9E6C` (`0x401FA1D0`) — **no other text source** |

So an ID is not a pointer, an index into an APP string table, or a font glyph: it is a **record
index into a 6-byte offset table on the resource volume**, and the text is copied from a
**volume-loaded UTF-16 buffer** (`pg_bufTxtStringFix`). The draw entries read only those two
globals; the layer has no other text source in its own bodies.

### 2.4 A settings screen resolves its labels through exactly that layer

`ViewMenuOsdMainDrawSetupDisplaySetMenu` (`0x402223D0`, multi-range, 3 ranges) calls the text-draw
entry: `movw r0,#0x123` at `0x40222974`, `BL 0x401FA20C` at `0x40222984` (recomputed target,
C19), then `movw fp,#0x4AC` at `0x40222994` and `cmp sl,fp / beq` at `0x402229D8` — the same
`0x4AC` ID-list terminator the text layer uses (C18). The same drawer family
(`ViewMenuOsdMainSetupMenuDraw` `0x40225740`, `ViewMenuOsdMainDrawSetupVolSetMenu` `0x40221CF0`,
`ViewMenuOsdMainDrawSetupPowerSetMenu` `0x40222E3C`, `SetupOsdMainDrawAutoPowerOffTemperature`
`0x40597F48`, …) all call the text entries (C25).

Two of those drawers also use **APP-rodata ID arrays**:

```
0x40BDCFBA:  bd 01 be 01            -> IDs {445, 446}
0x40BDCFBE:  b5 01 b6 01 b7 01 b8 01 -> IDs {437, 438, 439, 440}
```

They are copied to the stack (4 B at `0x40597F74`, 8 B at `0x40597F84`) and are referenced by
`SetupOsdMainDrawAutoPowerOffTemperature` (`0x40597F48`) **and**
`SetupOsdMainDrawPowerOnAutoPowerOffTemperature` (`0x4059852C`) — i.e. two screens share the
same ID array (C26, C27).

### 2.5 The boot and update paths use the same files and the same layer

* **Boot/UI init:** `Setup_SetLanguage_Thr` (`0x404D0EE8`) calls `OSDLib_SetLanguage`
  (`0x401F86DC`), which loads the pair for `SetupPara.nLanguage`. T-232 (XHF-402) traces the
  boot application of `nLanguage` to this same setter. The *file* is therefore read at boot;
  drawing is still per-ID and per-screen.
* **Firmware-update screens:** `SetupMenuVerUpPowerMsgDrawer` (`0x4058E990`),
  `SetupMenuVerUpProcessDrawer` (`0x4058EBD0`) and `SetupMenuVerUpCancelDrawer` (`0x4058F9FC`)
  call the **same** text entries (`0x401F9CD0`, `0x401FA20C`, `0x401FB8B0`; C25).
  The update menu's text is in the same two files, distinguished only by ID.

This is the precise sense in which the volume path is "shared": individual **entries** are
distinct, but the **file pair is common to every screen and to boot**, and a text edit is a
byte change inside P4.

---

## 3. What this does to candidate A

Candidate A required a settings-menu label **in the APP's read-only data**, referenced by the
menu-draw code by offset or ID, so that a same-length APP edit changes exactly one screen.

That object does not exist:
* the APP has IDs and file paths, not text;
* the text is in P4 (`A:\RO_RES\TXT\<LANG>.txt`), the whole-volume resource part the owner
  declined (T-377 comment, 2026-12-11);
* the label set is **per language** (34 files + English fallback) and several labels are
  duplicated across screens (§5), so even a volume edit is not "one string, one screen".

**The task stops at the domain finding, as instructed.** No label census, exclusivity proof or
APP edit spec is produced, because the premise is false.

---

## 4. Correction (2026-12-11, follow-up): the ID→text mapping IS exact

An earlier draft of this section reported an "offset-table anomaly" (offsets not landing on
line starts, a drifting delta). **That was a file-pairing error in the first pass, now
corrected.** The TXT directory's 8.3 aliases are not in LFN order: `offset~1.txt` is
`offset_ARB.txt` (7,200 B), while `offset_ENG.txt` is `offset~6.txt` (7,188 B). The first pass
read `offset_ARB.txt` against `ENG.txt`.

With the correctly paired `offset_ENG.txt` (cluster 56191, 7,188 B, 1,198 records):

* the runtime text buffer is consistent with the file minus its 2-byte BOM (the loader seeks 2 and
  reads `size−2` at `0x401F812C`–`0x401F8148`);
* in that buffer, **value[k] is exactly the start of line k**, for all 1,198 records;
* `next − 2 − cur` therefore equals `len(line k)` exactly, for all 1,197 gaps;
* so **text ID k = line k of the current language's text file**, with no projection or drift.

Verified for every record by C13b. The correction removes the earlier caution about volume-edit
boundaries: a label's byte range is precisely its line in the text file (2 bytes per UTF-16
code unit), and a same-code-unit-count replacement preserves every offset.

---

## 5. Sharing and localisation census (for the record, not for a chosen label)

Exact whole-line multiplicity in `ENG.txt` (2.00):

| Label | Exact lines | Note |
|---|---|---|
| `SCREEN SET-UP`, `SOUND SETTING`, `CONNECTION SETTING` | 1 each | unique in English |
| `POWER MANAGEMENT` | 2 (172, 278) | menu tab + a body line |
| `USER SETTING` | 2 (167, 204) | |
| `DATE/TIME` | 2 (206, 207) | two screens |
| `FORMAT` | 2 (205, 321) + variants | `FORMAT OK?`, `FORMAT` |
| `RESET ALL` | 2 (91, 311) | |
| `FIRMWARE UPDATE` | 4 (33, 47, 400, 688) | **update-path text** |
| `AUTO POWER OFF TEMP.` | 2 (436, 444) | |

Every one of these strings also exists in each of the 34 other language files, and the camera's
current UI language selects which file is loaded (English is the fallback arm). A text change
made only in `ENG.txt` disappears when the UI language changes; a change made in all files is
34 edits. This widens the "one screen only" scope in exactly the way the owner's condition
forbids.

---

## 6. Edit mechanics (informational only — the stopped path)

If the owner ever reconsiders the volume path, the mechanics are:

* text is **UTF-16LE**, CRLF-separated; no per-string length field — the length is
  `offset[i+1] − offset[i] − 2` from `offset_<LANG>.txt`;
* a replacement with the **same number of UTF-16 code units** leaves every offset and every
  other entry untouched;
* a shorter replacement must be padded to the same code-unit count (spaces), or the whole
  offset table must be regenerated — there is no NUL terminator per entry;
* the icon tokens `{…}` inside entries are parsed by `0x401F9E6C`; a replacement must not
  introduce unbalanced braces;
* P4 is installed as a **whole 125,829,120-byte volume image** by the updater (T-339 §3.3, §5),
  so a byte change inside it is structurally the same pipeline as an APP change, but it is a
  resource-volume rebuild, not an APP in-place edit;

None of this is a recommendation; it is recorded so the decision is informed.

---

## 7. Is there an APP-rodata alternative? (the brief's fallback question)

**Plain answer: there is no APP-rodata *text* path.** Three independent checks:

1. All nine exact labels are absent from the APP, ASCII and UTF-16LE (§2.2).
2. The OSD text layer has exactly one source — `pg_bufTxtStringFix`, filled by the two
   language loaders (`0x401F8064` offset table, `0x401F80D0` text) and read by
   `0x401F9C08`/`0x401F9D48`/`0x401F9E6C`. The draw entries reach no other text API, and the
   vector-font engine (`0x401F78F4`, `DT_CreateFontFromMem`) is called *from* that layer, not
   beside it.
3. Across the **422 indexed functions** that call a text entry, **none** passes a literal
   printable rodata pointer through `r0` (8-word look-back, all BL sites; C23). Every call
   carries small integers / ID arrays, not string pointers.

The only APP-resident strings near the UI are debug formats, log lines, icon paths and
function-name blobs; the near-miss sweep (§2.2) and the literal-pointer scan (check 3 above) cover them.

**The nearest APP-only substitute that still changes visible text is a text-ID swap.** A drawer's
ID array is ordinary APP rodata (e.g. `0x40BDCFBA`). Replacing one `u16` selects a different
*existing* label from the current language file:
* a 2-byte data change, same length, no code, no volume rebuild, no offset-table arithmetic;
* the visible effect is a different, existing label on that screen;
* the per-language property is actually helpful: the substitute label appears in the current
  language automatically;
* the change would need its own census (which functions read the array, whether the chosen ID
  appears in other arrays/screens, and whether the substitute label fits the row width).

This is **not** candidate A (it substitutes a label, it does not author new text), but it is the
smallest visible APP-resident change consistent with the pipeline-proof goal.

---

## 8. Claims

| ID | Claim | Grade |
|---|---|---|
| T377-1 | The 2.00 APP contains no settings-menu label text: 0 occurrences of 9 exact labels, ASCII or UTF-16LE | **PASS**, DIRECT (scoped byte search) |
| T377-2 | `A:\RO_RES\TXT\ENG.txt` (37,524 B, UTF-16LE, 1,199 entries) contains the settings-menu label inventory | **PASS**, DIRECT (byte-exact entries with container ranges) |
| T377-3 | The label text is per language: 34 table arms (`*_<LANG>.txt` + `offset_<LANG>.txt`) and an English fallback arm at `0x401F8238` | **PASS**, DIRECT (jump table + pool strings) |
| T377-4 | The OSD text layer resolves an ID through a 6-byte offset table (`pg_TxtStringOffSetTable`) into a UTF-16 buffer (`pg_bufTxtStringFix`) | **PASS**, DIRECT (words + self-labelled strings) |
| T377-5 | The text-draw entry `0x401FA158` has exactly two text sources: `0x401F9C08` (offset/length) and `0x401F9E6C` (copy) | **PASS**, DIRECT (callee set of the entry body) |
| T377-6 | Settings drawers and firmware-update drawers both call the same text entries | **PASS**, DIRECT (`BL` sites inside named function bodies) |
| T377-7 | The English text pair is loaded at UI init (`Setup_SetLanguage_Thr` → `OSDLib_SetLanguage` → selector) | **PASS**, DIRECT (call chain); on-device timing inherited from T-232 |
| T377-8 | No indexed function passes a literal printable rodata pointer to the text entries | **PASS**, scoped (422 functions; 8-word look-back; direct `BL` only) |
| T377-9 | The offset table is exact: text ID k = line k of the runtime (BOM-stripped) text file; `next−2−cur` equals the line length | **PASS**, DIRECT (all 1,198 records, C13b) |
| T377-10 | Candidate A (an APP-rodata settings label) exists | **FAIL** (directly contradicted by T377-1) |

---

## 9. Scoped negatives, blind spots, unknowns

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | No settings label in the APP | Whole 14,910,464-byte slice, exact-case and case-insensitive, ASCII and UTF-16LE. A compressed or encrypted copy, or text assembled from character-sized fragments, is not excluded — but the text layer has no decoder for either |
| N2 | No literal-string draw path | 422 functions that call 4 text entries; `ldr r0,[pc]` look-back 8 words; direct `BL` only. Computed calls, `BLX`, Thumb, and a callee receiving a string pointer from its own caller are not excluded |
| N3 | The 34 language arms load 34 languages + English fallback | Direct decode of the jump table and each arm's two pool words. Language ids 1..34 map in the same order as T-232's enum; English is the out-of-range arm |
| N4 | Update/boot screens use the same text files | Callee/`BL` evidence only: it shows *where the glyphs come from*, not which ID each screen displays |
| N5 | The ID→line mapping | Exact for the 2.00 ENG pair (C13b). Not re-derived for every language; the same generator produced the other 33 pairs (sizes differ), but only ENG was checked record-by-record |
| N6 | On-device rendering of a given ID | Not observed; static only. The ID→text map is not asserted beyond the mechanism |

---

## 10. Single best next experiment (for the lead to assign)

**If the owner wants an APP-only pipeline proof:** a bounded "text-ID swap" census on **one**
settings drawer:

1. pick the drawer (candidate: `SetupOsdMainDrawAutoPowerOffTemperature` `0x40597F48`, whose ID
   arrays are at `0x40BDCFBA` / `0x40BDCFBE`);
2. resolve what IDs `445/446` and `437..440` actually display — now exact (ID k = ENG line k), and
   their PowerOn sharing disqualifies this array anyway (see §12);
3. prove the array is read by that one screen family only (today: 2 drawers share it, so
   either accept the two-screen scope or choose a different drawer's array);
4. specify the 2-byte edit and the substitute label, with a width check.

**If the owner reconsiders the volume path:** the experiment is a same-code-unit-count
replacement of one entry in `ENG.txt` (with §4 resolved first), plus the F117 rebuild and the
backdoor-verifier recomputation — a resource-volume mod, not candidate A.

The first option is smaller and keeps the change inside the APP; the second changes real text
but reopens the declined path. The lead/owner should choose.

---

## 11. Reproduction

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
python3 -I scripts/disassembly/t377_string_census.py           # 59 checks
python3 -I scripts/disassembly/t377_string_census.py --check   # failures + result only
```

Check classes: slice/container identity (C1–C2); volume-A BPB geometry and range (C3–C4); TXT
directory entries for `ENG.txt` and `offset_ENG.txt` (C5–C8); UTF-16LE decode and the 1,198-record
offset table with the exact ID→line mapping (C9–C13b); label entries with container ranges (C14); the two files inside P4
(C15); the APP byte-search negatives with the two named near-misses (C16–C17); 35 pinned
instruction words and two recomputed branch targets (C18–C20); the 34-arm language table and
the English fallback (C21–C22); the 1.20/1.30 cross-version presence (C24); settings and
update drawers calling the text entries (C25); the APP-rodata ID arrays and their four
references (C26–C27); the "no literal-string draw" scan (C23); and the follow-up swap census
(C28–C36): array contents, single word reference, single `BL` caller, view/sub-id gates, the
separate update view, the non-drawing boot loader, and the disqualified PowerOn-shared arrays.

Pre-handoff self-check: (1) every word, byte range and label range above is re-derived by the
script from the hash-verified slice/container, end-exclusive; (2) the drawer→text-entry edge is
followed through the actual `BL` words and recomputed targets, and the terminator compare is
pinned; (3) the value flow ID → `offset<LANG>.txt` → `<LANG>.txt` is explicit, and the APP
global (`pg_bufTxtStringFix`) is distinguished from its loader; (4) the best alternative
reading — that the APP holds the text somewhere unindexed — is addressed by a whole-slice
byte search in both encodings and by the single-source text layer, and is not excluded for
compressed/fragmented text; (5) the PASS/FAIL/INCONCLUSIVE labels match what was demonstrated,
and the offset-table correction (§4) is explicitly dated rather than silently rewritten.

---

## 12. Follow-up (2026-12-11): the text-ID-swap substitute — concrete facts

**Purpose.** The lead recorded the route decision as the owner's; this section supplies the
facts for the APP-only substitute named in §7, so the owner can weigh it against reopening the
resource-volume path. Bounded: one candidate fully specified, three others classified.

**What the substitute is.** Screen text is drawn from text IDs; ID *k* is exactly line *k* of
the current language's text file (now proven, C13b). A drawer keeps its IDs in ordinary APP
rodata. Changing one `u16` therefore changes *which existing stock label* that one drawer draws,
with a 2-byte, in-place value change — no new text, no volume rebuild, no offset arithmetic.

### 12.1 Candidate census

The scanner looked for u16 ID arrays in the literal pools of the settings drawers, then resolved
every reference to each array in the whole slice. Four arrays are settings-relevant:

| Array VA | IDs → displayed labels (ENG) | Owner drawer | Screens that read it | Refs | Verdict |
|---|---|---|---|---|---|
| **`0x40BDCD6A`** | `282` 5 MIN · `283` 2 MIN · `284` 1 MIN · `285` 30 SEC · `286` 15 SEC · `287` OFF | `SetupOsdMainDrawAutoPowerOff` `0x405965D0` | AUTO POWER OFF option panel (view `0x2e`, sub-id 2) | **1** word (`0x4059683C`), **1** `BL` (`0x4066E600`) | **RECOMMENDED** — single owner, settings-only |
| `0x40BDCFBA` / `0x40BDCFBE` | `445` STANDARD · `446` HIGH · `437..440` four body lines | `SetupOsdMainDrawAutoPowerOffTemperature` `0x40597F48` | AUTO POWER OFF TEMP. settings **and** `SetupMenuPowerOnAutoPowerOffTempDrawer` (`0x4059852C`) | 4 words (`0x40597F74/F84`, `0x40598558/F68`) | **DISQUALIFIED — boot family** (see §12.3) |
| `0x40BDC9F8` | `873` ON · `874` OFF | `SetupOsdMainDrawDateStamp` `0x405934D0` | DATE STAMP (image) and DATE STAMP (video) drawers | 2 settings screens | acceptable but two screens |
| `0x40BDC92A` / `0x40BDC930` | `811` COLOR · `812` WIDTH · `813` TYPE · `868` NARROW · `867` REGULAR · `866` BOLD | `SetupOsdMainDrawXhalfEdge` `0x40592B00` | EDGE PATTERN / EDGE LINE / EDGE COLOR drawers | 3 settings screens | acceptable but three screens |

Every array sits in APP rodata immediately after its drawer's debug-name string (e.g.
`"SetupOsdMainDrawAutoPowerOff\0\0"` at `0x40BDCD4C`, array at `0x40BDCD6A`).

### 12.2 The recommended swap

**Screen:** SET UP → POWER MANAGEMENT → **AUTO POWER OFF** (the six-option value panel).
**Currently:** the 6th of the six option cells (coordinate pair `(199, 282)` in the row table
at `0x40BDCD76`) shows **`OFF`** (text ID **287**).
**After the swap:** that cell shows **`DATE/TIME`** (text ID **206**).

So: *the AUTO POWER OFF settings selector would list "DATE/TIME" in its last option cell where
stock shows "OFF".* If the camera's AUTO POWER OFF value is OFF, the same screen's current-value
field (if it redraws from the same array) may also read DATE/TIME; either way the change is on
that one screen only. The six IDs are drawn by a loop `r4 = 0..5` at `0x405967E4..0x40596824`
with width `0xA6` (166 px) and height `0x1E` (30 px). "DATE/TIME" is 9 characters against the
stock maximum of 6 (`30 SEC`), so it needs ~50 % more advance width; whether it clips inside
the 166 px box is **unverified without rendering** — it is the swap's one open layout risk
(§12.5) and the on-camera falsifier covers it.

### 12.3 Exclusivity (the owner's condition)

| Test | Result | Evidence |
|---|---|---|
| Only the intended drawer reads the array | **PASS** | The value `0x40BDCD6A` occurs **exactly once** as a 32-bit word in the whole slice, at `0x4059683C` (the drawer's literal pool); no `MOVW/MOVT` pair builds it (C31) |
| Only the intended screen invokes the drawer | **PASS** | Exactly **one** `BL 0x405965D0` in the whole slice, at `0x4066E600` (and no `MOVW/MOVT` builds its address), inside the dispatch block entered only when `[r4+4] == 0x2e` (`cmp #0x2e` at `0x4066CA88`, `b 0x4066E59C` at `0x4066CA90`) and `[r4+8] == 2` (`0x4066E5B8`, `0x4066E5F0`); C32–C33 |
| Never drawn at boot | **PASS** (scoped) | The boot-side language loader bodies (`0x401F8020`–`0x401F83D8`, `0x401F86DC`) contain **0** calls to any text-draw entry (C35) — loading text is not drawing it. The boot overlays are the separate `SetupMenuPowerOn*` drawer family, which does not reference this drawer or array (one `BL` site total, C32). View `0x2e` is a setup-menu value panel: its sibling sub-ids are the support-website, LCD-brightness, LCD-vividness, colour-chart and shutter-count drawers (C33 context) |
| Never on the firmware-update path | **PASS** | The update menu is view `0x0e`, block `0x4066D720` (`cmp #0xe; beq 0x4066D720` at `0x4066C8C0/C4`), with the `SetupMenuVerUp*Drawer` family (`BL` from `0x4066D7E4`/`0x4066D7F8`); C34. Neither that block nor those drawers references `0x405965D0` or the array |
| Not shared with the PowerOn family | **PASS** | The *other* power-off-temperature arrays (`0x40BDCFBA/BE`) **are** shared with `SetupMenuPowerOnAutoPowerOffTempDrawer` (`0x4059852C`), which is why that candidate is disqualified; the recommended array has no such reader (C36) |

Scoped caveat: view `0x2e` is identified as a setup value panel by its sibling sub-pages, not by
a decoded view-registry name. If that view were reused by a non-setup mode, the row could appear
there; the single call site and the sibling drawers make that unlikely but it is not proven
absent.

### 12.4 The exact edit

| Item | Value |
|---|---|
| Array | `0x40BDCD6A`, six little-endian `u16`, stride 2, 12 bytes; copied to the drawer's stack as 0xC bytes at `0x405965F8` |
| Element | index 5 (the `OFF` cell) |
| VA | **`0x40BDCD74`** |
| Byte range | **`[0x40BDCD74, 0x40BDCD76)`** (end-exclusive) |
| Old bytes | `1F 01` (little-endian `0x011F` = 287) |
| New bytes | `CE 00` (little-endian `0x00CE` = 206) |
| APP file offset | `[0x00BDCD74, 0x00BDCD76)` |
| Container offset (P7 base `0x8FE3D20`) | `[0x9AC0A94, 0x9AC0A96)` |
| Other bytes changed | **none** — no length field, no offset table, no row-coordinate table (`0x40BDCD76`) touched |
| Verifier | the APP backdoor verifier must be recomputed over the APP image by the builder, exactly as for any APP byte change |

### 12.5 Risks, honestly

* **Two-screen sharing:** not for this array. The *target string* `DATE/TIME` is also drawn by
  the DATE/TIME settings screen, but that screen's pixels do not change — the edit changes an
  array cell, not text ID 206's text.
* **Boot / update:** ruled out by the reference census above (one reader, one call site, separate
  update view, boot loader draws nothing). Residual: view `0x2e`'s name is inferred, not decoded.
* **Layout:** the row box is 166 × 30 px; `DATE/TIME` is 9 characters against the stock maximum
  of 6 (`30 SEC`). Whether the longer label clips or overlaps the adjacent cell is **not
  verified** (no rendering was done). If it does, use a shorter marker such as `HIGH` (ID 446,
  4 characters) or `ON` (ID 873, 2 characters) — same edit shape, same exclusivity.
* **Semantics:** the selection handler does not read this array (only the drawer does), so the
  setting's behaviour and stored value are unchanged; only the label is wrong.
* **Reversibility:** 2 bytes. Reflash stock, or apply the reverse 2-byte edit; no other state is
  touched and nothing persists outside the image.
* **Language:** the substituted label is ID 206, so it appears as the current language's
  DATE/TIME string (e.g. `DATA/HORA` in Portuguese) — still unmistakable, still one screen.

### 12.6 What the owner would see, and the checks that would falsify this section

* Expected: opening SET UP → POWER MANAGEMENT → AUTO POWER OFF shows `DATE/TIME` in the last
  option cell where stock shows `OFF`; every other screen is unchanged.
* Falsifiers: the row does not change; the row appears on a second screen; or the label is
  clipped. Any of these would mean the view/array attribution is wrong and the swap must not be
  used.

**Pre-handoff check for this section:** (1) all words and byte ranges re-derived from the
hash-verified slice, end-exclusive; (2) the array's single reference and the drawer's single
`BL` caller are whole-slice scans, with the view/sub-id gates re-decoded; (3) the ID→label
mapping is exact (C13b), not inherited from the earlier mis-paired table; (4) the alternative
readings (array shared with a boot/update drawer; view `0x2e` reused elsewhere) are stated with
the evidence that rules them out and the residual that does not; (5) the recommendation is the
one swap that survives all four tests, and the disqualified candidate is named.
