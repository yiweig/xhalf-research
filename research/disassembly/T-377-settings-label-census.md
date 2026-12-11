# T-377 — Where the settings-menu label strings live (string-location census)

**Task:** T-377 (Linear `XHF-612`) · **Owner:** disassembly-analyst · **Date:** 2026-12-11
**Mode:** offline, read-only. No camera, USB, live session, extraction, build, flash,
or Linear/Notion write. No firmware byte was executed.
**Script:** `python3 -I scripts/disassembly/t377_string_census.py` → **49 checks, 49 PASS, 0 FAIL**,
exit 0 (exit 2 on slice/container hash or size mismatch, exit 1 on any FAIL). Two runs are
byte-identical. Script SHA-256 `050a9af55c900627d5acff6d3fe4cdb63e3f9d733207e09bef5feb7cba1ab9d4`.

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
A:\RO_RES\TXT\offset_ENG.txt     7,200 B, 1,200 × "xxxx\r\n" offset records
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
| 5 | Can candidate A be re-scoped inside the APP? | no APP-rodata **text**; a 2-byte APP-rodata **text-ID swap** is the nearest APP-only substitute | **PROVISIONAL** (needs its own census) | §7 |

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

## 4. A second, separate finding: the offset table's numeric space is not the raw file's

The ID→text mapping is *not* a plain character offset into the raw file. Measurements (2.00):

* the offset table has 1,200 records, `0x0000 … 0x48C7` (18,631);
* `ENG.txt` has 18,762 code units;
* only **98 / 1,200** offsets coincide with a raw CRLF line start (8.2%);
* consecutive deltas are plausible string lengths (11, 5, 7, 12, …) but the values drift by
  ±30 code units relative to raw line starts;
* the parser subtracts 2 per entry (`next − 2 − cur`), so CRLF is inside its address space.

So the loader's exact projection (CRLF handling, token/zero-width treatment, or a table built
from a slightly different text revision) is **UNRESOLVED**. It does not affect the domain
answer (the text is in the volume either way), but it does mean a volume text edit is **not**
a drop-in same-length swap until one entry's true boundaries are established. This is also
evidence against the earlier assumption that a label's byte range is trivially "the line in
ENG.txt".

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
* the entry's true boundaries must first be resolved (§4).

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
| T377-9 | The offset table's numeric space is not raw-file character space; the exact projection is unresolved | **INCONCLUSIVE** (§4 numbers) |
| T377-10 | Candidate A (an APP-rodata settings label) exists | **FAIL** (directly contradicted by T377-1) |

---

## 9. Scoped negatives, blind spots, unknowns

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | No settings label in the APP | Whole 14,910,464-byte slice, exact-case and case-insensitive, ASCII and UTF-16LE. A compressed or encrypted copy, or text assembled from character-sized fragments, is not excluded — but the text layer has no decoder for either |
| N2 | No literal-string draw path | 422 functions that call 4 text entries; `ldr r0,[pc]` look-back 8 words; direct `BL` only. Computed calls, `BLX`, Thumb, and a callee receiving a string pointer from its own caller are not excluded |
| N3 | The 34 language arms load 34 languages + English fallback | Direct decode of the jump table and each arm's two pool words. Language ids 1..34 map in the same order as T-232's enum; English is the out-of-range arm |
| N4 | Update/boot screens use the same text files | Callee/`BL` evidence only: it shows *where the glyphs come from*, not which ID each screen displays |
| N5 | The offset-table projection | Unresolved; measured but not explained (§4). Affects any volume-edit mechanics |
| N6 | On-device rendering of a given ID | Not observed; static only. The ID→text map is not asserted beyond the mechanism |

---

## 10. Single best next experiment (for the lead to assign)

**If the owner wants an APP-only pipeline proof:** a bounded "text-ID swap" census on **one**
settings drawer:

1. pick the drawer (candidate: `SetupOsdMainDrawAutoPowerOffTemperature` `0x40597F48`, whose ID
   arrays are at `0x40BDCFBA` / `0x40BDCFBE`);
2. resolve what IDs `445/446` and `437..440` actually display — this requires settling §4's
   projection or reading the same IDs from a screen the owner can open;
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
python3 -I scripts/disassembly/t377_string_census.py           # 49 checks
python3 -I scripts/disassembly/t377_string_census.py --check   # failures + result only
```

Check classes: slice/container identity (C1–C2); volume-A BPB geometry and range (C3–C4); TXT
directory entries for `ENG.txt` and `offset_ENG.txt` (C5–C8); UTF-16LE decode and 1,200-record
offset table (C9–C13); label entries with container ranges (C14); the two files inside P4
(C15); the APP byte-search negatives with the two named near-misses (C16–C17); 35 pinned
instruction words and two recomputed branch targets (C18–C20); the 34-arm language table and
the English fallback (C21–C22); the 1.20/1.30 cross-version presence (C24); settings and
update drawers calling the text entries (C25); the APP-rodata ID arrays and their four
references (C26–C27); and the "no literal-string draw" scan (C23).

Pre-handoff self-check: (1) every word, byte range and label range above is re-derived by the
script from the hash-verified slice/container, end-exclusive; (2) the drawer→text-entry edge is
followed through the actual `BL` words and recomputed targets, and the terminator compare is
pinned; (3) the value flow ID → `offset<LANG>.txt` → `<LANG>.txt` is explicit, and the APP
global (`pg_bufTxtStringFix`) is distinguished from its loader; (4) the best alternative
reading — that the APP holds the text somewhere unindexed — is addressed by a whole-slice
byte search in both encodings and by the single-source text layer, and is not excluded for
compressed/fragmented text; (5) the PASS/FAIL/INCONCLUSIVE labels match what was demonstrated,
and the offset-table projection is left explicitly unresolved rather than rounded up.
