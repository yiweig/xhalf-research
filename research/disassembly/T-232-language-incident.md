# T-232 — The language-change incident: the `REC+0xC0` (LanguageType) census, the boot load, and the drift origin

**Task:** T-232 (Linear XHF-402), follow-up to the 2026-11-30 live diagnostic. **Analyst:** `disassembly-analyst`. Static, read-only, offline.
**Script:** `python3 -I scripts/disassembly/t232_language_incident.py` → **37 PASS, 0 FAIL**, exit 0 (exit 2 on slice-hash mismatch, exit 1 on any FAIL).
**Status:** investigative; the lead owns canonical grades and the incident record.

## 0. Provenance and conventions

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (0xE38400), SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed by `xhalf.load_slice` every run) |
| Address model | `VA = 0x40000000 + file_offset` (**PROVISIONAL**; physical load address UNKNOWN) |
| Record base | `REC = 0x40E4DF02` (halfword-aligned RAM address; **outside** the slice) |
| Decoding | A32 little-endian. Every assertion decodes the instruction word it cites. Ranges are end-exclusive. |
| Not used | Linux/ThreadX images, `research/calibration/`, the legacy repo, web, any device or trigger work, Linear writes |

Field names below are the firmware's **own** strings, not analyst labels (see §2).

## 1. Headline

1. **The u16 at `REC+0xC0` is `LanguageType` and the u16 at `+0xC4` is `ModelType`.** Both names come from the record's own dump function, where each `ldrh` is immediately followed by its format string. The 2.00 image has **no static writer of `+0xC0`** under any of three independent whole-slice searches, while it has five writers of `+0xC4`.
2. **`0x1021` ("Process Language Setting Write") writes `+0xC4`, i.e. `ModelType`, not the UI language field.** Its own log string says "language"; the record's own label table and the console command `shipment set` both call the same field `ModelType`, and the field that the owner's menu changed is `+0xC0`. T-214's row is therefore correct as an address and wrong as a name: `0x1021` is `ModelType`, and it is **excluded** as the drift origin by the live fact that `+0xC4` did not move.
3. **Every boot reloads `A:\RO_RES\COLDDATA.BIN` into `REC`** (`ProcessPowerOnEvent` → `0x405219A0` → `0x40125D94` → `0x4015BA48`, offset 0, length 0x400). So the `+0xC0` value read at 09:12 is, absent an out-of-census writer, exactly the file's value.
4. **The record's `LanguageType` has no in-slice consumer that applies it to the UI.** The only two readers are (i) a typed getter with no caller and (ii) the `colddata` console dump. The only record→UI-language maps in the image key on **`+0xC4`** (`InitUISetupGroup` 0x404924F4 and the power-on-language handler 0x4048323C). The "boot applies `+0xC0` to the UI" link is **implied by the live behaviour but not found in the slice** (UNKNOWN; see §6 U1).
5. **Verdict for the incident record:** the trigger did not write the field. The `0x1025` P1=1 arm contains no read or store of `+0xC0` (only the whole-record save plus housekeeping calls that never receive `REC`). The save persisted a record that was already divergent; the divergence is explained by the record and the UI holding **different stores**, not by a write. The risk-framing gap is the lead's: "a save persists whatever the record currently holds" must be read to include fields that have drifted from the UI.

## 2. Folded-in live facts (given, not re-derived here)

Owner-established by full-record re-read at 2026-11-30 10:18:

* L1 — the UI-language menu (English) moved **`+0xC0`** `0x0001 → 0x0000` and nothing else in the 0x400-byte record; `+0xC4` stayed `0x0001`. The fix is stable.
* L2 — the 09:12 read (T-228, before any write) already had `+0xC0 = 0x0001` while the UI showed English.
* L3 — the 09:23 `0x1025 P1=1` save persisted the RAM record to `COLDDATA.BIN`; the next boot showed Portuguese.
* L4 — enum: **0 = English, 1 = Portuguese** for `+0xC0`.

This report tests L1–L4 against the bytes and does not restate them as static findings.

## 3. (a) Census of `REC+0xC0`

### 3.1 Field identity (DIRECT)

`FUN_4051bc14` is the `colddata` console dump. It loads `REC` into `r4` (`0x4051BF58 E59F4AFC` → pool `0x4051CA5C = 0x40E4DF02`) and, for each field, executes `ldrh r1,[r4,#off]` then `ldr r0,=<label>` then `bl 0x40004064` (printf). The label therefore belongs to the load immediately before it:

| Offset | Load word | Label (own string) |
|---|---|---|
| `+0x00A` | `0x4051BCC0 E1D410BA` | `DisableTest: %x\n` (`0x40BC6445`) |
| `+0x00C` | `0x4051BCCC E284100C` (`add r1,r4,#0xc`) | `BarCode: %s\n` (`0x40C0419C`) |
| `+0x0BE` | `0x4051C048 E1D41BBE` | `LanguageVersion: %x\n` (`0x40BC68C4`) |
| **`+0x0C0`** | **`0x4051C054 E1D41CB0`** | **`LanguageType: %x\n` (`0x40BC68D9`)** |
| `+0x0C2` | `0x4051C060 E1D41CB2` | `ModelStatus: %x\n` (`0x40BC68EB`) |
| **`+0x0C4`** | **`0x4051C06C E1D41CB4`** | **`ModelType: %x\n` (`0x40BC68FC`)** |
| `+0x0F6` | `0x4051C1B8 E1D41FB6` | `LangMap[0]: %x\n` (`0x40BC6A8F`) |

Two independent anchors confirm the alignment of this table rather than a one-off: `+0x00A` is T-211's `DisableTest` byte (`ldrb [rec,#0xa]` at 0x405219BC), and `+0xC4` is named `ModelType` again by the console command in §5.2. (`REC-2 = 0x40E4DF00` is a separate **byte** flag, not a struct base: five code families do `ldrb`/`strb` on it, e.g. `0x4052DD5C E5C35000`, `0x4052E13C E5C34000`; it is not part of the record.)

### 3.2 Readers (DIRECT; two, both scoped)

| # | Site | Words | Role | Reachability |
|---|---|---|---|---|
| R1 | `0x401252B8` | `0x401252B8 E59F3004` (`ldr r3,[pc,#4]` → `0x401252C4 = 0x40E4DF02`); `0x401252BC E1D30CB0` (`ldrh r0,[r3,#0xc0]`); `0x401252C0 E12FFF1E` (`bx lr`) | typed getter `GetLanguageType()` in the CalibData accessor block (`0x401251DC`..`0x401252D8`) | **0 direct B/BL, 0 pointer words** in the whole slice (a computed/Thumb caller is not excluded) |
| R2 | `0x4051C054` | `ldrh r1,[r4,#0xc0]`; label `LanguageType: %x`; printf | prints the field in the `colddata` dump | exactly **one** BL: `0x40523190`, inside the console command handler that matches `argv[1] == "colddata"` (`0x4052317C` → `0x40BC901F`) |

Whole-slice census: 33 `LDRH #0xC0` instructions exist; within 220 instructions of every `REC` literal load, only these two use a `REC` base (a reader whose base is a parameter is outside this window — see U2). The getter is **latent/dead API** (the index's `0x4012525C`/`0x4012526C`/`0x40125284` siblings have callers; `0x401252B8` has none). The dump is a **service-console** path, not a normal UI path.

### 3.3 Writers (scoped negative: none in the slice)

Three independent searches, each failing on its own terms:

1. **No address constant.** The 4-byte pattern `0x40E4DFC2` does not occur anywhere in the 14,910,464 bytes (any byte alignment). No `MOVT #0x40E4` exists, so no code builds `REC+0xC0` as a 32-bit constant either.
2. **No direct store.** All 30 `STRH #0xC0` instructions in the image were checked; **none** stores through a register holding `REC` in a 160-instruction window. (The 56 raw halfword-store-pattern hits include unaligned data; the 30 AL/P=1/W=0 form is the code subset.)
3. **No rec-relative store.** A register-constant tracker over every code run that loads `REC` as a literal resolves **109** stores into the record (`+0x000, +0x004/6/8, +0x00A, +0x04A/4C, +0x068/6A, +0x072/74/76/78, +0x08A, +0x090, +0x098..0xA6, +0xA8/AA/AC, +0xAE, +0xC2, +0xC4, +0xD8/DA, +0xE4..0xEE, +0xF0..0xF4, +0xFC..0x100, +0x104, +0x134/136, +0x16C..172, +0x1C0..0x1D6, +0x240/244, +0x35C..0x370, +0x3B4/3B8). **Zero at `+0xC0`.**
4. **No block copy over it.** Every `memcpy`/`memset`-class call that receives a record pointer as a destination was enumerated; the destinations are `+0x00C`, `+0x024`, `+0x03E/40/42/44`, `+0x0DC..E2`, `+0x108/10A`, `+0x244`, `+0x288`. **None covers `[0xC0,0xC2)`.** The one `memcpy` that touches `+0x240` is a *source* (`0x40687C0C`, `r1 = rec+0x240`).

By contrast the same census resolves the **adjacent** `+0xC4` writers, which is the method's positive control (A3.5): `0x40523128`, `0x405CA840`, `0x405E3E58`, `0x40673E7C`, `0x40682F44`.

**Consequence.** The `+0xC0` write that L1 observed is **not reachable as a direct `REC` store** in this image. It must go through a shape the three searches cannot see: a pointer passed in as an argument (`set_field(void *rec, u16 off, u16 val)`), an inline copy whose base comes from an argument, the Linux/ThreadX side, or a computed/indirect entry into unindexed code (the persisted index covers 38.5 % of bytes). This is recorded as **U2**, not as a contradiction: the live observation stands; the static route to it is missing.

### 3.4 The `0x1025` P1=1 arm (the round's op) does not touch `+0xC0`

`0x405CAB14`..`0x405CAC20`:

| Address | Word | Meaning |
|---|---|---|
| `0x405CAB38` | `E3A02B01` | `mov r2,#0x400` |
| `0x405CAB3C` | `E3A01000` | `mov r1,#0` |
| `0x405CAB40` | `E59F325C` → `0x405CADA4 = 0x40E4DF02` | `r3 = REC` |
| `0x405CAB44` | `E59F02F8` → `0x40C0366E` | `r0 = "A:\RO_RES\COLDDATA.BIN"` |
| `0x405CAB48` | `EB..` | `bl 0x40125E4C` (the save) |

After the save the arm calls `0x40041C44`, `0x40041BE8`, `0x40127D00`, `0x40127BFC`, `0x40127174`, `0x40535DE4`, `0x40535FBC`, `0x405AEE70`, `0x404D95EC`, `0x40041E5C`, `0x40041EB4`, `0x40041AB4`, `0x405CA5DC`, and touches only non-record globals (`0x40E4AE64` bit 0x200, `0x40E65950+0xE6F/0xE90`, `0x40E667A8`, `0x40E6BC10+0x18`, `0x40E6592C`). **No call receives `REC`; no store targets `+0xC0`; nothing in the arm reads `+0xC0`.** The save itself (`0x40125E4C`, T-211) only recomputes `+0x3FE` (`strh sl,[r4,r5]` at `0x40125EC8`) — it does not re-stamp `+0xC0`.

## 4. (b) The drift origin: candidates, each graded

The question is what could put `1` into `REC+0xC0` in RAM while the file said `0` (or while the UI showed English). Candidates, in order of static support:

| # | Candidate | Evidence | Grade |
|---|---|---|---|
| C1 | **No writer needed — the value is the file's.** Every boot reloads the file into `REC` (§5). If the file held `1`, RAM held `1` with no writer involved, and the UI's "English" came from its own store. | `0x40517454` → `0x405219A0` → `0x40125D94` (A6.1–A6.3); the `colddata` dump names the field | **Most parsimonious; PROVISIONAL** (the file's content is not in hand) |
| C2 | **Vendor op `0x1021`** (T-214's "Process Language Setting") | `0x405CA83C` prints `******** Process Language Setting Write *********`; `0x405CA840 E1C430B4` = `strh r3,[r4,#0xc4]` → **`+0xC4`** | **Excluded** — wrong offset, and L1 shows `+0xC4` did not move |
| C3 | **Other vendor ops** (`0x1022/0x1024/0x1027`) | write `+0x03E..0x045`, `+0x00C..0x01F`, and arbitrary `REC+off` (T-214 §2: a 16-byte `memcpy` into `REC+offset`) | **Excluded for `+0xC0`** unless a host sent `0x1027` with `off=0xC0` and mode "Write.." (`param1 = 0x10000|0xC0`) — the lead's construction says no such op was sent |
| C4 | **Console command `shipment set`** (`0x40682F44`) | `strh r1,[r6,#0xc4]`; logs `CalibData.ColdVal.ModelType = %u` | **Excluded** — writes `+0xC4` |
| C5 | **Console commands `lang_set` / `lang_get`** (`0x40682E30` block) | `strh r2,[r3,#0xf6]` with `r3 = REC + 2*index` (`0x40682E5C E0843083` (`add r3,r4,r3,lsl #1`) / `0x40682E60 E1C32FB6` (`strh r2,[r3,#0xf6]`)); logs `[CALI_LANG] LangMap[%u]` | **Excluded** — writes `LangMap` (`+0xF6..0xFA`), not `+0xC0` |
| C6 | **Factory reset / shipment block** (`0x405E3DF0`) | writes `+0xC2=1` (`0x405E3E18`), `+0xC4` from the board model (`0x405E3E58`, `Current Model type is : %d`), `+0x0A`, `+0x68/6A=0x18`, `+0x3C`, `+0x72/74` | **Excluded** — no `+0xC0` store |
| C7 | **PTP property `0xA40A` (LanguageType) set by a host** | the GetDevicePropDesc builder copies `0xA40A` into `struct+0xC0` (`0x40526320 E30A240A` (`movw r2,#0xa40a`); `0x40526318 E1C32CB0 → strh r2,[r3,#0xc0]`), but `r3 = [0x40E06678]`, a separate 0x140-byte property block, not `REC` | **UNKNOWN, plausible** — the property mirrors the record layout; the *set* handler that would write back to the record is not in the record-writing census |
| C8 | **Wi-Fi/BLE name-fetch ops `0x5152/0x5153`** | no reference to `REC` in any function that loads `REC` (A3.4); those ops live in the Wi-Fi/PTP-IP module (T-206) | **Not supported** (scoped to the `REC`-literal census) |
| C9 | **The UI menu itself wrote RAM directly** (L1) | no static writer found | **Observed but unexplained statically (U2)** |

**Verdict for (b).** With the bytes available, **C1 is the only candidate that needs no missing code**: the `+0xC0=1` read at 09:12 is what the boot load produces from a file that holds `1`. `0x1021` is definitively excluded (it writes `+0xC4`), so the lead's "the `0x1021` op is not the culprit" is confirmed by instruction, not just by the live offsets. The one thing the static image cannot do is *prove* the file held `1`; that is C1's single missing datum, and it is directly obtainable read-only (§7).

## 5. (c) The boot chain: what is demonstrated

**DIRECT:** `ProcessPowerOnEvent` (`0x40517454`, string `*** ProcessPowerOnEvent: %d ***`) calls `0x405219A0` at `0x4051755C` (`EB00290F` → `0x405219A0`). `0x405219A0` is:

```
0x405219A0  push {r4,lr}
0x405219A4  ldr  r4,[pc,#0x18]      ; pool 0x405219C4 = 0x40E4DF02
0x405219A8  mov  r1,#0
0x405219AC  mov  r2,#0x400
0x405219B0  mov  r3,r4
0x405219B4  ldr  r0,[pc,#0xc]       ; "A:\RO_RES\COLDDATA.BIN"
0x405219B8  bl   0x40125D94         ; thunk: 0x40125D94 EA00D72B -> b 0x4015BA48
0x405219BC  ldrb r0,[r4,#0xa]       ; DisableTest
0x405219C0  pop  {r4,pc}
```

So **every power-on reloads the 0x400-byte record from the file into RAM**, and the same function is called again inside the same handler at `0x405175E4`. The `0x1025` P1=0 arm uses the same loader (`0x405CAC44`).

**What the boot then does with the record is field-specific and does not include `+0xC0`:**

* `InitUISetupGroup` (`0x40492368`) reads **`+0xC4`** via `0x40125D58` (`ldrh r0,[r3,#0xc4]`) at `0x404924F4` and maps model values to a default UI language (`strb r2,[r3,#0x13]` with `r2 ∈ {0x18, 0x1B, 4}`; jump table at `0x40492500`).
* The power-on-language "Set" handler (`0x4048323C`) reads **`+0xC4`** the same way and maps `0 → OSD language 0xC`, `≠0 → 0`.
* No code path reads `+0xC0` except R1 and R2 above.

**Therefore:** "the boot loads the record from the file" is **PASS/DIRECT**. "The boot applies `+0xC0` (LanguageType) to the UI" is **NOT FOUND** (UNKNOWN). The live behaviour (English before the save, Portuguese after the next boot) implies such an applier exists, but it is not in the `REC`-literal code of this slice. Two readings remain open:

* **U1a** — the applier lives in a store we did not trace (UI library / Linux side), reading `+0xC0` through a pointer argument.
* **U1b** — the UI language at boot is decided by a *different* store (the `0xD6541C` UI-setup block / `B:\USER_RES\UISETUPO.BIN`), and L3's Portuguese came from that block being re-derived from the record at first-load (`InitUISetupGroup` is called with a "first load" flag, `gbFirstLoadOpenPara`). This would still be `+0xC4`-keyed, which the live facts exclude — so U1b is weak, but it is the alternative that must be ruled out before the record→UI link is called established.

## 6. (d) Verdict line for the incident record

> **The trigger did not write `REC+0xC0`.** The `0x1025` P1=1 arm's only record-touching action is the whole-record save; it contains no read and no store of `LanguageType`, and its post-save housekeeping calls never receive the record pointer. The save persisted a record whose `+0xC0` was **already** `0x0001`; the field's divergence from the UI is a property of the record-vs-UI two-store design (the UI language has its own store and the record field is only surfaced by the `colddata` dump and the PTP `0xA40A` mirror), not evidence of a write by the round.

> **Risk-framing correction (lead's).** The round's side-effect description must say: "a `0x1025` P1=1 save persists *whatever the record currently holds* — including fields that have diverged from what the UI displays — and rewrites `+0x3FE` and (on the Clbt wrapper) `+4/+6/+8`." "Saves the settings" is not an accurate description of a whole-record write.

## 7. Scoped negatives, unknowns, and the next smallest experiment

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | No 4-byte constant `0x40E4DFC2`, no `MOVT #0x40E4` | whole slice, any byte alignment; a value built by arithmetic from another constant is not excluded |
| N2 | No `STRH #0xC0` through a `REC` base | all 30 AL/P=1/W=0 sites; register-offset stores (`strh rX,[rY,rZ]`) were covered by the tracker (N3) but not by this pattern |
| N3 | 109 record-relative stores, none at `+0xC0` | 220-instruction windows from every `REC` literal site; a store > 880 bytes after the base load is outside the window; pointer-argument bases are invisible |
| N4 | `0x1025` P1=1 arm has no record store and no `+0xC0` read | full arm `0x405CAB14..0x405CAC20` decoded; indirect calls inside the housekeeping not traced |
| N5 | `0x5152/0x5153` do not touch `REC` | scoped to the `REC`-literal census; the Wi-Fi module's own buffers were not opened |
| U1 | The `+0xC0` → UI-language applier at boot | **UNKNOWN**; see §5 |
| U2 | The writer that produced the observed `+0xC0` change (L1) | **UNKNOWN in this slice**; shapes: pointer-argument API, Linux/ThreadX, computed entry |
| U3 | Whether `A:\RO_RES\COLDDATA.BIN` held `0` or `1` at the 09:12 boot | **UNKNOWN**; needs a read-only file copy (no route demonstrated in T-212) or the next power-on read |

**Single best next experiment (read-only, no writes):** after the next power cycle with **no** `0x1025`/`0x1027`-write/`0x1021` op sent, read `REC+0xC0` once through the already-validated `0x1027` Send arm (offset `0xC0`) and record the UI language.

* If it reads **`0x0001`** → the file still holds `1`; the menu fix was RAM-only, the boot re-loads `1`, and (given L3) the UI will return to Portuguese. That would **confirm C1** and prove the boot applies `+0xC0`, and it tells the owner the file needs a legitimate save *after* the menu fix.
* If it reads **`0x0000`** → something persisted the fix; the save path (not the boot) is then the only writer, and U2 becomes a search for the persist step, not for a RAM writer.

Either outcome is decisive for the incident record and costs one read, and the second outcome is also the check that the owner's fix is durable.

## 8. Corrections to earlier reports

| Report | Statement | Correction |
|---|---|---|
| T-214 §2 | `0x1021` P1=1 writes "the language" at `REC+0xC4` | The address is right; the field is **`ModelType`** by the firmware's own labels (`ModelType: %x` at `+0xC4` in the record dump; `CalibData.ColdVal.ModelType = %u` in the `shipment` console command). The UI-language field is `+0xC0 = LanguageType`. |
| T-214 §7 | "`0x1021` Language: RAM u16 `REC+0xC4`" (implying the language store) | Same correction; keep the op-name quote, but do not treat `0xC4` as the UI language. |
| T-232 brief L2 wording | "the RAM field had drifted with the UI unaware" | The bytes show **two stores**, not a drift event: the record field and the UI language are separate, and `+0xC0`'s only consumers are the `colddata` dump and a dead getter. "Divergence" is the accurate word; "drift" implies a writer that the slice does not contain. |
| T-212 §4.7 | the record dump / `colddata` is a generic debug path | It is a **console command**: `0x4052317C` compares with `"colddata"` and calls `0x4051BC14`. |

## 9. Reproduction

```
python3 -I scripts/disassembly/t232_language_incident.py            # 37 PASS, 0 FAIL
python3 -I scripts/analysis/locate.py refs 0x40E4DF02 --limit 300   # 219 LDR-literal sites
python3 -I scripts/analysis/locate.py refs 0x40BC68D9               # LanguageType label
```

Pre-handoff self-check: (1) field offsets and labels re-decoded from the load/label pairs, including two independent anchors (`+0x0A` DisableTest, `+0xC4` ModelType); (2) the boot CFG `0x40517454 → 0x405219A0 → 0x40125D94 → 0x4015BA48` followed through actual `BL`/`B` words; (3) the save arm's data flow verified to `0x40125E4C` with `r2=0x400, r1=0, r3=REC`, and its housekeeping calls shown to receive no `REC`; (4) alternative interpretation (the record field is not the UI language store at all; the UI uses `0xD6541C`+0x13 / `UISETUPO.BIN`) stated and kept open as U1b; (5) the "no writer" label is scoped to three named searches with named blind spots, and the live observation is kept as U2 rather than dismissed.
