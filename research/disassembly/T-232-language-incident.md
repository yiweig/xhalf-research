# T-232 — The language incident: what the `0x1025 P1=1` arm does after the save

**Task:** T-232 (`disassembly-analyst`, Linear XHF-402). Static, read-only, offline. **Status:** investigative, **pending independent validation**; the lead owns canonical grades.
**Script:** `python3 -I scripts/disassembly/t232_language_incident.py` → **163 PASS, 0 FAIL**, exit 0 (exit 2 on slice hash/size mismatch, exit 3 if Capstone is unavailable, exit 1 on any FAIL). Two runs are byte-identical; `--check` prints only failures plus the result line. Script SHA-256 `544cea5266381c2300b328d8d48dd0f904b2ed0a6b34aa762c49cee18f922d7e`.

## 0. Provenance and conventions

| Item | Value |
|---|---|
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (recomputed by `xhalf.load_slice("app")` on every run) |
| Address model | `VA = 0x40000000 + file offset` (**PROVISIONAL**); physical load address UNKNOWN. The slice ends at `0x40E38400`; the record and SetupPara live **above** it in BSS and are never read as image bytes. All ranges end-exclusive. |
| Decoding | A32 little-endian; every pinned word is compared with the raw instruction word; every branch target is recomputed with `xhalf.branch_target` (sign-extended `imm24<<2`, PC = site+8). Capstone 5.0.7 is used only for the bounded dataflow census and the switch-case decode; its register numbering has `ARM_REG_PC = 11`, not 15 (a trap this script handles explicitly). |
| Inputs | T-211, T-213, T-214, T-215, T-216, T-223; `research/runbooks/h12-live-session-log.md` §17–§19; the lead's live facts (`+0xC4 = 01 00` at 09:12; the owner's menu fix moved `+0xC0` 1 → 0). |
| Not used | Linux rootfs / AbilityWiFi binaries, `research/calibration/`, legacy repo, web, device, Linear/Notion writes. |

Link grades: DIRECT / DATA FLOW / INDIRECT TARGET RESOLVED / UNKNOWN. Claim grades: PASS / FAIL / INCONCLUSIVE.

## 1. Verdict (short)

**Yes — the 09:23 `0x1025 P1=1` trigger explains the Portuguese UI, but not through the record save and not through the 16-byte write.** The arm runs, unconditionally, `0x404D95EC` = **`ResetUIDefaultSetting(1)`**, which calls `InitUISetupGroup(1,1)`. That function's *reset-to-defaults* branch reads the COLDDATA record's u16 at **+0xC4** through the getter `0x40125D58` and, for the value **1** that this unit had **before any of our ops**, stores **language id 4** into the SetupPara field **+0x13 (`nLanguage`)**. Language id 4 is **PORTUGUESE**. The same branch then calls `SAVE_UpdateSetupPara` (`0x40127D00`), which writes `B:\USER_RES\UISETUPO.BIN` (0x120 B, checksum at +0x11F) when the record differs from the stored copy. The next boot loads that file and applies `nLanguage` through `OSDLib_SetLanguage`.

So the mechanism is the task's candidate **(ii): the post-save "UI/state housekeeping" applying a record field to the UI** — and that housekeeping is not passive: it is a partial **factory reset of the UI setup plus an RTC default write**.

Two corrections fall out of the same evidence:
* `REC+0xC4` is **not** the UI-language store and `0x0001` does **not** mean "Portuguese". The firmware's own labels call the field **`CalibData.ColdVal.ModelType`** (shell `shipment lang set/get`) and **`ModelType`** (Clbt dump `4051C06C`). The vendor PTP op `0x1021` exposes it under the name "Language Setting" because the factory tool uses it to select a market/model bundle. The UI language lives in `B:\USER_RES\UISETUPO.BIN` at `SetupPara+0x13`.
* The `0x1027` write at window offset `0x122A` landed at `0x40E4F12C`, far outside the 0x400-byte record, and the save wrote the RAM record as-is; neither can move `+0xC4`.

**The lead's newer live datum (`REC+0xC0`, see §4b).** The runbook's §19 records that the owner's menu fix changed `REC+0xC0` (u16) from `0x0001` to `0x0000` and nothing else, and reads that as "the save persisted a pre-diverged field". For `+0xC0` the slice shows: the firmware labels it **`LanguageType`** (Clbt dump `0x4051C054`; `+0xBE` = `LanguageVersion`), it is provisioned from a cold-data tag (`0xA40A` → `+0xC0`, `0x40526318`), its dedicated accessor `0x401252B8` has **no caller and no pointer word** in the APP, and the only resolved reader is the debug dump. **No APP path reads `+0xC0` at boot**, so "the next boot honoured the drifted `+0xC0`" is **not corroborated by the APP slice** (it would need a reader outside my resolved census). The mechanism that *is* corroborated end-to-end is the `ResetUIDefaultSetting` → `nLanguage = 4` → `UISETUPO.BIN` path below. Both were set to Portuguese at 09:23, so the observation alone cannot separate them; §4b and §8 state the checks that can.

**Consequential side finding:** any future `0x1025 P1=1` round re-runs `ResetUIDefaultSetting(1)` — it resets UI settings (language and a small bundle of other defaults) from the record's ModelType and writes a default RTC time (2025-01-01 00:00:00). T-214 §9 lists `0x1025 P1=1` as "rewrites COLDDATA.BIN"; that warning is incomplete.

## 2. (a) Everything the `0x1025 P1=1` arm does after the save

### 2.1 The case body

Jump-table entry 4 = `0x405CAB14` (T-223 T2). The body is `0x405CAB20` (`ldr r1,[r4,#4]`) through `0x405CAC20` (`b 0x405CAD64`), where `0x405CAD64` replies `0x2001` with 0 params. There are **two printf logs** (`0x40004064`) and **15 real calls**, in this order:

| # | Site | Target | What it touches | Touches REC? |
|---|---|---|---|---|
| — | `0x405CAB1C` | `0x40004064` | log `pDataSet->ulParam1 :%d` | no |
| 1 | `0x405CAB48` | `0x40125E4C` | **save `A:\RO_RES\COLDDATA.BIN`** (0x400 B from REC; recomputes the u16 at +0x3FE) | arg only |
| 2 | `0x405CAB50` | `0x40041C44` | validate/repack a 6-byte block at `0x40E4AE64` (via `0x400414C4`; stores the packed dword back) | no |
| 3 | `0x405CAB60` | `0x40041BE8` | second half of the same 6-byte block helper | no |
| 4 | `0x405CAB78` | `0x40127D00` | `SAVE_UpdateSetupPara(Setup)`: checksum 0x11F bytes → `+0x11F`, compare with shadow `0x40E80D18`, write `B:\USER_RES\UISETUPO.BIN` (0x120 B) if dirty | **no** |
| 5 | `0x405CAB84` | `0x40127BFC` | `SAVE_UpdateBootPara(0x40E6BC10)`: same pattern → `B:\USER_RES\UIBOOT00.BIN` | no |
| 6 | `0x405CAB90` | `0x40127174` | `memset`+defaults of the 0x20-byte block at `0x40E6592C` | no |
| 7 | `0x405CABB4` | `0x40535DE4` | `DisMountStoreMemory(1)` — **card-present only** | no |
| 8 | `0x405CABBC` | `0x40535FBC` | `MountMedia(1)` — **card-present only** | no |
| 9 | `0x405CABC8` | `0x405AEE70` | `strb 0` + media code into `Setup+0x134` (`0x40E668DC`) | no |
| 10 | `0x405CABE4` | `0x40535FBC` | `MountMedia(2)` — **card-present only** | no |
| **11** | **`0x405CABF0`** | **`0x404D95EC`** | **`ResetUIDefaultSetting(1)`** — resets UI setup defaults; **reads `REC+0xC4`** (via `0x40492368` → `0x40125D58`); flushes `UISETUPO.BIN` | **READS `+0xC4`** |
| 12 | `0x405CABFC` | `0x40041E5C` | RTC poll helper (tail `0x40041754` → `0x40028294`) | no |
| 13 | `0x405CAC08` | `0x40041EB4` | logs `[RTC_DefaultTime] RTC time = …`, then writes 2025/01/01 00:00:00 into `Setup+0x2A..+0x35` | no |
| 14 | `0x405CAC14` | `0x40041AB4` | writes those six u16 to the RTC (`0x40E4CCD8` + `0x40041550`; logs `rtc set error!` on failure) | no |
| 15 | `0x405CAC1C` | `0x405CA5DC` | `DpsLib_BackLightCrl(FALSE)` | no |
| — | `0x405CAB34` | `0x40004064` | log `Process ColdData Write` | no |

Raw words (selected): `405CAB20 E5944004`, `405CAB24 E3540001`, `405CAB28 1A00003D` → `0x405CAC24`; `405CAB48 EBED6CBF` → `0x40125E4C`; `405CABF0 EBFC3A7D` → `0x404D95EC`; `405CABEC E3A00001` (`mov r0,#1`); `405CAC1C EBFFFE6E` → `0x405CA5DC`.

**No branch can skip call 11.** The only branch targets inside the case are `0x405CABC0`, `0x405CABE8`, `0x405CAC24`, `0x405CAD64`; none lands between `0x405CABE8` and `0x405CABF0` (check C3.9). The two card tests gate only calls 7, 8 and 10.

**No record access before the save.** Between the P1 test (`0x405CAB20`) and the save's argument setup (`0x405CAB38`), there is no store of any kind and no load of the REC literal (C4.1/C4.2). The case bodies (`0x405CAB14..0x405CAD84`) load REC at exactly four sites, one per arm: `0x405CAB40` (save), `0x405CAC3C` (read), `0x405CACB0` (Send), `0x405CAD44` (Write..) (C4.3).

### 2.2 From `ResetUIDefaultSetting` to the language write

| Step | Evidence | Grade |
|---|---|---|
| `0x404D95EC` is `ResetUIDefaultSetting` | entry `push {r4,lr}`; logs `"ResetUIDefaultSetting "` (`0x40BBA30F`) | DIRECT |
| calls `0x40492368(1,1)` | `404D95FC E3A00001` (`mov r0,#1`), `404D9600 E1A01000` (`mov r1,r0`), `404D9604 EBFEE357` → `0x40492368` | DIRECT |
| `0x40492368` = `InitUISetupGroup`; `r0 != 0` takes the reset branch | `4049236C E2507000` (`subs r7,r0,#0`), `40492378 1A00002D` → `0x40492434`; the `r0 == 0` branch is the *load* path (`0x40126F2C`, `B:\USER_RES\UISETUPO.BIN`) | DIRECT |
| the reset branch reads `REC+0xC4` | `404924F4 EBF24E17` (`bl 0x40125D58`); that accessor is `ldr r3,=REC` (`0x40125D64 = 0x40E4DF02`), `ldrh r0,[r3,#0xC4]` (`E1D30CB4`), `bx lr` | DIRECT |
| it switches on `value - 1` for 1..5 | `404924F8 E2400001`, `404924FC E3500004`, `40492500 979FF100`, table at `0x40492508` = `{0x404925A0, 0x40492540, 0x4049255C, 0x40492584, 0x404925A0}` | DIRECT |
| for value 1 (k=0) it writes language 4 | `404925A0 E5963000` (`ldr r3,[r6]`), `404925A4 E3A02004` (`mov r2,#4`), `404925A8 E5C32013` (`strb r2,[r3,#0x13]`); `r6 = [0x40D6541C]`, whose image initialiser is `0x40E667A8` — the SetupPara base | DIRECT |
| the field is `nLanguage` | firmware dump `0x40680664` loads `"nLanguage: [%u]"`, `0x40680668 E5D31013` reads `[r3,#0x13]`, `r3 = [0x40D6541C]` | DIRECT |

Computing the reset map for all inputs (`v` = `REC+0xC4`):

| `v` | 0 / other / >5 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| language id written | 0x1B (27) | **4** | 0x18 (24) | 4 | 4 | 4 |

`v = 1` is this unit (live read at 09:12 = `0x0001`). The write targets `SetupPara+0x13` = `0x40E667BB`.

Persistence: the reset branch ends with `404925FC EBF255BF` → `0x40127D00`, with `r0` still the SetupPara pointer (`ldr r3,=0x40D6541C; ldr r0,[r3]` at `0x404925C8`/`0x404925D0`; the intervening instructions only read `r0`). `0x40127D00` recomputes the checksum over 0x11F bytes (`E300111F`), compares with the shadow at `0x40E80D18`, logs `SetupPara update due to dirty!!`, and writes **`B:\USER_RES\UISETUPO.BIN`** with length `0x120` (`E3A06E12`) through `0x4015B928` (create path `0x4015B92C`). Grade: **DIRECT** for the call, arguments and file path; **DATA FLOW** for the conditional write (it proceeds when the checksum differs — which it does, because `+0x13` changed).

`InitUISetupGroup` has exactly three callers: `0x404D4F74` and `0x40676144` pass `(0,0)` (the load path); only `0x404D9604` (this reset) passes `r0 = 1`. `ResetUIDefaultSetting` itself has exactly **one** direct caller in the slice: `0x405CABF0` — this arm — and **no** pointer word (C5, N1).

### 2.3 Census of `REC+0xC4` (`0x40E4DFC6`) over the slice

Method: 487 LDR-literal anchors whose pool value is in `[REC-0x100, REC+0x500)`, each walked with a bounded CFG dataflow (merged constant states per address, caller-saved registers clobbered at `bl`, ±0x1200 bytes). Result: **16 direct u16 sites (11 reads, 5 writes)** in 10 indexed functions plus one unindexed one; every recorded word is a halfword transfer with immediate 0xC4 (checked by field).

| Site | R/W | Function (role label) | What it does with the field |
|---|---|---|---|
| `0x40125720` | R | `0x401256EC` (`%s%s%s`, `Y-0576`, `Y-Code: %s`) | maps `{5,4,3,2,1}` → digits `'1'..'5'`, else `' '`; also maps `+0x3C` `{0xF,1,2,9}` → `'6'..'9'`. A **Y-code / unit-ID string builder** |
| `0x40125A04` | R | `0x40125970` (`Final USB ID: %s (%d)`, `Y-Code size`, `=== ShipArea: %d`) | logs the value; part of the same ID/Y-code construction |
| `0x40125BF8` | R | `0x40125970` | second mapping, `{5,4,3,2,1}` → `'1'..'5'`, else `'0'` |
| `0x40125D5C` | R | `0x40125D58` | **the accessor** (`ldrh` + `bx lr`); 22 call sites in 9 functions |
| `0x4051C06C` | R | Clbt debug dump | prints `ModelType: %x` (the field's Clbt name) |
| `0x40523128` | W | shell `clbt` row `0x40522BA8` | writes then logs the field (T-213 W8) |
| `0x40523144` | R | same | read-back/log |
| `0x405861C0` | R | `0x4058610C` | version banner `Ver:%x.%02x%02x MODE:%x` — the field is shown as **MODE** |
| `0x405CA840` | W | PTP op `0x1021` P1=1 | `u16 REC+0xC4 = low16(P2)`; logs `### Write Language Setting Data` |
| `0x405CA848` | R | PTP op `0x1021` P1=1 | log-back after the write |
| `0x405CA86C` | R | PTP op `0x1021` P1=0 | read arm |
| `0x405E3E58` | W | HCE msg `0x1003` arm (`dm 0xC2 0x1003 n`) | shell/HCE write (T-213 H7) |
| `0x40673E7C` | W | shell `ltype <n>` (`0x40673E40`) | write (T-213 W8) |
| `0x40673E94` | R | same | read-back |
| `0x40682F44` | W | shell `shipment lang set` (`0x40682D08`) | loads COLDDATA, writes the field, logs **`CalibData.ColdVal.ModelType = %u`**, saves the record |
| `0x40682F74` | R | shell `shipment lang get` | logs **`CalibData.ColdVal.ModelType : %0u`** |

Cross-check: the independent T-216 `--full` census lists the same 15 sites (it misses `0x4051C06C`); its per-address summary counters (`r=36 w=43 funcs=28`) do not match its own deduplicated site list, so the site list is what both implementations agree on and what is used here.

The **dominant read path is the accessor**, not the 16 direct sites: `0x40125D58` has **22 direct BL callers in 9 functions** (C17):

`0x4047D518` (UI text buffer), `0x4048323C` (**SetupMenuPowerOnLanguageHandler**, the Japan/English selector), `0x40487990…0x40487A84` (×10, SetupMenuCertificationCreator), `0x404924F4` (**InitUISetupGroup reset branch**), `0x404C9F28` (UI text buffer, 5-way switch), `0x404E5F38`, `0x404E5FFC`, `0x404E604C`, `0x404E65B8`, `0x404E6600` (BT menu creators), `0x405C7AD8`, `0x405C7EB8`, `0x405C8788` (USB/PTP personality setup).

### 2.4 Answer to (a)

* **Does any post-save path apply record fields to the UI?** **Yes.** Exactly one: call 11 (`ResetUIDefaultSetting(1)`) → `InitUISetupGroup(1,1)` → `REC+0xC4` → `SetupPara.nLanguage` (+ three further default bytes `+1/+2/+3` and `+0x14`) → `UISETUPO.BIN`. No other callee touches REC (all 15 were inspected; none loads a record literal), and nothing writes the record after the save.
* **Is `REC+0xC4` the UI-language store?** **No.** It is the calibration record's `ModelType`. It is *an input to a default-language selection*, not the language itself. If it tracked the UI language, a menu change would rewrite it — the firmware's own `nLanguage` is elsewhere (+0x13 of SetupPara).

## 3. (b) Where the UI language actually lives, and what the enum is

* **Store:** `B:\USER_RES\UISETUPO.BIN`, a 0x120-byte record loaded at boot by `0x40126F2C` and written by `0x40127D00`. Language field: **`SetupPara+0x13`** (`nLanguage`, firmware label). Checksum: byte `+0x11F`. RAM copy: `0x40E667A8` (the pointer slot `0x40D6541C` holds it). Sibling files on the same volume: `UIBOOT00.BIN`, `UIVIEW.BIN`, `UIOPEN.BIN`, `UIGENERA.BIN`, `UIPLAYBZ.BIN` (UI resources + user settings; volume `B:` = mount id 7).
* **Boot read:** `InitUISetupGroup(0,0)` (call sites `0x404D4F74`, `0x40676144`) → `SAVE_LoadSetupPara` (`0x40126F2C`: read `B:\USER_RES\UISETUPO.BIN`, 0x120 B, into the SetupPara pointer). On a unit where the file is absent, the power-on-language handler (`0x4048323C`, message `F1000038`) falls back to a two-way vendor default: `REC+0xC4 == 0` → language 0x0C (JAPAN), otherwise 0 (ENGLISH).
* **Enum:** the firmware's own `[LANG]` dump (`0x404833C0`) prints 35 languages, each paired with an **8-byte table offset**; `offset/8` is the language id. Recovered order:

| id | language | id | language | id | language |
|---|---|---|---|---|---|
| 0 | ENGLISH | 12 | JAPAN | 24 | GREEK |
| 1 | FRENCH | 13 | TURKISH | 25 | THAI |
| 2 | GERMAN | 14 | DANISH | 26 | PERSIAN |
| 3 | SPANISH | 15 | NORWEGIAN | 27 | INDONESIA |
| **4** | **PORTUGESE** | 16 | SWEDISH | 28 | ROMANIA |
| 5 | ITALIAN | 17 | FINNISH | 29 | VIETNAM |
| 6 | DUTCH | 18 | POLISH | 30 | HEBREW |
| 7 | RUSSIAN | 19 | HUNGARIAN | 31 | LATVIA |
| 8 | ARABIC | 20 | CZECH | 32 | BULGARIA |
| 9 | S_CHINESE | 21 | SLOVAK | 33 | SERBIA |
| 10 | T_CHINESE | 22 | UKRAINIAN | 34 | KAZAKH |
| 11 | KOREAN | 23 | LITHUANIAN | | |

  Three independent anchors fix the ordering (each is a separate function, not a repeat of the dump): (1) the power-on handler special-cases `0x0C` and the table's id 12 is JAPAN; (2) `OSDLib_SetLanguage`'s wrapper treats exactly `{8, 0x1A, 0x1E}` as right-to-left (`0x401F8724/28/3C`), and the table's 8/26/30 are ARABIC/PERSIAN/HEBREW; (3) the reset maps a non-zero ModelType to language 0 = ENGLISH. The `"LANG JA/EN/FR/…"` label strings at `0x40B1BCD0` are **not** in enum order (they are JA, EN, FR, DE, ES, IT, ZHCN, KR, NE, PT, …) — do not read the enum from them. Grade: **DIRECT / PASS**.
* **What `0x0001` means:** `ModelType = 1`. As a *language id* `1` would be FRENCH; that is not what the firmware does with it. Value 1 selects the reset bundle whose language is **4 = PORTUGUESE**. (Other fields in that bundle: `+1 = 1`, `+2 = 6`, `+3 = 6`, `+0x14 = 0`.) Grade: **DIRECT / PASS**.

The vendor-tool pairing now makes sense: `0x1021 P1=1` sets `ModelType`, and `0x1025 P1=1` saves the record and re-initialises the UI defaults from it. We ran only the second half, so the camera re-initialised its defaults for the ModelType already in the record (1) — changing the language from the owner's English to Portuguese.

## 4. (c) `MountMedia(1)`: which volume, and could it disturb the settings store?

* Mount table `0x40D6418C` (13 × 8: letter pointer, drive id): `A:→0`, `B:→7`, `C:→1`, `D:→2`, `E:→3`, `F:→4`, `G:→5`, `H:→6`, `I:→0xB`, `J:→8`, `K:→0xC`, `L:→0xD`, `M:→0xE` (C18). **Drive 1 is `C:`.** Drive 2, mounted second, is `D:` (the SD card).
* `C:`'s device driver is the NAND driver: the open function `0x400C8918` (driver struct `+0x3C`, `diskDrvId = 1`) references `libnand/nand.c` (`0x40AF1000`), then `vfsUnmount(1)` / `vfsMount(1)` (`0x4000FFA4` / `0x4000FE24`), i.e. the POSIX mount → FAT/exFAT probe chain of T-223. Grade: **DIRECT** for the table and driver; the volume's filesystem is runtime (FAT or exFAT, T-223 U2).
* **The settings volume is `B:` (id 7), and the arm never mounts, unmounts or writes `B:` directly.** The two `MountMedia` calls pass `r4` (= P1 = 1) and the literal `2`; there is no other mount in the arm. `MountMedia` is an unmount+mount of the VFS volume; it does not rewrite any file. The reset's `UISETUPO.BIN` write happens *after* both mounts, on a volume that was never remounted. So candidate (iii) is **not supported**: there is no mechanism by which the C:/D: remount changes `UISETUPO.BIN`.
  * Scoped caveat: `C:` and `B:` are both NAND-backed; the remount re-enters the NAND driver. If that driver were to fail and leave `B:` inaccessible, the later `SAVE_UpdateSetupPara` would log `Update SetupPara fail!!` and the language would not have persisted. The observed persistence therefore says the write succeeded; the remount's role in it is at most "did not break `B:`".

## 4b. `REC+0xC0` — the field the owner's menu fix moved

The lead's §19 datum makes this field part of the incident, so it is assessed here on the same footing. It is a **different field** from the task's `+0xC4`, and the two must not be conflated.

| Fact | Evidence | Grade |
|---|---|---|
| `+0xC0` is labelled `LanguageType`; `+0xBE` is `LanguageVersion` | Clbt dump `0x4051C048` (`ldrh [r4,#0xbe]` → `LanguageVersion: %x`), `0x4051C054` (`ldrh [r4,#0xc0]` → `LanguageType: %x`); the dump also prints `ModelStatus` at `+0xC2` and `ModelType` at `+0xC4` | DIRECT |
| `+0xC0` has a dedicated accessor `0x401252B8` | `401252B8 E59F3004 ldr r3,=REC`; `401252BC E1D30CB0 ldrh r0,[r3,#0xC0]`; `bx lr` | DIRECT |
| that accessor is **dead in the APP** | zero direct B/BL callers in the whole slice; `literal_refs(0x401252B8)` = ∅ (no pointer word) | DIRECT (scoped: direct BL + pool words only) |
| the only resolved reader of `+0xC0` is the Clbt dump | the `+0xC0` census (same method as §2.3) returns exactly two sites: `0x401252BC` (the dead getter) and `0x4051C054` (the dump) | DIRECT (scoped to literal-anchored A32) |
| no resolved writer of `+0xC0` | same census: zero write sites. Whole-slice negatives: no 4-byte word anywhere equals `REC+0xC0`; the only two `MOVT #0x40E4` sites build `0x40E48EB0`, not the record; of the 39 halfword stores with immediate `#0xC0`, none is resolved to a record base | DIRECT (scoped) |
| `+0xBE`/`+0xC0` are provisioned from cold-data tags | `0x405262F0 strh r2,[r3,#0xbe]` after `movw r2,#0xA407` + `bl 0x40538BEC`; `0x40526318 strh r2,[r3,#0xc0]` after `movw r2,#0xA40A` + the same call. `0x40538BEC` is the tag reader ("TagId 0x%x size over!!") | DIRECT |

What this does and does not settle:

* It **does** support `+0xC0 = LanguageType` being language-related and consistent with the owner's 1 → 0 menu fix. It also shows the field is not a plain UI setting: it is part of the tag-provisioned cold-data block alongside `LanguageVersion`, `ModelStatus` and `ModelType`.
* It **does not** support "the boot re-read the re-saved `+0xC0` and honoured it": within the APP, nothing reads `+0xC0` at boot (the accessor is dead, and no literal-anchored access exists). A reader could still hide behind the known blind spot — a callee that receives the record pointer as an argument, or a Linux-side reader — but that is unproven.
* Because the `ResetUIDefaultSetting` path (§2.2) also set Portuguese at 09:23 and is corroborated through `SAVE_LoadSetupPara` → `nLanguage` → `OSDLib_SetLanguage`, the observation cannot, on its own, tell which of the two produced the Portuguese UI. The discriminating checks are in §8.

If `+0xC0` is a **mirror** written by the language setter (the simplest reading consistent with both the dead reader and the owner's 1 → 0 fix), then the boot language comes from `SetupPara.nLanguage`, the 09:23 save's `+0xC0 = 1` is inert, and the trigger's reset is the sole cause. If instead a reader exists outside the resolved census, both mechanisms contributed. Either way the trigger is the cause; the only open question is *which of its two effects* is load-bearing.

## 4c. Is the record checksum a validity gate? No

The lead's §20 proposes the save's re-stamp (`+0x3FE`: `0x32 → 0x4D`) as a candidate that made the next boot apply a field for the first time. The APP does not support a checksum gate:

| Fact | Evidence | Grade |
|---|---|---|
| the boot's COLDDATA consumer is 9 instructions: load 0x400 B, return `[REC+0x0A]` | `0x405219A0 push {r4,lr}`; `ldr r4,=REC`; `mov r1,#0`; `mov r2,#0x400`; `mov r3,r4`; `ldr r0,=A:\RO_RES\COLDDATA.BIN`; `bl 0x40125D94`; `ldrb r0,[r4,#0x0A]`; `pop {r4,pc}` | DIRECT |
| that function never touches `+0x3FE` | no `ldr/ldrh/strh` with an immediate `0x3FE` in its body | DIRECT |
| nothing in the slice *reads* `REC+0x3FE` with a resolved base | the `+0x3FE` census returns 0 sites. The only writer is the save routine itself: `movw r5,#0x3FE` (`0x40125E98`), `bl 0x4015BD58` (`0x40125EA4`), the `Cold Data CheckSum re-conut` log, then `strh sl,[r4,r5]` (`0x40125EC8`) unconditionally | DIRECT (scoped to literal-anchored A32; a reader through a buffer parameter is not excluded) |

**Consequence.** The stored checksum is *written, never validated* anywhere this census can see. It therefore cannot be the switch that changed the boot's behaviour between the pre-save and post-save power cycles. If the `+0xC0` field really is applied at boot, the gate must be something else (a version/flag byte, or none), and the reader is still unresolved (§4b).

## 4d. Follow-up (2026-11-30): the EnablePTPAP attach path is ruled out; the `+0xC0` writer census is 0

The owner's field note raises one remaining today-side candidate: the **first** EnablePTPAP activation (~09:11, one minute before the 09:12 read) running T-214 §4's untraced attach callees. This section answers that question directly and re-derives the `+0xC0` writer census with a method that does not depend on the literal-anchored CFG walk of C22.

### 4d.1 The attach path cannot touch `REC`

| Fact | Evidence | Grade |
|---|---|---|
| attach entry and body | `0x405C8F64`; body `[0x405C8F64, 0x405C9C18)`; `0x405C9030 EBFD6265 -> 0x405219CC` (the `D:\EnablePTPAP.txt` predicate); `0x405C9040 EB0004F8 -> 0x405CA428` (`Ptp_Init`) | DIRECT |
| direct-BL closure | `{0x405C8F64, 0x405CA428}` over direct BL, depth 8 = **490 functions** (index extents where present, `push {..lr}`/`bx lr` heuristic otherwise) | DIRECT (scoped) |
| no record base in the closure | **no function body in the closure contains the word `0x40E4DF02`** | DIRECT (scoped) |
| no record/sound/language sink reached | the closure reaches none of `0x40125D94/98` (load), `0x40125E4C` (save), `0x401252B8` (`+0xC0` getter), `0x40158AFC`/`0x4015D0F0` (sound init/loader), `0x401F86DC` (OSD language set), `0x40483048` (language handler), `0x405219A0` (boot record getter) | DIRECT (scoped) |

**Verdict: the first EnablePTPAP activation is RULED OUT as a writer of `REC+0xC0`** (and as a reader of the record at all). T-214 §4's named untraced callees (`0x405CBC18`, `0x4015C318`, `0x4015BF04`, `0x4038DDB0`, `0x405C6954`, `0x405E6868` code `0x206`, `0x405E6BC4`) are all inside this closure and none contains a record access. Blind spots: indirect `blx`/`ldr pc`, Thumb, and a callee whose extent the heuristic truncates; the whole-slice store census below is independent of dispatch.

### 4d.2 The `+0xC0` writer census (independent method): 0 code writers

Method: every **pre-indexed** store encoding with immediate offset `0xC0` (standard `STR/STRB` and extra `STRH/STRD`; post-indexed `P=0` stores write at offset 0 and are excluded), then a per-function backward definition of the store's base register (nearest `push {...lr}` bounds the function; a prior `BL` clobbers `r0-r3/r12`; `r4-r11` survive).

| Fact | Evidence | Grade |
|---|---|---|
| pre-indexed store-at-`+0xC0` sites in the slice | **904** | DIRECT |
| sites whose base resolves to `REC` (+ any offset) | **0** | DIRECT (scoped to straight-line definitions within the bounded function; a base set on a branch path is a blind spot) |
| the nearest `ldr r5,=REC` is a **different function** | `0x40158A08 E59F509C` (pool `0x40158AAC = REC`) is inside `0x401589E4`, which ends `0x40158AA4 pop {r4,r5,r6,r7,pc}`. The next function's store `0x40158CD8 E58500C0 str r0,[r5,#0xC0]` sets its own `r5` at `0x40158B00 E59F51E8` (pool `0x40158CF0 = 0x40F12990`), **not** `REC` | DIRECT |

This confirms C22's "0 resolved writers" by a second, independent method, and records the instruction-accurate trap that a naive "nearest literal" heuristic falls into: `0x40158CD8` is a store to `0x40F12A50`, not `REC+0xC0`.

**Boot population of `+0xC0` is therefore the file load only** (`0x405219A0 -> 0x40125D94 -> 0x4015BA48`, copying all 0x400 bytes), plus the host-only `0x1027` Write arm. The 09:12 `+0xC0 = 0x0001` is the **value loaded from `COLDDATA.BIN` at boot**; nothing between boot and 09:12 wrote it. That makes the `+0xC0` drift **old-unit-history / pre-existing file content**, not a first-activation artifact.

**Consequence for the incident.** The attach path is ruled out; the `+0xC0` field is file-loaded and inert (dead reader); the load-bearing language cause remains the `0x1025` arm's `ResetUIDefaultSetting(1)` reading `REC+0xC4 = 1` and setting `nLanguage = 4` (§2.2, §5(ii)). The follow-up therefore **does not change** the verdict: today-side, the trigger is the cause and the attach path is not. The post-cycle `+0xC0 = 0` remains an aliased/parameterless write or a host write (UNKNOWN); it does not affect the language.

## 5. (d) The verdict, mechanism by mechanism

Live facts used (from the lead / runbook §17–§19): `REC+0xC4` read `0x0001` at 09:12 **before any write**; the 09:23 round sent one idempotent `0x1027` write at window offset `0x122A` (verified byte-identical) and one `0x1025 P1=1`; the post-round read showed the checksum byte at `+0x3FE` recomputed `0x32 → 0x4D`; no `0x1021` was ever sent; the UI was English through 2026-11-23 and Portuguese after today's power cycle; the owner's menu fix then moved `+0xC0` 1 → 0 and the UI returned to English.

| Candidate | Evidence | Grade |
|---|---|---|
| **(i)** A stale record field surfaced by the boot re-reading the re-saved file | **For `+0xC4`: FAIL.** (1) `+0xC4` is not the language store. (2) `0x0001` is not a language id that means Portuguese (as a language id it would be FRENCH). (3) The save wrote the RAM record as-is; `+0xC4` was 1 in RAM at 09:12 and nothing between then and the save writes it (the write was at `+0x122A`; the arm has no record store before the save). (4) At boot the record had been loaded from the same file, so the file's `+0xC4` was already 1. **For `+0xC0`: INCONCLUSIVE, leaning unsupported.** The save did persist `+0xC0 = 1`, but no APP path reads `+0xC0` at boot (§4b), so the "boot honoured it" link is unproven. | (i) **FAIL** as the explanation for `+0xC4`; **INCONCLUSIVE** for `+0xC0` (a reader outside the resolved census is not excluded) |
| **(ii)** The post-save housekeeping applying a record field to the UI | **PASS, with a sharper reading.** Call 11 is unconditional: `ResetUIDefaultSetting(1)` → `InitUISetupGroup(1,1)` reset branch → reads `REC+0xC4` → for 1 writes `nLanguage = 4` (Portuguese) + 4 other default bytes → `SAVE_UpdateSetupPara` writes `UISETUPO.BIN` → next boot applies it. No other caller of `ResetUIDefaultSetting` exists in the slice (one direct BL, zero pointer words). `InitUISetupGroup` has three callers, and only this one passes `r0 != 0`. | **PASS** (DIRECT for the chain; DATA FLOW for the file write; the observed Portuguese matches the predicted value exactly) |
| **(iii)** The drive-1 remount disturbing a settings store | **FAIL / unsupported.** Drive 1 is `C:` (NAND); the settings store is on `B:` (id 7), which is never remounted. `MountMedia` performs no file write. | **FAIL** (as the mechanism) |
| **(iv)** Unrelated to our ops | **FAIL for the language change.** `ResetUIDefaultSetting` has exactly one caller in the slice — the `0x1025` arm — and the round ran it. The 16-byte write is idempotent and outside the record; the reads cannot change state. The timing (English → trigger → power cycle → Portuguese) and the predicted value (4) match. Residual UNKNOWN: a manual menu change by the owner (cannot be excluded by static evidence) or a non-slice (Linux-side) call. | **PASS for "the trigger explains it"**; manual change **not excluded** |
| **(v)** The first EnablePTPAP activation (attach path) wrote `+0xC0` | **FAIL.** The attach+Ptp_Init closure (490 functions, depth 8) contains no `REC` literal and reaches no record load/save/getter, sound init, or language set (§4d.1). The whole-slice store census finds 0 `REC`-based `+0xC0` writers (§4d.2). | **FAIL** (as the today-side mechanism) |

**Can the 09:23 trigger + save explain the change?** **Yes** — the trigger, through its own `ResetUIDefaultSetting(1)` call. Whether the *save* also contributed depends on the open `+0xC0` question (§4b): if nothing reads `+0xC0` at boot (the reading the APP supports), the save is incidental to the language and only the reset mattered; if a reader exists outside the resolved census, the save's `+0xC0 = 1` also contributed. Either way the trigger is the cause, and the trigger would have set `nLanguage = 4` even if the 16-byte write had never happened.

Note on the checksum datum: `0x32 → 0x4D` is the low byte of the u16 at `+0x3FE` (the last 16-byte chunk's byte 14), recomputed from the *current* RAM bytes. It shows the RAM record's byte sum differed from the stored checksum before the save — i.e. some record field had been modified in RAM since boot by normal firmware activity (T-216 lists many such writers). That is a pre-existing condition, not something our ops did, and it cannot move `+0xC4`.

## 6. Corrections to earlier reports (their files are unchanged)

| Report | Statement | Correction |
|---|---|---|
| T-214 §2, §6 | `0x1025` P1=1 = "save RAM record, then **UI/state housekeeping**, reply" | The housekeeping is enumerated here: 15 calls, including a **UI defaults reset** (`ResetUIDefaultSetting(1)`) and an **RTC default write**. It is not passive. |
| T-214 §7 | "`0x1021` Language: RAM u16 `REC+0xC4`" | `REC+0xC4` is the record's `ModelType` (firmware labels: `CalibData.ColdVal.ModelType`, `ModelType: %x`, `MODE`). It is *not* the UI-language store; the vendor tool's "Language Setting" name is a market/language-bundle selector. |
| T-214 §9 step 9 | "Do not send `0x1025` P1=1 (**rewrites COLDDATA.BIN**)" | It also **resets UI setup defaults from ModelType and writes a default RTC time**. The warning must say so. |
| T-216 §3, §4.4 | "`+0xC4` (language)" | Same as above: `ModelType`; the enumeration's labels (`LANG_*`) are the *default-language* selection, not this field. |
| T-216 §3 | `+0xC0` not discussed | It is `LanguageType`; two readers (one dead accessor), no resolved writer, tag-provisioned (§4b). |
| T-213 §3 (row `0x405CAB48`) | "SFR (writes whatever the RAM record holds)" | Correct for the save; the arm's *other* effects (reset, RTC, remounts) were out of its scope and are now recorded. |
| T-223 §7 | "the side effects before C4 … the COLDDATA save and the DisMount/MountMedia(1) mounts … all run first" | Add: after the mounts the arm also calls `ResetUIDefaultSetting(1)` (UI defaults + RTC) before replying. |
| runbook §19 | "the trigger's save persisted a pre-diverged RAM field [and the next boot honoured it]" | The save did persist the diverged record, but for the **language** the corroborated link is the same trigger's `ResetUIDefaultSetting` → `nLanguage = 4`. For `+0xC0` the save-persist link is unproven (no APP reader). |
| runbook §20 | "the post-save boot's first-time application of the field … (the re-stamp 0x32→0x4D and other save-induced bytes are the candidates)" | §4c: the checksum is never validated and the boot consumer does not read it, so the re-stamp cannot be the gate. The unresolved link remains the `+0xC0` reader (§4b). The post-cycle `+0xC0 = 0` implies a targeted persist or a boot-side write — UNKNOWN, not in the APP. |

## 7. Scoped negatives, blind spots, unknowns

| ID | Statement | Scope / blind spot |
|---|---|---|
| N1 | `ResetUIDefaultSetting` has exactly one direct caller (`0x405CABF0`) and no pointer word | Whole-slice B/BL scan (all conditions) and LDR-literal scan; a computed/indirect call is not excluded |
| N2 | The 16-site `+0xC4` census is complete | Anchored literal scan + bounded CFG walk; misses accesses through a **function parameter** (a callee receiving REC), through a pointer loaded from another global, Thumb, and computed addresses >±0x1200 from an anchor. The accessor's 22 call sites are enumerated separately, so the dominant read path is covered |
| N3 | The reset branch's other writes (`+1/+2/+3/+0x14`) are not identified by name | Only the values are proven; their semantics and user-visible effects are UNKNOWN |
| N4 | On-device execution of the reset | Static only. It is inferred from (a) the unconditional call in a handler that demonstrably ran (≈2 s, checksum rewrite), (b) the predicted language matching the observation, (c) no other caller. **INCONCLUSIVE** as a direct observation |
| N5 | Whether the RTC default write landed | The path is DIRECT (`0x40041AB4` → `0x40041550`, error only logged); whether the hardware accepted it is UNKNOWN. The owner's clock reading is the check |
| N6 | `UISETUPO.BIN` contents before/after | Device state; not in the APP slice. The write path and the pre-write value of `REC+0xC4` are proven; the file's pre/post bytes are UNKNOWN |
| N7 | `REC+0xC0`: whether a boot reader exists outside the resolved census | The accessor is dead and no literal-anchored reader exists; a callee that receives the record pointer, a Linux-side reader, or Thumb code would be missed. This is the one open link that could change the attribution |
| N8 | Which writer changed the record's RAM byte sum before the save | Not traced (out of scope); it does not affect `+0xC4` |

## 8. The named live checks that would discriminate

**Primary, read-only, minimal (recommended).** With the camera in its current state, have the owner change the UI language in the menu (English → French → back to English) while a read-only session samples the record with `0x1021 P1=0` (one command, read-only; returns `u16 REC+0xC4`) and, if convenient, a `0x1027` Send dump of `+0xB8..+0xCF` for `+0xC0`/`+0xC2`/`+0xC4`.

* **Prediction under this report:** `REC+0xC4` stays `0x0001` through both changes (it is `ModelType`, not the language). That falsifies mechanism (i) for `+0xC4` on-device and confirms that no COLDDATA content can carry a language choice.
* **If it instead tracks the menu** (`0x0001 → 0x0002 → 0x0001`), then `+0xC4` would be a language mirror and mechanism (i) needs re-examination before the verdict stands.

**Second, and the decisive one for the `+0xC0` question.** Sample the same fields before and after a menu language change.

* If the menu change moves **`+0xC0`** (as the lead's fix did) but a fresh power cycle follows the *SetupPara* language, `+0xC0` is a mirror and the trigger's reset is the sole cause.
* If `+0xC0` tracks the menu **and** a fresh power cycle reproduces the menu's language with `nLanguage` unchanged, a boot reader of `+0xC0` exists outside the resolved census and mechanism (i) contributes.
* If neither field tracks the menu, the lead's field attribution needs re-checking against the capture.

**Corroborating, owner-side, non-destructive.** Ask the owner (a) whether other UI settings also reverted to defaults, and (b) what the camera's clock reads. The reset bundle also writes `+1 = 1`, `+2 = 6`, `+3 = 6`, `+0x14 = 0`, and attempts to set the RTC to **2025-01-01 00:00:00**; either observation is independent evidence that the arm's housekeeping executed.

**Confirmatory, owner-gated, destructive (do not run casually).** Set the language back to English, then send a single `0x1025 P1=1` and power-cycle. Prediction: Portuguese returns. This reproduces the incident deterministically, but it also resets the other defaults and the RTC, so it needs a fresh approval and a note of the current settings.

## 9. Implications for the H12 / F81 programme

1. **The trigger is destructive to user settings.** Every `0x1025 P1=1` runs `ResetUIDefaultSetting(1)`. Future rounds that use the trigger (F81's mount chain) will keep resetting the UI defaults from the record's ModelType and re-writing the RTC default. This does not invalidate the chain (T-223's reachability is unchanged), but it is a persistent-effect hazard that belongs in the procedure warnings next to the COLDDATA rewrite.
2. **The write and the save remain benign in content terms.** The 16-byte `0x1027` write at `0x122A` lands at `0x40E4F12C` (outside the record) and was idempotent; the save writes the RAM record as-is (plus the checksum). The language came from the *code path*, not from our bytes.
3. **A useful side fact:** `REC+0xC4 = 1` on this unit marks a Portuguese-language model bundle. A future owner-approved `0x1021` write would change it; whether that is desirable is an owner decision, not a research step.

## 10. Claims

| ID | Claim | Grade |
|---|---|---|
| T232-1 | The `0x1025` P1=1 arm runs 15 non-log calls in a fixed order after the save; call 11 is `ResetUIDefaultSetting(1)`, unconditional | **PASS**, DIRECT |
| T232-2 | `ResetUIDefaultSetting(1)` → `InitUISetupGroup(1,1)` reset branch → reads `REC+0xC4` → writes `SetupPara.nLanguage` (value 4 for input 1) | **PASS**, DIRECT |
| T232-3 | Language id 4 = PORTUGUESE; the 35-entry enum is recovered and independently anchored (0/4/12, RTL 8/26/30) | **PASS**, DIRECT |
| T232-4 | The reset branch flushes `SetupPara` to `B:\USER_RES\UISETUPO.BIN` (0x120 B, checksum +0x11F) | **PASS** (call/args DIRECT; write DATA FLOW, gated on the checksum compare) |
| T232-5 | `REC+0xC4` is the calibration record's `ModelType`, not the UI-language store | **PASS**, DIRECT |
| T232-6 | `0x0001` in `REC+0xC4` is not "Portuguese"; it is ModelType 1, whose reset bundle is Portuguese | **PASS**, DIRECT |
| T232-7 | The 09:23 trigger explains the observed language change; the 16-byte write and the COLDDATA save content do not | **PASS** (static chain + timing + unique caller); manual menu change / non-slice caller **not excluded** |
| T232-8 | Drive-1 remount (`C:`, NAND) does not disturb the settings store (`B:`, id 7) | **PASS**, scoped |
| T232-9 | `REC+0xC0` is `LanguageType`, tag-provisioned; the APP has 2 resolved readers (a dead accessor and the Clbt dump), 0 resolved writers, and no 32-bit build of the record address | **PASS**, scoped (whole-slice word scan, direct BL/pool scan, literal-anchored A32 dataflow; independently re-derived by the 904-site pre-indexed store census, §4d.2); a parameter-passed reader is not excluded |
| T232-12 | The first EnablePTPAP attach path (and `Ptp_Init`) cannot write `REC+0xC0` or read the record: its 490-function direct-BL closure contains no `REC` literal and reaches no record/sound/language sink | **PASS**, scoped (direct BL depth 8 + whole-slice store census) |
| T232-13 | `REC+0xC0` at 09:12 is the value loaded from `COLDDATA.BIN` at boot; the drift is old-unit-history / pre-existing file content, not a first-activation artifact | **PASS** for "no today-side code writer" (scoped); the file's pre-09:23 bytes are not in the slice |
| T232-11 | The record's `+0x3FE` checksum is written and never validated; the boot COLDDATA consumer is a 9-instruction load-and-return with no checksum access | **PASS**, scoped (literal-anchored A32) |
| T232-10 | On-device execution of the reset | **INCONCLUSIVE** (static); the observation is consistent and no other caller exists in the slice |

## 11. Reproduction

```
python3 -I scripts/disassembly/t232_language_incident.py           # full report, 163 checks
python3 -I scripts/disassembly/t232_language_incident.py --check   # failures + result only
python3 -I scripts/disassembly/t232_language_incident.py | tail -6 # the chain summary
```

Self-check classes (C1-C24): slice hash/size; record/SetupPara arithmetic for both fields; every pinned word of the arm and of the reset chain; branch targets recomputed from the imm24 field; the 15-call order; the absence of any store/record load before the save; the 5-way switch table and per-case language immediate; the 35-entry enum and its three independent anchors; the `UISETUPO.BIN` write path and length; the 16-site `+0xC4` census (each word re-checked as a halfword transfer with immediate 0xC4 and the correct direction); the accessor's 22-caller census; the `+0xC0` accessor, labels and three whole-slice negatives; the boot loader and the "checksum is never validated" negative (C23) (no 4-byte word equals `REC+0xC0`, no `MOVT #0x40E4` builds the record, all 39 halfword stores `#0xC0` are unresolved to a record base); the tag-provisioning words; the C24 follow-up (the 904-site pre-indexed store-at-+0xC0 census with per-function base provenance, the sound-init negative control, and the 490-function EnablePTPAP attach closure); the mount table by drive id; the NAND driver string; the mount arguments; and the negative controls (write offsets, save length/offset).

**Supersedes `f1fdd42` (same two paths).** A parallel worker committed a different report+script at these paths at 10:43 (`f1fdd42`, "REC+0xC0 is LanguageType…"). This version was produced independently and consolidates both: it keeps that version's `+0xC0` whole-slice negatives (re-derived here as C22) and adds the `ResetUIDefaultSetting` → `nLanguage` chain, which is the load-bearing mechanism for the language change. `f1fdd42`'s content remains in git history (and a copy in the analyst's session temp). The lead should treat this pair as T-232's single deliverable and reconcile the duplicate assignment.

Pre-handoff check: (1) every word and range above was re-decoded by the script, and the errors found during drafting (the `ldr r3,[r6]` dereference in the switch cases, the halfword immediate split `imm4H:imm4L`, and three mis-pinned `ldrh/strh #0xC0/#0xBE` words) were corrected before handoff; (2) the CFG path P1 test → save → mounts → reset → switch → `strb` → flush is followed through the actual branch words, with no branch able to skip the reset; (3) the value flow `[0x40D6541C] → SetupPara → +0x13 → UISETUPO.BIN` is explicit, and the runtime pointer slot is distinguished from its image initialiser; (4) the best alternative (the field is a language mirror, or the owner changed the language) is stated and given discriminating live checks; (4b) the follow-up attach path was ruled out by its own 490-function closure and the independent 904-site store census, and the `0x40158CD8` near-miss was caught (its `r5` is `0x40F12990`, not `REC`); (5) the PASS/FAIL/INCONCLUSIVE labels match the demonstrated evidence, and the destructive on-device confirmation is explicitly withheld pending owner approval.

## 12. Addendum (2026-11-30, close-out): the attach path cannot reach the UI-language store

**Scope.** One question only — the last alternative left standing after §1–§5: did the EnablePTPAP attach path (`0x405C8F64` → `Ptp_Init` and their callees) itself write `SetupPara.nLanguage`, `B:\USER_RES\UISETUPO.BIN`, or anything else that could carry a language? **Answer: no, and not by omission — the path contains no instruction that can obtain the SetupPara address.** The `0x1025 P1=1` arm's `ResetUIDefaultSetting(1)` (§2.2) is therefore the *only* resolved mechanism, and the "first-activation artifact" alternative is closed.

**Script.** `scripts/disassembly/t232_language_incident.py` gains section **C25** (59 checks) and is re-run end to end: **222 checks, 0 failures**, exit 0, two runs byte-identical; SHA-256 `89b83338035cd87c8794c299e2978d816ed0bc2ba49bbad84f98e80b8cc6b0ff`. §0 and §11 still describe the 163-check state (C1-C24); C25 is described only here, so the script is the current check inventory. This section is the counterpart of §4d: §4d ruled the attach path out for **`REC`** (no record literal, no record sink, 904-store `+0xC0` census); §12 rules it out for the **UI-language store** itself (`SetupPara.nLanguage` / `UISETUPO.BIN`) — §4d's sink list named `OSD_SetLanguage` and the power-on language handler, but not the SetupPara pointer slot, the `UISETUPO.BIN` string, or the `SAVE_*SetupPara` writers. Note also that §4d's closure was 490 functions from `{0x405C8F64, 0x405CA428}`; the 673 here adds the 16 `0x405E6BC4` case targets (that registrar's indexed extent is 0x20 B, so its cases are otherwise unreachable in a call graph) at the same depth.

*Collision note (one line):* the parallel worker's `f1fdd42` copy of these two paths was superseded by `568ff35`/`29f4504`; this addendum appends to the surviving version and closes the question `568ff35` left open, not a re-derivation of anything it proved.

### 12.1 The named callees, by raw word

Attach entry `0x405C8F64` = `E92D41F3` (`push {r0,r1,r4,r5,r6,r7,r8,lr}`), body `0x405C8F64..0x405C9278`.

| Callee | Call site | Word | What the body actually does (complete direct-BL set) |
|---|---|---|---|
| `0x405CBC18` (DPS DCF init) | `0x405C9044` | `EB000AF3` | 29 insns; BL → `0x405362B0`, `0x405362A0`, `0x40536230` + `printf`, tail B `0x4053573C` (C25.14) |
| `0x4015C318` (media-control flag) | `0x405C9050`, `r0=1,r1=8` (`E3A00001`/`E3A01008`) | `EBEE4CB0` | 25 insns; BL → `0x40185F9C` ×2 + `printf` |
| `0x4015BF04` (idle-mode set) | `0x405C9068` | `EBEE4BA5` | 25 insns; BL → `0x4015BE34`, `0x4015BBD8`, `0x40184DE4`, `0x4018381C`, `0x40183768`, `0x400410CC` ×2 + `printf` |
| `0x4038DDB0` (LUN map) | `0x405C90A0` | `EBF71342` | 277 insns; **44 `BL` (37 distinct targets)** — `0x401B9xxx`/`0x401Bxxxx` (media/PTP helpers), `0x4000Cxxx`/`0x40007xxx` (VFS/lock/lists), `0x4038D6D0`/`0x4038E644`/`0x4039Fxxx` (same module) |
| `0x405C6954` | `0x405C9090` | `EBFFF62F` | **`E3A00000` `E12FFF1E` = `mov r0,#0; bx lr`** — no work at all (C25.7) |
| `0x405E6868` code `0x206` | `0x405C90D4`, code word `E3000206` at `0x405C90D0` | `EB0075E3` | dispatches (`0x405E68D0`) to `0x405E6980` → `BL 0x40335130` (`EBF539E8`, C25.10/11) |
| `0x405E6BC4` codes 9/7/8/0xC | `0x405CA4FC`/`0x405CA514`/`0x405CA52C`/`0x405CA5B0` | `EB0071B0` … | 16-entry jump table at `0x405E6BE4`; codes 9,7 → `0x403341F8`; 8 → `0x402E68F0`; 0xC → `0x402E68E0`+`0x402ED564` |
| `0x405E6868` groups `0x101/0x203/0x209/0x20C/0x208` | `0x405CA53C`…`0x405CA598` | — | registrar arms → `0x402E7xxx` / `0x40335xxx` (PTP callback registration) |

Not one of them contains a literal pool word for the SetupPara pointer slot or for the `UISETUPO.BIN` string, and none calls a `SAVE_*SetupPara`, `InitUISetupGroup` or `ResetUIDefaultSetting` site (C25.18–C25.20). `0x4038DDB0`'s 44 `BL` sites are the only sizeable body; they were not read one by one — they are covered by the closure test below instead.

### 12.2 The closure negative (673 functions, 0 contacts)

Roots `{0x405C8F64, 0x405CA428}` plus the 16 `0x405E6BC4` case targets (its indexed extent, 0x20 B, covers only the dispatch), transitive over every direct `BL` in the slice, depth ≤ 8: **673 functions** (C25.16). All eight named callees are members (C25.17).

| Check | Result | Grade |
|---|---|---|
| closure functions containing a pool word `== 0x40D6541C` (the SetupPara pointer slot) | **0** (C25.18) | PASS, DIRECT |
| closure functions containing a pool word for `"B:\USER_RES\UISETUPO.BIN"` | **0** (C25.19) | PASS, DIRECT |
| closure `BL` sites into `0x40127D00` / `0x40126F2C` / `0x404D95EC` / `0x40492368` | **0** (C25.20) | PASS, DIRECT |
| the 10 resolved `nLanguage` writer sites inside the closure | **0** (C25.21) | PASS |

Slice-wide context that makes the first row decisive:

* **`SetupPara` is only ever reached through `[0x40D6541C]`.** No `MOVW`/`MOVT` pair anywhere in the 14,910,464-byte slice builds an address in `[0x40E667A8, 0x40E668C8)` or the slot itself (C25.26) — 3.7 M words scanned. The slot is image-initialised (`[0x40D6541C] = 0x40E667A8`, C2.6) and none of its 684 literal anchors is followed by a store that re-points it (C25.41, ±40 B window).
* **The file name exists in exactly three pool words**, all inside the two `SAVE_*SetupPara` functions: `0x40126F3C` (load) and `0x40127D74`, `0x40127D9C` (update) (C25.22/C25.23). Neither function is in the closure (C25.24).
* **`SAVE_UpdateSetupPara` has 19 direct `BL` sites and 2 tail-`B` sites in the slice; `SAVE_LoadSetupPara` 3; `ResetUIDefaultSetting` 1 (`0x405CABF0`); `InitUISetupGroup` 3.** All 24 `B`/`BL` sites into the two file functions are outside the closure (C25.25), as are the four `ResetUIDefaultSetting`/`InitUISetupGroup` sites (C25.20). The nearest to `Ptp_Init` is the tail branch `0x405CA014` (`EAED7739`); it lies in the function candidate `0x405C9F04` (`push {r4,lr}`), which has **no direct `BL` caller and no pool word** in the slice, i.e. it is not on the attach path.

**Why this is stronger than a call-graph scan.** The load-bearing fact is address provenance, not reachability: to write `SetupPara+0x13` a function must *possess* the SetupPara address, and in this image the only producers are (a) a load of the slot, (b) a `MOVW`/`MOVT` build, or (c) an argument from such a function. The closure is downward-closed over direct `BL`, so every callee of every named callee is a member; none of the 673 can produce the address, and the slice contains no other producer. Hence *no* callee of the attach path — including any unfollowed switch case inside one of them — can write the field.

### 12.3 The complete `nLanguage` (+0x13) writer set — and the two paths that produce Portuguese

Census over all 684 slot anchors with the C16 dataflow extended by (i) slot-dereference → `0x40E667A8` and (ii) PC-relative jump-table following **and** fall-through: **32 resolved access sites = 10 writes + 22 reads** (C25.27/C25.28).

| Writer | Word | Enclosing function | Role |
|---|---|---|---|
| `0x40483160` | `E5C60013` | `0x40483048` | `SetupMenuPowerOnLanguageHandler` (value from `0x40482FEC`) |
| `0x40483254` | `E5C21013` | `0x40483048` | same handler, no-file fallback (`REC+0xC4==0` → 0x0C else 0) — §3 |
| `0x40492528` | `E5C32013` | `0x40492368` | `InitUISetupGroup` reset, **default** → `0x1B` (C25.34) |
| `0x40492548` | `E5C32013` | `0x40492368` | reset, `ModelType==2` → `0x18` (C25.30) |
| `0x40492564` | `E5C32013` | `0x40492368` | reset, `ModelType==3` → **4** |
| `0x4049258C` | `E5C32013` | `0x40492368` | reset, `ModelType==4` → **4** |
| **`0x404925A8`** | `E5C32013` | `0x40492368` | reset, **`ModelType==1` → 4 (the incident's write)** |
| `0x404994B0` | `E5C40013` | `0x4049936C` | `SetupMenuLanguageHandler` |
| `0x405C8544` | `E5C60013` | `0x405C8498` | unreferenced 0..0x14 handler, case 3/4 → **4** |
| `0x405C86B0` | `E5C50013` | `0x405C8498` | same handler, second case → **4** |

Two code paths can put language 4 into `SetupPara` **without any user choice**: the reset branch (the §2.2 chain, `ModelType 1/3/4/5` → 4) and the handler at `0x405C8498`, whose case 3/4 unconditionally writes 4 — it calls `0x404D2478` and then `0x404D2468`, which is `mov r0,#4; bx lr` (`E3A00004`, C25.38), so the mapped value is overwritten by a constant 4 before the `strb` (C25.39/C25.40). **That handler cannot have fired:** no direct `BL` caller, no pool word for its entry, and it is outside the closure (C25.35–C25.37). The two remaining writers (`0x40483160` in `SetupMenuPowerOnLanguageHandler`, `0x404994B0` in `SetupMenuLanguageHandler`) store a **menu-selected** value remapped by `0x40482FEC` (which reads `SetupPara+0x13` and indexes a table at `[0x40D6541C]+0x5EC`), so 4 there means the user chose Portuguese — that is §8's manual-change alternative, not a code-determined default, and it is untouched by this addendum.

### 12.4 What this closes, and the residual blind spots

* **Closes:** the "first-activation artifact" — i.e. the proposal that the attach/activation path itself set the language. It is mechanically excluded, not merely unsupported. Combined with §2.2 (unconditional call 11, unique caller) and §5, the incident's language change is attributed to `ResetUIDefaultSetting(1)` alone; the `+0xC0` re-save is inert (§4b) and the checksum is not a gate (§4c).
* **Does not close** (unchanged from §7, plus two new ones): the owner's own menu action and any Linux-side writer are outside the APP slice (N4/N7 remain). New, scoped to this addendum: **(i)** the closure follows direct `BL` only — a handler reached through a pointer table or a computed `BLX` would be outside it, so "0 of 673" is a statement about BL-reachable code; **(ii)** functions absent from the index use a terminator-bounded extent, which can only make an extent *longer* (over-approximation, safe direction for a negative); **(iii)** the "no store to the slot" check is windowed (±40 B around its 684 anchors), not a whole-slice store census; **(iv)** no instruction mode other than A32 is modelled (the whole slice is analysed as A32 little-endian, §0); an access through a buffer parameter is closed indirectly by the provenance argument in §12.2.
* **Also note:** this addendum does not evaluate the `0x405C8498` handler's *own* reachability beyond the static tests above; if a future task needs to exclude a ROM-table dispatch to it, that is the next bounded question, not an open link in the language attribution.

### 12.5 Claims

| ID | Claim | Grade |
|---|---|---|
| T232-12 | The named callees and registrars of `0x405C8F64`/`Ptp_Init` (table §12.1) are transcribed by raw word; none references the SetupPara slot, the `UISETUPO.BIN` path, or a `SAVE_*SetupPara`/UI-default entry point | **PASS**, DIRECT |
| T232-13 | Over the 673-function direct-`BL` closure of the attach path (+ the `0x405E6BC4` case targets), **0** functions can obtain the SetupPara address: no slot literal, no `MOVW`/`MOVT` build (slice-wide), no store to the slot | **PASS**, DIRECT (scoped: BL edges, A32, image bytes) |
| T232-14 | The `nLanguage` writer set is exactly 10 sites (22 further reads); none is in the closure | **PASS**, DIRECT (scoped: literal-anchored A32 + one documented deref/jump-table model) |
| T232-15 | The one other code-determined path that writes language 4 (`0x405C8498`) has no caller, no pointer word and is outside the closure; the two menu handlers can store 4 only from a user selection | **PASS**, scoped (direct `BL` + pool words; a table dispatch is not excluded) |
| T232-16 | The language change is attributable to `ResetUIDefaultSetting(1)` with no attach-path contribution | **PASS** for the static chain; on-device execution remains **INCONCLUSIVE** (N4) and a manual menu change is **not excluded** |

**Next smallest experiment: none for this question** — it is closed statically. If the lead wants an independent live confirmation, §8's menu-change sample (read-only `0x1021 P1=0` before/after) is sufficient and already specified; no new device action is proposed here.

Pre-handoff check for this addendum: (1) every site/word above was re-decoded by the script, and two errors found while writing it were fixed before this text (a 4× address-scaling error in the BL scan, and treating plain `B` as a call, both of which had inflated the first closure to 23,506); (2) the negative is grounded in address provenance (slot literal / `MOVW`-`MOVT` / store census), not in the call graph alone; (3) the closure is downward-closed, so "no callee of the attach path" is supported for `BL`-reachable code, with the unmodelled-edge gap stated; (4) the credible alternative (a button-handler path, `0x405C8498`) was found and separately excluded; (5) PASS/INCONCLUSIVE labels match the demonstrated evidence.
