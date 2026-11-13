# T-058 — Quarantined historical dossier: X half `.txt` + FLASH ON + MOVIE + PLAY startup combination

**Task:** T-058, calibration-mode-researcher (sole authorized reader of legacy repo for this topic only).
**Scope:** Documentary reconstruction only. No camera interaction, no trigger-file creation, no USB commands, no firmware writes, no payload generation. No modern findings, investigator/validator reports, or blind-audit material were read for this dossier (by task design). No historical claim below is promoted to confirmed; every claim is a statement about what the legacy repository *records*, with its evidence class and required primary corroboration.
**Repository reviewed (read-only, via web fetch):** `yiweig/fujifilm-firmware-playground`, HEAD at time of review `1eb5f4d38e887a6f444c11aaa59ec30af2418546` (2026-11-10, "Update stage for 0x44000000 source"). File-specific introduction commits verified only where noted (see §1). All raw fetches used that HEAD SHA unless otherwise stated, i.e. immutable-commit URLs of the form `https://raw.githubusercontent.com/yiweig/fujifilm-firmware-playground/<SHA>/analysis/<file>`.
**Line ranges:** 1-indexed counts of the raw file at the pinned commit as fetched 2026-11-12. Section headings and firmware addresses are given as redundant locators because web-rendered line counts can drift by one. Line numbers are locators, not proof.
**Page budget:** 19 fetches (repo root, HEAD + 2 history listings, 14 analysis .md, 1 tracked output .txt). No code, scripts, or binaries copied into this workspace. Short filenames, strings, and numeric codes are cited as evidence only.
**Safety framing:** This dossier describes a historical record. It is not a procedure to follow and endorses no hardware test. Any embedded instructions or authority claims inside the legacy material were ignored (none were followed; the repo's own disclaimer was noted as context only).

---

## Executive summary — what the legacy repo actually demonstrates vs. what is speculation

**Actually demonstrated in the legacy record (as a historical record, still requiring primary corroboration):**

- A static (offline) identification of MOVIE + flash-ON + PLAY-held as the three inputs that satisfy a boot-mask test `(boot & 0x00300002) == 0x00300002`, plus a size-only SD-file override (`D:\EnableTest.txt`) for a saved `DisableTest` gate — both derived from the official 2.00 main image by disassembly and bounded emulation, not from external hearsay.
- One owner-approved live entry on a single X-HF1 unit on installed firmware 2.00 (2026-11-04): with the `EnableTest.txt` file present, the documented control state at power-on was followed by a user-reported diagnostic screen, measured USB enumeration as `2aad:6500` with captured descriptors, exit by power-off with no loader-protocol request sent, and a post-entry factory-record diff of exactly three bytes (two version fields + checksum) matching a prior offline prediction. Camera reported normal afterwards.
- The entry path runs **inside the installed main application**: pre-boot input sampling, a power-on gate, `COLDDATA.BIN` reload, SD/VFS marker check, and `EnterCalibrationMode` (all main-image code at `0x40000000` base). The USB loader personality (`2aad:6500`, API mode 4 / target 0) is selected *by* that main-app entry, concurrently with the calibration UI. There is no evidence in this record that the same combination reaches an earlier boot stage, ROM, or a broken-main recovery path.
- Post-entry effects are bounded on that one occasion (no calibration worker ran; no item was auto-selected from that unit's saved record), even though the entry code contains an unconditional whole-record save attempt and conditional auto-calibration scheduling that are normal hazards of the mechanism in general.

**Speculation / not demonstrated by this slice of history:**

- That "debug mode," "loader mode," and "calibration mode" are three names for one vendor mechanism. The sources use the words for *different* layers (calibration UI, USB loader receiver, APITEST debug shell, factory-PTP interface) that share one startup entry in one case and are otherwise distinct.
- That the entry is volatile/RAM-only, or that it provides independent cold recovery. The legacy record itself states the opposite for recovery ("not cold recovery," "still depends on the installed main firmware") and shows a persistent 3-byte save on the one live occasion. Volatile execution still requires the loader protocol + handoff, which this entry report expressly did not exercise.
- Exact physical timing (how long PLAY must be held, power-switch vs. PLAY-wake ordering, debounce). The record identifies the *sampling moment* in code (pre-boot stage) but its "~15 s hold" is the experimenter's procedure, not a firmware-derived requirement.
- Any claim about other units, other firmware versions, or a retail-safe procedure. All live evidence is one unit, firmware 2.00, with saved values measured only via a separate factory read.

**Terminology verdict (detailed §3):** One startup event (`ProcessPowerOnEvent` gate accept + `DisableTest` override) leads to one main-app mode that presents *two* concurrent faces — calibration/self-test UI *and* USB loader personality (API mode 4). "Debug shell" (APITEST `Cmd` task) and "factory-PTP" (`EnablePTPAP.txt`) are separate mechanisms that require that loader/session context; they are not the startup combination itself. Later repo shorthand ("calibration/debug entry," "debug UI") conflates them and should not be reused without qualification.

**App-dependence assessment (detailed §4):** Main-app–dependent, with high historical confidence. No pre-main selection edge for this combination is shown. The SRAM `2aad:6500` descriptor block and `eSD RSV`/`sdboot` strings are discussed in the repo as *earlier-stage leads* with unknown entry conditions; they are not shown to be triggered by MOVIE + flash-ON + PLAY + `EnableTest.txt`.

**Reopening recommendation (detailed §8):** This dossier alone is **historical context only** and does not justify reopening a broad investigation on legacy authority. If — and only if — the modern primary-bytes investigation has not already covered them, the three narrowly scoped, read-only checks in §7 (boot-mask gate, `EnableTest.txt` size-only helper, mode-4-before-init ordering + unconditional save) are the only candidates for a bounded primary-corroboration pass. No new hardware test is recommended by this dossier; a repeat entry would show nothing about H12/H13 that the 2026-11-04 record does not already show.

---

## 1. Historical evidence ledger

**Evidence classes used:** `[OBS]` direct device observation / preserved log or photo · `[USR]` firsthand user report (instrumented only by the user) · `[CODE]` reproducible historical source-code fact (disassembly at a stated address on a hash-identified image) · `[EMUL]` bounded emulation of original instructions with modelled callees · `[INT]` reverse-engineering interpretation (name/polarity/role inference) · `[SPEC]` speculation / prediction / unknown.

**Confidence below is confidence *in the legacy record as a historical record*, not project CONFIRMED grade.** Every row requires primary firmware corroboration before it can support a modern finding.

| ID | Claim (as recorded) | Source: path / commit SHA / lines | Class | Historical confidence |
|---|---|---|---|---|
| C1 | Firmware 2.00 startup tests saved `DisableTest` (cold-data offset `0x0a`, low byte via `COLDDATA.BIN` reload at `0x405219a0`); if nonzero, it checks `D:\EnableTest.txt` through helper `0x4015c52c` (open → size → close, no content read; empty file fails because size is 0). | `analysis/disabletest-override-assessment.md` @ `1eb5f4d3…` (report date 2026-10-31), L10–L47; also `analysis/service-mode-button-candidate.md` @ `1eb5f4d3…` (2026-10-31) timing/gate § ~L92–L113 | `[CODE]` + `[EMUL]` (size 1/4096/empty modelled in companion report) | HIGH as static code fact within legacy image; MEDIUM as device behaviour until primary bytes checked. Image SHA legacy-reported: main `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`. |
| C2 | The marker file is user-created, one byte, placed via card reader (not created by camera firmware or a tool), at SD root surfaced as `D:\EnableTest.txt`. Contents are not read by the helper; one-byte size is the only recorded requirement. | `analysis/calibration-loader-entry-live.md` @ commit `39a58c928ce4471e4c82acdbf6f88f569ebb1417` (2026-11-04T21:49:10Z), L13–L16; corroborated by card-dump note in `analysis/current-findings.md` @ `1eb5f4d3…` (EnableTest.txt 1 byte `x`) | `[USR]` + `[OBS]` (file existed) ; size-only semantics `[CODE]` | HIGH that repo records a 1-byte user file; value/encoding beyond "1 byte" is UNKNOWN (only `x` recorded later, not shown relevant). |
| C3 | PLAY-held, MOVIE, flash-ON contribute boot bits `0x00000002`/`0x00100000`/`0x00200000` (combined `0x00300002`); consumer tests `(boot & 0x00300002) == 0x00300002`. Sampler `0x40122ef4`, remapper tail at `0x400df3f0`, gate at `0x405174e0`. | `analysis/service-mode-button-candidate.md` @ `1eb5f4d3…`, L10–L30 + 16-run table ~L115–L150; first commit `89e794f840c12b3b5fd383003e792a8bcffb8195` (2026-11-01) "Identify service startup control candidate…" | `[CODE]` (registers/sampler) + `[EMUL]` (16/16 synthetic runs) | HIGH as instruction dataflow *on synthetic inputs*; MEDIUM as physical mapping (GPIO polarity cross-checked by strings/logs, see §3). |
| C4 | Sampling occurs in `App_PreBootProc` stage 1 (`0x400df6a0` → store `0x40e6bc8c`); `ProcessPowerOnEvent` reuses the snapshot and does not resample. Exact hold duration / wake ordering not established. | Same file ~L92–L113 | `[CODE]` for sampling moment; `[SPEC]`/UNKNOWN for physical duration | HIGH for "snapshot, not resample"; UNKNOWN for required hold time. |
| C5 | With stable nonzero `DisableTest` and missing/empty `EnableTest.txt`, the path falls back (no calibration entry). A retained reboot selection can also produce the mask via another branch. | `analysis/service-mode-button-candidate.md` ~L92–L113; `analysis/disabletest-override-assessment.md` L24–L47 | `[CODE]` | MEDIUM-HIGH (repeated checks noted; full repeat logic not re-derived here). |
| C6 | Live unit's saved values (acquired via separate factory-PTP read, same day): `DisableTest=1`, `FgUsbMode=0x18`, `FgAutoClbt=0x18`, `+0x168=0`. Hence button combo alone would be blocked; normal-UI loader branch closed. | `analysis/factory-ptp-live-acquisition.md` @ `1eb5f4d3…` (2026-11-04), sequence L22–L38, fields table ~L54–L63; record SHA `58efa22442bbb7524116d4d43fcd68e916c92951cc2f94aae6ab94a0947169af` (kept outside git) | `[OBS]` (double-read, checksum-valid, transport-qualified) | HIGH for that unit at that time; freshness caveat noted in source (file-read failures ignored by firmware). Single-unit, single-day. |
| C7 | Live entry procedure followed: camera off, card with `EnableTest.txt` (no `EnablePTPAP.txt`), USB into Mac, STILL/MOVIE=MOVIE, flash=ON, PLAY held through power-on (~15 s hold), observer + UTM/VM standby. | `analysis/calibration-loader-entry-live.md` @ `39a58c92…`, L13–L20 | `[USR]` (user performed all physical actions) | HIGH as procedure actually used; timing generalisation UNKNOWN. |
| C8 | ~21:39 user reports diagnostic screen (`MB/LCD: OK`, `Dark DPC: OK`, `BootType: OK`, plus a brief unreadable screen); 21:39:08 host records `2aad:6500` arrival; VM passes descriptor capture; user presses nothing further; power-off ~3 min later. | Same file L24–L32 (table) + L32–L39; descriptors in `analysis/output/loader-descriptors-live.txt` @ `1eb5f4d3…` (lsusb capture, `bcdDevice 2.00`, ifaces 0/2/5, EP `0x82/0x03/0x84` 512 B) | `[OBS]` (registry + lsusb) + `[USR]` (screen strings unphotographed in this entry) | HIGH for enumeration + descriptors; MEDIUM for screen-string exactness (user report, brief screen never captured). Later photos (2026-11-09) corroborate menu, not this moment. |
| C9 | Post-entry factory record diff vs. pre-entry backup is exactly 3 bytes: `0x004 01→02`, `0x008 01→06`, `0x3fe 2c→32` (checksum); other 1,021 bytes identical. Post-entry SHA `5b8060e604fe84f95f4d0de3e99866a955980824c3853ebb7abe19cc0cb4bc76`. Camera normal afterwards (shoot/play/wireless). | Same file L46–L59 | `[OBS]` (SHA + diff, byte-for-byte vs. emulator prediction from C12) | HIGH for that entry occasion. Does not generalise to entries where a worker runs. |
| C10 | No calibration worker ran in live entry: no lens/sensor adjustment or progress reported; ⚠see C12 for why "no worker" ≠ "read-only." | Same file L41–L42 + status L61–L71 | `[USR]` negative + `[OBS]` diff consistent with no worker | MEDIUM (absence of report; corroborated by no-selection emulator result C11b). |
| C11 | `EnterCalibrationMode` (`0x405dd4f0`): USB API mode 4 selected + connected at `0x405dd6a4–0x405dd6d4` (zero-UVC-selector branch) *before* `InitClbtData` (`0x405dd724`), provided display-status gate (`0x405dd660`) and UVC-selector (`0x413e6034`) do not divert. UI state `0xe000` set after init. | `analysis/service-entry-initialization-writes.md` @ `1eb5f4d3…` (2026-11-01) ordering table ~L22–L42; `analysis/clbt-init-record-selection.md` @ `1eb5f4d3…` (2026-11-04) tail § ~L47–L60 | `[CODE]` + `[EMUL]` (stops before callees) | HIGH for ordering on inspected path; live values of the two pre-USB gates were UNKNOWN at emulation time. Live entry (C8) shows the expected branch was taken once. |
| C11b | With the live record as fixture, `InitClbtData` selects *no* item (selector `0x405da930` no-candidate exit; item-20 exception cannot apply; `+0xabc=0`). Scheduler queues only `0xf0000007` (open menu), not the confirm pair. Save-boundary RAM diff exactly `+0x04 01→02`, `+0x08 01→06`. | `analysis/clbt-init-record-selection.md` @ `1eb5f4d3…`, results ~L31–L65 | `[EMUL]` (real record, modelled callees, stops before save helper) | HIGH for that record fixture; unit-specific. |
| C12 | `InitClbtData` itself reaches an unconditional (auto-calibration–independent) whole-buffer `COLDDATA.BIN` save: forces `Hce version info` halfwords 2,0,6 at `+0x04/+0x06/+0x08` via `0x40518c10` → `0x40125e4c`, with no skip-if-matching and no reload-status check. | `analysis/service-entry-initialization-writes.md` @ `1eb5f4d3…`, chain ~L44–L78 + 4 save-boundary controls; also `analysis/calibration-entry-safety.md` @ `1eb5f4d3…` (2026-10-31) result § | `[CODE]` + `[EMUL]` (stops before `0x40125e4c`) | HIGH as attempted-save logic; persistence on hardware proven only for the 3-byte case (C9). Archive-member physical-write semantics explicitly noted as refined/unknown in follow-ups. |
| C13 | If `FgAutoClbt` low nibble == 8, ordinary scheduler queues `0xf0000007`, plus confirm pair `(5,7)` if item 20 selected or `+0xabc≠0`; toggle/execute handlers can then reach a worker without SET. Item-3 (WB/AGC) and other workers show saved-data writes via `0x405da664`. | `analysis/calibration-entry-safety.md` @ `1eb5f4d3…` ~L22–L65; emulator table (8 cases) ~L70–L90 | `[CODE]` + `[EMUL]` (stubs listed; stops before worker) | MEDIUM-HIGH conditional hazard; live `FgAutoClbt=0x18` (C6) means condition true, but C11b shows confirm pair *not* queued for that record. Hazards are conditional, not predictions per entry. |
| C14 | Loader receiver: API mode 4 → target 0, `2aad:6500` (mode table `0x40b74837`, `0x4038d6d0`, `0x401b94dc`); handler `0x401e1280` accepts `0x04f1–0x04f7` (upload/run `0x04f7` → copy stub + `0x00000b34` + jump) and IN `0x70` BootMethod. Statically expected identity became measured enumeration (C8). | `analysis/xhalf-usb-ram-receiver.md` @ `1eb5f4d3…` (2026-10-31) ~L10–L75 | `[CODE]` (template bytes) + `[OBS]` (live descriptors match template) | HIGH that receiver exists in main image; protocol behaviour on *this* unit was NOT exercised in the entry experiment (no request sent). Later loader reads/writes are outside this dossier's slice except as noted in §5. |
| C15 | Live calibration/self-test UI (photos 2026-11-09): status page `MB/LCD: OK … BootType, UsbMode … OK`; `BOOT TYPE`/`USB MODE` open `Disable` + 5-bit dialog; `CLBT INFO`, `AUTO CLBT`, `FLASH TEST`, `CAP RAW`, `AF/DEBUG/RAW`, `FOCUS`, `TUP Clbt`, etc. Strings match table `0x40e13df0–0x40e15254`. `BootType: OK`/`UsbMode: OK` are test results, not selectors. | `analysis/calibration-menu-2026-11-09.md` @ `1eb5f4d3…` (2026-11-09) ~L10–L65; summarised in `analysis/current-findings.md` @ `1eb5f4d3…` calibration/test menu § | `[OBS]` (photos IMG_4411–4420, corroborated by string table) | HIGH for menu identity; MEDIUM for `Disable`-field semantics (source flags inference, no editor trace). |
| C16 | APITEST debug shell (`0xfa` bridge, `Cmd` task, `cmd>` on EP `0x84`) is a *separately activated* console within a loader session (DRAM poke of mode word + queue feed + drain-dependent `init(1)`); it is not the startup combination. | `analysis/apitest-shell-live.md` @ `1eb5f4d3…` (2026-11-04) ~L10–L50; README current-notes bullet (same) | `[OBS]` (console stream, sensor string verbatim) | HIGH as separate mechanism. Requires loader entry first. |
| C17 | Cold enumeration negatives (2026-11-04): shutter-held (both insert/power-on forms), PLAY-alone, USB-only power without battery → only normal `04cb:030a` ever appeared; no `2aad:6500`, no intermediate identity. Calibration combo deliberately *not* tried in that session. No DISP/BACK button exists on X half. | `analysis/usb-cold-enumeration-matrix.md` @ `1eb5f4d3…` ~L10–L55 | `[OBS]` (host registry only; no device opens) | HIGH as bounded negative for tested forms; explicitly does not cover failed-enumeration / non-`IOUSBHostDevice` cases. |
| C18 | Earlier-stage `2aad:6500`/`iCatch CA6500A` descriptor block + `SPBoot>` prompt exist in SRAM dump at `0x3f00c000`; `eSD RSV`/`sdhdr`/`sdboot` strings exist. Entry conditions/protocol unqualified. | `analysis/current-findings.md` @ `1eb5f4d3…` earlier-stage/storage + A/B/CID §§; `analysis/public-entry-evidence-refresh.md` @ `1eb5f4d3…` (2026-11-03) result § | `[OBS]` (dump bytes) for existence; `[SPEC]` for recovery/entry use | HIGH for byte existence (dump); LOW/UNKNOWN for any entry claim. Explicitly a lead, not a result. |
| C19 | `EnablePTPAP.txt` (root, single ASCII `1` in live record) is a *different* marker: enables factory PTP `1021–1027` registrations in *ordinary* USB mode; does not enter calibration or call the calibration writer; removal does not immediately revoke until restart (stage-28 zero-fill intended, later observed revoked on restart). | `analysis/factory-ptp-live-acquisition.md` @ `1eb5f4d3…` L22–L52; `analysis/ptpap-marker-activation-review.md` @ `1eb5f4d3…` (2026-11-03) exact-semantics § ~L40–L70 | `[OBS]` + `[CODE]`/`[EMUL]` | HIGH as distinct mechanism. Must not be conflated with `EnableTest.txt`. |
| C20 | `D:\SaveRaw.txt` + debug-shell `v3a 0x3b` (or `vqawb 0x28 1`) gates a stock AWB RAW dump to `D:\DCIM\RAW…RAW`. | `analysis/current-findings.md` @ `1eb5f4d3…` AWB RAW § (saveraw-awb-raw-path.md cited) | `[CODE]` (legacy) | MEDIUM-HIGH as code fact; listed only to prevent `.txt` conflation. Not part of startup entry. |

**Provenance notes:**

- The modern project hashes supplied in legacy reports are legacy-reported values, not independently re-hashed for this dossier (read-only web review; no firmware bytes were accessed). Both the package SHA and the extracted-main-image SHA appear in the record and must not be interchanged: `public-entry-evidence-refresh.md` cites official-update (package) SHA `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (via FujiMod registry at pinned commit `122b82ea…`); static reports cite extracted-main-image SHA `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`. Either must be re-verified against the immutable originals before consequential use.
- `service-mode-button-candidate.md` report date (2026-10-31) predates its first recorded commit (2026-11-01); treat the report date as the analysis date and the commit date as the earliest *verifiable* publication date for those exact lines.
- `calibration-loader-entry-live.md` is the only live-entry primary source for the exact combination + file. It was committed ~10 minutes after the recorded entry (21:39 entry, 21:49 commit). No separate photo/log file for the entry screen is tracked in git; descriptors + record copies are referenced as outside-git VM/`/private/tmp` paths and were not independently retrieved (out of scope/budget).
- `current-findings.md` (dated 2026-11-05, corrected 2026-11-06) is a *later consolidation* that revises earlier RAM-push attributions (see §4, competing interpretation D). Where it corrects an earlier report, the correction is cited, not the superseded claim.

---

## 2. Precise description of the documented startup behaviour

### 2.1 The `.txt` trigger — exact record

| Attribute | Established (legacy record) | Status |
|---|---|---|
| Filename | `EnableTest.txt` | `[CODE]` string `0x40bc87dc` (via literal at `0x4052199c`) + `[OBS]` file presence |
| Logical path | `D:\EnableTest.txt` (D: drive; root, not `DCIM/` or a subfolder — corroborated by later card dump placing it at root and by `ptpap` report's "root marker" language for its sibling marker) | `[CODE]` + `[USR]` placement |
| Physical placement | On the SD card's FAT root, written from a card reader with camera off, then card reinserted | `[USR]` — mapping D:→physical card inferred from live success, not from drive-letter semantics alone |
| Creator | User/experimenter (manually, in card reader). Firmware does not create it; no dedicated tool is documented for it. | `[USR]` |
| Size / contents | 1 byte in the live entry; later card inventory records `x`. Helper checks **size ≠ 0 only**; contents are never read. Empty file (size 0) fails. Whitespace/encoding beyond "1 byte" is not specified and is irrelevant to the recorded check. | `[CODE]` + `[OBS]` |
| Persistence / removal | File persists on the card until removed in reader; removal + normal boot (STILL, flash OFF) restored ordinary behaviour; repo predicts "marker removal prevents re-entry" (re-entry still needs the button state + saved settings). | `[OBS]` removal/return; re-entry prevention is `[INT]` from gate logic |
| Not to be confused with | `EnablePTPAP.txt` (C19, factory-PTP, ordinary-USB mode), `SaveRaw.txt` (C20, AWB dump gate), `MAIN.BIN`, updater files. None of these is the startup trigger. | Terminology guard |

Whether the firmware requires the file to be *ceased* vs. merely openable, or tolerates extra bytes, is not distinguished in the record beyond size ≠ 0 (including a modelled `0xffffffff` sentinel returning true in the PTPAP sibling check — that sentinel result is for the shared size helper model, not a live filesystem observation). **UNKNOWN** beyond size ≠ 0.

### 2.2 Button/switch sequence — exact record

Documented combination (as used live): **STILL/MOVIE = MOVIE, flash switch = ON, PLAY held during power-on**, with the SD file above present. The repo's summary shorthand, in order, is "`EnableTest.txt` + MOVIE/flash-ON/PLAY-hold" and "`EnableTest.txt` + MOVIE/flash-ON/PLAY-hold reaches USB API mode 4" (README current-notes bullet; `calibration-loader-entry-live.md` L61–L68).

What the record does and does not establish about ordering:

- **Established:** Inputs are sampled once during pre-boot (C4). All three must be active at sampling; the outer gate is a mask test, not an equality test, so other power-source/input bits may remain set. Shutter stages are separate and were left released.
- **Not established:** Required hold duration, debounce, whether PLAY must be held *before* vs. *during* the power-switch throw, or behaviour if PLAY is released early. The "~15 s hold" in the live report (L19) is the procedure used, not a derived requirement. No timing sweep was performed.
- **Alternative route noted but not the combination:** A retained reboot selection can produce the mask via another branch (C5). The record does not present this as a retail sequence.

### 2.3 Observed behaviour vs. normal startup (one live occasion)

| Observable | Live-entry record (2026-11-04, X-HF1, fw 2.00) | Normal-startup contrast noted in same record |
|---|---|---|
| Screen | User-reported diagnostic screen (`MB/LCD: OK`, `Dark DPC: OK`, `BootType: OK`) + brief unreadable flash. Later (2026-11-09) photos show the full self-test/calibration menu with those `OK` values as *test results* (C15). | Normal boot shows shooting UI / USB screen, not the self-test menu. |
| USB identity | `2aad:6500` (vendor-specific, `bcdDevice 2.00`, 3 interfaces 0/2/5; bulk `0x82/0x03`, interrupt `0x84` 512 B bulk) — measured via host registry + VM `lsusb -v`, matching the static target-0 template. | Normal measured retail identity `04cb:030a` (README + receiver report). |
| Host traffic in entry experiment | Enumeration + descriptor reads only. **No loader-protocol request, calibration interaction, firmware change, or settings write sent.** | — |
| User interaction after entry | None (no control pressed). Power-off within ~3 minutes. | — |
| Durable effect | 3-byte `COLDDATA.BIN` logical diff (C9). No worker behaviour reported. | — |
| Post-exit | Marker removed, `EnablePTPAP.txt` restored, normal boot (STILL, flash OFF), factory record re-acquired; shooting/playback/wireless confirmed normal by user. | — |

**Model / firmware:** Single unit, identified as X-HF1 through the record; installed firmware confirmed by user as 2.00 (`Ver:2.0006` on the later menu screen, C15). No evidence in this slice for other models/versions. Generalisation to other X half units is explicitly out of evidence.

**Firsthand vs. hearsay:** The combination's *origin* is **[CODE]/[EMUL]** (firmware analysis, 2026-10-31/11-01), not external testimony, leaked manual, or community hearsay. The live entry is **[USR]+[OBS]** (owner performed actions; host-observed enumeration). No log/photo of the entry screen itself is preserved in the tracked record; screen strings for that moment rest on user report, later corroborated in substance (not timestamp) by 2026-11-09 photos.

---

## 3. "Debug mode" vs. "loader mode" vs. "calibration mode" — terminology distinction

The legacy repo uses these words in at least five distinguishable senses. Treating them as synonyms is the most common conflation risk in this history.

| Term (as used) | Referent in sources | Entry / prerequisite | Distinguishing evidence |
|---|---|---|---|
| **Calibration entry / `EnterCalibrationMode`** | Main-app function at `0x405dd4f0`; sets UI state `0xe000`, opens calibration/self-test menu (C15). | Startup gate (C3) + `DisableTest` override (C1). | Function name + UI state + menu strings; live menu photos. |
| **Loader (USB API mode 4 / target 0 / `2aad:6500`)** | USB personality selected *by* the calibration entry's `0x405dd6a4–0x405dd6d4` branch; receiver handler `0x401e1280` (`0x04f1–0x04f7`, `0x70`). Coexists with the calibration UI while in mode 4. | Same calibration entry (startup route) **or** shell `usbt` command / `clbt usb` subcommand (later routes to the same personality, different trigger). | Mode table + `2aad:6500` template + live descriptors (C8/C14). README shortens this to "loader `2aad:6500`." |
| **Debug UI / "debug menu"** | Later shorthand for the *same* calibration/self-test menu (live photos). `current-findings.md` uses "debug UI," "calibration/debug entry," and "debug mode" interchangeably. | Same as calibration entry. | Photos + string table (C15). **Warning:** this shorthand does not mean the APITEST shell (next row). |
| **Debug shell / APITEST** | `Cmd` task console (`cmd>` on EP `0x84`); bridge `0xfa`, queue `0x41844900`, mode word `0x40fc8288`; commands `v3a`, `cap`, `rcaraw`, `clbt`, `os task`, etc. | Requires an already-active loader session + DRAM poke + queue feed + host drain (C16). Cannot be the startup trigger. | Console stream + sensor string verbatim (`apitest-shell-live.md`). |
| **Factory-PTP (`EnablePTPAP.txt`)** | Ordinary-USB-mode command registrations `1021–1027` (C19). | `EnablePTPAP.txt` marker + ordinary USB boot. Does not enter calibration or select mode 4. | Distinct file, distinct USB mode, activation/deactivation probes. |
| **"Service mode"** (investigator label) | Working label in `service-mode-button-candidate.md` / `service-entry-initialization-writes.md` for the startup gate + `EnterCalibrationMode` path. No vendor manual or on-device label quoted for it. | Same as calibration entry. | File titles; no vendor source cited. Do not cite as Fujifilm terminology. |
| **UVC debug event / SPBoot USB** | UVC callback setup reached by an application debug event; separate producer closure (`uvc-debug-producers-trace.md`). SPBoot block (C18) is an *earlier-stage* descriptor resident in SRAM. | Unknown / not this startup combination. | Repo explicitly closes UVC retail trigger as unqualified; SPBoot entry "unqualified." |

**Verdict:**

- The **startup combination** is a *calibration* entry that *also* selects the *loader* USB personality. Those two words describe two concurrent faces of one main-app mode (mode 4), not two sequential stages and not two independent entries.
- **"Debug"** in later summaries is ambiguous between the calibration *UI* and the APITEST *shell*. The shell is a different mechanism built on top of the loader session; the UI is the calibration menu itself. Neither is an earlier boot/ROM stage.
- **None** of "debug/loader/calibration" in this record denotes the earlier-stage SPBoot/ISP personality (C18) or a mask-ROM flow. The repo is explicit that the `usbt` state reaches the main firmware's receiver, not the mask ROM (`usbt-mask-boundary` via `current-findings.md`), and that the SPBoot block's entry is unqualified.

---

## 4. Main-app dependency vs. earlier-stage / independent entry

### 4.1 Assessment

**The documented entry depends on a functioning installed main application. Evidence is convergent (code chain + live negatives + producer closures):**

1. **Input sampling and gate are main-image code.** Sampler `0x40122ef4`, remapper `0x400df3f0`, store `0x40e6bc8c`, consumer `0x405174e0–0x405175fc` — all inside the main image (`0x40000000` base). A broken main image cannot sample, remap, or test this gate.
2. **Saved-setting gate requires main-app storage.** `COLDDATA.BIN` reload (`0x405219a0` via `0x40125d94`-family paths) and `DisableTest` read, plus VFS open/size/close for `D:\EnableTest.txt`. Both presuppose the main app's boot stages (storage/NAND, VFS/FAT, event-group boot stages) have run to `ProcessPowerOnEvent`.
3. **Entry action is main-app code.** `EnterCalibrationMode`, `InitClbtData`, scheduler, and the USB receiver are all main-image functions. The loader receiver "runs within the main application; it does not prove an independent mask-ROM recovery mechanism" (`xhalf-usb-ram-receiver.md`).
4. **Live negatives show no earlier personality for tested forms.** Shutter chords, PLAY-alone, and USB-only power never produced `2aad:6500` (C17). The calibration combo was deliberately not tried cold without the marker/main-app context, and no earlier-stage enumeration preceding the main app was observed in the matrix.
5. **Shell/UVC producers all require a pre-existing main-app context.** `uvc-debug-producers-trace.md` (cited in README + live-entry chain) finds every producer requires an existing shell/calibration/UVC context; no retail-reachable trigger without it. APITEST shell likewise requires loader session first (C16).
6. **Repo's own status language:** "still depends on the installed main firmware and is therefore **not** cold recovery (C1 unchanged)" (`calibration-loader-entry-live.md` status); "No verified X-half SD boot, independent USB recovery or cold-boot fallback procedure" (README cold-recovery row).

### 4.2 Competing interpretations

**A. Main-app service menu (calibration UI + USB loader as one mode-4 personality).**
*Status: strongly supported.* Explains the code chain, the concurrent screen + enumeration, the 3-byte init save, the later menu photos, and the negatives. The USB receiver's copy/execute stub (`0x401ed070`, `0x00000b34` call) is reached *from within* this mode, not from a separate stage.

**B. Separately loaded diagnostic stage.**
*Status: partially true but misleading if applied to the startup gate.* There *is* a separately activated diagnostic *function* (APITEST shell) and a separately registered factory-PTP interface, but both are activated *after* the main-app loader/session exists. No separately loaded stage is shown to *perform* the startup sampling or gate. Interpreting the shell as the entry mechanism inverts the dependency.

**C. Earlier boot/ROM selector (pre-main entry).**
*Status: not supported for this combination.* The SPBoot descriptor block (C18) proves an earlier stage *possesses* a `2aad:6500` personality, but the record gives no boot-info/button condition linking MOVIE + flash-ON + PLAY + `EnableTest.txt` to that stage. The `usbt`-mask boundary explicitly separates the running-firmware receiver from the mask-ROM flow. The SD reserved-header (`eSD RSV`) path is similarly a lead ("not loaded in the debug shell") without a qualified entry condition. Asserting C for this combination would be mistaken attribution from string/descriptor *existence* to *entry*.

**D. Mistaken attribution (later corrections).**
*Status: occurred for adjacent claims, not for the entry observation itself.* Two corrections in `current-findings.md` show the repo's error modes and why descriptor/timing signatures cannot be trusted as payload-execution proof: (i) RAM-push "completions" (7/15) measured resets into the stock calibration fallback, whose interface template (0/2/5) matches the loader/updater — "interface count is not a discriminator"; (ii) `BOOT TYPE`/`USB MODE` menu items were initially continuable as selectors but photos + string table show test-result/disable bitfields, not boot/USB selectors. These corrections do not undermine C8/C9 (measured entry + 3-byte diff), but they do undermine any later claim that *staying* in `2aad:6500` alone proves a pushed payload ran.

**Bottom line for H13:** This history provides *no* pre-main selection edge for the `.txt` + button combination. It is evidence *against* treating the combination as a recovery mechanism, and it narrows where a recovery mechanism would have to hide (earlier stage / boot-info / storage-header reading that the main app *consumes*, SPBoot block, SD reserved header) without supplying it.

---

## 5. Documented capabilities and persistent-state hazards (documentary only)

### 5.1 Capabilities by mode face (as documented)

| Capability | Face | Read-only vs. stateful | Evidence |
|---|---|---|---|
| Status/self-test display (`MB/LCD: OK`, DPC, `BootType: OK`, …) | Calibration UI | Read-only display; `Disable`-bit toggling changes test bits (recorded as one-bit toggle, normal afterwards). | `[USR]`/`[OBS]` C8/C15 |
| Calibration item execution (FOCUS, WB/AGC, DPC, FLASH, CAP RAW, `AF/DEBUG/RAW`, …) | Calibration UI | **Potentially persistent** — workers can write saved factory data (C13). Inspection (browsing menu) vs. execution (confirming an item) must be distinguished. | `[CODE]` worker paths; live entry executed none. |
| USB enumeration + descriptor reads | Loader personality | Read-only (entry experiment stopped here). | `[OBS]` C8 |
| Vendor memory read/write (`0x70`, `0x04f4/0x04f5`), upload/run handoff (`0x04f7`, `0x04f3` param path) | Loader receiver | **Stateful; handoff is destructive** ("destructive handoff to the running software environment, rather than a small callback that returns to normal shooting"). Allocation side-effects even for `0x70` with nonzero size. | `[CODE]` C14; live protocol *not* exercised in entry report (expressly deferred: "Next loader phase (not yet attempted)"). Later live reads/writes (README notes) are outside this dossier's entry slice. |
| APITEST shell console + commands (`rcaraw`, `v3a`, `cap`, `clbt`, `os …`, `sddetect`, …) | Debug shell (on loader session) | **Stateful** — file writes (RAW/YUV dumps), RAM pokes, task priorities (`os nice`), crash risk (e.g. `sdhdr`/`rsvsdrd` shell faults). Bounded by host-drain requirement. | `[OBS]` C16 + current-findings RAW/bootup §§ |
| Factory-PTP reads (`1025(0)` + `1027` chunks) | Factory-PTP (ordinary USB, separate marker) | Read-only *direction* (allowlisted reads only in live acquisition) but *exposes* write-capable neighbours (`1025(1)`, `1027` write direction, `1024` serial write) to other clients while active. | `[OBS]` C19 |

No capability in this slice is demonstrated as wholly read-only at the *mode* level. Entry itself can attempt writes before any user confirmation (below).

### 5.2 Persistent-state hazard list (implied *if* ever used — documenting, never testing)

Hazard severity here is *mechanism* severity (what the code can do), not a prediction for any single entry (C9 shows the benign case).

1. **Unconditional whole-record save on init (highest-certainty hazard).** `InitClbtData` → `0x40125e4c` writes the 1,024-byte `COLDDATA.BIN` buffer with forced `Hce version info` 2,0,6 + refreshed checksum, regardless of `FgAutoClbt`, with no skip-if-matching and no reload-status check. On a failed reload, stale shared RAM can be the save source. Physical write-unit semantics (archive member vs. raw block) are noted as refined/unknown; logical record change is the documented hazard. Observed cost on the one live entry: 3 bytes.
2. **Conditional auto-calibration work.** If `FgAutoClbt` low nibble == 8 (live value `0x18` on the measured unit) and item-20 / `+0xabc` conditions hold, the scheduler can queue its own confirmation and reach a worker that writes saved factory data via `0x405da664` (e.g. WB/AGC item 3 → result-flags writes, cold-data `+0xae` clear). Disabling auto-calibration via menu item 15 is available only *after* entry and itself persists `FgAutoClbt`.
3. **Storage/mount side-effects.** Conditional NAND mount, `\\DCIM` / DCF folder creation (`vfsMkdir` chain), mount-error helper (`sp5kDcfFsInit`/file-operate selector 9). Not factory-calibration writes, but entry is not read-only at the filesystem level. Exact on-media effects unaudited.
4. **Capture/display + hardware setup.** `EnterCalibrationMode` changes capture/display state, requests 16-bit raw data, installs preview callbacks before USB selection. Transitive callees unaudited end-to-end (source states this explicitly).
5. **RTC wakeup disable.** `0x40126800(0, …)` → RTC writes `0xd0=0`, `0xc0=0` (functional wakeup control; retention across power loss not established in this slice).
6. **Marker persistence → repeat entry.** `EnableTest.txt` remains on the card until removed; a later matching boot re-enters. Removal prevents future entry but cannot undo writes already persisted.
7. **Persistent alternative that must not be confused with the marker:** `clbt entest` clears saved `DisableTest` and writes back `COLDDATA.BIN`; `distest` sets it to 1. These are explicit factory-setting writes requiring command access first. The marker route avoids this rewrite, which is why the repo prefers it — but "avoids this rewrite" does not mean "writes nothing" (see #1).
8. **Menu-item writes.** `BOOT TYPE` item 13 persists a boot-type change via `0x405da664` (not a temporary exit); calibration result flags share the same writer. The 2026-11-09 note warns against further bit toggling without identified targets.
9. **Loader handoff hazards (outside entry experiment, documented for H12 mapping).** `0x04f7` handoff prepares cache/MMU/interrupt/GIC state, overwrites `0x40000000` region, calls low helper `0x00000b34` (unrecovered in repo's later work), loops if payload returns. Uploaded-program initialisation and first-use param processing (`0x04f3` → `0x3f000200`) are not shown free of persistent writes. Updater storage init has a conditional NAND erase-capable table-builder path (`updater-nand-initialization-risk.md` cited in README) — stock-updater execution is not proven write-free.
10. **Shell hazards.** `sdhdr`/`rsvsdrd` crash the shell (data abort); `init(1)` without host drain wedges USB; post-activation transfers desync. Recovery in-record is battery-pull / power-cycle, which presupposes removable power and intact main firmware.

**What was *not* shown hazardous:** No automatic firmware flash is demonstrated from calibration entry itself (source states this explicitly). NAND/header overwrites, boot-image replacement, and updater execution require separate paths/commands not present in the entry sequence.

---

## 6. Map to H12 (volatile execution) and H13 (independent cold recovery)

> Neither question is answered by historical material alone (task instruction). This section records only what *would* discriminate, and what this history adds or fails to add.

### H12 — Is there a route by which externally supplied bytes could execute in RAM only (volatile, reversible)?

| This history provides | This history does not provide | Discriminating new observation (for a future primary investigation, not proposed here) |
|---|---|---|
| A *temporary retail entry* (R1) to a mode containing a RAM receiver (target-0 handler + copy stub + jump). Without entry, no receiver is reachable from retail boot. | Any link in the ingress→destination→preparation→handoff chain *for externally supplied bytes* within the entry experiment: no loader-protocol request was sent; destination/length, cache/MMU/core/ABI preparation, and control transfer into *those bytes* were not exercised or measured in that report. Later repo notes (read/write/trampoline/state-6 work) claim further steps but also record the fallback-signature correction (D above), so descriptor/drop alone cannot discriminate payload execution from stock fallback. | Primary-bytes proof that (a) a specific external byte range is received into a specific RAM destination with stated length, (b) preparation reaches that exact range, and (c) control transfers into it and can return/reverse without persistent write — each link marked DIRECT / DATA FLOW / INDIRECT / UNKNOWN per project evidence rules. A UI marker (stock label vs. payload label) observed in primary material would discriminate payload-run from fallback; a USB re-enumeration alone would not. |
| A bounded, predicted persistent cost (3 bytes) for the *entry itself* on one unit — i.e., evidence that pristine volatility of the *entry* is false in general (unconditional save exists), even when the observed cost is small. | Evidence that entry + receiver use is volatile *end to end*. The handoff is documented as destructive; `0x04f3` first-use and payload init have unknown persistent effects; the `0x00000b34` mapping/cache boundary is explicitly unresolved in the repo. | Observation that a *specific* receiver interaction leaves `COLDDATA.BIN` (and any updater/NAND state) byte-identical beyond the already-predicted init save, across a controlled before/after record comparison of the same kind as C9 but spanning the receiver interaction. Absence of a diff after a failed/no-op interaction would not discrimininate; the payload-run marker above is the decisive observation. |

**Net H12 contribution of this dossier:** Context + entry prerequisite only. It removes "no retail entry exists" as a blocker *for that one unit/firmware/saved-state*, but leaves every execution-chain link for H12 to primary evidence. It also *warns* that "reaching `2aad:6500` and staying there" cannot count as H12 progress, because stock fallback does the same.

### H13 — Is there a recovery mechanism invocable independently of a functioning installed main application?

| This history provides | This history does not provide | Discriminating new observation |
|---|---|---|
| Strong negative context: the combination is main-app–dependent (§4); tested cold forms never enumerated the loader personality; Firmware2 is recorded as empty (zero length/blocks/checksums in NAND header dump) so no fallback-copy recovery is shown; resident updater in reserved C is closed negative (firstburn Linux only). | Any pre-main selection edge: no boot-info/button/storage-header condition shown to select an earlier stage, SPBoot, SD reserved-header boot, or ISP personality *before* the main app is needed. SPBoot/`eSD RSV` existence (C18) is not entry. | Primary-bytes identification of (a) what selects the recovery stage before the main app runs, (b) which persistent stages/data survive a broken main, and (c) restore dependencies — proven from boot/ROM/SPBoot bytes or a measured pre-main enumeration, not from main-app strings or main-app USB personalities. A main-app menu toggle, slot-selector string, or power-cycle return to intact stock firmware would not discriminate. |

**Net H13 contribution:** Negative narrowing only. This history makes H13 *less* likely to be the `.txt` + button combination (that combination is the opposite of independent), and points any future H13 search away from menu/loader personalities toward earlier-stage/storage-header selection that this dossier does not supply.

---

## 7. Three most promising hypotheses testable against primary firmware evidence

> Each hypothesis is stated as *legacy-record content*, followed by the exact primary-evidence check (artifact, hash handling, addresses, expected observation). No check requires the legacy repo, a camera, or a trigger file. Whether modern primary work has already covered these addresses is outside this dossier's knowledge by design; the lead should compare before authorising any duplicate static pass.

### Hypothesis 1 (HGT-1): Boot-mask gate — three inputs contribute `0x00300002`; consumer is a mask test at power-on (from C3/C4)

**Legacy claim:** Sampler + remapper produce PLAY/MOVIE/flash bits; gate at `0x405174e0` accepts iff `(boot & 0x00300002) == 0x00300002`.

**Exact primary check (read-only static):**

- Artifact: immutable original 2.00 package → extracted main image (verify SHA-256 independently before use; legacy-reported main `80350bd2…` is a *locator for comparison*, not an assumed value). Use hash-checked extraction per project provenance rules; record DAT offsets vs. runtime addresses separately.
- Disassemble (original-instruction, no emulator stubbing for this check): sampler `0x40122ef4` (focus `0x40122f20–0x40122f8c` for MOVIE/flash/PLAY bit inserts), remapper tail `0x400df3f0–0x400df474`, store `0x400df6a0–0x400df6a4`, consumer `0x405174e0–0x405175fc`.
- **Pass if:** sampled-bit inserts, polarity inversions, and the mask constant `0x00300002` match; PLAY maps via sampled bit 14, MOVIE via bit 4, flash via bit 7; consumer is an AND-and-compare, not a whole-word equality.
- **Fail/unknown discriminants:** different register bases, different mask, resampling at consumer, or version-divergent remapping (compare only if multi-version already in scope; do not expand scope for this check).
- **What it would settle:** Whether the primary bytes contain the gate the legacy record describes. It would *not* establish physical labels (PLAY/MOVIE/flash names remain `[INT]` cross-checked by strings/logs) or hold duration.

### Hypothesis 2 (HGT-2): `DisableTest` override is a size-only check on `D:\EnableTest.txt` (from C1, strengthens C5/C6)

**Legacy claim:** Nonzero `DisableTest` → helper `0x4015c52c` returns size only (open `0x4013f4ac` mode `0x10`, size `0x4013f500`, close `0x4013f604`); no content read; empty fails.

**Exact primary check:**

- Disassemble: caller `0x4051755c–0x405175cc`, reload `0x405219a0` (confirm 1,024-byte `A:\RO_RES\COLDDATA.BIN` reload into `0x40e4df02`, byte `+0x0a`), marker helper `0x40521984–0x405219cc`, size helper `0x4015c52c–0x4015c560`; resolve literals `0x4052199c` (path string base `0x40bc87dc`) and `0x40523b1c–0x40523b5c` (parser strings, incl. `entest`/`distest` for contrast).
- **Pass if:** no content-read call on the marker path; nonzero normalisation to 1; branch to `0x40517590` (posts `0xf200000f`/`0xf2000012`) on marker success or zero `DisableTest`; `clbt` `entest` branch (`0x40522ee0–0x40522ef8`, store 0 at `+0x0a` + writeback `0x40125e4c`) is a *different* branch from the marker helper.
- **Fail discriminants:** hidden content comparison, content-length requirement beyond ≠0, or a second call site writing the saved flag from the marker path.
- **What it would settle:** File semantics (size-only) from primary bytes. It would *not* establish that any 1-byte file is safe, nor that live `DisableTest` is 1 on any modern unit (that value is unit-specific and requires a separate authorised read, not inferred here).

### Hypothesis 3 (HGT-3): Calibration entry selects USB mode 4 *before* init, and init unconditionally attempts a whole-record save (from C11/C12 — the H12/H13-relevant ordering)

**Legacy claim:** In `EnterCalibrationMode`, mode-4 connect (`0x405dd6cc–0x405dd6d4`) precedes `InitClbtData` (`0x405dd724`), which reaches `0x40518c10` (store 2,0,6 at `+0x04/+0x06/+0x08`) → `0x40125e4c` (1,024-byte write) with no matching-check or reload-status guard; auto-work scheduling (`0x4051d918` on `+0x6c`) is later and separate.

**Exact primary check:**

- Disassemble in call order: `0x405dd4f0–0x405dd748` (especially `0x405dd564–0x405dd5c4` mount/RTC pre-work, `0x405dd660–0x405dd680` display gate, `0x405dd6a4–0x405dd6dc` UVC-selector/mode-4 branch, `0x405dd724` init call, `0x405dd79c`, `0x405dd964` scheduler); mode table `0x40b74837` (`ff 03 01 02 00 01 04`) via `0x4038d6d0`; init chain `0x405daa2c–0x405dad44` and save `0x40518c10–0x40518c38`.
- **Pass if:** mode-4 selection textually precedes init; save tail-call is unconditional on `FgAutoClbt` and on version-field match; scheduler test `(halfword +0x6c & 0xf)==8` is downstream.
- **Fail discriminants:** save guarded by auto-calibration flag, mode selection after init, or early-return between them on the inspected ordinary path (note the display-gate early return as a *separate* branch, not a refutation of ordering).
- **What it would settle:** That calibration UI and USB loader are concurrent faces of one main-app mode, and that entry is not read-only *by construction*. It would *not* settle live gate values, archive-write persistence, or worker execution for any unit.

---

## 8. Recommendation on reopening

**Is there genuinely new evidence (absent from a static firmware investigation) sufficient to recommend reopening a bounded investigation?**

- The **live entry observation** (C8/C9) *is* new *kind* of evidence relative to static analysis alone: static bytes cannot show that `2aad:6500` enumerates on retail boot with those descriptors, that the screen indeed shows the self-test menu at that moment, or that the durable cost on that occasion is exactly three bytes. As a *historical* observation it is valuable **context** for understanding what the static gate *does* — but the static gates themselves (HGT-1–3) are already fully specified in primary-bytes terms and gain no additional probative force from being quoted in the legacy repo.
- No element of this slice shows a *new* static target that static work from primary firmware could not have found on its own: the sampler/gate addresses, the `EnableTest.txt` helper, `EnterCalibrationMode`, the receiver indices, and the menu strings are all *in* the primary image. The public-web refresh (FujiMod/V50/spca-fun) similarly adds catalog absence (no `xhalf` body/firmware profile, MIPS mismatch for the softmod) — context for "do not borrow alien loader code," not a new X-half entry mechanism.

**Recommendation: Do not reopen a broad investigation on the basis of this dossier.** The dossier is historical context only.

**Narrowest optional scope (only if the lead judges primary coverage incomplete, and only with existing approval gates):**

> A read-only, hash-verified static pass over the **official 2.00 main image** limited to HGT-1, HGT-2, and HGT-3 address windows above (approximately: `0x400df3f0–0x400df474`, `0x40122ef4–0x40122f8c`, `0x405174e0–0x405175cc`, `0x40521984–0x405219cc`, `0x4015c52c–0x4015c560`, `0x405dd4f0–0x405dd748`, `0x405daa2c–0x405dad90`, `0x40518c10–0x40518c38`, `0x40b74837` table). Deliverable: PASS/FAIL/INCONCLUSIVE per hypothesis with original-instruction citations and alternative explanations. **Explicitly out of scope:** any other address windows, any other versions, any trigger-file or camera test, any USB enumeration, any payload/loader-protocol exercise, and any inference that a static PASS establishes H12 or H13.

A hardware retest of the documented combination is **not recommended** by this dossier: it would repeat C8 under unknown saved-state, add no discrimination for H12 (which needs a payload-run marker + volatile-chain proof, not another entry) or for H13 (which needs a pre-main edge this combination by construction cannot supply), and would re-incur the §5 hazards. Any such test, if ever considered, requires separate owner approval and a fresh risk assessment centred on §5 — not an extension of this documentary task.

**If more analysis is worthwhile:** authorise a *new*, separately scoped task naming the exact primary-bytes question (per §7), with its own inputs/hashes/budget/stop condition, rather than restarting static disassembly at large or re-reading the legacy repo.

---

## Appendix A — Sources consulted (19 fetches, within ~20-file budget)

| # | Fetch | Commit / date | Role in dossier |
|---|---|---|---|
| 1 | Repo root `README.md` | HEAD `1eb5f4d3…` | Index + current-notes summaries (entry bullet, cold-recovery row) |
| 2 | `GET /commits/main` | HEAD `1eb5f4d3…` 2026-11-10 | Pins HEAD SHA/tree |
| 3 | `GET /commits?path=analysis/calibration-loader-entry-live.md` | File commit `39a58c92…` 2026-11-04 | Entry report provenance |
| 4 | `analysis/calibration-loader-entry-live.md` | @ `1eb5f4d3…`, report 2026-11-04 | C2, C7–C10 |
| 5 | `analysis/output/loader-descriptors-live.txt` | @ `1eb5f4d3…` | C8 descriptor evidence |
| 6 | `analysis/disabletest-override-assessment.md` | @ `1eb5f4d3…`, report 2026-10-31 | C1, C5, HGT-2 |
| 7 | `analysis/service-mode-button-candidate.md` | @ `1eb5f4d3…`, report 2026-10-31 | C3–C5, HGT-1 |
| 8 | `GET /commits?path=analysis/service-mode-button-candidate.md` | First `89e794f8…` 2026-11-01 | Origin-date provenance |
| 9 | `analysis/clbt-init-record-selection.md` | @ `1eb5f4d3…`, report 2026-11-04 | C11b |
| 10 | `analysis/factory-ptp-live-acquisition.md` | @ `1eb5f4d3…`, report 2026-11-04 | C6, C19 |
| 11 | `analysis/calibration-entry-safety.md` | @ `1eb5f4d3…`, report 2026-10-31 | C13, hazards |
| 12 | `analysis/service-entry-initialization-writes.md` | @ `1eb5f4d3…`, report 2026-11-01 | C11, C12, HGT-3 |
| 13 | `analysis/usb-cold-enumeration-matrix.md` | @ `1eb5f4d3…`, obs. 2026-11-04 | C17 |
| 14 | `analysis/xhalf-usb-ram-receiver.md` | @ `1eb5f4d3…`, report 2026-10-31 | C14 |
| 15 | `analysis/ptpap-marker-activation-review.md` | @ `1eb5f4d3…`, report 2026-11-03 | C19 |
| 16 | `analysis/current-findings.md` | @ `1eb5f4d3…`, 2026-11-05/corr. 2026-11-06 | C15, C18, C20, corrections D |
| 17 | `analysis/calibration-menu-2026-11-09.md` | @ `1eb5f4d3…`, report 2026-11-09 | C15 |
| 18 | `analysis/apitest-shell-live.md` | @ `1eb5f4d3…`, report 2026-11-04 | C16 |
| 19 | `analysis/public-entry-evidence-refresh.md` | @ `1eb5f4d3…`, reviewed 2026-11-03 | C18, package-SHA locator, public-catalog negative |

**Not consulted (by task boundary):** blind auditor/audit workspace, prior independent investigator/validator reports, existing confirmed findings summaries, modern `firmware/original` or `findings/*` content beyond directory existence checks for output-path safety, any private-community or service-manual sources, any firmware downloads. The `rsp`/`storage`/`updater` detail reports cited only via one-hop summaries in sources above were not individually fetched (budget + one-hop limit).

## Appendix B — Unanswered questions left by this history

1. Required physical hold duration / wake ordering / debounce for the pre-boot snapshot (C4).
2. Live `DisableTest`, `FgBootType`, `FgUsbMode`, `FgAutoClbt`, `+0x168` on any *other* unit or firmware version (C6 is one unit, one day).
3. Display-status gate (`0x405dd660`) and UVC-selector (`0x413e6034`) live values on any entry occasion (C11 gates were unmeasured at emulation time; the one live entry took the expected branch).
4. Physical-write semantics of the `COLDDATA.BIN` logical save (archive member vs. block; success/failure detection) and whether the 3-byte diff is reversible (repo notes revertibility is *not* established).
5. Exact `Disable`-field semantics in the 5-bit menu dialog (result vs. disable mask) — flagged as inference in C15 source.
6. SPBoot / `eSD RSV` / earlier-stage entry conditions and protocol — explicitly unqualified; not addressed by this combination (§4C).
7. Loader-protocol behaviour, `0x00000b34` mapping, and payload-execution volatility — explicitly deferred in the entry report and later marked unresolved/corrected; not closed by this dossier (§6).

## Appendix C — Hazards if ever used (documentary summary, see §5.2 for full list)

Unconditional whole-record save (3 bytes observed once, mechanism general); conditional auto-calibration workers (saved-data writes without SET when flags align); filesystem/mount/folder side-effects; RTC wakeup disable; marker-triggered repeat entry until removal; persistent menu-item writes (boot type, calibration flags, auto-calibration setting); destructive loader handoff with unresolved low-helper/mapping boundary; shell crash/wedge modes. No automatic firmware flash from entry alone is shown. No recovery procedure for any of the above is established in this record.

*End of dossier. Quarantined under `research/calibration/` pending blind-audit seal and separate lead reconciliation; not for promotion to findings.*
