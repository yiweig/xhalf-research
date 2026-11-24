# T-213 — Does ordinary use already rewrite `A:\RO_RES\COLDDATA.BIN`? Classification of the 71 callers of the file save `0x40125E4C`

**Task:** T-213 (Linear XHF-378). **Analyst:** disassembly-analyst. Offline, read-only static analysis. Investigative, not validated.
**Command:** `python3 -I scripts/disassembly/t213_colddata_normal_use_writes.py` -> **112 PASS, 0 FAIL**, exit 0 (exit 2 on slice-hash mismatch, exit 1 on any FAIL).

## 0. Provenance

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, sha256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (verified by `xhalf.load_slice`, exit 2 otherwise) |
| Address map | `va = 0x40000000 + file offset`, PROVISIONAL. A32 little-endian. Ranges end-exclusive. |
| Tools | `xhalf.py` (slice, `FunctionIndex`), own whole-slice A32 B/BL scan (all conditions, tail-B included), literal-pool and pointer-word tables, Capstone for listings. Function boundaries: index record, else nearest `push {..,lr}` / BL target; the 36 save-containing functions are hand-pinned in the script (`G`). |
| Not used | `research/calibration/`, the legacy repo, web, Linear writes, any device or trigger work. |

Function and field names are role labels from in-binary strings and prior reports, not symbols. Class labels are explained in section 2.

## 1. Bottom line

1. **Count: 71 direct B/BL sites to `0x40125E4C` is confirmed (62 BL + 9 tail-B, all condition AL).** But `0x40125E4C` is a generic `save(path, off, len, buf)`, not a COLDDATA-only call. Reading `r0` at each site: **52 sites save COLDDATA.BIN, 13 save `A:\RO_RES\DEFTPXL1.BIN`, 4 save `DEFTPXL0.BIN`, 2 write LSC LUT files.** T-212's "71 sites rewrite COLDDATA" over-counts by 19.
2. **Of the 52 COLDDATA sites: NORMAL-USE 1, BOOT 0, FACTORY/CLBT 18, SHELL-ONLY 28, UNKNOWN 5.** The 1 NORMAL-USE site is conditional and self-limiting (section 4).
3. **Ordinary use does NOT routinely rewrite COLDDATA.BIN in anything this scan could find.** The only ordinary-use rewrite is the getter `0x40125F00`'s *self-heal*: every call reloads the file, and **only if** the 6 bytes at record `+0xF0..+0xF5` are all zero does it fill them (`00:E0:4C:A2:xx:xx`, last two bytes from a tick counter) and save the whole record. After that first write the field is non-zero and the rewrite never repeats. Its callers are the movie-file metadata writer, the Wi-Fi name builder, the Bluetooth DSC-MAC getter and the film-camera code (normal paths). Whether this unit still has zero there is **UNKNOWN** (needs the file).
4. **The Clbt-path write is therefore not "the same as what the camera already does".** It is an additional whole-record rewrite on every Clbt run. It uses the same save primitive and the same silent-failed-load exposure, but ordinary use reaches that pattern at most once per unit, and only if `+0xF0..+0xF5` was never provisioned.
5. **One data-gated normal-code site needs the file to rule out:** the "ViewAutoFocus Process" task contains a save of record `+0x3B4` that runs on every pass once a counter exceeds 9, but only while record `u16@+0x72 == 0x26`. `+0x72` is written by the Clbt item selector and zeroed by an HCE arm. A factory-finished unit most plausibly has 0 there (MEDIUM), but a leftover `0x26` would turn this into a frequent ordinary-use rewrite. Classed FACTORY/CLBT (data-gated), flagged.
6. **New facts that matter beyond the count:** (a) a USB-PTP vendor op (`0x1025`, "Process ColdData Write") saves the RAM record without reloading, but only when the SD card holds `D:\EnablePTPAP.txt`; (b) `dm 0xC2 0x1001 1` and `0x1001 0x..` save the RAM record **without a reload** (save-from-RAM); (c) a second COLDDATA writer `0x4051F7F0` (direct `0x4015B928`, own 0x1FF-halfword checksum) exists outside the 71 and has no caller or pointer.

## 2. Class definitions used

| Class | Meaning here |
|---|---|
| NORMAL-USE | reached from message handlers / table callbacks an ordinary user triggers (movie recording, Wi-Fi/BT) |
| BOOT | on the normal power-on path. **None demonstrated** (the `0x40517B1C -> b 0x405DD4F0` boot dispatch reaches calibration_entry only in the Clbt arm, T-173/T-211) |
| FACTORY/CLBT | reached only through the ClbtMode UI-mode handler `0x404D4FA0`, calibration_entry `0x405DD4F0`, Clbt-written data gates, or SD-file-gated PTP ops. Several also have a shell/HCE entry; they stay here when the Clbt UI is a route |
| SHELL-ONLY | entered only by a T-159 shell row handler, the shell sub-dispatcher, or the HCE debug-message handler (`dm 0xC2 <id> <n>` and four fixed ids that reach no save) |
| UNKNOWN | no caller or pointer word resolved (state why) |
| NOT-COLDDATA | the site saves another file (not counted in the 52) |

## 3. Site table (COLDDATA sites; one row per function)

"RTS" = reload-then-save (the function calls the load `0x40125D94/98` on the same record before the save). "SFR" = save-from-RAM (no reload in the arm). "Fields" are halfword stores to the record found in the preceding code window (automated, approximate, may include sibling arms); the save always also recomputes the u16 at `+0x3FE` (T-211 S3).

| Sites | Containing function (role label) | Class | Reaching path and trigger | RTS/SFR | Fields stored first | Evidence |
|---|---|---|---|---|---|---|
| `0x40125F6C` | `0x40125F00` getter, record `+0xF0..+0xF5` | **NORMAL-USE** (conditional) | callers `0x40448FC8` in `0x40448EA4` (13 BL callers: movie UDTA box, film cam, Wi-Fi name, BT, ...) and `0x404CB94C` in `0x404CB930` (BT DSC MAC getter). Trigger: any call while `+0xF0..+0xF5` is zero | RTS (load first, save only if zero) | `+0xF0=0xE000`, `+0xF2=0xA24C`, `+0xF4=tick16` | T1-T14 |
| `0x4012602C` | `0x40125FC0` sibling getter, `+0xEA..+0xEF`, same pattern | UNKNOWN | no direct caller, no pointer word | RTS | `+0xEA/+0xEC/+0xEE` | U1 |
| `0x40126090` | `0x40126080` tail thunk (save RAM record, fixed args) | UNKNOWN | no direct caller, no pointer word | SFR | none | U1 |
| `0x4029DE50` | `0x4029DE10` set `+0x3B4`, "ViewAutoFocus Process" task | FACTORY/CLBT (data-gated; code in the normal AF task) | task body `0x40201B70` block runs only when `u16@+0x72==0x26`; then every pass with counter>9 | RTS | `+0x3B4 = avg of 10 samples` | A1-A5 |
| `0x40518C2C` | `0x40518C10` InitClbtData stamp | FACTORY/CLBT | `0x405DAD44` in InitClbtData `0x405DAA2C`, whose only caller `0x405DD724` is in calibration_entry | RTS (reload at `0x405DAA5C`) | `+4/+6/+8 = 2/0/6` | W4, W5, W6 |
| `0x40518CD4` | `0x40518C84` set-by-table(idx,src) wrapper | FACTORY/CLBT | 17 BL callers, all DPC (`0x4051xxxx`) or Clbt (`0x405Dxxxx`) code; roots reached: ClbtMode, calibration_entry, HCE, shell `v3a` | RTS | one table field (`0x40E0E198[idx]`) | W1, W2 |
| `0x4051D538` `0x4051D5B8` `0x4051D6A8` | `0x4051D24C` shell `DPC` row handler | SHELL-ONLY | shell command `DPC <args>` ("DPC_Debug", "Cold Data init ==S==") | RTS | `+0x6A,+0x74`; `+0x68,+0x6A,+0x74`; `+0x4A..` and `+0x98..+0xA6` | W8 |
| `0x40522E84` `0x40522EF8` `0x40522F94` `0x40523020` `0x405230AC` `0x40523138` | `0x40522BA8` shell `clbt` row handler | SHELL-ONLY | shell `clbt <sub>` (subcommands `barcodeset`, `info`, `afctrl`, ...) | RTS | `+0xA` (the DisableTest byte per T-211), `+0x68`, `+0x6A`, `+0xC4` (window, approximate) | W8 |
| `0x405CAB48` | `0x405CA67C` PTP vendor-op handler, op `0x1025` "Process ColdData Write", param1==1 | FACTORY/CLBT (SD-file gated) | USB host op `0x1025` in the SIDC/PTP personality **only if `D:\EnablePTPAP.txt` exists** (registrar skips ops `0x1021..0x1027` otherwise) | **SFR** (writes whatever the RAM record holds) | none (host data phase assumed to fill RAM; not verified) | P1-P4 |
| `0x405D48EC` | `0x405D488C` AFRes[2] set + save | UNKNOWN | only upward root is `0x406883C4`, itself unreferenced (debug block, strings `case 49 clbt_pos`) | RTS | AFRes[2] | U2 |
| `0x405D4B90` | `0x405D4980` AF calibration save (AFRes, FocusTemp) | FACTORY/CLBT | ClbtMode; also HCE `0x405E47E0`, shell `lens` | RTS | AF result fields | C4 |
| `0x405D6234` | `0x405D61E0` backlash save | UNKNOWN | no direct caller, no pointer word (sibling `0x405D6244` is Clbt) | RTS | backlash | U1 |
| `0x405D62BC` | `0x405D6244` backlash save | FACTORY/CLBT | ClbtMode (`0x405DBA24` in `0x405DB640`); also HCE, shell `lens` | RTS | backlash | C4 |
| `0x405D8108` | `0x405D7BD8` WB calibration save | FACTORY/CLBT | ClbtMode; also HCE `0x405E4F78`, shell `v3a` | RTS | WB limits | C4 |
| `0x405D8678` | `0x405D84F8` clear light-pixel mask + save | FACTORY/CLBT | ClbtMode; also HCE | RTS | pixel-mask | C4 |
| `0x405DA6E8` | `0x405DA664` set Clbt item value (pointer into the UI item table `0x40E13DEC+0xB4*idx`) | FACTORY/CLBT | 18 BL callers, all `0x405Dxxxx..0x405Fxxxx`; roots: ClbtMode, calibration_entry, HCE, shell `v3a` | RTS | one item halfword | W3 |
| `0x405DB564` `0x405DB5D8` | `0x405DB14C` Clbt item select | FACTORY/CLBT | ClbtMode fan-out `0x404D5108` | RTS | `+0x72,+0x74` / `+0x78` | C2, A5 |
| `0x405DBE04` | `0x405DBDB4` Clbt item | FACTORY/CLBT | ClbtMode (via `0x405DBEF0`) | RTS | `+0x8A` | C4 |
| `0x405DCD58` | `0x405DCB7C` Clbt temperature-drift test | FACTORY/CLBT | ClbtMode fan-out `0x404D5120` | RTS | none | C4 |
| `0x405DD0BC` | `0x405DCF28` Clbt eye-sensor calibration | FACTORY/CLBT | ClbtMode (via `0x405DD0FC`) | RTS | `+0x76,+0xE4,+0xE6,+0xE8` | C4 |
| `0x405E21A4` | `0x405E205C` eye-sensor save | SHELL-ONLY | only caller `0x405E4618` inside HCE | RTS | `+0xE4,+0xE6,+0xE8` | H1, H2 |
| `0x405E2728` | `0x405E236C` gyro-position save | SHELL-ONLY | only caller `0x405E4638` inside HCE | RTS | `+0x90` | H1, H2 |
| `0x405E30A4` `0x405E3434` `0x405E3560` `0x405E35D8` `0x405E36D4` `0x405E38A4` `0x405E59DC` `0x405E5A30` | `0x405E2A44` HCE handler, id `0x1001` ("HCE_CALIB_MSG_SYS_DEBUG_COLD_STORAGE", jump table on param 1..0x23) | SHELL-ONLY | message `0xF100000F` with sub-id `0x1001`; producers: console `dm 0xC2 0x1001 <n>` (and the boot-registered vendor channel `0xC2`, see section 7). `0x405E59DC/5A30` = "Saving BootType/USBMode" (`+0x68`, `+0x6A`) | `0x405E30A4`, `0x405E3434`: **SFR**; the rest RTS | `+0x68`, `+0x6A` for the last two | H1-H8 |
| `0x405E3F00` `0x405E4050` `0x405E40EC` | same handler, id `0x1003` (jump table param 1..6) | SHELL-ONLY | `dm 0xC2 0x1003 <n>` | RTS | `+0xA,+0x3C,+0x68,+0x6A,+0x72,+0x74,+0xC2,+0xC4`; `+0xFC,+0xFE` | H7 |
| `0x405F3D1C` | `0x405F3CE4` Clbt item | FACTORY/CLBT | ClbtMode; also HCE | RTS | `+0xAE` | C4 |
| `0x405F3FE8` | `0x405F3DD0` Clbt debug-flag menu ("DBG on", "LDC on", "CA on") | FACTORY/CLBT | ClbtMode | RTS (load at entry `0x405F3DE4`) | `+0xDA` | C4 |
| `0x405F6930` | `0x405F68E0` set/clear bit r0 of `+0xD8`, save | UNKNOWN | no direct caller or pointer word. Note: the BACKUP/RESTORE selector `0x405F68C0` is a *different* function (C5) | RTS | `+0xD8` | U1, C5 |
| `0x4063F0D8` `0x4063F778` | `0x4063ECD0` gyro calibration | FACTORY/CLBT | entered by B at `0x405F44B0` in `0x405F42FC`, called from `0x405DB9B8` (ClbtMode-fanned) | RTS | gyro offsets (not decoded) | C6 |
| `0x40673CF8` | `0x40673548` shell `sys` row (case 37) | SHELL-ONLY | shell `sys 37` | RTS | `+0x6A` | W7 |
| `0x40673E8C` | `0x40673E40` shell `ltype` row | SHELL-ONLY | shell `ltype <n>` ("command:ltype %d") | RTS | `+0xC4` | W8 |
| `0x40682D28` `0x40682DB0` `0x40682E74` `0x40682F60` | `0x40680E4C` shell sub-dispatcher (`info`, `enter_setup`, `pc_mode`, `lang_dump`, ...) | SHELL-ONLY | called only from the shell dispatcher `0x4067880C` (BL `0x406795E0`) | RTS | `+0x68,+0x6A` (`|= 8`), `+0xC4` | W9 |

Class counts over the 52 COLDDATA sites (script G2/G3): NORMAL-USE 1, BOOT 0, FACTORY/CLBT 18, SHELL-ONLY 28, UNKNOWN 5.

**Non-COLDDATA sites (19, not counted):** `0x4051AD44 AD70 AD84 AFA8 AFBC B044 B058`, `0x4051D790`, `0x40520CEC 405210AC 4052112C`, `0x405F3C8C 405F3CA4` save `DEFTPXL1.BIN` (13); `0x4051B0EC B10C B298 B2B8` save `DEFTPXL0.BIN` (4); `0x405DE2CC` (LSC LUT, path argument, len 0x9640) and `0x405DE76C` (`LSCAAN%d.BIN`) (2). The DPC compute `0x40519DD8` is reachable from the normal raw callback `ViewCB_RawData` (`0x4049F0C8` -> `0x4051B340`) but returns early unless the Clbt item byte `[0x413D36C4+0x218]` is in mask `0x874`; its only writer `0x40518D74` has Clbt/HCE/shell callers (N1-N3).

## 4. The getter `0x40125F00`

* **Behaviour (T1-T6).** `load(COLDDATA, 0, 0x400, rec)`; then `ldrh +0xF0 / +0xF2 / +0xF4`, each `cmp #0; bne skip`. Only if all three are zero: `+0xF0=0xE000`, `+0xF2=0xA24C`, `+0xF4=` low 16 bits of `0x4000CD00()` (a tick value: it reads the generic-timer count `mrrc p15,0,..,c14`), then `save(COLDDATA, 0, 0x400, rec)` through `0x40125E4C`. Finally it copies the six bytes to the caller buffer. The resulting bytes are `00:E0:4C:A2:xx:xx` (OUI-shaped, role label "device MAC-like id").
* **What the rewrite puts there.** Exactly those three halfwords, plus the whole-record checksum re-sum at `+0x3FE`. It does **not** stamp `+4/+6/+8`.
* **Who calls it (T7-T14), all ordinary paths.** `0x40448EA4` (ui_ViewLib.c, formats bytes [3..5] as `%02X%02X%02X`, logs `szString: 0x%s`) has 13 BL callers, including the movie-file metadata writer (`HceSetPBVideoUdtaBox`, "Udta Add: Success", model string `FUJIFILM DIGITAL CAMERA FINEPIX X-HF1`), the film-camera code (`Filmpatrone_information`, `ui_ViewFilmCam.c`) and the Wi-Fi name builder (`FUJIFILM-X-HF1-%s`, `ui_WifiInterface.c`). `0x404CB930` is the Bluetooth `BTInterface_GetDscMacAddress` getter. A depth-6 upward walk reaches 265 functions including the main UI dispatcher `0x404DD4E4` and table-registered callbacks (`0x4055E71C` is a pointer-table entry). No direct caller is in Clbt, HCE or shell code. So **every movie save, Wi-Fi/BT name build and BT query reloads the whole 0x400-byte file** (a read), and writes only on the zero case.
* **How likely is `+0xF0..+0xF5 == 0` on a production unit?** UNKNOWN from the image (the record lies outside the slice). Reasoning: the fallback generator exists so that an unprovisioned unit self-heals; a provisioned unit (factory writes a real value through the Clbt/MFT tools) never triggers it. After one call on an unprovisioned unit the field is non-zero for good. A used camera with Wi-Fi/BT/movie use has almost certainly already passed that point (MEDIUM, not demonstrated). The decisive check is three halfwords of the file.
* **Failure exposure.** Same as the Clbt path: if the load fails silently (open failure or short read, T-211 S6) **and** the RAM record is zero at that point, the "all zero" test passes on the stale RAM and the save writes a mostly-zero record plus the fill. That needs a load failure on a healthy camera and is not shown to occur.

## 5. Wrappers ("fan-out into normal use?")

| Wrapper | Callers | Fan-out into ordinary use? |
|---|---|---|
| `0x40518C84(idx, src)` set-by-table + save | 17 BL, all DPC/Clbt code | **No.** Roots reached: ClbtMode `0x404D4FA0`, calibration_entry, HCE, shell `v3a`. (The DPC callers also sit behind the Clbt item gate, N1) |
| `0x405DA664(idx, val)` item-pointer set + save | 18 BL, all `0x405Dxxxx..0x405Fxxxx` | **No.** ClbtMode, calibration_entry, HCE, shell `v3a` |
| `0x40518C10` stamp `+4/+6/+8` + save | 1 (InitClbtData) | **No.** Clbt arm only |
| `0x4029DE10(avg)` set `+0x3B4` + save | 1 (`0x40201FA4`, AF task) | **Code is in normal AF code, behaviour is data-gated** on record `+0x72 == 0x26` (A3). The most important single check on the file |
| `sys 37` (`0x40673548` case) | shell only | No |
| getter `0x40125F00` | 2 direct, 13 further via `0x40448EA4` | **Yes, but only the zero-field self-heal** |

## 6. Comparison with the Clbt path write (T-211)

* **Same primitive, same pattern.** InitClbtData reloads, stamps `+4/+6/+8`, saves the whole record every time. The getter reloads, tests, and saves the whole record only on a zero field. Both go through `0x40125E4C`: no skip when unchanged, silent failed load, checksum recomputed.
* **Frequency differs.** Clbt: every Clbt power-on run. Ordinary use: at most once per unit (zero-field case), plus the data-gated AF save if `+0x72==0x26`.
* **Net.** The camera does not already perform the Clbt-style rewrite routinely. The Clbt test adds a rewrite that ordinary use would not otherwise do, unless the unit's `+0xF0..+0xF5` is zero.

## 7. Scoped negatives and blind spots

* **"Ordinary use does not rewrite" is scoped to:** direct A32 B/BL (any condition) to `0x40125E4C`; upward walks, depth 6, through direct B/BL only (callers in `>= 0x40930000` ignored as data), stopping at the gate nodes (ClbtMode handler, calibration_entry, HCE handler, T-159 shell rows). `callers_of` also folds in the `entry-4` word where a function starts with a `cmp r0,#msg` prelude.
* **Not covered:** indirect calls (`blx reg`, `ldr pc`, `mov pc`), jump-table-only entries that I did not enumerate, Thumb code, MOVW/MOVT-built targets, runtime-built tables, other images/stages, other writers of the file that bypass `0x40125E4C` (the direct writer `0x4051F7F0` is one; the SDK shell `copy`/`dkcpy`/`write` handlers are undecoded, T-212), and Linux-side writers.
* **The UI-mode entry of ClbtMode is not traced.** `0x404D4FA0` has no direct caller or pointer word. I did not show that no ordinary-use message selects the Clbt UI mode. FACTORY/CLBT relies on the in-binary strings ("ClbtMode == Linux ready!!==", `Ui/Clbt/*` file names) and the calibration_entry link.
* **HCE (`dm`) producers.** The handler `0x405E2A44` is reached only for message `0xF100000F` (`0x40400F28 -> 0x40402498 -> 0x404024A4`). Code posts only fixed ids `0x10E0`, `0x10E5`, `0x10E7`, `0x100F`, whose arms reach no save (forward closure depth 2, index-sized functions; H9/H10). The general producer is the shell `dm` row. A second route exists: `0x405DFC44` registers vendor channels `0xC0/0xC1/0xC2` (handler `0x405DF684`, the same one `dm` tail-calls) through `0x4038DDB0(0x501, ch, handler)` at boot (`VendorCommandInit`, `0x40158DC8`). Whether a USB/host vendor request can drive that registry in a mode the owner uses is **not shown**; if so it would still be a host-tool (factory) path.
* **PTP ops `0x1021..0x1027`** are registered only when `[0x40E139D8] != 0` (`D:\EnablePTPAP.txt`, existence flag from the attach function per T-212). The record fill for "ColdData Write" (a host data phase) was not traced.
* **Function-boundary risk.** The index splits several functions (for example `0x40519DD8` is one function to `0x4051B33C`; the HCE handler is one function to `0x405E5A60`). The script pins ranges by hand and checks that every site falls in exactly one.
* **`+0x72` semantics.** I identified writers (Clbt item select, one HCE zeroing arm) but not every writer; the `strh +0x72` census is polluted by unrelated structures and was not completed.
* **Five UNKNOWN sites** have no resolved direct caller or pointer: they are not shown to be dead.
* **The rate of the data-gated AF save** depends on how often the task block runs per AF cycle (not measured). It is gated on `+0x72`, not on user setting.

## 8. Answer in one paragraph

Ordinary use does not rewrite `A:\RO_RES\COLDDATA.BIN` on any path this scan could demonstrate. Of the 71 direct callers of the save routine, only 52 write COLDDATA; 18 of those hang under the Clbt UI (including three behind data or SD-file gates), 28 under the shell/HCE debug interfaces, 5 have no resolved caller, none is on the power-on path, and exactly one is in ordinary use: the getter at `0x40125F00`, called when movies are recorded and when Wi-Fi/Bluetooth names are built, which rewrites the whole record only if the 6-byte id at `+0xF0` is zero (then fills `00:E0:4C:A2:xx:xx`), so at most once per unit. That is the same reload-then-whole-record-save pattern and the same silent-failed-load exposure as the Clbt path, but it is rare, not routine. The Clbt test's rewrite is therefore not "no riskier than normal operation" unless this unit's `+0xF0..+0xF5` is zero (in which case it will happen anyway on first use of any of those callers). One data-gated exception, the AF-average save (`+0x3B4`, requires `+0x72==0x26`), needs the file to exclude.

## 9. Single best next experiment

Obtain a read-only copy of `A:\RO_RES\COLDDATA.BIN` and read: `u16@+0xF0/+0xF2/+0xF4` (non-zero means the getter never writes again), `u16@+0x72` (must not be `0x26`), `u16@+0x3B4`, plus the T-211 checks (`+4/+6/+8 == 2/0/6`, `+0x3FE == byte sum`). All five are offline. If `+0xF0..` is non-zero and `+0x72 != 0x26`, ordinary use never rewrites the file, and the Clbt write is purely additive.

## 10. Reproduction

```
python3 -I scripts/disassembly/t213_colddata_normal_use_writes.py   # 112 PASS, 0 FAIL
python3 -I scripts/analysis/locate.py callers 0x40125F00
python3 -I scripts/analysis/locate.py refs 0x40E4DF02 --limit 300
```
