# T-395 — The CurrVer readers census (the owner's requirement for the version bump)

**Task:** T-395 (Linear `XHF-631`), team XHF. **Date:** 2026-12-11.
**Role:** subagent, bounded reader census. **Mode:** static, offline, read-only.
No camera, USB, live round, execution, extraction, build, flash, or Linear/Notion
write. No firmware byte was executed or written.

**Outputs (this task only):** this report and
`scripts/disassembly/t395_currver_readers.py` (SHA-256
`19ff8addcc4339a281c5bc201a3954d3352477034b66b0b51429b444d45f51dd`).

**Run:** `python3 -I -B scripts/disassembly/t395_currver_readers.py` → **129
checks, 0 failed, exit 0**; `--scan` additionally runs the loose MOV-triple
census. Two consecutive runs produce byte-identical stdout (default-run SHA-256
`4bad9bd8be49eeb470aeb5e1b3c805a2866efdf4302ad2597f39493b476ad470`). The check
count is not the evidence; §3–§5 map each check to the claim it supports, and §7
lists what the suite does not cover.

---

## 0. Verdict (short)

| Question | Answer | Grade |
|---|---|---|
| **1. The three bumped sites** | V1 = the APP's embedded `FFSD_BRN` rev digit `'6'` at VA `0x400009A0`; V2 = `mov r2,#6` at `0x40486094`; V3 = `cmp r3,#6` at `0x40486228`. All three words re-read from the hash-pinned slice. | **CONFIRMED** bytes |
| **2. References to the three sites / the embedded `FFSD_BRN` block** | **None.** No LDR-literal pool word, raw 32-bit pointer, MOVW/MOVT pair or ADR points at `0x40000984`, `0x40000995`, `0x400009A0`, `0x40486094` or `0x40486228`. The APP never reads its own embedded version block by address; the updater parses the **candidate file's** copy (`H:\FW_TEMP.DAT`, header word `0x1C` → `+0x984`). | **CONFIRMED** (bounded scan) |
| **3. Other hard-coded copies the bump does not touch** | **Yes, at least five**: the version-up *creator* (`0x4048680C`), the Bluetooth/phone-app `DscFwVersion` builder (`0x404CD004`), the early HCE boot log (`0x400DE17C`), the version getters `0x400DE164/16C/174`, and the persisted `COLDDATA.BIN` record fed by those getters. None is changed by V1/V2/V3. | **CONFIRMED** |
| **4. Version display: does it show 2.00.07?** | **No, not as the held bytes build it.** The firmware-update screen (`SetupMenuVerUpInit/VerMsg/Done`) reads only `CurrVer`/`NewVer` **major and minor** bytes from the gate's context and formats `2.00` / `2.00 -> 2.00`; it never reads the rev bytes `+5`/`+9`. The only rev-bearing on-screen string **in the update flow** is the **offer**
line `Update to FW Ver.%x.%02x%02x`, which reads the **candidate container** and
will show `2.0007`/`2.0008`. (The CLBT service OSD also prints `2.0006`, §4.6.) | **CONFIRMED** for the drawers' reads/strings; rendering layer **PROVISIONAL** |
| **5. Bluetooth/phone-app handshake** | The `BTInterface_SendInfoToAPP_DscFwVersion` builder (`0x404CD004`, `Ui/Wifi/ui_WifiInterface.c`) formats **its own immediates** `(2,0,6)` with `%01X.%02X%02X` → **`2.0006`**, and sends that to the app. After the bump it still reports `2.0006`. | **CONFIRMED** |
| **6. PTP/USB device info** | The USB descriptor strings are `FUJIFILM` / `X-HF1` (no version); the PTP/IP string fields are loaded from `A:\RO_RES\PTPIPSTR.TXT` (`0x4018D3AC` / `0x40234A8C`), not from the APP version constant. `PTPIP_DEVICE_VERSION` (`0x40B0DACF`) is a property **key**, not the value. | **CONFIRMED** for the paths; file contents **UNKNOWN** |
| **7. Any reader that compares two copies of the version** | **No in-APP comparison of the copies was found.** The only version comparison in the held APP is the numeric `SetupMenuVersionUpCheck` (candidate file vs the gate's own immediates). The creator / BT / getter copies are reported or logged, never compared with the gate value in the held bytes. | **CONFIRMED** (bounded); external consumers **UNKNOWN** |

**Headline (for the lead):** the bump is **not** a “the camera now says 2.00.07
everywhere” operation. It changes the install gate (intended) and the **offer**
line (which reads the candidate file). Every other reader found — the
firmware-update screen, the Bluetooth/phone-app handshake, the CLBT/service
screens, `COLDDATA.BIN`, EXIF/XMP/movie metadata, the SD log header and the boot
log — still reports **2.0.6 / 2.00 / 2.0006**, because each has its own copy that
V1/V2/V3 do not touch. The named non-trivial consumer is the **Bluetooth
`DscFwVersion` handshake: it tells the phone app `2.0006` after the mod**.

---

## 1. Inputs, provenance, tools

| label | path | size | SHA-256 |
|---|---|---:|---|
| APP | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 = `0xE38400` | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| INDEX | `research/tooling/firmware-2.00-app-index.json` | — | `4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9` |
| stock container | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | (immutable; read-only) |

`f` = slice offset. Working mapping **VA = 0x40000000 + f** (PROVISIONAL,
inherited). The APP slice base is container offset `0x8FE3D20` = container
header word `0x1C` (T-339/F117). All ranges are **end-exclusive**. Tools:
Python 3.12.12; Capstone 5.0.7 for orientation; the shared
`scripts/analysis/xhalf.py` for the hash-pinned slice, the A32 field decoders and
branch-target recomputation. Every quoted word, pool value, LDR target and
branch target is re-derived by the check script; no decompiler output and no
GPT/LLM output is used as evidence.

**Prior record used as input, not re-derived:** T-392 (`SetupMenuVersionUpCheck`,
the operand sources and the gate tree), T-393 (independent validation, value and
offset mutants), T-396 (the exact V1/V2/V3 byte offsets and the two images), T-061
/ T-211 / T-062 (the `0x400DE164/16C/174` getters and the `COLDDATA.BIN` record),
T-119 (the update engine has no version check).

---

## 2. The three bumped sites and the bump

| site | VA (slice `f`) | stock word/byte | mod (2.00.07) | revert (2.00.08) | what it is |
|---|---|---|---|---|---|
| **V1** | `0x400009A0` (`0x9A0`) | `0x36 '6'` | `0x37 '7'` | `0x38 '8'` | rev digit of the APP's embedded `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0` (container `0x8FE46B5` region). The updater parses the same block from the **candidate file** through header word `0x1C`. |
| **V2** | `0x40486094` (`0x486094`) | `0xE3A02006` `mov r2,#6` | `0xE3A02007` | `0xE3A02008` | `CurrVer.rev` immediate inside `SetupMenuVersionUpCheck`: stored to `[r4+5]` (`0x404860A4`) and passed to the `%X.%02X%02X` log/string builder (`0x404860C0`). |
| **V3** | `0x40486228` (`0x486228`) | `0xE3530006` `cmp r3,#6` | `0xE3530007` | `0xE3530008` | the compared `CurrVer.rev` in the decision tree (`bls 0x4048624C` = `OlderVer`). |

The gate's struct writes are `[r4+3]=2` (`0x404860A0`), `[r4+5]=6`
(`0x404860A4`), `[r4+4]=0` (`0x404860AC`). **Only the rev byte changes**; major
and minor are untouched (they are `2,0` in both images). The gate matrix is
therefore the T-396 one: stock 6 refuses 6 and accepts 7/8; mod 7 refuses ≤7 and
accepts 8; revert 8 refuses ≤8. (This task does not re-validate the gate; the
words are asserted only so the census is anchored to the built images.)

**Why the gate is a reader at all.** The install gate's `CurrVer` is *not* read
from a global or from the embedded `FFSD_BRN`; it is the immediates above,
executed by the running APP. That is why V2/V3 had to be bumped, and why V1
alone would not have fixed the revert (T-392 §7.2).

---

## 3. The reference census

### 3.1 No code references the three sites or the running APP's `FFSD_BRN`

For each of `0x40000984` (block start), `0x40000995` (version-string start),
`0x400009A0` (rev digit), `0x40486094` and `0x40486228`, the check script scans
the entire slice for:

| scan class | hits |
|---|---|
| LDR-literal pool word equal to the VA (`xhalf.literal_refs`) | **0** each |
| raw 4-byte-aligned word equal to the VA | **0** each |
| `MOVW`+`MOVT` pair materializing the VA | **0** |
| `ADR` (`add`/`sub Rd,pc,#imm`) reaching the VA | **0** |

The FFSD block’s version string `v2.0x00.0x06` is also unique: the only
occurrence in the slice is the embedded block at `0x40000984`
(`N4.ffsd_version_string_unique`). **Consequence:** nothing in the APP reads the
running APP's own version block. The block's only consumer is the *candidate
file* parser, which reads the file bytes at container `0x8FE3D20 + 0x984` (the
same offsets in the file, reached through container header word `0x1C`):

* `FUN_405AE6E4` / `0x405AE6E4` and the duplicate inside `FUN_405AE02C`
  (`0x405AE02C`): open `H:\FW_TEMP.DAT`, read the first `0x20` bytes, seek to
  header word `0x1C`, read `0x1EFF` bytes, find `FFSD_BRN:`, check `KC36D10`,
  parse `v%X.0x%X.0x%X` (`0x40BE1056` = `"FFSD_BRN:"`; `0x40BAC252` =
  `"H:\\FW_TEMP.DAT"`).
* `0x4048A2F0` (the offer handler) calls the same verifier and the three parsed
  version getters `0x405AE370/380/390`.

**Negative scope:** this rules out direct address materialization, not computed
or register-indirect reads, and not a *copy* of the block made elsewhere (e.g.
by the boot stage before the APP). See §7.

### 3.2 Every other hard-coded copy of `(2,0,6)` in the APP

The bump touches V1/V2/V3 only. The APP contains four more static copies (plus
the getters), all with their own readers:

| # | copy | VA / words | source | readers | bumped? |
|---|---|---|---|---|---|
| C1 | V1/V2/V3 | §2 | container + gate | gate, offer (via file) | **yes** |
| C2 | `SetupMenuVersionUpCreator` | `0x4048683C mov r3,#2`, `0x4048682C mov r2,#6`, `0x40486828 mov r5,#0`; stores `[base+0x48]=2`, `[base+0x49]=0`, `[base+0x4a]=6`; formats `"2.0006"` at `base+0x50` with `%X.%02X%02X` (`0x40BABECE`) | `0x4048680C`, `Ui/Setup/ui_SetupMain.c`; registered indirectly (raw word `0x4048B098`) | writes the version-up context; logs `szCurrVer` (`0x40BAC01B`); the context is read by `ProcessUISetupGroup` (`0x404D7760/7B6C`, state bytes only) | **no** |
| C3 | `BTInterface_SendInfoToAPP_DscFwVersion` | `0x404CD034 mov r3,#2`, `0x404CD028 mov r3,#6`, `0x404CD024 mov r5,#0`; `%01X.%02X%02X` (`0x40BB80BC`) → `"2.0006"` | `0x404CD004`, `Ui/Wifi/ui_WifiInterface.c`; caller/tail branch `0x405B79D4` | the Bluetooth info dispatch; the phone app receives `2.0006` | **no** |
| C4 | early HCE boot log | `0x400DE1AC mov r2,#2`, `0x400DE1B0 mov r3,#0`, `0x400DE19C mov r6,#6`; `%s, HCE: v%x.%02x%02x HW VER:%d` (`0x40AF6D1E`) | `0x400DE17C` | the boot serial/log line | **no** |
| C5 | version getters | `0x400DE164 mov r0,#2`, `0x400DE16C mov r0,#0`, `0x400DE174 mov r0,#6` | shared getters | 64 direct call sites: EXIF, XMP, movie header, CLBT OSDs, SD log header, device-info dump, `COLDDATA.BIN` save, setup-format OSD (§4) | **no** |

**Bounded scan for further copies.** The loose MOV-immediate census
(`--scan`: every `mov rX,#0/2/6` within a 10-instruction window, 139 raw
clusters) was triaged against the nearby version strings. The version-semantic
clusters are exactly C1–C5 plus the three gate-side sites already known. Two
look-alikes were rejected: the flash worker's `mov r0,#2 / mov r1,#6 / mov r2,#0`
at `0x40485DE4` (arguments to the 0..0x2d command dispatcher `0x400BC690`, not a
version triple — no version string or format near it) and the register-config
triple at `0x405F6984..69AC` (calls to `0x400DD02C/0x400DDC2C`, no version
string). The scan is lexical and cannot prove the absence of computed copies; see
§7.

### 3.3 The parsers of the **running** APP's `FFSD_BRN`

None. The only `"FFSD_BRN:"` literal in the APP is at `0x40BE1056`, inside the
candidate-file parser. There is no second parser that opens `/dev/…` or a flash
region and looks for the signature; the running APP's embedded block is never
re-read. Its only role is to be *part of the FW1/APP image* that the updater
writes, i.e. it is the `NewVer` of the next install, not the `CurrVer` of the
running one.

---

## 4. The readers and the effect of 2,0,7 / 2,0,8

### 4.1 The install gate (intended)

`SetupMenuVersionUpCheck` (`0x40485F08`) is the only version **comparison** in
the held APP. It writes `CurrVer` from the major/minor/rev immediates into the caller's
context and compares the parsed `NewVer`. Both install callers gate on a zero
return (`0x40486B94`, `0x40498F60`, `0x40499060`). **Effect:** stock 6 refuses
6 and passes 7/8; mod 7 refuses ≤7 and passes 8; revert 8 refuses ≤8. This is
the intended, already-validated effect (T-392/T-393/T-396).

### 4.2 The version-up screen (the display the owner asked about)

The real UI chain is message-driven, not the debug `dosd` block T-392 corrected:

```
SetupMenuVersionUpHandler 0x40498A40
  r3 = [arg]; r2 = [r3+0x28]; r4 = [r2+4]      ; the menu context
  ... calls SetupMenuVersionUpCheck(path, r4, 0x2f) at 0x40498ECC/0x40499048
  ... dispatches drawers with r2 = [r3+0x28]   ; same message; drawer reads [r2+4]
```

The drawers read the **same struct the gate writes**, but only the major/minor
bytes:

| drawer | entry | reads | format | builds |
|---|---|---|---|---|
| Init | `0x4058E380` | `[ctx+3]` (CurrVer.major), `[ctx+4]` (CurrVer.minor) | `": %X.%02X"` (`0x40BDD4E2`) | `"2.00"` |
| VerMsg | `0x4058E69C` | `[ctx+3]`, `[ctx+4]` → `[ctx+7]` (NewVer.major), `[ctx+8]` (NewVer.minor) | `": %X.%02X -> %X.%02X"` (`0x40BDD503`) | `"2.00 -> 2.00"` |
| Done | `0x4058EFCC` | `[ctx+7]`, `[ctx+8]` | `"%X.%02X"` (`0x40BDD4E4`) | `"2.00"` |

**No drawer in the version-up family reads the rev bytes `+5`/`+9` or the
`CurrVer`/`NewVer` strings `+0xb`/`+0x13`** (`I12.no_rev_or_string_reads`; the
fail drawer prints only stage/error and a localized message id). The gate does
write the rev into `[ctx+5]` and the string `"2.0007"` into `[ctx+0xb]`
(`0x404860C0`), and the creator writes `"2.0006"` into the same context string,
but **no display reader of those strings was found**; the creator only logs
`szCurrVer`.

**Effect of the bump on this screen:** **none visible.** The current and new
lines remain `2.00` before and after (major/minor are not bumped). The owner's
expectation that “the mod's version screen would show 2.00.07” is **not
supported by the held code** for the version-up screen. If the owner's “version
screen” is a different UI element, it was not located (§7).

### 4.3 The offer screen (the one place the rev is visible)

`0x4048A2F0` (message `0xF6000031`) calls the container verifier
`0x405AE02C`, tests status `== 2` and the card flag, then formats

```
"Update to FW Ver.%x.%02x%02x"  (0x40BAC19E)
```

with the three parsed candidate-version getters `0x405AE370/380/390`. **Effect:**
the offer for the mod file is `Update to FW Ver.2.0007`; the revert file is
`2.0008`. This is the only rev-bearing string **in the normal firmware-update
flow**; the CLBT service OSD (§4.6) also prints `2.0006`, but it is not the
update flow. It reads the **candidate file**, not the running APP, so it changes
because V1 changed the file, not because V2/V3 changed the APP.

### 4.4 The Bluetooth / phone-app handshake

`BTInterface_SendInfoToAPP_DscFwVersion` (`0x404CD004`, `Ui/Wifi/ui_WifiInterface.c`):

```
0x404CD024  mov r5,#0
0x404CD028  mov r3,#6          ; rev
0x404CD02C  str r3,[sp,#4]
0x404CD030  str r5,[sp]        ; minor
0x404CD034  mov r3,#2          ; major
0x404CD040  ldr r2,=0x40BB80BC ; "%01X.%02X%02X"
0x404CD044  bl  snprintf
0x404CD0D8  log "pDscFwVersion->FirmwareRevision=%s"
```

The formatted `FirmwareRevision` is **`2.0006`**, placed into the DscFwVersion
info the camera sends to the phone app. The builder is selected by the
Bluetooth info dispatch (tail branch at `0x405B79D4`). **Effect:** after the
bump the handshake still reports **`2.0006`**. The app therefore sees an older
version than the gate installed. Compatibility consequence: the app may keep
offering the update (the file is newer, so this is the safe direction); no code
in the held APP compares the reported value with the gate's value. The app's own
comparison logic is external and **UNKNOWN**.

The WiFi/BLE firmware-update request path (`MSG_UI_WIFI_BLE_PREPARE_FW_UPDATE`,
`0x404DD8xx`) parses an `FWInfo` struct from the phone (`Type`, `ProductName`,
`FileName`, `FileSize`, `Version`) and logs `== FWInfo.Version=%s`
(`0x40BBB304`). That `Version` is the **phone-sent file version**, not the
camera's constant; no comparison with `CurrVer` was found in the handler window.
The `pConnectAppInfo->Application/MajorVersion` log (`0x40BB86C3`) is the phone
app's version, not the camera's.

### 4.5 PTP / USB device info

* **USB descriptors.** `0x400BB964` copies `"FUJIFILM"` and `0x400BB998` copies
  `"X-HF1"` into the HPD/USB info; there is no version string in that path.
* **PTP/IP strings.** The property map at `0x40234A8C` loads
  `A:\RO_RES\PTPIPSTR.TXT` through `0x4018D3AC`, which extracts the quoted
  strings. `PTPIP_MANUFACTURER` / `PTPIP_MODEL` / `PTPIP_DEVICE_VERSION` /
  `PTPIP_SERIALNUMBER` (`0x40B0DAB0..0x40B0DAE4`) are the **keys**; the values
  come from the file, not from the APP version constant. `USBSTR.TXT`
  (`0x40D7369C`) is the analogous USB string source.
* **Standard PTP `DeviceInfo`.** No builder in the APP slice writes the standard
  `DeviceInfo` `DeviceVersion` string from the APP constant (searched
  `DeviceVersion`, `GetDeviceInfo`, `V1.0`, `1.00`, `FirmwareVersion`; the only
  `V1.0.001` hit at `0x4000FCF8` is the FAT driver banner
  `"FAT20: V2.4.851"+"V1.0.001"`). The PTP/IP path is file-driven.

**Effect:** none from the bump; the PTP/USB strings are independent of V1/V2/V3.
**Residual:** the `PTPIPSTR.TXT` content and any standard PTP `DeviceInfo`
builder on the Linux/AMP side were not inspected (§7).

### 4.6 CLBT / calibration screens and the persisted `COLDDATA.BIN`

The getters `0x400DE164/16C/174` return `2/0/6`. They are read by:

| consumer | site | format / use | effect |
|---|---|---|---|
| CLBT OSD | `0x4058610C` (Ui/Clbt/ui_ClbtOsd.c) | `"Ver:%x.%02x%02x MODE:%x"` (`0x40BDC03B`) | `2.0006` unchanged |
| CLBT HCE lib | `0x405F6D4C` | `"Ver:%x.%02x%02x"` (`0x40C0823E`) | `2.0006` unchanged |
| CLBT record | `0x40518B38` (Ui/Clbt/ui_ClbtLib.c) | `"FW:%x.%04x, BarCode:%s"` (major/minor only) | `2.0000` unchanged |
| `COLDDATA.BIN` save | `0x40518C10` ← `0x405DAD24/2C/34` | `strh` getters to record `+4/+6/+8`, then write 0x400 bytes to `A:\RO_RES\COLDDATA.BIN` (`0x40C0366E`) | record keeps `(2,0,6)` |
| setup format OSD | `0x4058D310` (Ui/Setup/ui_SetupOsd.c) | `"%s Ver.%x.%01x"` / `"%s Ver.%x.%2.2x"` with `"X-HF1"` | `X-HF1 Ver.2.0` unchanged |

`COLDDATA.BIN` is persisted storage; a later calibration/Clbt init
(`0x405DAA2C → 0x405DAD44`) rewrites the record with the getter values. **Effect:**
the on-flash calibration record still carries `2.0.6` after the bump. If an
external calibration tool compares that record with the APP/gate version, the
mismatch is visible outside the held APP; no in-APP reader compares it (§5).

### 4.7 Metadata and logs fed by the getters

| consumer | site | format | built value | effect |
|---|---|---|---|---|
| playback EXIF view | `0x40441514` (`ViewExif_Init`) | `"Digital Camera %s Ver%x.%02x"` (`0x40B9CB62`) | `X-HF1 Ver2.00` | unchanged |
| XMP header | `0x4054E354` | `<firmversion>` `%02x.%02x` (`0x40BD1EF7`) | `2.00` | unchanged |
| movie `udta` | `0x4055F924` | `"%sV%x.%01x0"` (`0x40BD55BB`) | `X-HF1V2.00` | unchanged |
| SD log header | `0x4051620C` | `FWVER` + `"%02X%02X"` (`0x40BABED1`; key `0x40BC42FF`) | `0200` | unchanged |
| device-info dump | `0x40126A2C` | `"Version = %x.%04x\n"` (`0x40B01114`) | `2.0006` | unchanged |
| early HCE log | `0x400DE17C` | `"%s, HCE: v%x.%02x%02x HW VER:%d"` (`0x40AF6D1E`) | `HCE: v2.0006` | unchanged |

The EXIF/XMP/movie strings use major/minor only, so they would print `2.00` even
if the getter rev were bumped; the CLBT OSD/HCE lib and the device-info/early
logs print the full `2.0006`. All are **report/log/metadata only**; none gates a
flash, and none is compared with the gate value in the held APP.

### 4.8 Effect table (one line per reader)

| # | reader | value source | effect of 2,0,7 / 2,0,8 | class |
|---|---|---|---|---|
| 1 | `SetupMenuVersionUpCheck` (`0x40485F08`) | V2/V3 immediates | same-version refused; 7/8 pass the install gate | **gate (intended)** |
| 2 | version-up Init/VerMsg/Done (`0x4058E380/69C/EFCC`) | gate context `+3/+4`, `+7/+8` | **unchanged `2.00` / `2.00 -> 2.00`**; rev not displayed | display |
| 3 | offer (`0x4048A2F0`) | candidate file `FFSD_BRN` | **`Update to FW Ver.2.0007` / `.2.0008`** | display (file) |
| 4 | BT `DscFwVersion` (`0x404CD004`) | own immediates `2,0,6` | **reports `2.0006` unchanged** | phone-app handshake |
| 5 | WiFi/BLE FW request (`0x404DD8xx`) | phone-sent `FWInfo.Version` | not the camera version; no compare found | update request |
| 6 | USB descriptors (`0x400BB964/998`) | `FUJIFILM` / `X-HF1` | unchanged | PTP/USB |
| 7 | PTP/IP strings (`0x4018D3AC/0x40234A8C`) | `PTPIPSTR.TXT` | unchanged | PTP/IP |
| 8 | CLBT OSD / HCE lib (`0x4058610C/0x405F6D4C`) | getters | `2.0006` unchanged | service display |
| 9 | `COLDDATA.BIN` (`0x40518C10`) | getters | `(2,0,6)` unchanged | persisted record |
| 10 | EXIF/XMP/movie/SD-log (`0x40441514/0x4054E354/0x4055F924/0x4051620C`) | getters | `2.00` / `0200` unchanged | metadata |
| 11 | device-info dump / early log (`0x40126A2C/0x400DE17C`) | getters / immediates | `2.0006` unchanged | log |
| 12 | setup format OSD (`0x4058D310`) | getters | `X-HF1 Ver.2.0` unchanged | display |

**Two readers change: #1 (intended) and #3 (because it reads the candidate
file). Everything else keeps reporting 2.0.6/2.00.**

---

## 5. Does any reader compare two copies?

The only version **comparison** in the held APP is the numeric
`SetupMenuVersionUpCheck`: it compares the *candidate file's* parsed
`(major,minor,rev)` against its own V2/V3 immediates. It never compares its own
value with the creator copy, the BT copy or the getters. A direct-call census of
the getters (64 sites) and a search for calls to the gate (3 sites, all in the
menu state machine) found no additional comparison site. The card parser's
“CardHWVer / CamHWVer” check (`0x405AEBB4`) compares **hardware** version strings
from the container, not the firmware version, and is unrelated.

**So the inconsistency after the bump is report-only in the held APP:** the gate
believes `2.0.7`, while the BT handshake, the CLBT screens, `COLDDATA.BIN`,
EXIF/XMP/movie/SD-log and the boot log still say `2.0.6`/`2.00`. No APP reader
compares them, so no gate or flash decision changes. The risk is an **external**
consumer (phone app, PC software, calibration tool) that compares the reported
version with an update file or a stored record; that logic is outside the held
bytes.

**Negative scope:** literal/raw/MOVW/ADR scans and direct `BL` scans cannot rule
out computed or register-indirect reads, a copy made by another boot stage, or a
reader in the 61.5 % of the slice outside the validated index (the index records
direct `BL`/`BLX(imm)` edges only).

---

## 6. Why the owner's “the version screen shows 2.00.07” premise is not met

The version-up screen builds its current/new lines from **major and minor only**
(`+3/+4`, `+7/+8`); the rev bytes `+5/+9` are written by the gate/creator but
never read by any drawer. The only rev-bearing string in the update flow is the
offer line, which reads the **candidate container**; the CLBT service OSD also
prints `2.0006` (§4.6). Therefore:

* the mod's firmware-update screen still shows `2.00 -> 2.00` (unchanged);
* the offer, when the mod file is on the card, shows `Update to FW Ver.2.0007`;
* the phone app is told `2.0006` by the BT handshake.

If the owner's “version screen” is a different UI element (e.g. a Setup/About
page not in the version-up family), it was not located; see §7. The visible
consequence the owner can check is the **offer line**, not the current-version
line.

---

## 7. Bounded negatives, blind spots, and what the suite does not cover

| Negative / unknown | Exact scope | Blind spots |
|---|---|---|
| No address reference to the running APP's `FFSD_BRN` or the gate sites | whole 14,910,464-byte slice; LDR-literal, raw word, MOVW/MOVT, ADR | computed/register-indirect reads; a copy made by another boot stage; the 61.5 % outside the validated index |
| No version comparison besides the gate | whole slice; direct `BL` to the gate (3) and to the getters (64) | indirect dispatch, function pointers, other cores/stages |
| The version-up screen does not display the rev | the seven version-up drawer extents; every `ldrb/ldr` with offsets `0x5/0x9/0xB/0x13` | UI resource/font layer; the framework could copy the context string elsewhere (no such reader found); the drawer→OSD rendering was not traced to pixels |
| BT handshake reports `2.0006` | `0x404CD004` + its dispatch tail branch `0x405B79D4` | the caller table that selects the BT info record; the phone app's receive/compare logic |
| PTP/USB strings are file-driven | `0x400BB9xx`; `0x4018D3AC/0x40234A8C`; `PTPIPSTR.TXT`/`USBSTR.TXT` paths | `PTPIPSTR.TXT`/`USBSTR.TXT` contents were not extracted or inspected (approval needed); a standard PTP `DeviceInfo` builder on the Linux/AMP side is out of the APP slice |
| `COLDDATA.BIN` keeps `2,0,6` | `0x40518C10`, `0x405DAD24..44` | the calibration tool / Linux reader of the record; the Clbt path's guards (T-061/T-211) were cited, not re-derived |
| “Other copies” complete | loose MOV-triple scan (139 raw clusters) triaged by nearby version strings | computed copies, data tables, compressed resources, other instruction modes, the unindexed 61.5 % |
| The camera's installed build | not read here | the held APP is 2.00.06; the device's installed APP is attested stock, not re-read (T-392/T-393) |

**Single biggest ambiguity:** **which on-screen element the owner calls the
“version screen”.** The held code has two distinct version displays: the
version-up screen (major/minor only, unchanged) and the offer line (candidate
file, shows the rev). If the owner means a third page, it was not located. This
does not change the gate result, but it changes what the owner will see after the
flash: the current-version line will still read `2.00`.

**Second ambiguity:** the phone app's comparison policy. The camera will report
`2.0006` after the mod; whether the app uses that to decide anything is outside
the held bytes.

---

## 8. Evidence matrix (claim → primary evidence)

| ID | Claim | Evidence (site / word / instruction) | Grade |
|---|---|---|---|
| T395-C1 | Slice identity | recomputed size/SHA (`A1/A2`) | CONFIRMED |
| T395-C2 | V1/V2/V3 words and the bump | `0x400009A0 '6'`, `0xE3A02006`, `0xE3530006`; stores `0x404860A0/A4/AC` | CONFIRMED |
| T395-C3 | No address reference to the running block or gate sites | literal/raw/MOVW/MOVT/ADR scans = 0 (`C1–C4`) | CONFIRMED |
| T395-C4 | The gate has three direct callers | `bl` at `0x40486B8C`, `0x40498ED0`, `0x40499048` (`C5`) | CONFIRMED |
| T395-C5 | FFSD is parsed from the candidate file | `0x40BE1056 "FFSD_BRN:"`, `0x40BAC252 "H:\\FW_TEMP.DAT"`; T-392 parser | CONFIRMED |
| T395-C6 | Creator copy `(2,0,6)` + `2.0006` string | `0x4048683C/2C/28`, stores `+0x48/+0x49/+0x4a`, `%X.%02X%02X`, log `szCurrVer` | CONFIRMED |
| T395-C7 | BT copy `(2,0,6)` → `2.0006` to the app | `0x404CD034/28/24`, `%01X.%02X%02X`, `pDscFwVersion->FirmwareRevision` | CONFIRMED |
| T395-C8 | Early log copy `(2,0,6)` | `0x400DE1AC/B0/9C`, `%s, HCE: v%x.%02x%02x HW VER:%d` | CONFIRMED |
| T395-C9 | Getters = `2/0/6`; 64 direct callers | `0x400DE164/16C/174`; `N1` | CONFIRMED |
| T395-C10 | Version-up screen reads only major/minor | `0x4058E3C4/C0`, `0x4058E6E0/DC/E8/F4`, `0x4058F010/0C`; `I12` no `+5/+9/+B/+13` reads | CONFIRMED (bytes); rendering PROVISIONAL |
| T395-C11 | Offer reads the candidate version and shows the rev | `0x40BAC19E`; getters `0x405AE370/380/390` at `0x4048A454/45C/464` | CONFIRMED |
| T395-C12 | `COLDDATA.BIN` keeps `2,0,6` | `0x40518C14/1C/20`, path `0x40C0366E`, getters at `0x405DAD24/2C/34` | CONFIRMED |
| T395-C13 | Metadata/log consumers keep `2.00`/`2.0006` | format strings and getter call sites in §4.7 | CONFIRMED |
| T395-C14 | PTP/USB strings are file-driven | `0x40D736DF` / `0x40D7369C`; loaders `0x4018D394/0x40234AB8` | CONFIRMED (paths) |
| T395-C15 | No in-APP comparison of the copies | direct `BL` census; gate callers; getter callers | CONFIRMED (bounded) |

**Proposed canonical wording (for the lead; nothing promoted here):**

> The 2.00 APP carries five independent copies of the `(2,0,6)` version: the
> embedded `FFSD_BRN` block (V1), the install-gate immediates (V2/V3), the
> version-up creator, the Bluetooth `DscFwVersion` builder, and the
> `0x400DE164/16C/174` getters. The T-396 bump changes only V1/V2/V3. The
> install gate and the offer line (which reads the candidate file) change; the
> version-up screen still shows `2.00` (it reads only major/minor), and the
> Bluetooth handshake still reports `2.0006` to the phone app. No in-APP reader
> compares the copies.

---

## 9. Reproduction

```sh
# 129 checks, 0 failed, exit 0; deterministic
python3 -I -B scripts/disassembly/t395_currver_readers.py

# optional: the loose MOV-triple census (informational, ~40 s)
python3 -I -B scripts/disassembly/t395_currver_readers.py --scan
```

Orientation only (Capstone), not part of the check suite:

```python
import sys; sys.path.insert(0, 'scripts/analysis')
import xhalf
app = xhalf.load_slice('app')
for va in (0x40486090, 0x40486820, 0x404CD020, 0x400DE190,
           0x4058E3B0, 0x4058E6D0, 0x4058EFE0):
    print(hex(va), app.decode_word(va))
```

No firmware was executed, extracted or written; the original and extracted
files were opened read-only. No Linear/Notion record, ledger, or other agent's
report/script was modified.

---

## 10. Handoff

* **Report:** this file.
* **Script:** `scripts/disassembly/t395_currver_readers.py` (129 checks, 0 failed;
  deterministic default-run stdout SHA-256 `4bad9bd8…ad470`).
* **Reader list:** §4.8 (12 readers; 2 change, 10 unchanged).
* **Headline:** **the Bluetooth/phone-app handshake reports `2.0006` from its own
  immediates and is not bumped; the version-up screen shows only `2.00` (rev not
  displayed).** The only rev-bearing string in the update flow is the offer line
  (`Update to FW Ver.2.0007/2.0008`), which reads the candidate file; the CLBT
  service OSD still prints `2.0006`.
* **Single biggest ambiguity:** which on-screen element the owner calls the
  “version screen”; the held code has the version-up screen (`2.00`, unchanged)
  and the offer (`2.0007`, changed). A third page was not located.
* **Single best next experiment (static):** resolve the UI framework's
  drawer-registration/table entry for the Setup version/About page and check
  whether it reads the context string at `+0xb`; or, if the owner wants
  consistency, decide whether to bump the creator (`0x4048682C`), the BT
  builder (`0x404CD028`) and the getters (`0x400DE174`) as well — each is a
  separate, declared P7/P8 edit with its own image-sum delta.
