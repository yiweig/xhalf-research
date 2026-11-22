# T-159 — APP debug-shell command-table census and composition trace

**Task:** `T-159` (`disassembly-analyst`) · **Date:** 2026-11-22 · **Charter:** owner
blanket offline-analysis permission (2026-11-22, recorded on Linear XHF-13). Offline,
read-only static analysis only. No device, USB, network, emulation or firmware execution.
`firmware/` was not modified; nothing was extracted; the UPD slice was not opened; the
legacy `fujifilm-firmware-playground` repository was not read. This report is
**investigative and not promoted** — the lead decides grades after independent validation.

**Question.** Enumerate the true membership of the APP debug-shell command table behind the
dispatcher `0x4067880C` / `[0x412C702C]`, and determine whether any entry reaches (a) an
execution primitive, (b) the USB personality / loader state machine, or (c) the UPD monitor
/ boot-file command.

---

## 0. Bottom line and fork grades

1. **The table has 136 slots, not 115.** The dispatcher walks `0x88` records of stride
   `0xC`; slots 0–134 are populated and slot 135 is a terminator (empty name/help, handler
   `0`). The row at `0x40E18028` is `{"wifi","Deb_WiFiTest",0x4067D380}` and its
   **0-based index is 115** — the "115-entry table" figure in the delegation is the `wifi`
   row index, not the row count (**T159-C1/C2**).
2. **Nineteen of the 135 populated rows are single-`bx lr` no-op stubs** in the contiguous
   block `[0x4066C160,0x4066C1AC)` (including `bt`, `iperf`, `ping`, `mfi`, `nfc*`, `sleep`,
   `mkp`) (**T159-C4**). The shell is overwhelmingly a diagnostic surface.
3. **(b) is reached directly from the shell: `sys 4`.** Row 111 `sys`
   (`Deb_System`, `0x40673548`) case 4 (`0x40673780`) executes
   `sp5kUsbModeSet(4)` (`0x4038D6D0`) + `sp5kUsbStart(1)` (`0x4038D764`) after loading the USB ID/string resource (`sp5kResourceFileLoad(0x50,"USBTEST.TXT")` → `0x4018B960`, which reads `USB_VENDOR_ID`/`USB_*_PRODUCT_ID` from `A:\RO_RES\USBSTR.TXT`). Mode 4 maps to
   USBTARGET index 0 (`map = FF 03 01 02 00 01 04`), i.e. the slot-0 loader/Clbt state
   machine `0x401E1280` (**T159-C6/C7**, DIRECT; the personality→slot mapping is
   validated T-081).
4. **(a) is not reached directly.** No shell handler body contains a `B`/`BL`/`BLX(imm)`
   branch or a literal-pool pointer to the state-6 body `0x401E1F40`, the stub executor
   `0x401EB1EC` or the static stub `0x401ED070`. The only route is
   `mode 4` → slot-0 state machine → **host** USB vendor requests `0x4F1..0x4F7` → state 6
   → `memcpy(0x3F000000,…)` → stub executor → `blx` (**T159-C9**, scoped negative;
   L7 INDIRECT-RESOLVED).
5. **(c) is not reached.** No APP shell row names or reaches an updater/boot-file command.
   The closest candidate is `kdeb 2` (row 80, `0x40676710`), which logs the literal intent
   `sp5kSystemCfgSet(SP5K_SYS_HALT_OPERAT_CFG, SP5K_SYS_HALT_GOTO_CMDLINE, (UINT32)4000000, 0)`
   and calls `0x400BBF50(0x11,1,0x3D0900,0)`; the config consumer is a data-driven
   dispatcher and is **INCONCLUSIVE** here (**T159-C11**).
6. **Composition verdict: PASS-composition-found on the (b) criterion.** The host-facing
   EUC lane can execute the string `sys 4` through the same dispatcher (T-143, DIRECT
   static), so the *console* is no longer needed to arm the mode-4 loader personality.
   The remaining link to *attacker bytes at the `blx`* is the host's own USB vendor-request
   sequence (`0x4F1`/`0x4F7`) — host-side, not console-side, but runtime-delivered and not
   demonstrated on a device. The specific UPD-console gate named in the delegation is not
   closed by an APP entry; a **different, shorter** composition is opened instead.

| Fork | Grade |
|---|---|
| `PASS-composition-found` (entry reaches (a)/(b)/(c)) | **PASS for (b)** via `sys 4`; also `clbt`/`DPC` reach the mode setter |
| `PASS-none` (diagnostic-only surface) | **Not the case** — the shell has a personality-selection path |
| `INCONCLUSIVE` (data-driven entries) | `kdeb 2` → `sp5kSystemCfgSet(0x11,…)`; `dm` generic message injector |

---

## 1. Provenance, reproduction, address model

| Item | Value |
|---|---|
| Container | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (context) |
| APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` = container `[0x8FE3D20,0x9E1C120)` |
| APP size / SHA-256 | **14,910,464 B** (`0xE38400`) / `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` (**recomputed**, matches the charter) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` (**recomputed**) |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice verification, branch/literal primitives); Capstone **5.0.7** ARM/LE for listing only; every asserted word/operand re-derived by the independent helpers in `t159_census.py` / `t159_compose.py`. REA not used (Ghidra provider unconfigured; not needed). |
| Reproduction | `python3 scripts/disassembly/t159_census.py --inventory` → **83 PASS, 0 FAIL, exit 0**; `python3 scripts/disassembly/t159_compose.py` → **119 PASS, 0 FAIL, exit 0**. Both deterministic (two consecutive runs byte-identical) and fail closed (exit 2) on a slice size/hash mismatch before decoding a word. |

**Address model.** `VA = 0x40000000 + slice_offset` (**PROVISIONAL-strong**; physical load
address UNKNOWN). Every range is **end-exclusive**. Absolute container offset =
`0x8FE3D20 + slice_offset`. All VAs in this report are image-local under this mapping.

**Tool limitations recorded.** The walker follows ARM control flow only (all 135 handlers
are ARM; the table stores even addresses). It resolves `ldr pc,[pc,rX,lsl#2]` tables up to
64 entries and `ldr pc,[pc,#imm]`. It does **not** follow `mov pc, rX`, `add pc, pc, …`
(jump tables of that shape), computed `blx rX`, `movw/movt`-formed pointers, or runtime
registration. Closure depth is 3, per-function cap 3000 instructions, closure cap 400
functions. A handler that falls through into data is bounded, not proven.

---

## 2. Method (what was done, in order)

1. **Enumerate mechanically.** Re-derive the dispatcher's table arithmetic from its raw
   words, then read all 136 `{name, help, handler}` records out of the slice. No handler was
   named from the function index; names/help come from the table's own string pointers.
2. **Triage cheaply.** Per handler: a bounded recursive ARM disassembly collecting direct
   call targets and literal-pool strings; classify no-op stubs, log-only stubs, and
   subsystem families.
3. **Deep-trace only the composition-relevant candidates.** Build a depth-3 direct-call
   closure per handler and test membership in the named primitive set; separately decode
   every `BL 0x4038D6D0` (USB mode setter) in the whole image and its immediate `r0`
   argument; then trace `sys 4`, `clbt`, `DPC`, `kdeb 2` instruction by instruction.
4. **Grade links and state blind spots.** Direct edges are asserted word-by-word; the
   personality→slot-0 mapping is cited from validated T-081; runtime/persistent claims are
   marked PROVISIONAL or INCONCLUSIVE.

---

## 3. Table geometry (T159-C1)

The dispatcher `0x4067880C` (`[0x4067880C, 0x40679210)`, Ghidra extent) contains:

| VA | Word | Meaning |
|---|---|---|
| `0x40678828` | `E59FAE0C` | `ldr sl,[pc,#0xe0c]` → pool `0x4067963C` = `0x40E17AC4` |
| `0x4067883C` | `E59A1000` | `ldr r1,[sl]` — name at `+0` |
| `0x4067884C` | `E59A3008` | `ldr r3,[sl,#8]` — handler at `+8` (zero-handler guard) |
| `0x40678858` | `E59F3DE0` | `ldr r3,[pc,#0xde0]` → pool `0x40679640` = `0x40E17AC0` |
| `0x4067885C` | `E3A0200C` | `mov r2,#0xc` (stride) |
| `0x40678860` | `E0283892` | `mla r8,r2,r8,r3` (`0x40E17AC0 + 12·i`) |
| `0x40678870` | `E598300C` | `ldr r3,[r8,#0xc]` = record `i` handler (`sl_i+8`) |
| `0x40678880` | `E12FFF33` | `blx r3` |
| `0x4067888C` | `E3580088` | `cmp r8,#0x88` (136 slots) |
| `0x40678890` | `E28AA00C` | `add sl,sl,#0xc` |

**Record layout:** 12 bytes `{name@+0, help@+4, handler@+8}`; slot `i` at
`0x40E17AC4 + 12·i`; a 4-byte header `0x00010101` at `0x40E17AC0`. The `wifi` row is slot
**115** (`0x40E17AC4 + 1380 = 0x40E18028`) and the loop bound covers slots 0–135.

**Source ranges (end-exclusive).** Table data (header + 136 slots):
VA `[0x40E17AC0, 0x40E18124)` = slice offsets `[0xE17AC0, 0xE18124)` = container
`[0x9DFB7E0, 0x9DFB844)` of `FPUPDATE.DAT`. The `wifi` slot is VA
`[0x40E18028, 0x40E18034)` = container `[0x9DFB748, 0x9DFB754)`.

**Why the helper/name split matters:** `name` and `help` are usually the same pointer, but
not always (e.g. slot 30 `pg`/`Pg`, slot 55 `gpio`/`Gpio test Command`, slot 111
`sys`/`Deb_System`). Lookup uses only `name` (`strcmp`, `0x40021768`).

---

## 4. Full table inventory (T159-C2/C3/C4/C5)

Slot 135 is a terminator: name/help point to the empty string `0x40CDFED6`, handler `0`.
135 rows are populated. **Duplicate names:** `mtr` at slots 25 and 32 (same handler
`0x40677970`), `test_Halation` at slots 7 and 18 (same handler `0x40686968`). Because the
dispatcher takes the first `strcmp` match and never unlinks rows, the later duplicates are
**unreachable by name**. Role text is evidence-derived (help string + the handler's own
strings/callees), not a decompiler name; treat roles as PROVISIONAL except where the row is
a no-op stub or where a specific primitive is cited in §5–§7.

| # | name | help | handler | one-line role (evidence) |
|---:|---|---|---|---|
| 0 | `abcv_print_times` | `abcv_print_times` | `0x4053EF3C` | ABC-V blur/colorshift timing printout |
| 1 | `print_pose` | `print_pose` | `0x4066C324` | pose log printout |
| 2 | `abcv_printmsg` | `abcv_printmsg` | `0x4053EE50` | log-only message printer (only callee is the log helper) |
| 3 | `set_blurlevel` | `set_blurlevel` | `0x40540AE0` | sets ABC-V blur level (6 instructions, no call) |
| 4 | `set_flag_stillmode` | `set_flag_stillmode` | `0x40685230` | sets a still-mode flag (7 instructions, no call) |
| 5 | `set_flag_videomode` | `set_flag_videomode` | `0x40685244` | video-mode CV pattern test (1053 insns; A:/RO_RES/CV_PATTERNS_PV) |
| 6 | `test_fullrange` | `test_fullrange` | `0x40685268` | full-range YUV test (D:/DCIM image pairs) |
| 7 | `test_Halation` | `test_Halation` | `0x40686968` | halation image test |
| 8 | `test_Blur` | `test_Blur` | `0x40685A74` | blur image test |
| 9 | `test_Colorshift` | `test_Colorshift` | `0x40685904` | colorshift image test |
| 10 | `test_Mirror` | `test_Mirror` | `0x40685E80` | mirror image test |
| 11 | `test_colortransform` | `test_colortransform` | `0x40686178` | colour-transform image test |
| 12 | `test_shading` | `test_shading` | `0x40685740` | shading image test |
| 13 | `test_Blend` | `test_Blend` | `0x40685584` | blend image test |
| 14 | `test_HalfCamera_Vertical` | `test_HalfCamera_Vertical` | `0x40685FD0` | half-camera vertical image test |
| 15 | `test_Pinhole` | `test_Pinhole` | `0x40685364` | pinhole image test |
| 16 | `test_SuperBlur` | `test_SuperBlur` | `0x40685D30` | super-blur image test |
| 17 | `test_SoftFocus` | `test_SoftFocus` | `0x40685BD0` | soft-focus image test |
| 18 | `test_Halation` | `test_Halation` | `0x40686968` | **duplicate** halation row (unreachable: first strcmp match wins) |
| 19 | `test_Miniature` | `test_Miniature` | `0x40686788` | miniature image test |
| 20 | `test_DynamicTone` | `test_DynamicTone` | `0x40686868` | dynamic-tone image test |
| 21 | `test_addyuv` | `test_addyuv` | `0x406863C0` | adds a YUV file to the image pool |
| 22 | `test_addyuv_rand` | `test_addyuv_rand` | `0x406865A8` | adds random-noise YUV |
| 23 | `timeout` | `timeout` | `0x406769F0` | boot/idle timeout query |
| 24 | `delay` | `delay` | `0x40677A98` | ms/us delay helper |
| 25 | `mtr` | `mtr` | `0x40677970` | lens-motor driver debug (815 insns) |
| 26 | `nfcrw` | `nfcrw` | `0x4066C170` | `bx lr` — **no-op stub** |
| 27 | `nfcirq` | `nfcirq` | `0x4066C174` | `bx lr` — **no-op stub** |
| 28 | `i2cw` | `i2cw` | `0x40677A3C` | I2C write (spca6500 dev_init strings) |
| 29 | `i2cr` | `i2cr` | `0x406779E0` | I2C read |
| 30 | `pg` | `Pg` | `0x4066C16C` | `bx lr` — **no-op stub** |
| 31 | `lens` | `lens` | `0x406779A8` | lens / Clbt debug (843 insns) |
| 32 | `mtr` | `mtr` | `0x40677970` | **duplicate** lens-motor row (unreachable) |
| 33 | `ois` | `ois` | `0x4066C30C` | OIS status/log |
| 34 | `eis` | `eis` | `0x4066C2F4` | EIS status/log |
| 35 | `af` | `af` | `0x40677954` | AF status/log |
| 36 | `sio` | `sio` | `0x40677948` | SIO register debug |
| 37 | `key` | `key` | `0x40671A28` | key/GPIO read (ORs 0xF0000000 into the address) |
| 38 | `dispclk` | `dispclk` | `0x40677924` | display clock query |
| 39 | `raw` | `raw` | `0x406769A0` | raw capture enable/disable |
| 40 | `yuv` | `yuv` | `0x40676950` | YUV capture enable/disable |
| 41 | `snapstae` | `snapsate` | `0x40677920` | prints capture-task states |
| 42 | `pbstate` | `pbstate` | `0x4067791C` | 2-instruction state getter |
| 43 | `senw` | `senw` | `0x4066C178` | `bx lr` — **no-op stub** |
| 44 | `pvvga` | `pvvga` | `0x406765D8` | Pv mode switch (sp5k_modesw.c) |
| 45 | `pvaf` | `pvaf` | `0x406765B0` | Pv mode switch (sp5k_modesw.c) |
| 46 | `pv720` | `pv720` | `0x40676588` | Pv mode switch (sp5k_modesw.c) |
| 47 | `type` | `type` | `0x40679BA4` | type query |
| 48 | `aem` | `aem` | `0x40676A14` | AE mode (sp5k_ae_api.c) |
| 49 | `awbm` | `awbm` | `0x40676A20` | AWB mode (sp5k_awb_api.c) |
| 50 | `flip` | `flip` | `0x4066C17C` | `bx lr` — **no-op stub** |
| 51 | `cold` | `cold` | `0x406777EC` | cold-boot file copy/restore (D:\…) |
| 52 | `mpv` | `mpv` | `0x40677788` | Pv mode switch (sp5k_modesw.c) |
| 53 | `gmdump` | `gmdump` | `0x4066C180` | `bx lr` — **no-op stub** |
| 54 | `cec44` | `cec44` | `0x406776CC` | CEC test |
| 55 | `gpio` | `Gpio test Command` | `0x40677508` | GPIO test |
| 56 | `capcfg` | `capcfg` | `0x40676928` | capture config |
| 57 | `mode` | `mode` | `0x406734BC` | sp5kMode get/set |
| 58 | `vqawb` | `Awb Debug Func` | `0x402CCA48` | AWB debug function |
| 59 | `vqae` | `Ae Debug Func` | `0x402465D4` | AE debug function |
| 60 | `vqlsc` | `CalibLsc_DebugFunc` | `0x405DF19C` | LSC calibration debug; `do_cmd` copies LSCIQ.BIN to C:/D: (fixed string) |
| 61 | `vqiq` | `Ae Debug Func` | `0x401F6E64` | IQ debug function |
| 62 | `vfunc` | `vfunc` | `0x4067AA28` | image-processing function selector |
| 63 | `ui` | `ui mode cmd` | `0x40678058` | UI mode command |
| 64 | `music` | `Music cmd` | `0x40677DC4` | music/WAV playback |
| 65 | `playwav` | `Gain test cmd` | `0x40677C8C` | WAV gain test |
| 66 | `tup` | `tup test cmd` | `0x4067738C` | TUP test |
| 67 | `tup_st` | `tup_st test cmd` | `0x405E8EA0` | TUP ST1633I test |
| 68 | `vt` | `video test cmd` | `0x40676A2C` | video test (D:/PV000.YUV) |
| 69 | `nrw` | `Deb_NRWTest` | `0x4066C184` | `bx lr` — **no-op stub** |
| 70 | `vs` | `video Sample code` | `0x4067B2B0` | video sample code (1921 insns) |
| 71 | `ltype` | `language switch` | `0x40673E40` | language switch; writes COLDDATA.BIN |
| 72 | `dosd` | `osd command` | `0x4066C888` | OSD command (3000 insns; huge OSD string table) |
| 73 | `pt` | `painter test Command` | `0x4066C2E4` | painter test |
| 74 | `senwr` | `Sensor Reg WR` | `0x4066C2D4` | sensor register write |
| 75 | `v3a` | `View 3A` | `0x4060FEDC` | view 3A |
| 76 | `flash` | `Flash Debug Func` | `0x40611780` | flash (strobe) timing debug |
| 77 | `sensor` | `Deb_SensorModeSwitch` | `0x40679AAC` | sensor mode switch |
| 78 | `cap` | `Deb_CaptureStill` | `0x406799F4` | capture still |
| 79 | `ssmd` | `Deb_ssmd` | `0x40676600` | sensor-mode display |
| 80 | `kdeb` | `kdeb` | `0x40676710` | system-halt config debug; names `SP5K_SYS_HALT_GOTO_CMDLINE` (INCONCLUSIVE) |
| 81 | `pvrawsize` | `Deb_PvRawSizeSet` | `0x406764F4` | set Pv RAW size |
| 82 | `pvrawsave` | `Deb_PvRawSave` | `0x406764A8` | save Pv RAW |
| 83 | `pvyuvsave` | `Deb_PvYUVSave` | `0x406764A4` | save Pv YUV |
| 84 | `tfa` | `Deb_TFAFTest` | `0x4066C2C8` | TFAF test |
| 85 | `menu` | `Deb_MenuFunc` | `0x40675A78` | menu/music UI test |
| 86 | `fd` | `Deb_FaceFind` | `0x40675100` | face-detection test |
| 87 | `lmv` | `Sample_PvLocalMv` | `0x4066C188` | `bx lr` — **no-op stub** |
| 88 | `alctest` | `Deb_ALC_Test` | `0x40677FD4` | ALC test |
| 89 | `filter` | `Deb_HW_Filter` | `0x40680138` | HW filter |
| 90 | `rdgain` | `Deb_HW_RDGain` | `0x40678544` | audio/HDMI gain (MIXER0) |
| 91 | `rpgain` | `Deb_HW_PGain` | `0x4067859C` | audio/HDMI gain (MIXER0) |
| 92 | `rzgain` | `Deb_HW_RZGain` | `0x406784AC` | audio/HDMI gain (MIXER0) |
| 93 | `mic` | `Deb_HW_MicTest` | `0x40674F18` | mic / ALC test |
| 94 | `ctm` | `ctm` | `0x4067990C` | capture timing |
| 95 | `vtm` | `vtm` | `0x406799AC` | video timing |
| 96 | `gfd` | `GetCardSystemParam` | `0x40672F2C` | card system-parameter dump (D:/TF_System_param.csv) |
| 97 | `ot` | `Deb_ObjectTracking` | `0x4066C18C` | `bx lr` — **no-op stub** |
| 98 | `led` | `Deb_Led` | `0x40676E14` | LED test (1333 insns) |
| 99 | `gest` | `Deb_Gesture` | `0x4066C190` | `bx lr` — **no-op stub** |
| 100 | `mount` | `Deb_Mount` | `0x4067985C` | mount / dismount media |
| 101 | `sleep` | `Deb_PowerSaveStandby` | `0x4066C194` | `bx lr` — **no-op stub** |
| 102 | `ss` | `Deb soft select` | `0x4066C1E4` | soft-select getter |
| 103 | `ddsp` | `Deb DualDisplay` | `0x406745E4` | dual display |
| 104 | `eyesen` | `Deb EyeSensorTest` | `0x40674384` | eye-sensor test |
| 105 | `lcd` | `Deb LCD` | `0x40674D0C` | LCD test |
| 106 | `mdispdev` | `MonitorDispDev` | `0x4066C198` | `bx lr` — **no-op stub** |
| 107 | `mosdtest` | `MonitorOsdTest` | `0x406741B4` | monitor OSD test |
| 108 | `cmd1` | `CS command Test` | `0x4066C1AC` | log-only CS command test |
| 109 | `mvol` | `Deb_MusicVolum` | `0x4066C19C` | `bx lr` — **no-op stub** |
| 110 | `mkp` | `Deb_MakeUp` | `0x4066C1A0` | `bx lr` — **no-op stub** |
| 111 | `sys` | `Deb_System` | `0x40673548` | system debug: dump; mode switch; **USB loader arm (case 4)**; power-off (11); COLDDATA (36/37) |
| 112 | `crg` | `Charger_Test` | `0x4067337C` | charger test |
| 113 | `mix` | `Deb_MixMedia_Test` | `0x4066C1A4` | `bx lr` — **no-op stub** |
| 114 | `dm` | `Deb_Message` | `0x4067322C` | internal-message injector (op/index/value; MFT Clbt read/write opcodes) |
| 115 | `wifi` | `Deb_WiFiTest` | `0x4067D380` | relay to the Linux WiFiMonitor CLI (`Deb_WiFiTest`) |
| 116 | `bt` | `Deb_BTTest` | `0x4066C160` | `bx lr` — **no-op stub** |
| 117 | `mfi` | `Deb_MFI` | `0x4066C1A8` | `bx lr` — **no-op stub** |
| 118 | `iperf` | `Deb_iperfTest` | `0x4066C164` | `bx lr` — **no-op stub** |
| 119 | `ping` | `Deb_PingTest` | `0x4066C168` | `bx lr` — **no-op stub** |
| 120 | `net_test` | `Deb_NetTest` | `0x40671E20` | SD/network throughput test |
| 121 | `batt` | `Deb_BatteryStatusUpdate` | `0x406717CC` | battery status |
| 122 | `t` | `Deb_TestCMD` | `0x40673030` | generic test command (9 cases; capture/AHD/IQ file copy) |
| 123 | `DPC` | `DPC_Debug` | `0x4051D24C` | DPC debug; writes FgUsbMode (+0x6A) and starts/stops USB |
| 124 | `clbt` | `ClbtCommand` | `0x40522BA8` | hidden engineering shell: boottype / usbmode / reboot / dbg* / … |
| 125 | `CcLogic` | `Deb_CcLogic` | `0x40678608` | CC-logic register access |
| 126 | `Silego` | `Deb_Silego` | `0x406782C8` | Silego PMIC / aperture access |
| 127 | `pmic` | `Deb_Pmic` | `0x40672E34` | PMIC register dump |
| 128 | `FlashLed` | `Deb_FlashLed` | `0x40672A24` | flash-LED test |
| 129 | `Gyro` | `Deb_Gyro` | `0x406780A4` | gyro test |
| 130 | `LensSYS` | `Deb_LensSYS` | `0x4067293C` | lens-system test |
| 131 | `filmcam_test` | `Deb_FilmCamTest` | `0x40671A5C` | film-camera test |
| 132 | `gs` | `Deb_Gsen` | `0x40671594` | G-sensor test |
| 133 | `act` | `Deb_ActLog` | `0x4066C544` | activity-log simulation (3000 insns) |
| 134 | `log_test` | `Deb_DscLogTest` | `0x4066C44C` | DSC log-format test |
| 135 | *(empty)* | *(empty)* | `0x00000000` | **sentinel** (loop bound 0x88) |

---

## 5. Triage summary and the composition-relevant rows

**No-op stubs (19):** slots 26 `nfcrw`, 27 `nfcirq`, 30 `pg`, 43 `senw`, 50 `flip`,
53 `gmdump`, 69 `nrw`, 87 `lmv`, 97 `ot`, 99 `gest`, 101 `sleep`, 106 `mdispdev`,
109 `mvol`, 110 `mkp`, 113 `mix`, 116 `bt`, 117 `mfi`, 118 `iperf`, 119 `ping` — every
handler address in `[0x4066C160,0x4066C1AC)` is the single word `E12FFF1E` (`bx lr`).
The command *names* are present and reachable; the behaviour is absent in this image.

**Log-only stub:** slot 2 `abcv_printmsg` calls only `0x40004064`.

**Canonical families:** image-processing `test_*` (slots 6–22), sensor/optics
(`lens`, `mtr`, `ois`, `eis`, `af`, `sensor`, `ssmd`), capture/storage (`raw`, `yuv`,
`cap`, `mount`, `net_test`, `gfd`), UI/audio/display (`ui`, `music`, `playwav`, `lcd`,
`ddsp`, `menus`), registers (`i2c*`, `gpio`, `pmic`, `CcLogic`, `Silego`, `senwr`),
and the engineering shells below.

**Composition-relevant rows (depth-3 direct-call closure):**

| slot | name | handler | closure flags |
|---:|---|---|---|
| 60 | `vqlsc` | `0x405DF19C` | `do_cmd` (fixed-string file copy), resource load, COLDDATA path |
| 80 | `kdeb` | `0x40676710` | `SP5K_SYS_HALT_GOTO_CMDLINE` intent + system-cfg call (**INCONCLUSIVE**) |
| 111 | `sys` | `0x40673548` | **mode setter**, **USB start**, **USBTARGET index**, resource load, power-off, COLDDATA path |
| 114 | `dm` | `0x4067322C` | generic internal-message injector; MFT Clbt read/write opcodes (**UNKNOWN effect**) |
| 123 | `DPC` | `0x4051D24C` | mode setter, USB start, index setter, COLDDATA path |
| 124 | `clbt` | `0x40522BA8` | mode setter, USB start, index setter, reboot-mode, COLDDATA path |

Several other rows (`lens`, `af`, `ltype`, `v3a`, `filmcam_test`, `act`) also reach the
COLDDATA path through generic settings/file helpers; only `sys` cases 36/37,
`clbt usbmode|boottype` and `DPC` were shown to store the specific fields (§7).

---

## 6. The `sys 4` chain — (b) reached from the shell (T159-C6/C7)

### 6.1 USB mode-setter census (whole image)

`sp5kUsbModeSet` (`0x4038D6D0`) has exactly **31 direct `B`/`BL` sites** (30 calls plus
the tail `b` at `0x4031D57C`, whose mode argument is computed); decoding the immediate
`r0` before each gives mode histogram `{1:4, 2:5, 3:5, 4:13, 5:2, dynamic:1,
unknown:1}`. The 13 mode-4 sites are:

```
0x4031D50C  0x404D4FEC  0x404D6200  0x404D68B4  0x404D7550  0x404D8804
0x404D9C7C  0x404DAAB4  0x405181D8  0x40523654  0x405C88F0  0x405DD6CC
0x406737A4
```

**Exactly one of these lies in a shell-handler body:** `0x406737A4`, inside `sys` case 4.
The others are the boot/power-on path (`0x405181D8`), the calibration entry
(`0x405DD6CC`, T-061), USB connect logic (`0x404D…`), `clbt` (`0x40523654`) and a
sticky setter (`0x405C88F0`). `0x401B9FCC` (the USBTARGET index setter) is called from
exactly one site in the image — `0x4038D738`, inside `sp5kUsbModeSet`.

### 6.2 Link-graded chain (EUC lane → personality)

| # | Link | Grade | Evidence |
|---|---|---|---|
| L0 | EUC `FromPcProc` No `0x20`/`0xFF`: string at `pSR+4` → `bl 0x401EFACC` | **DIRECT** (static) | `0x40645940 E2840004` (`add r0,r4,#4`); `0x40645970 EBEEA855` (`bl`) |
| L0h | host USB/UVC request → Linux `PcProc` shared request with `No=0x20` | **UNKNOWN** | Linux side; T-143 |
| L1 | `FUN_401EFACC` → default `appBkCmd` → executor → `[0x412C702C]` → `0x4067880C` | **DIRECT / INDIRECT-RESOLVED** | `0x401EFB08`; `0x40296810/18/24`; one writer/one reader of the global (T-143) |
| L2 | `argv[0]=="sys"` matches slot 111 and `blx`es `0x40673548` | **DIRECT** | `0x4067883C/80`; row 111 |
| L3 | `argv[1]` (= converted int) selects case 4 → `0x40673780` | **DIRECT** (arithmetic) | `0x40673560/64/68`; table `0x40673570[4]` |
| L4 | case 4: USB ID/string resource load, `sp5kUsbModeSet(4)`, `sp5kUsbStart(1)` | **DIRECT** | `[0x40673794,0x406737B0)`; `0x40673D68`; `0x4015CDBC` → `0x4018B960` |
| L5 | `sp5kUsbModeSet(4)` → `map[4]=0` → `0x401B9FCC(0,1)` | **DIRECT** | `0x4038D6DC/E4`; map `0x40B74837`; `0x4038D738` |
| L6 | index setter stores `0` to `[0x40FC7B78+0x14]` (USBTARGET current target) | **DIRECT** | `0x401B9FFC E5C34014`; pool `0x401BA018` |
| L7 | mode-4 personality → USBTARGET slot 0 → state machine `0x401E1280` | **INDIRECT-RESOLVED** | validated T-081 (map, slot-0 registration, `0x401E1280` unique) |
| L8 | state machine → host `0x4F1..0x4F7` → state 6 → copy `0x3F000000` → stub → `blx` | **DIRECT** internal / **UNKNOWN** delivery | T-051/T-076; `0x401E1F40`, `0x401EB344`, `0x401EB398 E12FFF36` |

**Reading.** The shell can put the camera into the loader/Clbt personality and restart USB
(L4). From there the entry into the execution primitive is the *host's* vendor-request
sequence, i.e. the same `0x4F1`/`0x4F7` protocol the factory calibration/loader flow uses.
That is the point of the fork: the console is not needed to *arm*; the host supplies the
protocol.

---

## 7. Personality persistence and the power-on consumer (T159-C8)

`CalibData` = `0x40E4DF02` (RAM). Two fields are written by shell commands and persisted to
`A:\RO_RES\COLDDATA.BIN` (0x400 bytes, write helper `0x40125E4C`):

| Command | Field | Value written | Evidence |
|---|---|---|---|
| `sys 36` | — | read COLDDATA into RAM | `0x40673C98..CB8`; `0x40125D94` |
| `sys 37 <n>` | `+0x6A` `ColdFlag.FgUsbMode` | `n` (u16) | `0x40673CDC E1C516BA`; write `0x40673CF8` |
| `clbt usbmode <0\|1>` | `+0x6A` | `0`→`4`, else `0x18` | `0x40523008/10`, `0x4052309C` |
| `clbt boottype <0\|1>` | `+0x68` | `0`→`4`, else `0x18` | `0x40522FFC..0x40523010` |
| `DPC <0\|1>` | `+0x6A` low nibble | `0`→`4`, else `8` (high bits preserved) | `0x4051D504..1D24` |

**Power-on consumption (PROVISIONAL execution).** The getter `0x40125284` returns
`((FgUsbMode & 0xF) == 8) ? 0 : 1` and sets `[0x40E7AE50]` from bit 8. The power-on handler
`0x40517454` (`*** ProcessPowerOnEvent ***` / `Start Clbt mode`) calls it at `0x405174A8`
and derives `[0x40E65950+0x101D]` at `0x405174B8..C0`. A later power-on routine
`0x40517B1C` (`push {r4,r5,r6,lr}`; strings `ENTER_START_MAINS`, `PWR to Mass Storage`,
`PWR to PictBridge Mode`) tests that byte at `0x405181C0` and, when it is clear, executes
`sp5kUsbModeSet(4)` + `sp5kUsbStart(1)` at `0x405181D8`/`0x405181E0`.

* Grade: field reads/writes **DIRECT**; the branch from the persistent flag to mode 4 is
  **DIRECT data flow**; *execution* of `0x40517B1C` is **PROVISIONAL** — it has no direct
  `BL` caller in the slice and is presumably message-registered.
* Consequence if it holds: `sys 37 4` or `clbt usbmode 0` would make the device present as
  the mode-4 personality on the next boot without any shell interaction. This is a
  **persistent-arming** hypothesis, not demonstrated.

**Hazard note (not executed, static only).** `sys 37`, `clbt usbmode|boottype` and `DPC` all
issue a NAND write of `COLDDATA.BIN` (T-061 threshold-3 persistent-write attempt). Any
on-device use of these commands would attempt a persistent write; this report makes no claim
about write success or reversibility.

---

## 8. (a) and (c) negatives, and the `kdeb 2` INCONCLUSIVE (T159-C9/C10/C11)

### 8.1 No shell entry reaches the execution family directly — scoped negative

For every one of the 135 handler bodies the walker visited, no `B`/`BL`/`BLX(imm)` target
equals `0x401E1F40`, `0x401EB1EC`, `0x401ED070` or `0x401E1280`. Whole-image literal-pool
references to those addresses are exactly the internal edges already documented:

| value | literal-reference sites | meaning |
|---|---|---|
| `0x401E1F40` | none | reached only through the state-3 jump table |
| `0x401EB1EC` | `0x401E1FD8` | `ldr ip,=…; blx ip` in state 6 |
| `0x401ED070` | `0x401EB310` | DMA source in the stub executor |
| `0x401E1280` | `0x401E2108` | the idx-0 wrapper registered into USBTARGET |

`0x401B9FCC` is called only from `0x4038D738`. **Scope:** direct branches and literal-pool
words only. A computed/`movw/movt` target, a message-registered callback, or an entry
executed in another image is not excluded. Note the state-6 → stub edge is itself a
literal `blx ip`, so a direct-branch scan alone would silently miss it — which is why the
negative is worded as a scoped absence, not an exclusivity claim.

### 8.2 No updater / boot-file entry — `FAIL (scoped)`

No row name/help contains `updater`, `firmware`, `upgrade`, `recovery` or `boot`.
`usbeth` and `json` occur **0** times in the APP slice (T-141 established the same for
`json`). `sys 11` is `SP5K_POWER_OFF` (`0x401251B4`), not an updater transfer.
`clbt reboot <1..4>` stores a reboot mode (`0x40522140` → `0x40159668`) and prints
`Reboot to 1st power on / View / Playback / Clbt`; none names or reaches an updater. The
UPD monitor's `boot <file>` command (Finding #45) lives in the updater image, which is out
of scope and was not opened.

### 8.3 `kdeb 2` names `SP5K_SYS_HALT_GOTO_CMDLINE` — INCONCLUSIVE

Row 80 `kdeb` (`Deb_Kdeb`, `0x40676710`) dispatches on `argv[1]` 0–6. Case 2
(`0x40676888`) logs the literal string

```
sp5kSystemCfgSet(SP5K_SYS_HALT_OPERAT_CFG, SP5K_SYS_HALT_GOTO_CMDLINE, (UINT32)4000000, 0);
```

(`0x40CE1397`) and then calls `0x400BBF50(0x11, 1, 0x3D0900, 0)` at `0x406768BC`.
`0x400BBF50` is the variadic `sp5k_sys_cfg_set.c` dispatcher (`0x400BC464` string); cfg
`0x11` branches to `0x400BC20C`, which reads the chip-revision byte via `0x4000C640`
(`0x10000100`) and then compares the first vararg with `5` (`0x400BC23C`) — the passed
value is `1`. With a non-zero chip revision the code instead takes `0x400BC268`
(`cmp r5,#6`) and posts a system message with the `4,000,000` value. **The consumer of the
halt/command-line configuration is not resolved here**, and whether the call takes effect
at all depends on a runtime chip-revision branch. This is the one (c)-shaped lead and the
single best next experiment; it is not a demonstrated path.

**`dm` (slot 114)** is a second data-driven lead: it forwards `(op, index, value, length)`
into an internal message queue and carries `Ven_MftClbtRead`/`Ven_MftClbtWrite` strings.
Its effect is message-ID dependent and was not resolved.

---

## 9. Corrections for the lead (not applied to other agents' files)

1. **"115-entry table" is wrong as a count.** The dispatcher bound is `0x88` (136 slots);
   135 are populated and slot 135 is a terminator. The delegation's `0x40E18028` is the
   **name pointer** of slot **115** (`wifi`), not a 115-row table. The `wifi` record itself
   spans `[0x40E18028,0x40E18034)` = `{name,help,handler}`.
2. **The charter's "known entries" list mixes three different namespaces.**
   * `bt` is a real top-level row (slot 116) but its handler is `bx lr` (no-op);
     `bt*` otherwise appears only as the Linux-channel strings `btemi 0x…`.
   * `linuxipctest` is not a row: `"linuxipctest 0 "` (`0x40C144B1`) is a **fixed string
     sent to the Linux WiFiMonitor channel** by the `ipctest` handler
     (`0x40645408 bl 0x406187AC`, T-141).
   * `json`, `usbeth`, `emi`, `ver`, `service`, `test`, `dbg` are **not** top-level rows and
     (except `dbg`) not standalone strings in the APP slice. `json`/`usbeth` occur 0×;
     `dbg` occurs only inside `dbgbufget`/`dbgbufset` (a `clbt` sub-command) and an OSD
     table. `json 100 1` is a **Linux-side WiFiMonitor CLI** command reached only through
     the `wifi` relay (T-141).
3. **The "table family" is:** the top-level 136-slot table (§3), the 4-slot `wifi` relay
   table `0x40C0DE48` (T-141), and per-handler jump tables (`sys` 39 entries at
   `0x40673570`; `clbt` several tables at `0x405237E4`/`0x40523924`; `kdeb` 7 at
   `0x40676728`; `t` 9 at `0x40673050`; `gs`/`DPC` jump tables) plus the `clbt`
   sub-command string table at `0x40523B48..`. The `json/emi/service/ver` names belong to
   the Linux-side WiFiMonitor CLI, not to any APP table.
4. **The shell-existence gate is retired.** T-157 (2026-11-22) shows both arms of the
   `0x40E38074` conditional call `cmdTaskInit` (the "second call" is the byte==0 cold-boot
   arm, not a resume path). Both the console and the EUC lane therefore have a shell; the
   remaining unknown for the EUC lane is the Linux `PcProc` producer (T-143 L0h).

---

## 10. Claim table

| ID | Claim | Verdict |
|---|---|---|
| **T159-C0** | Provenance: slice size/hash, index hash, `VA=0x40000000+off`, decoder controls | **PASS** |
| **T159-C1** | Dispatcher table: stride `0xC`, `{name@0,help@4,handler@8}`, slot 0 `0x40E17AC4`, handler base `0x40E17AC0`, bound `0x88` | **PASS** (words asserted) |
| **T159-C2** | 136 slots; 135 populated + 1 terminator; `wifi` = slot 115 at `0x40E18028` | **PASS** |
| **T159-C3** | Duplicate names `mtr` (25/32) and `test_Halation` (7/18); second occurrences unreachable | **PASS** |
| **T159-C4** | 19 single-`bx lr` no-op handlers in `[0x4066C160,0x4066C1AC)` | **PASS** |
| **T159-C5** | Full 135-row inventory with one-line roles delivered (§4) | **PASS** |
| **T159-C6** | 31 direct `B`/`BL sp5kUsbModeSet` sites (30 calls + 1 tail `b`); 13 pass mode 4; the only shell-region site is `sys`/`0x406737A4` | **PASS** |
| **T159-C7** | `sys 4` → `sp5kUsbModeSet(4)` → map[4]=0 → USBTARGET index 0; `sys 4` also starts USB and probes `USBTEST.TXT` | **PASS** (DIRECT) |
| **T159-C8** | `sys 37`, `clbt usbmode\|boottype`, `DPC` persist `CalibData` `+0x6A`/`+0x68` to `COLDDATA.BIN`; a power-on path derives mode 4 from that field | **PASS** (store/write); execution **PROVISIONAL** |
| **T159-C9** | No shell handler reaches the state-6/stub family by direct branch or literal pointer | **PASS** (scoped) |
| **T159-C10** | No shell row reaches the UPD monitor / boot-file command; `sys 11` is power-off; `clbt reboot` targets View/Playback/Clbt/1st-power-on | **FAIL** (no path found; scoped) |
| **T159-C11** | `kdeb 2` logs `SP5K_SYS_HALT_GOTO_CMDLINE` and calls system-cfg `(0x11,1,4000000,0)`; consumer unresolved | **INCONCLUSIVE** |
| **T159-C12** | Composition: the EUC lane can arm the mode-4 loader personality via `sys 4`; the final link to the `blx` is the host USB `0x4F1`/`0x4F7` sequence | **PASS-composition-found (b)**; (a) end-to-end **UNKNOWN/runtime** |

---

## 11. Scoped negatives, alternatives, blind spots

**Negatives (with exact scope).**

1. *No direct branch from any of the 135 handler bodies to the state-6/stub family.*
   Scope: every instruction reached by the bounded walker over the handler entry, the three
   named targets. Blind spots: computed `bx/blx`, `mov pc`, message-registered callbacks,
   `movw/movt` pointer construction.
2. *No literal-pool word in the image equals `0x401E1F40`; `0x401EB1EC`/`0x401ED070`/
   `0x401E1280` occur only at `0x401E1FD8`/`0x401EB310`/`0x401E2108`.* Scope: the approved
   slice only.
3. *`json` and `usbeth` occur 0× in the slice; no row name/help contains
   `updater/firmware/upgrade/recovery/boot`.* Blind spots: runtime-assembled strings,
   non-ASCII encodings, other images.
4. *The only shell-region `sp5kUsbModeSet(4)` site is `sys`/`0x406737A4`.* Scope: the 31
   direct `B`/`BL` sites; a computed call is not excluded.

**Alternatives considered.**

* *"`sys 4` only starts USB; it does not select the loader."* — Excluded: the call at
  `0x406737A4` is `sp5kUsbModeSet(4)` (immediate `r0=4`), and the setter reads
  `map[4]=0` and calls the index setter with `0`.
* *"Mode 4 is the normal USB mode, not a loader."* — Excluded by T-081 (mode 4 is the only
  mode mapping to slot 0, whose registered handler `0x401E1280` contains the `0x4F1..0x4F7`
  state machine) and consistent with T-061 (mode 4 selected in the Clbt/calibration entry).
* *"`kdeb 2` reaches the UPD monitor."* — Not established: the call is a data-driven
  system-cfg setter with a chip-revision-dependent path and a selector (`1`) that does not
  match the `5`/`6` checks examined; it may be a log-only/no-op. This is why C11 is
  INCONCLUSIVE, not PASS.
* *"The 19 `bx lr` rows are a parser artifact."* — Excluded: the addresses are a
  contiguous 19-word block of `E12FFF1E`, reached through real table rows.

**Global blind spots.** Computed/registered targets; the Linux rootfs (`PcProc`,
WiFiMonitor CLI); the UPD image; runtime mode/flag values (including the persistent
`FgUsbMode`); and whether `0x40517B1C` is actually invoked on a retail boot.

---

## 12. Reproduction

```sh
python3 scripts/disassembly/t159_census.py --inventory   # 83 PASS, 0 FAIL, exit 0
python3 scripts/disassembly/t159_compose.py              # 119 PASS, 0 FAIL, exit 0
```

Both scripts import `scripts/analysis/xhalf.py`, verify the slice SHA-256 on load (exit 2 on
mismatch), read only that slice, and write nothing. Every cited instruction word is asserted
at its exact address, so a shifted/edited range fails. Output is deterministic (two runs
byte-identical).

---

## 13. Single best next experiment

**Resolve `sp5kSystemCfgSet(0x11, 1, 0x3D0900, 0)` to its consumer.** In the same slice,
find where the system-cfg value written by `0x400BBF50`/cfg `0x11` is read and acted on
(the getter branch and the message it posts), and decide whether `SP5K_SYS_HALT_GOTO_CMDLINE`
enters (i) the ThreadX debug shell, (ii) a bootloader/UPD-monitor command line, or (iii) a
dead/log-only path. This is the smallest experiment that can turn the one (c)-shaped lead
(`kdeb 2`) into a PASS or a clean FAIL; it is bounded to one config dispatcher and its
getter, and it needs no hardware.

Secondary (higher payoff for H12, if the lead prefers): confirm that the mode-4 personality
armed by `sys 4` accepts the `0x4F1`/`0x4F7` vendor sequence on real hardware, i.e. that the
USBTARGET slot-0 registration is live after `sp5kUsbStart(1)` (T-081 runtime qualifier).

---

## 14. Handoff

* **Result and grade:** **PASS-composition-found on (b)** — `sys 4` reaches the mode-4
  loader personality DIRECT; `clbt`/`DPC` also reach the mode setter; the final (a) link is
  the host USB vendor-request sequence (UNKNOWN/runtime). **(a) direct = FAIL (scoped);
  (c) = FAIL (scoped) with one INCONCLUSIVE lead (`kdeb 2`).**
* **New evidence:** the true 136-slot table geometry and full inventory; the 19 no-op rows;
  `sys 4` → mode 4 → USBTARGET index 0; the persistent `FgUsbMode`/`boottype` writers and
  the power-on consumer; the `kdeb 2` `HALT_GOTO_CMDLINE` call.
* **Remaining uncertainty:** `kdeb 2`'s consumer; the Linux `PcProc` producer (T-143 L0h);
  whether `0x40517B1C` executes on retail and whether the persistent flag survives; runtime
  delivery of `0x4F1/0x4F7`.
* **Reproducible artifacts:** `scripts/disassembly/t159_census.py` (83 checks),
  `scripts/disassembly/t159_compose.py` (119 checks), this report.
* **Failures/negatives:** no direct shell → (a) edge; no updater entry; `json`/`usbeth`
  absent; the delegation's 115-entry figure corrected to 136 slots / wifi index 115.
* **Single best next experiment:** resolve the `kdeb 2` system-cfg consumer (above).
* Nothing is promoted; promotion remains with the lead after independent validation.
