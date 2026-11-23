# T-179 — The mount arm's `sys 37` → COLDDATA flag chain, verified end-to-end

**Task:** T-179 (Linear `XHF-326`). **Investigator:** disassembly-analyst. **Date:** 2026-11-22.
**Charter:** owner blanket offline-analysis permission (2026-11-22, `XHF-13`); offline, read-only
static analysis. No device, no emulation, no writes under `firmware/`. **The UPD slice was not
opened.** Region is disjoint from T-178 (secondary-core entry word) and T-180 (set-B6 validation);
no T-178/T-180 files were touched. Nothing here is promoted; the lead owns canonical grades.

**Question (one, falsifiable).** With the message path closed for the byte==1 (mount) arm
(T-176), does the composed shell route close the mount arm's first-mode-set at code level?
(a) does the registry that the byte==1 arm installs contain the `sys` and `clbt` rows (names,
handlers, slots)? (b) does `sys 37 <n>` reach `0x40673CDC → strh [CalibData+0x6A]` → the
`COLDDATA.BIN` save `0x40125E4C(0x400)` through the shell dispatcher with **no queue-1
dependence**, every link graded? (c) does the value `4` correspond to the state Finding F67's
gate reads as open on the next power-on? (d) **PASS-end-to-end / PASS-blocked / INCONCLUSIVE**.

---

## 0. Outcome

**PASS-end-to-end**, at code level: the mount arm's `sys 37 4` composition closes. Every link from
the command line to the persistent flag write and the `COLDDATA.BIN` save is a direct branch,
literal or table entry in the APP slice, and **no link touches queue 1**.

Three results carry the verdict:

1. **(a) The rows are present, and the "registry install" is a pointer install, not a table
   install.** `0x4067D3D8` writes the *walker address* `0x4067880C` into `[0x412C702C]`; the row
   table itself is **static image data** at `0x40E17AC4` (136 rows × 12 B, 135 populated + a
   terminator). Slot **111** is `{"sys","Deb_System",0x40673548}` at `0x40E17FF8`; slot **124** is
   `{"clbt","ClbtCommand",0x40522BA8}` at `0x40E18094`. Because the table is image-resident, the
   byte==1 arm's walk reads exactly the same rows as the byte==0 arm's — there is no arm-specific
   registry to be missing. (This refines T-163/T-176's shorthand "installs the registry"; T-163's
   own wording — "installs `0x4067880C` at `0x412C702C`" — was already exact.)
2. **(b) The chain is complete and queue-1-free.** Console line → tokenizer → linked-list dispatch
   → `appBkCmd` worker → `0x40295948` → `blx [0x412C702C]` → 136-slot walk → `sys` slot 111 →
   case 37 → read-modify-write of `CalibData+0x6A` → `0x40125E4C` save of the full 0x400-byte
   record. The walk's matched-row return (`0x40678884 → 0x40679634`) bypasses the dispatcher's
   one queue-1 post, and the case-37 body contains no queue primitive.
3. **(c) The value correspondence holds.** `sys 37 4` stores `0x0004`; the getter `0x40125284`
   returns 1 for any nibble ≠ 8; the derived byte `[0x40E65950+0x101D]` is therefore 0, which is
   exactly what gate 2 at `0x405181C0` requires before `sp5kUsbModeSet(4)`/`sp5kUsbStart(1)`.

Two honest limits, stated up front:

* **This is a code-level chain, not a runtime claim.** It does not say a `sys 37 4` line is ever
  delivered, that the NAND write succeeds, that the device takes the byte==1 arm, or that the next
  power-on satisfies the runtime `P == 1` conjunction (T-173 §7; `P == 1` and byte==0 are in
  tension). Those remain runtime facts.
* **The flag the gate consumes is derived at boot, not read directly.** `+0x6A` is the *input*;
  `ProcessPowerOnEvent` (byte==0 chain) and COLDDATA-dispatcher case 35 (`0x405180B8`) compute
  `+0x101D` from it. So the
  composition is "mount arm writes the persistent field → a later byte==0 power-on derives the
  gate byte → gate 2 open if `P == 1`". That two-step is F67's (T-173/T-175) decode, cited and
  re-verified only where this chain relies on it.

| Fork | Grade |
|---|---|
| **PASS-end-to-end** | **This is the result** — all links DIRECT / INDIRECT-RESOLVED, no queue-1 dependence |
| PASS-blocked | Not applicable — no registry row is missing and no link is queue-1-dependent |
| INCONCLUSIVE | Not applicable — no missing fact is needed for the code-level chain |

---

## 1. Inputs, tools, commands

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Provenance | `[0x8FE3D20, 0x9E1C120)` of `firmware/original/2.00/FPUPDATE.DAT`; 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` — re-hashed before analysis and re-verified by the script on every run (`xhalf.load_slice`, fail-closed) |
| Function index | `research/tooling/firmware-2.00-app-index.json`, SHA-256 `323f6ed0…32a5`; 38.5 % byte coverage. Used only to cross-check function extents during exploration; **no claim depends on it** |
| Tools | Python 3.14.6; `scripts/analysis/xhalf.py` (slice pin, `decode_word` for B/BL/BLX(imm), LDR-literal, MOVW/MOVT); independent raw-word decoders for branch, LDR-literal, LDRH/STRH-immediate and CMP-immediate in the task script; Capstone **5.0.7** used for disassembly display and for one bounded lexical dataflow helper (store-base tracking in C1e), with every asserted word re-derived from raw masks |
| Command | `python3 scripts/disassembly/t179_sys37_mount_chain.py` (**43 checks, 0 FAIL, exit 0**); `--table` prints the 136-row registry table; `--json` for machine-readable output. Two consecutive runs are byte-identical |

Address convention: `va = 0x40000000 + file_offset` (`xhalf.VA_BASE`, **PROVISIONAL**; the physical
load address is UNKNOWN). Slice offset `= va − 0x40000000`; container offset
`= 0x8FE3D20 + slice offset`. Every range is **end-exclusive**.

**Validated/sealed context cited:** T-176 @ `d80f586` (byte==0-only message path); T-163 @
`b279f00` (installers, walker, console lane); T-159 @ `b537be1` (shell table census, `sys 37`
store); T-173 @ `2248477` / T-175 @ `0553496` (COLDDATA trigger, flag decode, gate 2); T-157
(`research/disassembly/T-157-boot-gate-source.md`) / T-164 (both-arm `cmdTaskInit`); T-143 (EUC
lane). Every word this report relies on is
re-derived by the script; the reports are cited for interpretation.

### Claim index

| ID | Claim | Status |
|---|---|---|
| T179-C0a–e | Provenance and decoder controls (slice hash, branch, LDR-literal, STRH-immediate, CMP-immediate) | PASS |
| T179-C1a–g | Registry geometry; `sys`/`clbt` rows; no shadow name; no static row mutation; handler-pointer census; 19 no-op stubs | PASS |
| T179-C2a–e | Installer words; two callers; mount-arm placement; one writer/one reader of `0x412C702C`; install-before-console ordering | PASS |
| T179-C3a–d | `Cmd` task created on both arms; enable word; fallback gate | PASS |
| T179-C4a–g | Tokenizer → list dispatch → `appBkCmd` → `0x40295948` → walker → row handler; EUC ingress | PASS |
| T179-C5a–d | `sys` case-37 selection; read-modify-write; save of 0x400 B with checksum | PASS |
| T179-C6a–d | Getter polarity; derived-byte writers; gate 2; value truth table | PASS |
| T179-C7a–e | No queue-1 primitive on the path; other-case posts are off-path; queue-table reach; allocator thunks | PASS |
| T179-C8a–b | No shadow `sys` name; mount-byte branch placement | PASS |

---

## 2. (a) The byte==1 arm's registry

### 2.1 What is installed, and where the rows come from

`0x4067D3D8` is four instructions (`E59F2008 E59F3008 E5832000 E12FFF1E`):

```
0x4067D3D8  ldr r2,[pc,#8]   ; pool 0x4067D3E8 = 0x4067880C   (the walker)
0x4067D3DC  ldr r3,[pc,#8]   ; pool 0x4067D3EC = 0x412C702C   (BSS slot)
0x4067D3E0  str r2,[r3]
0x4067D3E4  bx  lr
```

Its only two `BL` callers are `0x4001CDC8` and `0x40158DB8` (`CustomerCmdInit`). The first lies in
`devInitPrimary`'s **byte != 0** block: `0x4001CDA4 beq 0x4001CDFC` skips the whole block when the
T-160 boot byte `[0x40E4AE5D] == 0`; the block runs `mountDevice`/disk enumeration
(`0x4001C918`), calls the installer, and leaves by a frame-restoring tail call
(`0x4001CDF8 b 0x404077A8`) **before** the host-task-init call at `0x4001CE9C` (T-176 L5/L6
reproduced). So on the mount arm the walker pointer is installed.

The **rows are not installed**; they are the image's own data:
`[0x40E17AC0, 0x40E18124)` = slice `[0xE17AC0, 0xE18124)` = container
`[0x9DFB7E0, 0x9DFBE44)`. Layout re-derived from the walker's own arithmetic:

* `0x40678828 ldr sl,=0x40E17AC4` (pool `0x4067963C`), stride 12 at `0x4067885C/90`;
* `0x40678858 ldr r3,=0x40E17AC0` (pool `0x40679640`), `0x40678860 mla r8,r2,r8,r3`
  (`r8 = 0x40E17AC0 + 12·i`), handler `0x40678870 ldr r3,[r8,#0xC]` = row base + 8;
* name at row+0 (`0x40678838/3C`), help at row+4 (`0x40678850`), bound `0x4067888C cmp r8,#0x88`
  (136 slots).

The four bytes before the rows (`0x40E17AC0 = 0x00010101`) are a **flag header**, not part of the
table: the `sys` handler writes its byte 0 (sys case 12, `0x406738D8`) and byte 1 (sys case 26,
`0x40673A78`), the `ltype` handler writes byte 2 (`0x40673FFC`), and two shell functions read
bytes 1/2. A post-table field at `+0x664`
(`0x40E18124`, the first byte after the last row) is written at `0x4067DED0`. None of these stores
touches a row — see N3.

### 2.2 The two rows the chain needs

| slot | name | help | handler | row VA | container |
|---:|---|---|---|---|---|
| 111 | `sys` | `Deb_System` | `0x40673548` | `[0x40E17FF8,0x40E18004)` | `[0x9DFBD18,0x9DFBD24)` |
| 124 | `clbt` | `ClbtCommand` | `0x40522BA8` | `[0x40E18094,0x40E180A0)` | `[0x9DFBDB4,0x9DFBDC0)` |
| 123 | `DPC` | `DPC_Debug` | `0x4051D24C` | `[0x40E18088,0x40E18094)` | — |
| 135 | *(empty)* | *(empty)* | `0` | `[0x40E18118,0x40E18124)` | terminator |

The name string `"sys"` is at `0x40CE2ADC`; the only 32-bit word in the slice equal to that address
is the row's name field (`0x40E17FF8`). Same for `"clbt"` (`0x40CE569B`, only at `0x40E18094`).
The handler pointers `0x40673548` / `0x40522BA8` likewise occur exactly once each — in their own
rows — and neither function has any direct `B`/`BL` caller. So the registry row is the **only**
static route to those handlers, and no second command table can shadow the names (T179-C1d/C1f,
N1/N2).

### 2.3 Complete row table for the byte==1-installed registry

Mechanically read from `[0x40E17AC4, 0x40E18124)`; `--table` reproduces it. "VA of row" is the
record start (`{name@+0, help@+4, handler@+8}`); the name/help columns are the row's own string
pointers. Roles are not asserted here (see T-159's inventory); this table exists to prove *what is
in the registry the mount arm consults*.

| slot | name | help | handler | VA of row |
|---:|---|---|---|---|
| 0 | `abcv_print_times` | `abcv_print_times` | `0x4053EF3C` | `0x40E17AC4` |
| 1 | `print_pose` | `print_pose` | `0x4066C324` | `0x40E17AD0` |
| 2 | `abcv_printmsg` | `abcv_printmsg` | `0x4053EE50` | `0x40E17ADC` |
| 3 | `set_blurlevel` | `set_blurlevel` | `0x40540AE0` | `0x40E17AE8` |
| 4 | `set_flag_stillmode` | `set_flag_stillmode` | `0x40685230` | `0x40E17AF4` |
| 5 | `set_flag_videomode` | `set_flag_videomode` | `0x40685244` | `0x40E17B00` |
| 6 | `test_fullrange` | `test_fullrange` | `0x40685268` | `0x40E17B0C` |
| 7 | `test_Halation` | `test_Halation` | `0x40686968` | `0x40E17B18` |
| 8 | `test_Blur` | `test_Blur` | `0x40685A74` | `0x40E17B24` |
| 9 | `test_Colorshift` | `test_Colorshift` | `0x40685904` | `0x40E17B30` |
| 10 | `test_Mirror` | `test_Mirror` | `0x40685E80` | `0x40E17B3C` |
| 11 | `test_colortransform` | `test_colortransform` | `0x40686178` | `0x40E17B48` |
| 12 | `test_shading` | `test_shading` | `0x40685740` | `0x40E17B54` |
| 13 | `test_Blend` | `test_Blend` | `0x40685584` | `0x40E17B60` |
| 14 | `test_HalfCamera_Vertical` | `test_HalfCamera_Vertical` | `0x40685FD0` | `0x40E17B6C` |
| 15 | `test_Pinhole` | `test_Pinhole` | `0x40685364` | `0x40E17B78` |
| 16 | `test_SuperBlur` | `test_SuperBlur` | `0x40685D30` | `0x40E17B84` |
| 17 | `test_SoftFocus` | `test_SoftFocus` | `0x40685BD0` | `0x40E17B90` |
| 18 | `test_Halation` | `test_Halation` | `0x40686968` | `0x40E17B9C` |
| 19 | `test_Miniature` | `test_Miniature` | `0x40686788` | `0x40E17BA8` |
| 20 | `test_DynamicTone` | `test_DynamicTone` | `0x40686868` | `0x40E17BB4` |
| 21 | `test_addyuv` | `test_addyuv` | `0x406863C0` | `0x40E17BC0` |
| 22 | `test_addyuv_rand` | `test_addyuv_rand` | `0x406865A8` | `0x40E17BCC` |
| 23 | `timeout` | `timeout` | `0x406769F0` | `0x40E17BD8` |
| 24 | `delay` | `delay` | `0x40677A98` | `0x40E17BE4` |
| 25 | `mtr` | `mtr` | `0x40677970` | `0x40E17BF0` |
| 26 | `nfcrw` | `nfcrw` | `0x4066C170` | `0x40E17BFC` |
| 27 | `nfcirq` | `nfcirq` | `0x4066C174` | `0x40E17C08` |
| 28 | `i2cw` | `i2cw` | `0x40677A3C` | `0x40E17C14` |
| 29 | `i2cr` | `i2cr` | `0x406779E0` | `0x40E17C20` |
| 30 | `pg` | `Pg` | `0x4066C16C` | `0x40E17C2C` |
| 31 | `lens` | `lens` | `0x406779A8` | `0x40E17C38` |
| 32 | `mtr` | `mtr` | `0x40677970` | `0x40E17C44` |
| 33 | `ois` | `ois` | `0x4066C30C` | `0x40E17C50` |
| 34 | `eis` | `eis` | `0x4066C2F4` | `0x40E17C5C` |
| 35 | `af` | `af` | `0x40677954` | `0x40E17C68` |
| 36 | `sio` | `sio` | `0x40677948` | `0x40E17C74` |
| 37 | `key` | `key` | `0x40671A28` | `0x40E17C80` |
| 38 | `dispclk` | `dispclk` | `0x40677924` | `0x40E17C8C` |
| 39 | `raw` | `raw` | `0x406769A0` | `0x40E17C98` |
| 40 | `yuv` | `yuv` | `0x40676950` | `0x40E17CA4` |
| 41 | `snapstae` | `snapsate` | `0x40677920` | `0x40E17CB0` |
| 42 | `pbstate` | `pbstate` | `0x4067791C` | `0x40E17CBC` |
| 43 | `senw` | `senw` | `0x4066C178` | `0x40E17CC8` |
| 44 | `pvvga` | `pvvga` | `0x406765D8` | `0x40E17CD4` |
| 45 | `pvaf` | `pvaf` | `0x406765B0` | `0x40E17CE0` |
| 46 | `pv720` | `pv720` | `0x40676588` | `0x40E17CEC` |
| 47 | `type` | `type` | `0x40679BA4` | `0x40E17CF8` |
| 48 | `aem` | `aem` | `0x40676A14` | `0x40E17D04` |
| 49 | `awbm` | `awbm` | `0x40676A20` | `0x40E17D10` |
| 50 | `flip` | `flip` | `0x4066C17C` | `0x40E17D1C` |
| 51 | `cold` | `cold` | `0x406777EC` | `0x40E17D28` |
| 52 | `mpv` | `mpv` | `0x40677788` | `0x40E17D34` |
| 53 | `gmdump` | `gmdump` | `0x4066C180` | `0x40E17D40` |
| 54 | `cec44` | `cec44` | `0x406776CC` | `0x40E17D4C` |
| 55 | `gpio` | `Gpio test Command` | `0x40677508` | `0x40E17D58` |
| 56 | `capcfg` | `capcfg` | `0x40676928` | `0x40E17D64` |
| 57 | `mode` | `mode` | `0x406734BC` | `0x40E17D70` |
| 58 | `vqawb` | `Awb Debug Func` | `0x402CCA48` | `0x40E17D7C` |
| 59 | `vqae` | `Ae Debug Func` | `0x402465D4` | `0x40E17D88` |
| 60 | `vqlsc` | `CalibLsc_DebugFunc` | `0x405DF19C` | `0x40E17D94` |
| 61 | `vqiq` | `Ae Debug Func` | `0x401F6E64` | `0x40E17DA0` |
| 62 | `vfunc` | `vfunc` | `0x4067AA28` | `0x40E17DAC` |
| 63 | `ui` | `ui mode cmd` | `0x40678058` | `0x40E17DB8` |
| 64 | `music` | `Music cmd` | `0x40677DC4` | `0x40E17DC4` |
| 65 | `playwav` | `Gain test cmd` | `0x40677C8C` | `0x40E17DD0` |
| 66 | `tup` | `tup test cmd` | `0x4067738C` | `0x40E17DDC` |
| 67 | `tup_st` | `tup_st test cmd` | `0x405E8EA0` | `0x40E17DE8` |
| 68 | `vt` | `video test cmd` | `0x40676A2C` | `0x40E17DF4` |
| 69 | `nrw` | `Deb_NRWTest` | `0x4066C184` | `0x40E17E00` |
| 70 | `vs` | `video Sample code` | `0x4067B2B0` | `0x40E17E0C` |
| 71 | `ltype` | `language switch` | `0x40673E40` | `0x40E17E18` |
| 72 | `dosd` | `osd command` | `0x4066C888` | `0x40E17E24` |
| 73 | `pt` | `painter test Command` | `0x4066C2E4` | `0x40E17E30` |
| 74 | `senwr` | `Sensor Reg WR` | `0x4066C2D4` | `0x40E17E3C` |
| 75 | `v3a` | `View 3A` | `0x4060FEDC` | `0x40E17E48` |
| 76 | `flash` | `Flash Debug Func` | `0x40611780` | `0x40E17E54` |
| 77 | `sensor` | `Deb_SensorModeSwitch` | `0x40679AAC` | `0x40E17E60` |
| 78 | `cap` | `Deb_CaptureStill` | `0x406799F4` | `0x40E17E6C` |
| 79 | `ssmd` | `Deb_ssmd` | `0x40676600` | `0x40E17E78` |
| 80 | `kdeb` | `kdeb` | `0x40676710` | `0x40E17E84` |
| 81 | `pvrawsize` | `Deb_PvRawSizeSet` | `0x406764F4` | `0x40E17E90` |
| 82 | `pvrawsave` | `Deb_PvRawSave` | `0x406764A8` | `0x40E17E9C` |
| 83 | `pvyuvsave` | `Deb_PvYUVSave` | `0x406764A4` | `0x40E17EA8` |
| 84 | `tfa` | `Deb_TFAFTest` | `0x4066C2C8` | `0x40E17EB4` |
| 85 | `menu` | `Deb_MenuFunc` | `0x40675A78` | `0x40E17EC0` |
| 86 | `fd` | `Deb_FaceFind` | `0x40675100` | `0x40E17ECC` |
| 87 | `lmv` | `Sample_PvLocalMv` | `0x4066C188` | `0x40E17ED8` |
| 88 | `alctest` | `Deb_ALC_Test` | `0x40677FD4` | `0x40E17EE4` |
| 89 | `filter` | `Deb_HW_Filter` | `0x40680138` | `0x40E17EF0` |
| 90 | `rdgain` | `Deb_HW_RDGain` | `0x40678544` | `0x40E17EFC` |
| 91 | `rpgain` | `Deb_HW_PGain` | `0x4067859C` | `0x40E17F08` |
| 92 | `rzgain` | `Deb_HW_RZGain` | `0x406784AC` | `0x40E17F14` |
| 93 | `mic` | `Deb_HW_MicTest` | `0x40674F18` | `0x40E17F20` |
| 94 | `ctm` | `ctm` | `0x4067990C` | `0x40E17F2C` |
| 95 | `vtm` | `vtm` | `0x406799AC` | `0x40E17F38` |
| 96 | `gfd` | `GetCardSystemParam` | `0x40672F2C` | `0x40E17F44` |
| 97 | `ot` | `Deb_ObjectTracking` | `0x4066C18C` | `0x40E17F50` |
| 98 | `led` | `Deb_Led` | `0x40676E14` | `0x40E17F5C` |
| 99 | `gest` | `Deb_Gesture` | `0x4066C190` | `0x40E17F68` |
| 100 | `mount` | `Deb_Mount` | `0x4067985C` | `0x40E17F74` |
| 101 | `sleep` | `Deb_PowerSaveStandby` | `0x4066C194` | `0x40E17F80` |
| 102 | `ss` | `Deb soft select` | `0x4066C1E4` | `0x40E17F8C` |
| 103 | `ddsp` | `Deb DualDisplay` | `0x406745E4` | `0x40E17F98` |
| 104 | `eyesen` | `Deb EyeSensorTest` | `0x40674384` | `0x40E17FA4` |
| 105 | `lcd` | `Deb LCD` | `0x40674D0C` | `0x40E17FB0` |
| 106 | `mdispdev` | `MonitorDispDev` | `0x4066C198` | `0x40E17FBC` |
| 107 | `mosdtest` | `MonitorOsdTest` | `0x406741B4` | `0x40E17FC8` |
| 108 | `cmd1` | `CS command Test` | `0x4066C1AC` | `0x40E17FD4` |
| 109 | `mvol` | `Deb_MusicVolum` | `0x4066C19C` | `0x40E17FE0` |
| 110 | `mkp` | `Deb_MakeUp` | `0x4066C1A0` | `0x40E17FEC` |
| **111** | **`sys`** | **`Deb_System`** | **`0x40673548`** | **`0x40E17FF8`** |
| 112 | `crg` | `Charger_Test` | `0x4067337C` | `0x40E18004` |
| 113 | `mix` | `Deb_MixMedia_Test` | `0x4066C1A4` | `0x40E18010` |
| 114 | `dm` | `Deb_Message` | `0x4067322C` | `0x40E1801C` |
| 115 | `wifi` | `Deb_WiFiTest` | `0x4067D380` | `0x40E18028` |
| 116 | `bt` | `Deb_BTTest` | `0x4066C160` | `0x40E18034` |
| 117 | `mfi` | `Deb_MFI` | `0x4066C1A8` | `0x40E18040` |
| 118 | `iperf` | `Deb_iperfTest` | `0x4066C164` | `0x40E1804C` |
| 119 | `ping` | `Deb_PingTest` | `0x4066C168` | `0x40E18058` |
| 120 | `net_test` | `Deb_NetTest` | `0x40671E20` | `0x40E18064` |
| 121 | `batt` | `Deb_BatteryStatusUpdate` | `0x406717CC` | `0x40E18070` |
| 122 | `t` | `Deb_TestCMD` | `0x40673030` | `0x40E1807C` |
| 123 | `DPC` | `DPC_Debug` | `0x4051D24C` | `0x40E18088` |
| **124** | **`clbt`** | **`ClbtCommand`** | **`0x40522BA8`** | **`0x40E18094`** |
| 125 | `CcLogic` | `Deb_CcLogic` | `0x40678608` | `0x40E180A0` |
| 126 | `Silego` | `Deb_Silego` | `0x406782C8` | `0x40E180AC` |
| 127 | `pmic` | `Deb_Pmic` | `0x40672E34` | `0x40E180B8` |
| 128 | `FlashLed` | `Deb_FlashLed` | `0x40672A24` | `0x40E180C4` |
| 129 | `Gyro` | `Deb_Gyro` | `0x406780A4` | `0x40E180D0` |
| 130 | `LensSYS` | `Deb_LensSYS` | `0x4067293C` | `0x40E180DC` |
| 131 | `filmcam_test` | `Deb_FilmCamTest` | `0x40671A5C` | `0x40E180E8` |
| 132 | `gs` | `Deb_Gsen` | `0x40671594` | `0x40E180F4` |
| 133 | `act` | `Deb_ActLog` | `0x4066C544` | `0x40E18100` |
| 134 | `log_test` | `Deb_DscLogTest` | `0x4066C44C` | `0x40E1810C` |
| 135 | *(empty)* | *(empty)* | `0` | `0x40E18118` |

This reproduces T-159's inventory slot-for-slot (independent re-derivation; the 19 single-`bx lr`
stubs at slots 26/27/30/43/50/53/69/87/97/99/101/106/109/110/113/116/117/118/119 fall out of the
handler column, not from any name table).

---

## 3. (b) The chain, link by link

### 3.1 Ingress: two lanes, one executor

| Lane | Words | Delivery |
|---|---|---|
| Console (UART) | `Cmd` task body `0x401EFC38` → `0x401EFB1C` loop → line read `0x401EF994` polls the getchar hook `0x4002A650` → `0x401EFB2C BL 0x401EFACC` | UART installed in the common pre-block (`0x4000E2E8`, T-163); **no USB needed** |
| EUC / `PcProc` | `0x40645940 add r0,r4,#4` (line at `pSR+4`) → `0x40645970 BL 0x401EFACC` | host request dependent (T-143 L0h; **UNKNOWN** runtime delivery) |

Both lanes enter the same executor, so the chain below is shared. The mount arm's **operator/host
lane at code level is the console**: the `Cmd` task is created on both boot arms (below), while the
EUC lane additionally needs the host's own USB traffic — and T-163's scoped finding is that no
boot-stage path in the mount arm starts the device-side USB stack (it needs `clbt usb`). The console
lane needs only UART, which the common pre-block installs.

**`Cmd` task on both arms (T157/T164 reproduced).** `cmdTaskInit 0x401EFC90` has exactly two `BL`
callers:

* `0x4000360C` — the byte != 0 arm of `sysAppInit`'s `0x40E38074` conditional
  (`0x40003600 ldrb`/`cmp`/`0x40003608 beq 0x4000361C`; the not-taken arm calls `cmdTaskInit` and
  branches to `0x40003740`);
* `0x400F8758` — inside `appInit 0x400F86F4`, whose **only** caller is `0x40003700`, reachable
  from the taken `beq` at `0x40003608`.

It creates thread entry `0x401EFC38` named `"Cmd"` (`0x401EFCE4 BL 0x4000C420`; pools
`0x401EFD48`/`0x401EFD4C`). The body calls the 5K service init `0x40295888` (`0x401EFC44`) whose
tail `0x402958F0 mov r0,#1; 0x402958F8 b 0x401EFC70` executes `str r0,[0x40FD1210+0x2AC]`
(`0x401EFC74`) — the shell-enable word. `0x401EFC70` has exactly one incoming edge in the whole
slice (`0x402958F8`). Every dispatch below tests that word.

### 3.2 Link grades (command line → flag write)

| # | Link | Grade | Evidence |
|---|---|---|---|
| L1 | line → tokenizer `0x401EF388`; `argc` at `[sp+4]` | **DIRECT** | `0x401EFADC BL`, `0x401EFAE0 ldr r0,[sp,#4]` |
| L2 | executor loads fallback `0x40296A60`, list head `[0x40FD1210+4]`, enable `[+0x2AC]`; if enable==0 the fallback is cleared | **DIRECT + DATA FLOW** | `0x401EFAF0` (pool `0x401EFB18`), `0x401EFAF4/FAFC/FB00/FB04` |
| L3 | linked-list walk: `strcmp(argv[0], node->name)`; match → `blx [node+4]`; miss → `blx r7` (fallback) | **DIRECT** | `0x401EFA28` (strcmp `0x40021768`), `0x401EFA50`, `0x401EFA70`, `0x401EFA44` |
| L4 | fallback `0x40296A60` copies argv, allocates a request, creates thread `0x402969FC` named `"appBkCmd"` | **DIRECT** | `0x40296B6C BL 0x40041138`; pools `0x40296BB0`/`0x40296BB4` |
| L5 | worker `0x402969FC` → `BL 0x40295948(argc, argv)` | **DIRECT** | `0x40296A14 ldm`, `0x40296A18 BL` |
| L6 | `0x40295948`: `memset(ctx,0,0x90)`; `ctx[i] = strtol(argv[i])` for `i < argc` | **DIRECT** | `0x40295974/8C/94` |
| L7 | `blx [0x412C702C]` with `(argc, argv, ctx)` | **INDIRECT-RESOLVED** | `0x40296810/18/24`; the slot has exactly one writer (L9) and one reader (`0x402969F8`) |
| L8 | walker `0x4067880C`: 136 rows, stride 12, `strcmp(argv[0], row->name)`, handler `[row+8]`, `blx r3`; matched row → epilogue `0x40679634` | **INDIRECT-RESOLVED** | `0x40678828/3C/40/58/60/70/80/84` + table geometry (§2.1) |
| L9 | walker pointer installed: `0x4067D3D8` writes `0x4067880C` to `0x412C702C`; caller `0x4001CDC8` is on `devInitPrimary`'s byte != 0 block | **DIRECT** | §2.1; sole writer/reader census |
| L10 | slot 111 `sys` matches; handler `0x40673548` | **DIRECT** | row `0x40E17FF8`; handler word occurs only there |
| L11 | `ctx[1]=37` → `cmp #0x26` → `ldrls pc` table `0x40673570` → case 37 `0x40673CBC` | **DIRECT** | `0x40673560/64/68`; `[0x40673604] = 0x40673CBC` |
| L12 | case 37 reads `COLDDATA.BIN` (0x400 B) into `CalibData`, then `strh ctx[2] → [CalibData+0x6A]` | **DIRECT** | `0x40673CBC..0x40673CDC` |
| L13 | case 37 saves `0x40125E4C(path, 0, 0x400, CalibData)`; the helper recomputes the record checksum into `[buf+0x3FE]` and writes 0x400 B | **DIRECT** | `0x40673CF8 BL`; `0x40125EC8`; `0x40125EDC BL 0x4015B928` |

**No link is queue-1-dependent.** The path contains no branch to the queue create/send/receive
primitives or the queue-1 post/receive helpers (`0x40069844`, `0x4006993C`, `0x40069A48`,
`0x4006F330`, `0x4006F34C`). The two queue-1 posts that *do* exist nearby are off-path:

* `0x40678E48` sits in the walker's **post-table special-command block**, entered only after all
  136 rows miss (`0x40678894 bne` back to the loop, `0x40678898` first special compare). A matched
  row returns at `0x40678884 → 0x40679634`, i.e. `sys` never reaches that block.
* The `sys` handler has six queue-1 posts, all in **other cases** (`0x40673980`, `0x40673B04`,
  `0x40673B18`, `0x40673B40`, `0x40673B70`, `0x40673B90`). The case-37 body
  `[0x40673CBC, 0x40673D18)` has no branch entry and exactly one static pointer — its own jump
  table slot `0x40673604`.

The remaining `0x4006F454/0x4006F458` calls in the lane are allocator thunks
(`0x40020ECC`/`0x40020E74`), not queue operations.

### 3.3 Execution-order notes

* The installer call (`0x4001CDC8`) precedes the console-task creation (`0x4000360C`) in
  `sysAppInit`'s sequence (`0x400035E8` then `0x4000360C`), so the walker pointer is installed
  before any command can be typed.
* `0x40296A60` builds a per-command request on the heap and starts a worker; the command executes
  on that worker, not on the `Cmd` task. This changes the thread, not the data path.
* The linked-list walk (L3) is tried **before** the registry. It is not a shadow: the only
  NUL-terminated `"sys"` string in the image is the row's own name, and its only pointer is the
  row (N1).

---

## 4. (c) Value semantics: `sys 37 4` ⇒ gate 2 open

```
getter 0x40125284:  r0 = ldrh[0x40E4DF02+0x6A]
                    tst r0,#0xF00 ; r2 = 1 if any of bits 11:8 set, else 0 ; strb r2,[0x40E7AE50]
                    r0 = r0 & 0xF
                    r0 = (r0 - 8) → 0 iff nibble == 8 ; movne r0,#1
derived (0x405174C0, 0x405180B8):  r0 = max(1 − getter_r0, 0) ; strb → [0x40E65950+0x101D]
gate 2 0x405181C0:  ldrb r3,[0x40E65950+0x101D] ; cmp #0 ; bne skip
                    → 0x405181D8 BL sp5kUsbModeSet(4) ; 0x405181E0 BL sp5kUsbStart(1)
```

| `+0x6A` value | written by | `& 0xF` | getter r0 | derived `+0x101D` | gate 2 |
|---|---|---|---|---|---|
| `0x0004` | **`sys 37 4`**, `clbt usbmode 0`, `DPC 0` | 4 | 1 | **0** | **open** |
| `0x0014` | `sys 37 0x14` | 4 | 1 | 0 | open |
| `0x000C` | `sys 37 0x0C` | 0xC | 1 | 0 | open |
| `0xFF04` | `sys 37 0xFF04` | 4 | 1 | 0 | open |
| `0x0018` | `clbt usbmode 1` | 8 | 0 | 1 | skipped |
| `0x0008` | `DPC 1` | 8 | 0 | 1 | skipped |

So `sys 37 4` writes exactly the value whose nibble makes the getter return 1 and the derived byte
0 — the `+0x6A == 4` correspondence rests on the same truth table T-173/T-175 validated
(F67). Two precision notes:

* `sys 37` alone (two tokens) writes **0**, because `ctx` is memset and `ctx[2]` is then 0. The
  composition string must be `sys 37 4` (three tokens).
* The getter's side store `[0x40E7AE50]` is `tst #0xF00`, i.e. **any of bits 11:8**, not only
  bit 8 as T-173 §5 phrases it. It does not feed the gate and does not change F67's graded content;
  recorded as a wording correction only.

**The flag is the input, not the gate operand.** `+0x101D` is RAM-only and recomputed each boot by
`ProcessPowerOnEvent 0x405174C0` (the byte==0 message chain, T-173) and by COLDDATA-dispatcher case 35
(`0x405180B8`). The composition therefore reads, at code level: *mount arm writes the persistent
field → a later power-on that runs the deriving path computes `+0x101D = 0` → gate 2 permits
mode 4*, with gate 1 (`P == 1`) still a runtime conjunction.

---

## 5. (d) Verdict per the fork

**PASS-end-to-end (code level).**

> `sys 37 4` typed at the console (or delivered as an EUC line) → `0x401EFACC` → list-miss
> fallback `0x40296A60` → worker `0x402969FC` → `0x40295948` → `blx [0x412C702C]`
> (= `0x4067880C`, installed by the byte==1 block) → row 111 `sys` → `0x40673548` case 37
> `0x40673CBC` → `strh 4 → CalibData+0x6A` (`0x40673CDC`) → `0x40125E4C(path,0,0x400,buf)`
> (`0x40673CF8`) → `COLDDATA.BIN` holds `+0x6A = 0x0004` → next power-on's deriving path sets
> `+0x101D = 0` → gate 2 open → `ModeSet(4)`/`UsbStart(1)` if gate 1 (`P == 1`).

The only remaining unknowns are runtime: whether a line is delivered, whether the NAND write
succeeds, which arm the next boot takes, and the `P == 1` sample. None is a missing code link.

**What this does not close:** the runtime `P == 1` conjunction and the byte==0-vs-`P==1` tension
(T-173 §7) stay open; `sys 37` performs a persistent write (T-061 threshold 3) and this report
makes no success/reversibility claim. And "console available" is an operator/host fact, not a
firmware guarantee.

**The role asymmetry, stated once:** the **mount arm is the writer** (`sys 37 4` sets the field);
the **byte==0 arm is the consumer** (its `ProcessPowerOnEvent` derives `+0x101D` and its COLDDATA
case 0 runs the gate). The composition therefore links two different boots, which is exactly what
the fork's wording ("the next power-on's byte==0 auto-trigger") describes — not a mode-4 entry
inside the mount boot itself.

---

## 6. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No second pointer to the `"sys"`/`"clbt"` name strings | every byte offset, 32-bit equality | a *copied* name string elsewhere (excluded by the string census: the only other lexical `sys` is a 3-byte run inside a misaligned binary table at `0x40A6F25B`, referred to by no pointer); runtime-assembled names |
| N2 | `sys`/`clbt` handlers have no direct `B`/`BL` caller and exactly one word occurrence (their row) | whole slice, all aligned words | computed/registered pointers, other images |
| N3 | No static store into the registry row array `[0x40E17AC4,0x40E18124)` | 14 LDR-literal loads of the struct base (`0x40E17AC0`/`0x40E17AC4`), base-register tracking until clobber; stores land only at offsets 0, 1, 2 and `0x664` | computed base; a store whose base is computed from the base in another function; DMA; runtime relocation/copy of the table |
| N4 | No queue-1 primitive on the `sys 37` path | every `B`/`BL`/`BLX(imm)` in the lane, walker loop, sys entry/dispatch, case-37 body, read/save helpers, Cmd bootstrap | indirect calls (none observed in these bodies), calls inside the VFS layer (`0x4015B840`/`0x4015B5F8`) |
| N5 | The queue-table base is not reachable by literal from outside the queue module | all aligned words equal to `0x40E632C4`; the queue-1 handle slot value has 0 occurrences | computed queue-table arithmetic inside the VFS (`base ± const` across functions) |
| N6 | The EUC lane's static ingress is direct | the `BL` at `0x40645970` | host delivery of the `PcProc` line (T-143 L0h, UNKNOWN) |
| N7 | The six queue-1 posts in the `sys` handler belong to other cases | branch targets inside `[0x40673548,0x40673E40)`; case-37 body single-entry check | a computed jump into case 37 from outside the table (none observed) |

**Runtime facts deliberately not claimed:** the value of `P`; the boot bytes `[0x40E4AE5D]` /
`[0x40E38074]`; whether any command line is delivered; whether the read of `COLDDATA.BIN` succeeds
before the write (case 37 ignores the read's return, so a failed read would write back whatever the
buffer holds — a static hazard note, not a claim); the success or reversibility of the NAND write;
`[0x40E7AE50]`'s consumers.

**Assumption stated:** the image-local mapping `va = 0x40000000 + offset` is PROVISIONAL. All
internal pointers this chain uses (table base, row names, handler addresses, string addresses)
resolve consistently under it, which is the same mapping every validated report uses; a load-time
relocation to a different base would move the table with the code but is not something this slice
can show.

---

## 7. Alternatives considered

1. **"The byte==1 arm has a different registry."** No: the installer writes a pointer; the rows are
   image data, read identically by both arms. The only arm-dependent state is whether the pointer
   is installed, and the mount block installs it (L9).
2. **"The legacy linked-list command table shadows `sys`."** Excluded by the name-string census —
   there is exactly one NUL-terminated `"sys"`, and its only pointer is the registry row. Even if a
   shadow existed it would have to carry the same string text, which is absent.
3. **"The dispatcher's queue-1 post is on the path."** No: it is in the post-table special-command
   block, and a matched row returns at `0x40678884` before that block.
4. **"`sys 37` writes the flag the gate reads directly."** It writes the *input* (`+0x6A`); the
   gate reads the derived `+0x101D`. The correspondence is the two-step F67 decode (§4), not a
   direct read — stated explicitly so the sequencing chapter does not overstate it.
5. **"`sys 37` with no argument sets 4."** No: `ctx[2]` is 0 after the memset, so the command must
   be `sys 37 4`.
6. **"The command handler runs on the Cmd task, which might be serialized behind the message
   queue."** It runs on a freshly created `appBkCmd` worker; the `Cmd` task only reads and
   tokenizes lines. No queue-1 traffic is involved either way.

---

## 8. Single best next experiment

**Question:** what selects `[0x40E4AE5D]` (the `devInitPrimary` mount/full split), and does its
input set intersect `P` (`0x1000517A.0`)? Put differently: can one power-on satisfy **byte==0**
(required for the deriving path that computes `+0x101D` and for the gate-2 block) **and** gate 1's
`P == 1` at the same time, or are they mutually exclusive?

**Method (offline, ~2–3 h, ~3 functions):** re-derive the writer of `[0x40E4AE5D]` (T-164's
validation records `0x4001D190` as the sole writer, inside `0x4001D0DC`'s caller) and the input set
of `0x4001D0DC`'s return (T-157: `0x1000517A.0`, the RTC-backed config header, `0x100003A3`,
`0x10000020/21`, `0x10001304`, `0x10401D18`), then intersect. Two outcomes decide how the offline
map words the residual: shared `P` input ⇒ the arm and gate 1 are mutually exclusive, and the
`sys 37 4` composition can only pay off on a power-on that is *not* the mount arm; disjoint inputs ⇒
byte==0 with `P == 1` is possible and the residual is two independent runtime bits.

**Why it is the smallest decisive step:** everything downstream of the flag write is now verified
at code level, and both boot arms install the console. The only remaining uncertainty in the
mount-arm sequencing picture is the runtime arm/`P` conjunction; this experiment decides how many
bits that conjunction really is.

---

## 9. Reproduction and key addresses

```sh
python3 scripts/disassembly/t179_sys37_mount_chain.py            # 43 checks, 0 FAIL, exit 0
python3 scripts/disassembly/t179_sys37_mount_chain.py --table    # + 136-row registry table
python3 scripts/disassembly/t179_sys37_mount_chain.py --json     # machine-readable
```

The script verifies the slice SHA-256 through `xhalf.load_slice` before the first query (mismatch
aborts with exit 1), imports the shared decoders, and writes nothing to the repository, the index
or the firmware. Output is deterministic (two runs byte-identical).

| VA range | slice offset | container offset | role |
|---|---|---|---|
| `[0x40E17AC0,0x40E18124)` | `[0xE17AC0,0xE18124)` | `[0x9DFB7E0,0x9DFBE44)` | flag header + 136-row registry |
| `[0x40E17FF8,0x40E18004)` | `[0xE17FF8,0xE18004)` | `[0x9DFBD18,0x9DFBD24)` | `sys` row |
| `[0x40E18094,0x40E180A0)` | `[0xE18094,0xE180A0)` | `[0x9DFBDB4,0x9DFBDC0)` | `clbt` row |
| `[0x4067D3D8,0x4067D3EC)` | `[0x67D3D8,0x67D3EC)` | `[0x96610F8,0x966110C)` | installer |
| `[0x4001CDA8,0x4001CDFC)` | `[0x1CDA8,0x1CDFC)` | `[0x9000AC8,0x9000B1C)` | `devInitPrimary` byte!=0 block |
| `[0x4067880C,0x40679640)` | `[0x67880C,0x679640)` | `[0x965C52C,0x965D360)` | walker + pool |
| `[0x401EFACC,0x401EFB14)` | `[0x1EFACC,0x1EFB14)` | `[0x91D37EC,0x91D3834)` | line executor |
| `[0x40296A60,0x40296BA8)` | `[0x296A60,0x296BA8)` | `[0x927A780,0x927A8C8)` | `appBkCmd` launcher |
| `[0x402969FC,0x40296A5C)` | `[0x2969FC,0x296A5C)` | `[0x927A71C,0x927A77C)` | `appBkCmd` worker |
| `[0x40295948,0x40296830)` | `[0x295948,0x296830)` | `[0x9279668,0x927A550)` | 5K parser / ctx build |
| `[0x40673548,0x40673E40)` | `[0x673548,0x673E40)` | `[0x9657268,0x9657B60)` | `sys` handler + pool |
| `[0x40673CBC,0x40673D18)` | `[0x673CBC,0x673D18)` | `[0x96579DC,0x9657A38)` | `sys` case 37 |
| `[0x40125E4C,0x40125EF8)` | `[0x125E4C,0x125EF8)` | `[0x9109B6C,0x9109C18)` | COLDDATA save |
| `[0x40125284,0x401252B8)` | `[0x125284,0x1252B8)` | `[0x9108FA4,0x9108FD8)` | `+0x6A` getter |

---

## 10. Handoff

* **Result and grade: PASS-end-to-end** (code level) for the mount arm's `sys 37 4` composition.
  (a) PASS — the rows are present and image-resident; the installer installs the walker pointer.
  (b) PASS — every link DIRECT or INDIRECT-RESOLVED, no queue-1 dependence.
  (c) PASS — the `+0x6A == 4` value correspondence holds through the getter/derived-byte/gate-2
  decode.
* **New evidence:** the installer/table distinction (pointer vs static rows); the complete 136-row
  byte==1 registry table; the handler-pointer and name-pointer uniqueness censuses; the row array's
  non-mutation census; the two-ingress (console/EUC) chain with the linked-list fallback; the
  case-37 read-modify-write and checksummed 0x400-byte save; the queue-1 post inventory showing the
  dispatcher's post and the sys handler's six posts are off-path.
* **Remaining uncertainty:** runtime delivery, NAND-write success, arm selection, and the
  `P == 1` conjunction. Also unestablished here: whether the byte==0 arm's walker pointer comes
  from `CustomerCmdInit` (out of scope; irrelevant to the mount arm).
* **Reproducible artifacts:** `scripts/disassembly/t179_sys37_mount_chain.py` (43 checks, 0 FAIL),
  this report.
* **Failures/negatives:** no shadow `sys`/`clbt` name; no static row mutation; no queue-1 primitive
  on the path; the dispatcher's queue-1 post is unreachable for a matched row.
* **Single best next experiment:** derive the writer/inputs of `[0x40E4AE5D]` and intersect them
  with `0x4001D0DC`'s input set (T-157) to decide whether byte==0 and `P == 1` are mutually
  exclusive — i.e. how many runtime bits the residual conjunction really is (§8).
* Nothing is promoted; promotion remains with the lead after independent validation.

**Validator focus.** (1) Re-derive the installer words, the two callers, and the byte!=0 block
placement. (2) Re-derive the table geometry and the `sys`/`clbt` rows from raw words, and confirm
the handler/name pointer censuses under an independent reference finder. (3) Re-check the walker's
index arithmetic (`r8 = base + 12·i`, handler `[r8+0xC]`) and the matched-row return path past the
special block. (4) Re-derive case 37 (`ctx[1]`/`ctx[2]`, `strh`, save arguments) and the save's
0x400-byte/checksum behaviour. (5) Re-check the getter polarity and gate-2 condition, and confirm
the value table's polarity. (6) Re-run the queue-1 negative with its stated scope, including the
six off-path posts.
