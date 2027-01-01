# T-504 — Safety, Format, and `.text`-Patch Audit of `ViewCB_RawData` and Built-in `.RAW` Writer (`0x4051F210`)

**Task:** T-504 (Linear XHF-762). **Scope:** Tier-0 offline, read-only static analysis of Fujifilm X half (X-HF1) firmware 2.00 main application slice. No camera/USB/SD-card operations, no flashing, no Linear writes, no edits to existing files or `firmware/original/`.

---

## 0. Provenance & Verification

| Input / Artifact | Size | SHA-256 | Role |
|---|---|---|---|
| `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B (`0xE38400`) | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | Primary binary (`VA = 0x40000000 + f`, `container = 0x08FE3D20 + f`) |
| `research/captures/colddata-backup-2026-12-02.bin` | 1,024 B | `9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036` | Live COLDDATA backup (`[0x40E4DF02, 0x40E4E302)`); `u16@+0x74 == 0x0000` |
| `scripts/disassembly/t504_verify.py` | — | `d65f9846ed88cd4221bf2296ec0df2df1a3de18d9e57a475f8bb074e83641d80` | Deterministic Capstone 5.0.7 + manual decoder + Unicorn 2.1.4 verification |

**Observed verification run:**
```text
.venv/bin/python3 scripts/disassembly/t504_verify.py
SUMMARY: 90 PASS, 0 FAIL   (exit 0)
```
Includes address/base mutant controls on the branch, literal-pool, and memory-offset decoders, plus Unicorn 2.1.4 emulation of the raw firmware bytes of `0x405B2F7C` (read) and `0x405B2F3C` (write) across 96 random 12-bit pixels (0 mismatches).

**Bounded negative scope (applies throughout):** Whole-image call/reference scans cover all 4-byte-aligned A32 `B`/`BL`/`BLX_imm` instructions, aligned 32-bit pointer words, and PC-relative literal loads (`ldr Rt, [pc, #imm12]`) in `[0x40000000, 0x40E38400)`. Indirect `blx reg`, computed pointers, non-A32 modes, and external stages (CDSP firmware) are outside this bound.

---

## 1. Executive Verdict & Recommendations

1. **Recommended save mode for Stage-1 single-shot RAW+JPEG: Mode 2 (`2`), NOT Mode 3 (`3`).**
   - **Mode 1 (`1`)** is a **read/replay** mode (`D:\DCIM\RAW.RAW` via `fread`), not a save mode.
   - **Mode 2 (`2`)** saves inside `ViewCB_RawData` **before** `0x402CE16C` and `DP_FixDefPix` (`0x405B3528`), producing an **unmodified, pre-DPC packed Bayer frame** of exact byte size `stride * H` (`1.5 * W * H` for 12-bit) with no trailing telemetry footer, while allowing `0x402CE16C` and `DP_FixDefPix` to continue running normally afterwards for the JPEG pipeline. Stock WB calibration (`0x405D7B58..0x405D7B78`) itself forces Mode 2 when capturing a raw frame.
   - **Mode 3 (`3`)** saves **after** `DP_FixDefPix` (which modifies the raw buffer in place when `ClbtDpcFlag == 1 && DISABLE_DPC != 1 && PixNum > 0`) and appends a `0x3E8`-byte (`1,000`-byte) `.bss` telemetry footer from `0x41311ED8` (writing `0x74` bytes then `0x374` bytes from the same base address). Crucially, Mode 3 also contains an **unguarded NULL-dereference hazard** in `ViewCB_RawData`: `0x4051F648` reads `*(desc + 0x14)` when `0x402B390C()` (`u8@[0x41311BF4 + 0xD7]`) is non-zero, and `ViewCB_RawData` leaves `desc+0x14 == 0`.
2. **`ClbtClacRawSnr` (`0x4051E3A8`) MUST BE BYPASSED.**
   - `0x4051F210` calls `ClbtClacRawSnr` **unconditionally** on every Mode 2 or Mode 3 save (`0x4051F464`), bracketed by `sp5kSystemCfgSet(0x16, 1/0)` (VFP enable/disable).
   - `ClbtClacRawSnr` has three severe defects for normal shooting:
     1. **Unconditional ~1+ MB heap leak per shot:** allocates `(H/4 + 1) * (3*(W/4)/2)` bytes via `0x4006F450` (`0x4051E55C`) and **never calls `free` (`0x4006F454`)** anywhere in `[0x4051E3A8, 0x4051F210)`.
     2. **Unwanted `_SNR.TXT` SD file & unguarded FD:** unconditionally creates `D:\DCIM\100_FUJI\DSCFxxxx_SNR.TXT` and writes the raw binary quarter-block plus ASCII SNR statistics without checking `open == 0`.
     3. **Heavy CPU/VFP latency:** two nested pixel loops over `(W/4)*(H/4)` pixels using double-precision `pow`/`sqrt`.
   - Patching `0x4051F450` (`mov r1, #1`) to `b 0x4051F474` skips `sp5kSystemCfgSet(0x16, 1)`, `ClbtClacRawSnr`, and `sp5kSystemCfgSet(0x16, 0)` cleanly while preserving all live registers (`r4`, `r5=0`, `r6=0`, `r7=wFileNum`, `sp+0xac=path`).
3. **`.text`-only patching without touching COLDDATA NVRAM:**
   - The COLDDATA field `u16@[0x40E4DF76]` (`0x40E4DF02 + 0x74`, observed `0x0000` in the 2026-12-02 backup) is **NOT** only read via `0x4051892C`/`0x4051F76C`: `0x4051F210` itself reads `ldrh r3, [0x40E4DF02, #0x74]` directly at **`0x4051F254`** (Mode 1 check) and **`0x4051F604`** (Mode 3 footer check).
   - Furthermore, globally forcing `0x4051892C` and `0x4051F76C` to Mode 2 would also cause `View_RawDPCProcess` (`0x4049FAA8`, called by `ViewCB_DarkSubRawData1`/`2`) to save dark-subtraction frames during long exposures. Patching directly at `ViewCB_RawData` (plus `0x4051F254` / `0x4051F450` inside `0x4051F210`, or gating on caller) avoids side effects on `View_RawDPCProcess`.
4. **Safety & `.brn` / NVRAM / flash guarantees:**
   - Neither `ViewCB_RawData`, `0x4051F210`, `0x4051B340` (`item == 0`), `0x402CE16C`, nor `0x405B3528` writes to COLDDATA `[0x40E4DF02, 0x40E4E302)`, NVRAM (`0x40125E4C`), or NAND flash (`0x4015B818`/`0x4015B928`), and `0x4051F210` hardcodes `D:\DCIM\` + `.RAW` (never `.brn` or `firmware*`).

### Graded Claims Summary

| ID | Claim | Verdict | Grade |
|---|---|---|---|
| **T504-1** | `0x4051892C` (`ldrb [0x40E4DF76]`) and `0x4051F76C` (`ldrh [0x40E4DF76] != 0 -> b 0x4051F210`) each have exactly 6 direct callers (`ViewCB_RawData`, `View_RawDPCProcess`, and for `0x4051F76C` also dormant `Clbt_RawData`) | **PASS** | **CONFIRMED** (bounded) |
| **T504-2** | `0x4051B340` returns `0` (allowing save) when `[0x413D36C4+0x218]` is outside mask `0x874` (`{2,4,5,6,11}`); when `[+0x22e]==0` and `[+0x218]==0`, it does no alloc/free/buffer modification | **PASS** | **CONFIRMED** |
| **T504-3** | Mode 2 saves pre-`0x402CE16C`/pre-`DP_FixDefPix` with no footer; Mode 3 saves post-`DP_FixDefPix` (which modifies `buf` in place when `ClbtDpcFlag==1 && DISABLE_DPC!=1 && PixNum>0`) with a `0x3E8`-byte footer | **PASS** | **CONFIRMED** |
| **T504-4** | `ViewCB_RawData` tail `0x4006A074(3, 0x12C)` sleeps 300 ms (`tx_thread_sleep(30)`) under 5 mode flags, and `0x40126930(0xB, 1, 1)` logs stage `0xB` end tick into `[0x40E7AF10]` if non-NULL | **PASS** | **CONFIRMED** |
| **T504-5** | `0x4051F210` Mode 1 reads `D:\DCIM\RAW.RAW`; Modes 2/3 write `D:\DCIM\<dir_num><DirFreeChar>\<FileFreeChar><wFileNum+1:04d>.RAW` (e.g. `D:\DCIM\100_FUJI\DSCF0001.RAW`), matching paired `.JPG` sequence when run pre-JPEG, and never write `.brn`/`firmware*` | **PASS** | **CONFIRMED** (path format); **PROVISIONAL** (DCF pairing assumes dir/rollover alignment) |
| **T504-6** | `ClbtClacRawSnr` (`0x4051E3A8`) runs unconditionally on Mode 2/3, leaks `(H/4+1)*(3*(W/4)/2)` heap bytes via `0x4006F450` with 0 `0x4006F454` frees, and writes `<path>_SNR.TXT` | **PASS** | **CONFIRMED** |
| **T504-7** | `0x405B2F7C` reveals 12-bit little-endian packed Bayer layout (2 pixels in 3 bytes: `p0 = B0 \| ((B1 & 0xF) << 8)`, `p1 = (B2 << 4) \| (B1 >> 4)`); `[0x413D36C4+0x258]` (`_16b.RAW`) is `0` unless set by shell `DPC` | **PASS** | **CONFIRMED** (emulated in Unicorn 2.1.4) |
| **T504-8** | All 10 direct readers and 5 writers of `0x40E4DF76` across the image are enumerated; Mode 3 footer has an unguarded NULL deref at `0x4051F648` if `0x402B390C()` != 0 | **PASS** | **CONFIRMED** (bounded) |

---

## 2. Question 1: `ViewCB_RawData` (`[0x4049F0C8, 0x4049F2EC)`) & Callees

Container range of `ViewCB_RawData`: `[0x09482DE8, 0x0948300C)` (file `[0x49F0C8, 0x49F2EC)`).

### 2.1 Raw Save Mode Getter (`0x4051892C`) and Gate (`0x4051F76C`)

- **`0x4051892C`** (file `0x51892C`, container `0x094FC64C`):
  - `0x4051892C`: `E59F3004` `ldr r3, [pc, #4]` (`[0x40518938] = 0x40E4DF02`)
  - `0x40518930`: `E5D30074` `ldrb r0, [r3, #0x74]` (reads byte at `0x40E4DF76`)
  - `0x40518934`: `E12FFF1E` `bx lr`
- **`0x4051F76C`** (file `0x51F76C`, container `0x0950348C`):
  - `0x4051F76C`: `E59F300C` `ldr r3, [pc, #0xc]` (`[0x4051F780] = 0x40E4DF02`)
  - `0x4051F770`: `E1D337B4` `ldrh r3, [r3, #0x74]` (reads halfword at `0x40E4DF76`)
  - `0x4051F774`: `E3530000` `cmp r3, #0`
  - `0x4051F778`: `012FFF1E` `bxeq lr`
  - `0x4051F77C`: `EAFFFEA3` `b 0x4051F210` (tail-call to built-in `.RAW` writer)

**Complete whole-image caller census (0 aligned word refs for either function):**

| Function | Branch callers (all `BL`) | Containing function | Side effect if `0x4051892C`/`0x4051F76C` patched globally |
|---|---|---|---|
| `0x4051892C` | `0x4049F1D8`, `0x4049F1F0`, `0x4049F220` | `ViewCB_RawData` (`0x4049F0C8`) | Intended target (single-shot / view raw callback) |
| `0x4051892C` | `0x4049FBA0`, `0x4049FBB8`, `0x4049FC30` | `View_RawDPCProcess` (`0x4049FAA8`) | Called by `ViewCB_DarkSubRawData2` (`0x4049FDD8`) and `ViewCB_DarkSubRawData1` (`0x4049FF24`). Would also dump dark frames to `.RAW` during long-exposure dark-frame subtraction! |
| `0x4051F76C` | `0x4049F1E8`, `0x4049F230` | `ViewCB_RawData` (`0x4049F0C8`) | Intended target |
| `0x4051F76C` | `0x4049FBB0`, `0x4049FC40` | `View_RawDPCProcess` (`0x4049FAA8`) | Same dark-subtraction side effect above |
| `0x4051F76C` | `0x40521870`, `0x405218BC` | `Clbt_RawData` (`0x405216F0`) | `Clbt_RawData` has **0 direct branch callers and 0 literal word refs**, and reads `ldrb [0x40E4DF76]` directly at `0x40521860`/`0x40521888` before calling `0x4051F76C` |

### 2.2 `0x4051B340` (`OpenCalib50Mode`, called at `0x4049F1CC`)

- **Descriptor initialization in `ViewCB_RawData` (`0x4049F118..0x4049F1C8`):**
  Zeroes 28 bytes `[sp+4, sp+0x20)` (`desc`), initializes `sp+2` (`u16`) to `0`, and fills:
  - `desc+0x00` (`[sp+4]`): `uiSizeX = W` (`[r5]`)
  - `desc+0x04` (`[sp+8]`): `uiSizeY = H` (`[r5+4]`)
  - `desc+0x08` (`[sp+0xc]`): `uiLineJumpInBytes = stride` (`W` if `bitmode==0`, `2*W` if `bitmode==4`, `3*W/2` otherwise)
  - `desc+0x0C` (`[sp+0x10]`): `pbyBuffer = r6` (`buf`)
  - `desc+0x10` (`[sp+0x14]`): CFA code (`0`=RG, `1`=GB, `4`=GR, `5`=BG via table `0x4049F174`)
  - `desc+0x14` (`[sp+0x18]`): **remains `0`** (never written in `ViewCB_RawData`)
- **Behaviour of `0x4051B340(&desc, &sp+2)`:**
  1. `0x4051B360`: checks `u8@[0x413D36C4 + 0x22e]` (calibration LSC capture flag). Only if non-zero does it allocate `2*W*H` via `0x4006F450` (`0x4051B37C`) and `memcpy` from `desc->pbyBuffer` into `[0x40E15310]` (never modifying `desc->pbyBuffer`). In normal shooting `+0x22e == 0`.
  2. `0x4051B428..0x4051B450`: loads `item = u8@[0x413D36C4 + 0x218]` and tests `item <= 0xb` and `((1 << item) & 0x874) != 0` (`movw r3, #0x874` at `0x4051B444`, i.e. items `{2, 4, 5, 6, 11}`).
     - **Normal return (`0`):** if `item` is NOT in `{2, 4, 5, 6, 11}` (including default `0`), jumps directly to `0x4051B62C` (`mov r0, #0`) and returns `0`. No allocation, no free, no buffer modification, no file I/O.
     - **Calibration return (`1` or `2`, aborting save at `0x4049F1D4`):** if `item in {2, 5, 6}`, calls `0x405D38C0` and returns `1` (`0x4051B478`). If `item in {4, 11}`, runs AWB/LSC/dark-DPC calibration (`0x40519DD8`) when enabled and returns `2` (`0x4051B634`). In `ViewCB_RawData`, `cmp r0, #0; bne 0x4049F2E0` (`0x4049F1D0..0x4049F1D4`) immediately aborts before any `.RAW` save, `0x402CE16C`, or `DP_FixDefPix`.

### 2.3 Mode 2 vs Mode 3: `0x402CE16C` (`0x4049F20C`) and `DP_FixDefPix` (`0x405B3528` at `0x4049F21C`)

- **`0x402CE16C(buf, bitmode, raw_desc, 0)` (`[0x402CE16C, 0x402CE1E8)`):**
  - Maps `bitmode` (`0->4, 4->0, else->2`) via `0x402CDDB4`, reads sensor OB registers via `0x402CD798`, builds subsampled WB/AE grid descriptor via `0x402CDF5C`, and runs `0x402B68A8` (`0x402B5714` subsamples `buf` read-only into `0x41311BF4`).
  - Only writes a file if debug flag `u8@[0x41311C08 + 0xCA] != 0` (`0x402CE1DC -> 0x402CDAD8`, writing `D:\DCIM\RAW%d_%dx%d_%d.RAW`).
  - **Does NOT modify the raw pixel buffer.**
- **`DP_FixDefPix` (`0x405B3528(&desc, bitmode, &puwScalers)`):**
  - When `bitmode == 2` (12-bit, `0x405B3574`), sets `u8@[0x413E173C + 2] = 0` and tail-branches (`0x405B3598`) to **`DP_FixDefPix12bit` (`0x405B2FAC`)**.
  - Inside `DP_FixDefPix12bit`:
    - If `ClbtDpcFlag` (`u16@[0x413E173C]`) `== 1` AND `DISABLE_DPC` (`u8@[0x40E7AEF4]`) `!= 1` AND `dpd_list` (`u32@[0x40E7AEF0]`) `!= 0` AND `PixNum` (`u32@[0x40E7AEE8]`) `> 0`:
      - Allocates `0x21D800` bytes (`2,217,984` B) bitmap (`0x405B3110`), marks bad pixels, averages up to 8 same-color neighbors `(x±2, y±2)` via `0x405B2F7C` (or substitutes `0xFED` if `DISABLE_DPC == 3`), and **overwrites the raw pixel buffer in place** via `0x405B2F3C` (`0x405B345C`), then frees the bitmap (`0x405B3484`).
    - Note that AE (`0x404A4D20`) calls `SetDPCIndex` (`0x405B2568`, setting `ClbtDpcFlag` to `0` or `1` based on `[sp+4] <= 0x8f`), so `DP_FixDefPix` actively modifies the raw buffer in place on normal captures whenever `ClbtDpcFlag == 1` and a defect table is loaded.
- **Functional difference (Mode 2 vs Mode 3):**
  - **Mode 2** (`0x4049F1F0 -> 0x4049F1E4`) calls `0x4051F76C` **before** `0x402CE16C` and `DP_FixDefPix`, saving unmodified pre-DPC Bayer pixels with no footer (`stride * H` bytes).
  - **Mode 3** (`0x4049F220 -> 0x4049F230`) calls `0x4051F76C` **after** `DP_FixDefPix`, saving DPC-modified pixels plus the `0x3E8`-byte footer.

### 2.4 Tail Block (`0x4049F234..0x4049F2EC`)

1. **`0x4006A074(3, 0x12C)` at `0x4049F2B4`:**
   - Gated by 5 runtime checks (`0x4049F234..0x4049F2A8`): `[0x40E6592C+2] not in {6,7}`, `u16@[0x413AD268] != 0`, `([0x40D65430]->+0x68 == 0 || (u16@[0x40E65950+0x1008] & 0xF000) == 0xE000)`, `[0x40D65424]->+0x53 != 0`, `[0x40D6541C]->+0xE8 != 3`.
   - In `0x4006A074`: `r0 == 3` (`0x4006A0B0`) checks `r1 <= 9`; since `0x12C (300) > 9`, it calls `0x4000C450(300)` which divides by `10` (`udivhi r0, r0, #10` = `30` OS ticks) and tail-branches to `0x40026D98` (`tx_thread_sleep(30)` = **300 ms OS sleep**).
2. **`0x40126930(0xB, 1, 1)` at `0x4049F2C4`:**
   - Reads `[0x40E7AF10]`. If non-NULL and `[ptr+4] == 1` (type 1, max 22 entries of 12 bytes), records end tick `0x4000CD00()` into `entry[0xB].end_tick` (`[r5, #8]` at `0x40126A08`) if `start_tick != 0 && end_tick == 0`. It is a **capture-stage profiling timestamp recorder** (safe no-op when profiling is inactive).

---

## 3. Question 2: Full Audit of Built-in `.RAW` Writer (`[0x4051F210, 0x4051F710)`)

Literal pool: `[0x4051F710, 0x4051F76C)`. Container range: `[0x09502F30, 0x0950348C)`.

### 3.1 Mode Dispatch (`1`, `2`, `3`)

At `0x4051F250..0x4051F25C`, `0x4051F210` loads `r3 = u16@[0x40E4DF02 + 0x74]` directly:
- **Mode `1` (`0x4051F258..0x4051F32C`) — READ / REPLAY mode:**
  - Calls `0x4051E1BC(sp+0x2c)` (which looks up `D:\ToDoSim\...` from `D:\rawlist.bin` if `[0x413D36C4+0x25c]` is used, else leaves `sp+0x2c = "D:\DCIM\RAW.RAW"` from `0x4051F710`).
  - Opens `D:\DCIM\RAW.RAW` with flags `0x10` (`O_RDONLY`, `0x4051F270 -> 0x4013F4AC`), **reads** `stride * H` bytes into `desc->pbyBuffer` via `0x4013F598` (`fread`, `0x4051F284`), reads `0x74` bytes into `sp+0xec` (`0x4051F2D0`), parses `HeadTag 0x55668787` via `0x402B3418` (`0x4051F2D8`), optionally copies 4 OB words if `0x402B390C() != 0`, closes `fd` (`0x4051F31C`), sleeps 500 ms (`0x4006A074(3, 0x1F4)`), and returns.
- **Modes `2` and `3` (`0x4051F330`: `sub r3, r3, #2; cmp r3, #1; bhi 0x4051F708`) — WRITE modes:**
  - Any value outside `{1, 2, 3}` exits immediately at `0x4051F708`.

### 3.2 Exact Filename Construction (Modes `2` and `3`, `0x4051F33C..0x4051F44C`)

1. Initializes `sp+0xac` with `"D:\\DCIM\\"` (`0x40BAE3ED` via `0x4051F714`, `sprintf` `0x4000CEB0` at `0x4051F24C`).
2. `0x4051F34C`: calls `0x40534998(&dir_u16, &file_u32)` (`[sp+0xe]`, `[sp+0x10]`):
   - `0x40534998` checks media (`0x405365A4`), calls `0x40234024` (`sp5kDcfFsMaxKeyGet` or active dir/file key) for `wMaxDirNum`, then `0x40233FAC` for `wFileNum`, storing `*r5 = wFileNum` (`sp+0x10 -> r7`).
3. `0x4051F350..0x4051F398`: formats `u16@[0x40E65950 + 0xF94]` (current DCF directory number, e.g. `100`) using `"%d"` (`0x40C00B17`) into `sp+0x1c`, formats `0x40E66901` (`DirFreeChar`, 5 chars e.g. `"_FUJI"`, zero-terminated at `sp+0x19`) using `"%s"` (`0x40BD1E60`) into `sp+0x14`, and concatenates both onto `sp+0xac` (`0x400595B8` `strcat`) -> e.g. **`D:\DCIM\100_FUJI`**.
4. `0x4051F3A8..0x4051F3C8`: computes `drive = (u8@[0x40E65950 + 0xF8C] != 1)` and calls `0x40535430(drive, sp+0xac)` (`sp5kFsDirMake` / `sp5kFsDirChange` in `Hce/hce_Dcf.c`). On failure (`r6 != 0`), logs `"%s create fail!\n"` and exits cleanly.
5. `0x4051F3CC..0x4051F44C`:
   - Appends `"\\"` (`0x40BCAE8C`).
   - Formats `(r7 + 1) & 0xFFFF` (`(wFileNum + 1)`) using `"%4d"` (`0x40BE03DD`), replacing leading spaces (`0x20`) with `'0'` (`0x30`) in a 4-byte loop (`0x4051F3FC..0x4051F410`) -> e.g. `"0001"`.
   - Formats `0x40E66907` (`FileFreeChar`, 4 chars e.g. `"DSCF"`, zero-terminated at `sp+0x28`) using `"%s"`, then appends `"DSCF"`, `"0001"`, and `".RAW"` (`0x40C02156`).
   - **Resulting path:** e.g. **`D:\DCIM\100_FUJI\DSCF0001.RAW`**.
- **Does it match the paired `.JPG` number?**
  - Normal still/DCF naming (`0x404110D0..0x4041116C`, `0x4067BC18..0x4067BC48`) uses the same globals `0x40E65950+0xF94`, `0x40E66901`, `0x40E66907`. Because `ViewCB_RawData` executes during the CDSP raw callback **before** the JPEG file is written to the DCF directory, `wFileNum` returned by `0x40534998` is the highest existing file number prior to the current shot, so `wFileNum + 1` matches the paired `.JPG` number (assuming `[0x40E65950+0xF94]` equals `wMaxDirNum` and no 9999 rollover occurs; **PROVISIONAL** on runtime DCF state).
- **`.brn` / `firmware*` safety:**
  - The path always begins with `"D:\\DCIM\\"` and ends with `".RAW"` (or `"_16b.RAW"`). It cannot produce a `.brn` or `D:\firmware*` path.

### 3.3 CRITICAL: `ClbtClacRawSnr` (`0x4051E3A8`) and VFP Bracket `0x400BBF50(0x16, 1/0)`

- **`0x400BBF50(0x16, 1)` (`0x4051F458`) and `0x400BBF50(0x16, 0)` (`0x4051F470`):**
  - `0x400BBF50` is `sp5kSystemCfgSet` (`sp5k_sys_cfg_set.c` at `0x400BC464`).
  - Case `0x16` (`0x400BC404`) calls `0x40003ED4` when `arg == 1` and `0x40003F74` when `arg == 0`.
  - `0x40003ED4` sets `CP15 c1,c0,#2` bits `[23:20]` and `FPEXC.EN` (`0x40000000`), incrementing `[tcb+0x90]` and saving VFP `d0..d31`/`fpscr` — i.e., **per-thread VFP/FPU enable & disable** required because `ClbtClacRawSnr` uses VFP `f64` instructions (`vpush {d8..d15}`).
- **`ClbtClacRawSnr` (`[0x4051E3A8, 0x4051F210)`, 3,688 B), called unconditionally at `0x4051F464`:**
  1. **Unconditional execution:** No flag gate; runs on every Mode 2 or Mode 3 save.
  2. **Permanent heap leak (`0x4051E55C`):** Computes quarter-frame dimensions `bw = (W >> 2) & ~1`, `bh = (H >> 2) & ~1` (`0x4051E444..0x4051E45C` via `0x4051E2FC`/`0x4051E318`), `bstride = 3*bw/2` (12-bit), `fp = (bh + 1) * bstride`, and calls `0x4006F450(fp)` at `0x4051E55C` into `[sp, #0x68]`. Whole-body branch census of `[0x4051E3A8, 0x4051F210)` confirms **zero calls to `0x4006F454` (`free`)**. Every Mode 2/3 shot permanently leaks `fp` bytes (e.g., for `4000x3000`, `751 * 1500 = 1,126,500` B ≈ 1.07 MiB/shot).
  3. **Extra `_SNR.TXT` SD-card file & unguarded FD:** Strips `.RAW` (`0x4051EA44..0x4051EA68`), appends `"_SNR.TXT"`, opens with `0x26` (`0x4051EA98`, **without checking for `fd == 0` return**), writes all `fp` binary bytes of the quarter-frame (`0x4051EAA8`) followed by ~20 ASCII `uwCount`/`uwTotal`/`uwAvg`/`uwStd`/`uwSnr` lines, and closes (`0x4051F1E4`).
  4. **Double-precision pixel loops:** Iterates over all `bw * bh` pixels twice (`0x4051E62C..0x4051E698`, `0x4051E7C0..0x4051E8AC`), calling `0x4051E33C` per pixel, `pow()` (`0x405DF278`), and `sqrt()` (`0x401558D8`).

### 3.4 Optional `_16b.RAW` Branch (`0x4051F498..0x4051F5DF`)

- `0x4051F498..0x4051F4A4`: loads `u8@[0x413D36C4 + 0x258]` and branches to `0x4051F6F8` (`r6=0, r7=0, r8=0`, skipping the entire pixel loop) if `0`.
- Whole-image scan of `0x413D36C4 + 0x258` finds only **two** other sites: `0x4051D3E8` (`strb` in shell `DPC` handler `0x4051D24C`, `"Froce save 16 bits RAW : %d\n"`) and `0x4051D3F0` (`ldrb` print). Because `0x413D36C4` is in `.bss` (`0`-initialized), `[0x413D36C4 + 0x258] == 0` in normal operation and the slow 16-bit expansion loop is completely skipped.
- When enabled (`!= 0` and `stride != 2*W`), it allocates `2*W*H` (`0x4051F4C8`), sets `r7 = 2*W`, calls `0x405B2F7C(buf, x, y, W)` per pixel, shifts left by 4 (`lsl #4` at `0x4051F510`, 12-in-16 left-justified), and writes `<path_no_ext>_16b.RAW` (`sp+0xc5..0xcc` at `0x4051F558..0x4051F59C`).

### 3.5 CRITICAL FORMAT DISCOVERY: Memory Bit-Packing Layout (`0x405B2F7C`)

Full disassembly of `0x405B2F7C(r0=buf, r1=x, r2=y, r3=width)` (`[0x405B2F7C, 0x405B2FAC)`):

```asm
0x405B2F7C: E0231392  mla     r3, r2, r3, r1        ; p = y * width + x
0x405B2F80: E0833083  add     r3, r3, r3, lsl #1    ; r3 = 3 * p
0x405B2F84: E08020A3  add     r2, r0, r3, lsr #1    ; r2 = buf + floor(1.5 * p)
0x405B2F88: E3110001  tst     r1, #1                ; test (x & 1)
0x405B2F8C: E5D22001  ldrb    r2, [r2, #1]          ; b1 = buf[floor(1.5 * p) + 1]
0x405B2F90: 17D000A3  ldrbne  r0, [r0, r3, lsr #1]  ; if x odd:  b0 = buf[floor(1.5 * p)]
0x405B2F94: 07D030A3  ldrbeq  r3, [r0, r3, lsr #1]  ; if x even: b0 = buf[floor(1.5 * p)]
0x405B2F98: 11A02202  lslne   r2, r2, #4            ; if x odd:  b1 << 4
0x405B2F9C: 0202200F  andeq   r2, r2, #0xf          ; if x even: b1 & 0x0F
0x405B2FA0: 11820220  orrne   r0, r2, r0, lsr #4    ; if x odd:  (b1 << 4) | (b0 >> 4)
0x405B2FA4: 01830402  orreq   r0, r3, r2, lsl #8    ; if x even: b0 | ((b1 & 0x0F) << 8)
0x405B2FA8: E12FFF1E  bx      lr
```

**Exact `.RAW` byte layout (Mode 2, 12-bit normal capture):**
- **Total file size:** `stride * H = (3 * W / 2) * H` bytes (`0x4051F5E0..0x4051F5F0`), little-endian 12-bit packed (2 pixels per 3 bytes, LSB-first bitstream; assumes even `width`, since `0x405B2F88` tests `x & 1`).
- For each horizontal pair `(p0, p1) = ((2k, y), (2k+1, y))` at byte offset `y * (3*W/2) + 3*k`:
  - `B0 = p0 & 0xFF` (pixel 0 bits `[7:0]`)
  - `B1 = ((p0 >> 8) & 0x0F) | ((p1 & 0x0F) << 4)` (low nibble = pixel 0 bits `[11:8]`; high nibble = pixel 1 bits `[3:0]`)
  - `B2 = (p1 >> 4) & 0xFF` (pixel 1 bits `[11:4]`)
- Equivalently, as a 24-bit little-endian word `W24 = B0 | (B1 << 8) | (B2 << 16)`: `p0 = W24 & 0xFFF`, `p1 = (W24 >> 12) & 0xFFF`.
- (If `bitmode == 0`: `stride = W`, 8-bit/pixel; if `bitmode == 4`: `stride = 2*W`, 16-bit/pixel.)

### 3.6 Mode 3 Metadata Footer (`0x4051F600..0x4051F6CC`) & `0x41311ED8`

When `u16@[0x40E4DF76] == 3` (`0x4051F608`), `0x4051F210` updates `r5 = 0x41311ED8` (`0x41311BF4 + 0x2E4`, the 3A/AWB/Face telemetry struct populated by `0x402B0004` and `0x402B3418` in `.bss`):
- `0x41311ED8 + 0x00`: `HeadTag` (`0x55668787`, written by `0x402B012C` and checked in Mode 1 by `0x402B3448`)
- `+0x04..+0x2C`: WB/gain fields (`0x402B0004..0x402B0080`), `+0x1C` (`+0x300` of `0x41311BF4`) LV/ISO/etc. (`0x402B35A4`)
- **`+0x30` (`u16`):** `uiSizeX` (`W`, `0x4051F618`)
- **`+0x32` (`u16`):** `uiSizeY` (`H`, `0x4051F620`)
- **`+0x34` (`u16`):** `uiLineJumpInBytes` (`stride`, `0x4051F628`; overwritten with `2*W` for `_16b.RAW` at `0x4051F6B4`)
- **`+0x36` (`u8`):** CFA first-pixel code (`0/1/4/5`, `0x4051F630`)
- **`+0x37` (`u8`):** `0` (`0x4051F638`)
- **`+0x3C..+0x48` and `+0x4C..+0x58`:** 4 `u32` OB words copied from `*(desc + 0x14)` **iff `0x402B390C()` (`u8@[0x41311BF4 + 0xD7]`) `!= 0`**. (Bounded check: `0x402CB6B0` sets `+0xD7 = 0`, and `ViewCB_RawData` leaves `desc+0x14 == 0`, so any non-zero `+0xD7` would cause an immediate NULL dereference at `0x4051F64C`!)
- `+0x5C..+0x66`: Face/WB fields (`0x402B3540..0x402B358C`).
- **Two writes appended (`0x4051F67C..0x4051F69C`):**
  1. `0x4051F68C`: writes **`0x74` bytes** (`[0x41311ED8, 0x41311F4C)`)
  2. `0x4051F69C`: writes **`0x374` bytes** (`[0x41311ED8, 0x4131224C)`)
  Total footer appended in Mode 3 = **`0x3E8` (1,000) bytes** (note the first `0x74` bytes are written twice because both `0x4051F684` and `0x4051F694` pass `r1 = 0x41311ED8`).

### 3.7 Resource & Safety Audit

- **Stack frame (`0x4051F210`):** `push {r4..r10, lr}` (`0x20` B) + `sub sp, sp, #0x160` (`0x160` B) = **`0x180` (384 B)** total.
- **VFS primitives:**
  - `0x4013F4AC` -> `0x4001019C` (`vfsOpen`): flags `0x25` (`create | trunc/write`), `0x10` (`O_RDONLY`). Returns `0` on failure.
  - `0x401408E8` -> `0x40010330` (`vfsWrite`); `0x4013F598` -> `0x400102D4` (`vfsRead`); `0x4013F604` -> `0x40010294` (`vfsClose`).
- **FD / Heap leaks:**
  - `0x4051F210` itself cleanly checks `sl == 0` (`0x4051F480`), closes `sl` (`0x4051F6D0`) and `r8` if `!= 0` (`0x4051F6DC`), and frees `r6` if `!= 0` (`0x4051F6EC -> 0x4006F454`). (Minor Mode-1 quirk: does not guard `r5 == 0` before `0x4013F598`.)
  - **`ClbtClacRawSnr` (`0x4051E3A8`):** leaks `fp` bytes (`0x4051E55C`, 0 frees) and does not check `r5 == 0` at `0x4051EA98` before writing `_SNR.TXT`.
- **Zero COLDDATA / NVRAM / flash writes:** Verified across `[0x4051F210, 0x4051F710)`, `[0x4051E3A8, 0x4051F210)`, `[0x4051B340, 0x4051B640)`, `[0x402CE16C, 0x402CE1E8)`, and `[0x405B3528, 0x405B35E0)`: 0 calls to `0x40125E4C`, `0x4015B818`, `0x4015B928`, and 0 stores into `[0x40E4DF02, 0x40E4E302)`.

---

## 4. Complete Census of `0x40E4DF76` (`0x40E4DF02 + 0x74`) Accesses

Every site in the entire binary where a register loaded from literal `0x40E4DF02` is accessed at `#0x74` (plus confirmation of 0 literal occurrences of `0x40E4DF76` directly):

### Readers (10 sites)

| VA | Instruction | Width | Function / Role | Relevance to `.text`-only RAW patch |
|---|---|---|---|---|
| `0x40518930` | `ldrb r0, [r3, #0x74]` | u8 | `0x4051892C` mode getter | Checked 3x by `ViewCB_RawData` (`==1`, `==2`, `==3`) & 3x by `View_RawDPCProcess` |
| `0x4051F770` | `ldrh r3, [r3, #0x74]` | u16 | `0x4051F76C` save gate | Gates entry to `0x4051F210`; called by `ViewCB_RawData`, `View_RawDPCProcess`, `Clbt_RawData` |
| **`0x4051F254`** | `ldrh r3, [r3, #0x74]` | u16 | `0x4051F210` (`.RAW` writer) | **MUST handle in `.text` patch!** Branches Mode 1 (`==1`) vs Modes 2/3 (`2` or `3`); if left `0`, `0x4051F338` (`bhi 0x4051F708`) exits without writing! |
| **`0x4051F604`** | `ldrh r3, [r3, #0x74]` | u16 | `0x4051F210` (`.RAW` writer) | **MUST handle in `.text` patch** (`cmp r3, #3`): if `0` (for Mode 2), skips footer as desired; if Mode 3 were wanted, would need patching too |
| `0x40521858`, `0x40521860`, `0x40521888` | `ldrb` `[r4/r3, #0x74]` | u8 | `Clbt_RawData` (`0x405216F0`) | 0 direct callers/word refs; checks `==2` / `==3` before calling `0x4051F76C` |
| `0x4051BE60` | `ldrh r1, [r4, #0x74]` | u16 | Debug COLDDATA dump | Prints COLDDATA fields only |
| `0x405DAB64` | `ldrh r0, [r2, #0x74]` | u16 | `InitClbtData` table copy | Copies COLDDATA `+0x74` into Clbt UI table |
| `0x405D7B5C` | `ldrh r5, [r4, #0x74]` | u16 | WB calibration (`0x405D7BD8` helper) | Saves `+0x74`, forces `=2` during WB calib, restores |

### Writers (5 sites, all Clbt / shell / HCE)

| VA | Instruction | Function / Role |
|---|---|---|
| `0x4051D418` | `strh r1, [r3, #0x74]` | Shell `DPC` command (`0x4051D24C`, `"Set RawType to %d\n"`) |
| `0x405D7B64`, `0x405D7B78` | `strh r3/r5, [r4, #0x74]` | WB calibration temporary `=2` and restore |
| `0x405DB550` | `strh r3, [r4, #0x74]` | Clbt item select (`0x405DB14C`) |
| `0x405E3E7C` | `strh r5, [r4, #0x74]` | HCE debug handler (`0x405E2A44`) |

---

## 5. Summary of `.text`-Only Patch Requirements (Design Reference Only — No Edits Made)

To enable clean Stage-1 single-shot Mode-2 `.RAW` saving purely in `.text` without modifying COLDDATA NVRAM or affecting `View_RawDPCProcess`:
1. In `ViewCB_RawData`: direct `0x4049F1D8..0x4049F1EC` (the Mode-2 pre-DPC save slot) to call `0x4051F210(&descriptor)` unconditionally (or gated on an in-RAM/menu toggle, instead of `0x4051892C` + `0x4051F76C`), leaving `0x4051892C` and `0x4051F76C` untouched so `View_RawDPCProcess` does not dump dark frames.
2. In `0x4051F210` at `0x4051F250..0x4051F25C`: bypass the `ldrh [0x40E4DF76]` Mode-1/2/3 check so it enters the Mode-2/3 write path at `0x4051F33C` (and at `0x4051F604`, `u16@[0x40E4DF76]` is `0 != 3`, so the Mode-3 footer is skipped).
3. In `0x4051F210` at `0x4051F450`: patch `mov r1, #1` (`0xE3A01001`) to `b 0x4051F474` (`0xEA000007`) to bypass VFP enable/disable + `ClbtClacRawSnr` (`0x4051E3A8`), eliminating the ~1.1+ MB/shot heap leak, `_SNR.TXT` writes, and pixel-loop latency.
