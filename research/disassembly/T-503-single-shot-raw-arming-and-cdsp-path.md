# T-503 (XHF-761): Single-Shot RAW Callback Arming & CDSP Path Analysis (Firmware 2.00)

- **Task:** `T-503` (Linear `XHF-761`)
- **Scope:** Normal single-shot still capture (ignoring diptychs), pure Tier-0 offline static analysis
- **Primary Binary:** [`main-app_0x8FE3D20-0x9E1C120.bin`](file:///Users/yiweigao/Code/scratch/xhalf-research/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin)
  - **Size:** `14,910,464` bytes (`0xE38400`)
  - **SHA-256:** `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`
  - **Address mapping (CONFIRMED):** `VA = 0x40000000 + file_offset`, `FPUPDATE.DAT` container range `[0x8FE3D20, 0x9E1C120)` (`container_offset = 0x8FE3D20 + file_offset`)
- **Verification Script:** [`t503_verify.py`](file:///Users/yiweigao/Code/scratch/xhalf-research/scripts/disassembly/t503_verify.py) (SHA-256: `567b488ca9022f15c666a8e9030ea87a650f1098c546d3211882022860e4305f`, **86 PASS, 0 FAIL**, exit `0`)

---

## 1. Executive Verdict

**On a normal (`< 1.0 s`) single-shot still photo in stock firmware 2.00, `ViewCB_RawData` (`0x4049F0C8`) is ALREADY armed into `bankA + 0x148`, copied into `bankB + 0x148` at capture init, dispatched through `0x40193FF8` (`cdspSnapRawCbProcess`), and returns `0` without disrupting `.JPG` output.**

Four concrete results resolve the open questions from T-113 / T-115 / T-116:

1. **Q1 (`0x4015F1DC` Bank-A → Bank-B sync, `CONFIRMED`):** `0x4015F1DC` saves and restores exactly 9 fields of `bankB` (`+0x48, +0x4C, +0x70, +0x74, +0x78, +0x7C, +0xB0, +0xB4, +0x22F`) around `memcpy(dst=bankB, src=bankA, len=0x2A8)` at `0x4015F37C`. Neither `+0x140` (`wb_CB`) nor `+0x148` (`raw_CB`) is preserved; **both are copied from `bankA` into `bankB`**. Capture init (`0x401608B0` via `0x40160AC4`) runs `0x4015F1DC` before CDSP raw processing. This closes the open gap noted in T-113/T-115 (`T113-11`).
2. **Q2 (`0x404A5EAC` registration gate & single-shot shutter flow, `CONFIRMED`):** `0x404A5EAC` uses **OR** logic over 4 runtime fields and clears `bankA + 0x148 = 0` **only** when all 4 fail (long exposure `nShutSec >= 1` AND Noise Reduction ON AND not Film Camera `{6, 7}` AND `gsUI.uwMode & 0xF000 != 0xE000` — i.e., dark-frame subtraction mode). For every normal `< 1.0 s` still capture (`*(u16*)0x413AD268 == 0`), `0x404A5EAC` branches to `0x404A5F10` and **arms `bankA + 0x148 = 0x4049F0C8` (`ViewCB_RawData`)** before `sp5kModeSet(0x13)`.
3. **Q3 (3 gates in `0x40193FF8` & CDSP `0x0285` emission, `CONFIRMED` — corrects T-115):**
   - **Gate 1 (`[bankB + 0x140] != 0` at `0x40194644`):** Checks `wb_CB` (index `0` in `0x401AD970`, never armed by any of the 41 callers of `0x40185858`). When `0`, `0x4019464C` (`beq 0x40194D58`) branches to `0x40194D58` (`exifPreCb` check), which **falls directly into Gate 2 (`0x40194E54`)**. Contrary to T-115, Gate 1 (`+0x140 == 0`) **does not block `ViewCB_RawData`**.
   - **Gate 2 (`[bankB + 0x148] != 0` at `0x40194E54`):** Passes because `bankA + 0x148 = 0x4049F0C8` was synced to `bankB + 0x148`.
   - **Gate 3 (`[[0x40F81764] + 0xC4] == 0` at `0x40194E6C`):** Checks the `type=8` snap-buffer entry abort flag, initialized/returned as `0` by `snapBufPoolInit` / `snapBufUsedEntryReturn` and set to `1` only in `captureBurstRawAbort` (`0x40161654`). Passes (`== 0`) on normal capture.
   - **Event `0x0285` emission:** `cdspInit` (`0x40191644`) sets CDSP state `0x202`, capture table entry `0x40D73280` (`0x0185 -> 0x401617CC` `raw_rdy`) runs on raw-ready, and `0x40161ACC..0x40161AEC` unconditionally emits CDSP event `0x0285` (`yuvTrigNum` times), triggering `{0x202, 0x285} -> 0x40193FF8` (`0x40D737A8`).
4. **Q4 (Continuation to Raw→YUV→JPEG when `ViewCB_RawData` returns `0`, `CONFIRMED`):** Inside `0x40193FF8`, `r7` receives the `0` return from `0x4016F04C` (`0x40194EC4`). At `0x4019513C..0x40195168`, `tst r7, #1/#2/#4` all clear and `0x40195168` (`beq 0x40195360`) skips the LSC-redo block, proceeds to `0x4019538C..0x401953C8` where `fp == 0` (`[[0x40F81764 + 0x120*idx + 0xC8]]`, copied from `[0x40F81764 + 0x90]` which has 0 APP writers), releases the type-8 buffer (`0x401655E8`), sets CDSP state `0x223`, and sends event `0x0288 -> 0x4019374C` (`ldc done / trig jpeg`) `-> 0x0289 -> 0x40190F58` (`cdspTrigJpg`) `-> 0x0382 -> 0x4016D110` (`jpgEncode`).

---

## 2. Graded Claims Table

| ID | Claim Summary | Primary Evidence VAs / Ranges | Claim Grade | Edge Grade (if chain) |
|---|---|---|---|---|
| **C1** | `0x4015F1DC` copies `0x2A8` bytes from `bankA` (`0x4012C7C8`) to `bankB` (`0x4012C7D8`) via `memcpy` (`0x40008B8C`), saving/restoring 9 fields of `bankB` and **copying `+0x140` & `+0x148`** | `[0x4015F1DC, 0x4015F3FC)` | **CONFIRMED** | **DIRECT** |
| **C2** | `0x4015F1DC` has exactly 5 direct `BL` callers (`0` `B`/`BLX`/`PTR`), including capture init `0x40160AC4` (inside `0x401608B0`); `0x401609D8` copies `bankA[0] -> bankA[1..N]` (`0x2A8`) | `0x40160AC4`, `0x40160D80`, `0x40160DF8`, `0x40194F24`, `0x401A648C`; `0x401609D8` | **CONFIRMED** | **DIRECT** |
| **C3** | `0x404A5EAC` checks 4 OR-conditions: FilmCam (`[0x40E6592C+2] in {6,7}`), NR OFF (`[[0x40D65430]+0x68]==0`), `nShutSec==0` (`*(u16*)0x413AD268==0`), `gsUI.uwMode & 0xF000 == 0xE000`; any true arms `bankA+0x148 = 0x4049F0C8` | `[0x404A5EB0, 0x404A5F30)` | **CONFIRMED** | **DIRECT** |
| **C4** | Shutter handler (`MSG_KEY_SNAP2` `0xF0000001` / `0xF4000023` -> `0x40420E28` -> `0x40420EE8`) calls `0x404A6004 -> 0x404A5EAC` before `0x40412A7C -> sp5kModeSet(0x13)`; normal `< 1.0 s` still capture arms `ViewCB_RawData` | `0x4041F97C`, `0x40420460`, `0x40420EE8`, `0x404A61F0`, `0x40420F24`, `0x40412DD8` | **CONFIRMED** | **DIRECT / DATA FLOW** (mode switch `0x13` dispatch indirect via mode table `0x401834A4`) |
| **C5** | Exact meaning of `0xE000` high-nibble UI group in `gsUI.uwMode` (`[0x40E65950+0x1008]`), other than not matching normal still modes (`0x2000`/`0x2060`/`0x2061`) | `0x404A5EF0..0x404A5F00`, `0x40425774`, `0x40420DBC`, `0x404BC1F0` | `gsUI.uwMode` identity **CONFIRMED**; `0xE000` group name **UNKNOWN** | N/A |
| **C6** | In `0x40193FF8`, Gate 1 (`[bankB+0x140]==0`) is `wb_CB` and branches to `0x40194D58` (`exifPreCb`), falling straight into Gate 2 (`[bankB+0x148]!=0`); it **does not** skip `ViewCB_RawData` (corrects T-115) | `[0x40194644, 0x40194E64)` | **CONFIRMED** | **DIRECT** |
| **C7** | Gate 3 (`[[0x40F81764]+0xC4]==0`) checks the `type=8` buffer abort flag (`0` from `snapBufPoolInit` / `snapBufUsedEntryReturn`; `1` only from `captureBurstRawAbort` `0x40161654`), so Gate 3 passes on normal shots | `0x401941CC..DC`, `0x40194E64..78`, `0x401643E4`, `0x40165898`, `0x401616F8` | **CONFIRMED** | **DIRECT / DATA FLOW** |
| **C8** | Normal capture emits CDSP event `0x0285` via `raw_rdy` (`0x401617CC` at `0x40161AD8..DC`), matching `{0x202, 0x285}` (`0x40D737A8`) to invoke `0x40193FF8` | `0x40191644`, `0x40D73280`, `0x40161ACC..EC`, `0x40D737A8` | **CONFIRMED** | **INDIRECT TARGET RESOLVED** (via state tables `0x40D73280`, `0x40D737A8`) |
| **C9** | `ViewCB_RawData` (`0x4049F0C8`) returns `0` (`r7=0`); `0x40193FF8` skips LSC redo (`0x40195168 beq 0x40195360`), passes `fp==0` (`0x4019539C beq 0x401953B0`), and emits `0x0288 -> 0x4019374C -> 0x0289 -> 0x40190F58 -> 0x0382 -> 0x4016D110` (`jpgEncode`) | `[0x4049F2E0, 0x4049F2EC)`, `[0x40194EC4, 0x401953CC)`, `0x40D737C8`, `0x40D737D8`, `0x40193B14..24`, `0x40191100..04` | **CONFIRMED** | **INDIRECT TARGET RESOLVED** (zero writers to `[0x40F81764+0x90]` found) |

---

## 3. Question 1: Bank-A → Bank-B Runtime Sync (`0x4015F1DC`) & `0x2A8` Copies

### 3.1 Disassembly of `0x4015F1DC` (`[0x4015F1DC, 0x4015F3FC)`, file `[0x15F1DC, 0x15F3FC)`, container `[0x9142EDC, 0x91430FC)`)

At entry (`r0 = idx`):
- `0x4015F1FC`: `ebff3571` `bl #0x4012c7c8` → `r5 = bankA[idx]` (`0x4015F200: e1a05000 mov r5, r0`)
- `0x4015F208`: `ebff3572` `bl #0x4012c7d8` → `r4 = bankB[idx]` (`0x4015F210: e1a04000 mov r4, r0`)
- `0x4015F21C..0x4015F328`: Updates fields inside `bankA` (`r5`), including `+0x200`, `+0x204`, `+0x20C`, `+0x208`, `+0x24`, `+0xA4`, `+0x220`, `+0x28C`.

Around the `0x2A8`-byte copy (`[0x4015F330, 0x4015F3C0)`):

| Step | VA | File Off | Container Off | Hex Word | Decoded Instruction | Meaning |
|---|---|---|---|---|---|---|
| Save 1 | `0x4015F330` | `0x15F330` | `0x9143050` | `e5942048` | `ldr r2, [r4, #0x48]` | Save `bankB+0x48` → `[sp, #0x10]` (`0x4015F338`) |
| Save 2 | `0x4015F334` | `0x15F334` | `0x9143054` | `e5943078` | `ldr r3, [r4, #0x78]` | Save `bankB+0x78` → `[sp, #0x0c]` (`0x4015F374`) |
| Save 3 | `0x4015F33C` | `0x15F33C` | `0x914305C` | `e594204c` | `ldr r2, [r4, #0x4c]` | Save `bankB+0x4c` → `[sp, #0x14]` (`0x4015F344`) |
| Save 4 | `0x4015F340` | `0x15F340` | `0x9143060` | `e5d4c22f` | `ldrb ip, [r4, #0x22f]` | Save `bankB+0x22f` (u8) → `[sp, #8]` (`0x4015F378`) |
| Save 5 | `0x4015F348` | `0x15F348` | `0x9143068` | `e59420b0` | `ldr r2, [r4, #0xb0]` | Save `bankB+0xb0` → `[sp, #0x18]` (`0x4015F350`) |
| Save 6 | `0x4015F354` | `0x15F354` | `0x9143074` | `e59420b4` | `ldr r2, [r4, #0xb4]` | Save `bankB+0xb4` → `[sp, #0x1c]` (`0x4015F35C`) |
| Save 7 | `0x4015F368` | `0x15F368` | `0x9143088` | `e594b07c` | `ldr fp, [r4, #0x7c]` | Save `bankB+0x7c` in `fp` |
| Save 8 | `0x4015F36C` | `0x15F36C` | `0x914308C` | `e5949070` | `ldr sb, [r4, #0x70]` | Save `bankB+0x70` in `sb` |
| Save 9 | `0x4015F370` | `0x15F370` | `0x9143090` | `e594a074` | `ldr sl, [r4, #0x74]` | Save `bankB+0x74` in `sl` |
| Copy | `0x4015F34C..0x4015F37C` | `0x15F34C..7C` | `0x914306C..9C` | `e1a01005` / `e1a00004` / `e3a02faa` / `ebfaa602` | `mov r1, r5`; `mov r0, r4`; `mov r2, #0x2a8`; `bl #0x40008b8c` | `memcpy(dst=bankB, src=bankA, 0x2A8)` |
| Restore 1–9 | `0x4015F380..0x4015F3BC` | `0x15F380..BC` | `0x91430A0..DC` | `e5c4c22f`, `e584b07c`, `e5843078`, `e5849070`, `e5843048`, `e584a074`, `e584304c`, `e58430b0`, `e58430b4` | `strb`/`str` back to `[r4, #...]` | Restores **only** `{+0x48, +0x4C, +0x70, +0x74, +0x78, +0x7C, +0xB0, +0xB4, +0x22F}` |
| Post-copy | `0x4015F3C0..0x4015F3F8` | `0x15F3C0..F8` | `0x91430E0..118` | `eb00c9b9`, `...`, `ebfffee7` | `bl #0x40191aac`; update `[r4, #0x210]`; `bl #0x4015ef8c` | `[bankB+0x210]` (`1` if `0x40191aac!=0 && [bankB+0x108]<=1` else `0`); `0x4015ef8c` writes `[0x40F13494+idx*4+0x48]` |

**Proof for `+0x140` and `+0x148` (`CONFIRMED`):** Both offsets `0x140` and `0x148` lie within `[0, 0x2A8)` and are **absent** from the 9 saved/restored `bankB` offsets (`{0x48, 0x4C, 0x70, 0x74, 0x78, 0x7C, 0xB0, 0xB4, 0x22F}`). Therefore `bl 0x40008B8C` at `0x4015F37C` overwrites `bankB+0x140` with `bankA+0x140` and **`bankB+0x148` with `bankA+0x148`**.

### 3.2 Full-Image Census of `0x4015F1DC` Callers and `0x2A8` Copies

Full-image aligned scan (`[0x40000000, 0x40E38400)`) for `B`, `BL`, `BLX(imm)`, and 32-bit word references to `0x4015F1DC`:
- **Total callers:** **5 direct `BL`** (`0` `B`, `0` `BLX(imm)`, `0` `PTR`):
  1. **`0x40160AC4`** (file `0x160AC4`, container `0x91447E4`, `ebffdbb4`) — inside `0x401608B0` (capture state table entry `{0xFFFFFFFF, 0x0100, 0x0180, 0x401608B0}` at `0x40D73230`), runs unconditionally during capture initialization (`"cap init[trig:0x%x](cnt:%d)"` at `0x401608BC`).
  2. **`0x40160D80`** — inside `0x401608B0` (conditional branch after `"$$$ icat ahdPass = %d"` when `sb != 0`).
  3. **`0x40160DF8`** — inside `0x401608B0` (conditional on `0x400e10fc() == 1`).
  4. **`0x40194F24`** — inside `0x40193FF8` (`cdspSnapRawCbProcess`), after `bl 0x4016F04C` when `[bankB + 0x254] != 0`.
  5. **`0x401A648C`** — inside `0x401A628C` (`preShotTrigCdsp`), called from `0x402DB97C` (`"preshot s2"`).

Full-image scan of `MOV Rd, #0x2A8` (`18` total sites across `[0x40000000, 0x40E38400)`) paired within 32 bytes with `BL 0x40008B8C` (`memcpy`):
- Exactly **3 sites** exist in the entire APP:
  1. `0x4012C480` (`bl 0x40008B8C` at `0x4012C488`) — boot-time init copy (`bankA` → `bankB`).
  2. `0x4015F364` (`bl 0x40008B8C` at `0x4015F37C`) — runtime sync (`bankA` → `bankB`).
  3. `0x401609D8` (`e3a02faa mov r2, #0x2a8`; `0x401609DC ebfaa06a bl #0x40008b8c`) — inside `0x401608B0`, copies `bankA[0]` → `bankA[1..snapTotalSensorNum-1]` when `[bankA[0]+0x2a0] > 1` and `[bankA[0]+0x11c] == 0`.
- All other 15 `#0x2A8` immediates (e.g., `0x4005F170` line-number `680` for assertion/printf) are unrelated to `memcpy`.
- Direct `bankB + 0x148` stores in `[0x40120000, 0x401B0000)`: only `0x4012C388` (initial zeroing of sensor structs), `0x4012C488` / `0x4015F37C` (`0x2A8` `memcpy`), and `0x4016F19C` (`strne r3, [r6, #0x148]` with `r3=0`, only executed when `0x400a9450() != 0`, i.e., **after** `ViewCB_RawData` has already run). (`0x401606D0` writes `[r4, #0x148]` to a non-`bankB` struct indexed alongside `0x40F13494` snap-buf entries; `0x4018F324`/`0x401935B8`/`0x40193674` write `+0x148` on CDSP channel structs `[0x40F81764 + 0x120*idx]`.)

---

## 4. Question 2: `0x404A5EAC` (4 Fields) & Normal Single-Shot Shutter Path

### 4.1 Callback Table & `0x404A5EAC` Logic (`[0x404A5EAC, 0x404A5F34)`, file `[0x4A5EAC, 0x4A5F34)`)

`0x40185858` (`ea00a044 b #0x401ad970`) is a tail-branch veneer to `0x401AD970(sensorIdx=r0, slot=r1, fn=r2)`. Inside `0x401AD970`, `r0 = bankA[sensorIdx]` via `bl 0x4012c7c8`, and a switch table `[0x401AD98C..0x401AD9F0]` dispatches:
- `slot == 0`: `0x401AD9F4: e5804140 str r4, [r0, #0x140]` (`wb_CB`)
- `slot == 1`: `0x401AD9FC: e5804148 str r4, [r0, #0x148]` (`raw_CB`)

Inside `0x404A5EAC` (`r4 = r0`, unused for the `+0x148` gate), `0x404A5EB0..0x404A5F1C` implements a **4-way logical OR**. If **any** condition is true, it jumps to `0x404A5F10` (`r0=0, r1=1, r2=0x4049F0C8 -> bl 0x40185858`), **arming `ViewCB_RawData` (`0x4049F0C8`) into `bankA + 0x148`**. Only if **all 4 fail** does it fall through to `0x404A5F08 bl #0x404a5d74(r0=0)`, which sets `r2=0, r1=1` and branches to `0x40185858`, **clearing `bankA + 0x148 = 0`**:

| # | Check VAs (`hex`) | Disassembly & Pool | Field Identity & Evidence | Normal `<1s` Single-Shot Still Value |
|---|---|---|---|---|
| **1** | `0x404A5EB0..C4` (`e59f311c`, `e5d33002`, `e2433006`, `e3530001`, `9a000011`) | `[0x40E6592C + 2]`, `(u8 - 6) <= 1` → `bls 0x404A5F10` | **Film Camera mode enum (`{6, 7}`)** (**CONFIRMED**): set to `6`/`7` in `Ui/View/ui_ViewFilmCam.c` (`0x404B75DC..0x404B7610`), tested by `0x40127564` (`returns 1 iff 6 or 7`). | Not `6` or `7` (**FALSE**) |
| **2** | `0x404A5EC8..D8` (`e59f3108`, `e5933000`, `e5d33068`, `e3530000`, `0a00000c`) | `[[0x40D65430] + 0x68] == 0` → `beq 0x404A5F10` | **Long-Exposure Noise Reduction (Dark-Frame NR) setting** (**CONFIRMED**): written by `ViewMenuNoiseReduceHandler` (`0x40218AC0`, `nCurItem==0 ? 1 : 0`), paired with `"LongShut NoNeedDoDarkSub"` (`0x4040BDF0`) and `"== Enable DARK_FRAME ==\n"` (`0x404A01EC`). `0`=OFF, `1`=ON. | `0` (NR OFF) or `1` (NR ON) |
| **3** | `0x404A5EDC..E8` (`e59f30f8`, `e1d330b0`, `e3530000`, `0a000008`) | `*(u16*)0x413AD268 == 0` → `beq 0x404A5F10` | **`nShutSec` — long-exposure shutter duration in whole seconds** (**CONFIRMED**): written **only** in `0x40449248` (`0x413AD1A8 + 0xC0`), zeroed (`0x40449250`) and set to `num/10` only when `den == 10 && num > 9` (`>= 1.0 s`), logged `"##  nShutSec = %d  ##\n"` (`0x4044926C`). `0x40449248` is called from `View_ConfigCapParameter!` (`0x404A0188`). | **`0`** for all exposures `< 1.0 s` (**TRUE → ARMS `ViewCB_RawData`**) |
| **4** | `0x404A5EEC..F00` (`e59f20ec`, `e3013008`, `e19230b3`, `e2033a0f`, `e3530a0e`, `0a000002`) | `(*(u16*)(0x40E65950 + 0x1008) & 0xF000) == 0xE000` → `beq 0x404A5F10` | **`gsUI.uwMode` high nibble `0xE`** (**CONFIRMED** as `gsUI.uwMode`; exact `0xE000` mode name **UNKNOWN**): normal still capture sets `uwMode` to `0x2000` (`0x40425774`), `0x2060` (`0x404BC1F0`, `0x40679A78`), or `0x2061` (`0x40420DBC`). | `0x20xx` (**FALSE**) |

**Semantic pairing with `View_ConfigCapParameter!` (`0x404A0124`):** Inside `0x404A019C..0x404A01F4`, the firmware evaluates the **exact negation** of the 4 `0x404A5EAC` conditions (`!(FilmCam) && NR!=0 && nShutSec!=0 && (uwMode&0xF000)!=0xE000`). When that negated condition holds, it prints `"== Enable DARK_FRAME ==\n"` (`0x404A01EC`) and calls `0x4049FF5C` (which replaces RAW callbacks for two-frame dark subtraction), so `0x404A5EAC` clears `bankA + 0x148 = 0` **only** for multi-frame dark-frame subtraction captures.

### 4.2 Normal Single-Shot Shutter → Capture Chain

1. **Shutter key (`MSG_KEY_SNAP2`, `0xF0000001`):** In UI view handler `0x4041F934`:
   - `0x4041F97C`: `cmp r0, #0xf0000001` → `0x4041F984 b #0x40420460` (`">>>> SNAP2 S"`, `"UIMode_ViewSnapOneHold"`).
   - For single-shot drive mode (`0x40420738 bne 0x40420850` / `0x4042090C` `[[0x40D65430]+0x2d]==2` → `0x404209E4`, and `0xF4000023` / `0x40420A74 bne 0x40420E28`), execution reaches `0x40420E28`.
2. **Pre-capture setup (`0x40420E28..0x40420F40`):**
   - `0x40420EE8`: `eb021445 bl #0x404a6004` (**runs BEFORE capture mode entry**).
   - All 3 callers of `0x404A6004` (`0x40420EE8`, `0x404BC1C0`, `0x40679A58` near `"DRIVE_SINGLE_SHOT Test!\n"`) invoke `0x404A6004` immediately prior to `0x40412A7C` / `sp5kModeSet(0x13)`.
3. **Arming `ViewCB_RawData` (`0x404A6004` → `0x404A5EAC`):**
   - `0x404A61F0`: `ebffff2d bl #0x404a5eac` → on normal `< 1.0 s` capture (`nShutSec == 0`), executes `0x404A5F10..0x404A5F1C`: **`0x40185858(0, 1, 0x4049F0C8)`** (`bankA[0] + 0x148 = 0x4049F0C8`).
   - `0x404A6218`: tails into `View_ConfigCapParameter!` (`0x404A0124`).
4. **Capture Mode Entry (`0x40420F24` → `0x40412A7C`):**
   - `0x40420F24`: `ebffc6d4 bl #0x40412a7c`.
   - `0x40412DD4`: `e3a00013 mov r0, #0x13`; `0x40412DD8`: `ebf5c28f bl #0x4018381c` (`sp5kModeSet(0x13)`).
5. **Nothing clears `bankA + 0x148` afterwards during normal single-shot capture:**
   - Full-image census of `0x404A5D74` (`8` `BL` callers): `0x404A5F08` (`r0=0`, inside `0x404A5EAC`) plus 7 engineering/calibration/IQ test callers (`0x405D415C`, `0x405DCC90`, `0x405DD53C`, `0x405F4128`, `0x4060F7F4`, `0x4060F8F4`, `0x40611578`, all passing `r0=1` to re-arm `ViewCB_RawData`).

---

## 5. Question 3: The 3 Gates Inside `0x40193FF8` (`cdspSnapRawCbProcess`) & CDSP `0x0285`

### 5.1 Disassembly of Gates 1–3 Inside `0x40193FF8`

1. **Gate 1 (`[bankB + 0x140] != 0` — `wb_CB`, NOT a RAW-callback blocker):**
   - `0x40194644`: `e5953140 ldr r3, [r5, #0x140]` (`r5 = bankB`)
   - `0x40194648`: `e3530000 cmp r3, #0`
   - `0x4019464C`: `0a0001c1 beq #0x40194d58`
   - Slot `0` (`+0x140`) is `wb_CB` (proven by `0x401AD9F4`, `0x401946C4` `"WB callback bypass..."`, and `0x4016EFAC` `"#E#CB#N#wb_CB e"`). Across all 39 `BL` + 2 `B` callers of `0x40185858`, **0** pass `r1 = 0`.
   - **Correction to T-115:** `0x40194D58` (`e5953108 ldr r3, [r5, #0x108]`; `cmp r3, #1`; `bhi 0x40194e54`) is the `exifPreCb` check **immediately BEFORE Gate 2** (`0x40194E54`). When `[bankB + 0x140] == 0`, `0x4019464C` skips only the `wb_CB` block `[0x40194650, 0x40194D58)` and **always reaches Gate 2 at `0x40194E54`**.

2. **Gate 2 (`[bankB + 0x148] != 0` — `raw_CB`):**
   - `0x40194E54`: `e5952148 ldr r2, [r5, #0x148]`
   - `0x40194E58`: `e3520000 cmp r2, #0`
   - `0x40194E5C`: `01a07002 moveq r7, r2`
   - `0x40194E60`: `0a00005d beq #0x40194fdc`
   - Non-zero (`0x4049F0C8`) on normal single-shot capture → falls through to Gate 3.

3. **Gate 3 (`[[0x40F81764] + 0xC4] == 0` — snap buffer abort flag):**
   - At `0x401941C4..0x401941DC`, `0x40193FF8` allocates a `type=8` buffer entry via `0x401652EC(8, 0)` (`snapBufAvailableEntryGet`) and stores the pointer in `[0x40F81764]`.
   - `0x40194E64`: `e59f816c ldr r8, [pc, #0x16c]` (`[0x40194FD8] = 0x40F81764`)
   - `0x40194E68`: `e5983000 ldr r3, [r8]` (`r3 = [0x40F81764]`)
   - `0x40194E6C`: `e59360c4 ldr r6, [r3, #0xc4]`
   - `0x40194E70`: `e3560000 cmp r6, #0`
   - `0x40194E74`: `13a07000 movne r7, #0`
   - `0x40194E78`: `1a000057 bne #0x40194fdc`
   - **Writers of `+0xC4` on `type=8` entries:**
     - `snapBufPoolInit` (`0x401643E4: e50b2054 str r2, [fp, #-0x54]`, where `fp = entry + 0x118`, so `fp - 0x54 = entry + 0xC4`): initialized to `0`.
     - `snapBufUsedEntryReturn` (`0x40165898: e58470c4 str r7, [r4, #0xc4]` with `r7 = 0`): cleared to `0` on release.
     - `captureBurstRawAbort` (`0x40161654`, at `0x401616F8`/`0x40161704`): sets `+0xC4 = 1` on burst raw abort.
     - On normal single-shot capture, `+0xC4 == 0`, so `0x40194EBC` calls `bl #0x4016f04c` → `0x4016F174: blx r5` (`ViewCB_RawData`, `0x4049F0C8`).

### 5.2 CDSP Event `{0x202, 0x285}` Request & Dispatch During Normal Still Capture

- `cdspInit` (`0x40191550`) sets CDSP state machine current state `[[0x40F81764 + 0x20] + 8] = 0x202` (`0x40191644: movw r2, #0x202`, `0x40191648: str r2, [r3, #8]`).
- Capture state table entry `0x40D73280` (`{0xFFFFFFFE, 0x0104, 0x0185, 0x401617CC}`) dispatches `0x401617CC` (`raw_rdy`, `"#E#CAP#N#raw_rdy"`) upon capture event `0x0185` (raw frame ready).
- Inside `0x401617CC`, for normal still capture (`[bankB + 0xD8] == 0`), the loop at `[0x40161ACC, 0x40161AF0)` runs `sl = 0 .. [bankB + 0x228]` (`yuvTrigNum`, asserted `!= 0` at `0x40161AB0..C8`) and executes:
  - `0x40161AD4`: `eb00bff1 bl #0x40191aa0`
  - `0x40161AD8`: `e3001285 movw r1, #0x285`
  - `0x40161ADC`: `eb00bb28 bl #0x40190784`
- `0x40190784` dispatches event `0x0285` against CDSP state table entry `0x40D737A8` (`{0x202, 0x202, 0x285, 0x40193FF8}`), **running `0x40193FF8` on every normal still shot**.

---

## 6. Question 4: Continuation to Raw→YUV and `.JPG` After `ViewCB_RawData` Returns `0`

1. **Return value propagation:**
   - `ViewCB_RawData` (`0x4049F0C8`) returns `r0 = 0` (`0x4049F2E0: e3a00000 mov r0, #0`; `0x4049F2E8: pop {r4, r5, r6, pc}`).
   - `0x4016F04C` returns `r0 = 0` at `0x4016F1A0..0x4016F1A8` (at `0x4016F190..9C`, `strne r3, [r6, #0x148]` only clears `bankB+0x148` when `0x400a9450() != 0`).
   - In `0x40193FF8`, `0x40194EC4: e1a07000 mov r7, r0` stores `r7 = 0`.
2. **Post-callback path (`[0x40194F14, 0x40195178)`):**
   - `0x40194F14..1C`: checks `[bankB + 0x254]` (`== 0` → `0x40194FDC`; `!= 0` → syncs `0x4015F1DC`, calls `0x401955C0` & `0x401934B4(6, idx, 0)`, then branches to `0x40194FDC`).
   - `[0x40194FDC, 0x4019513C)`: runs standard CDSP setup (`0x40153AD8`, optional `0x4016B344`, `0x400E2060`, `0x4009D8BC`, `0x4009D998`).
   - **Exact return-value branch checks (`0x4019513C..0x40195174`):**
     - `0x4019513C`: `e3170001 tst r7, #1` (`0x4019514C bne 0x40195178`)
     - `0x40195150`: `e3170002 tst r7, #2` (`0x40195160 bne 0x40195178`)
     - `0x40195164`: `e3170004 tst r7, #4`
     - `0x40195168`: `0a00007c beq #0x40195360`
   - Because `r7 == 0`, all three bit-tests (`& 1`, `& 2`, `& 4`) fail, so **`0x40195168` skips `[0x40195178, 0x40195360)`** (`"---------LSC raw change redo-------"`) and lands at `0x40195360`.
3. **Transition to Raw→YUV (`0x0288`) and JPEG (`0x0289` → `0x0382`):**
   - `0x40195360..0x40195388`: since `[bankB + 0x148] != 0`, calls `0x4015EFF4(idx)` (and `0x4019193C()` if `0`).
   - `0x4019538C`: `e59db03c ldr fp, [sp, #0x3c]`, loaded at `0x4019438C` from `[0x40F81764 + 0x120*idx + 0xC8]`, which `0x40193584` copied from `[0x40F81764 + 0x90]`. A full-image scan found **0 writers** to `[0x40F81764 + 0x90]` (and `0` `0x40F817F4` literals), so `fp == 0` in normal operation.
   - `0x4019539C`: `0a000003 beq #0x401953b0` (when `fp == 0`):
     - `0x401953B4`: `ebff408b bl #0x401655e8` (returns `type=8` buffer, clearing `+0xC4`).
     - `0x401953BC`: `e3003223 movw r3, #0x223`; `0x401953C0`: `e5803008 str r3, [r0, #8]` (CDSP state → `0x223`).
     - `0x401953C4`: `e3a01fa2 mov r1, #0x288`; `0x401953C8`: `ebffeced bl #0x40190784` (emits **`0x0288`**).
   - CDSP table `0x40D737C8` (`{0x202, 0x223, 0x288, 0x4019374C}`) invokes `0x4019374C` (`"ldc done / trig jpeg"`), which sets state `0x224` (`0x40193B1C`) and emits **`0x0289`** (`0x40193B14..24`).
   - CDSP table `0x40D737D8` (`{0xFFFFFFFE, 0x224, 0x289, 0x40190F58}`) invokes `0x40190F58` (`cdspTrigJpg`), which emits **`0x0382`** (`0x40191100..04`) into `jpgEncode` (`0x4016D110`) to produce `.JPG`.

---

## 7. What minimal `.text` changes (if any) are needed to guarantee `ViewCB_RawData` runs on normal single-shot capture while preserving `.JPG` output

- **To guarantee that `ViewCB_RawData` (`0x4049F0C8`) is armed, dispatched through `0x40193FF8`, and continues to `.JPG` on normal (`< 1.0 s`) single-shot still capture: ZERO (0) `.text` changes are needed.**
  - Stock `0x404A5EAC` already arms `bankA + 0x148 = 0x4049F0C8` whenever `nShutSec == 0` (`< 1.0 s`) or `NR == OFF`.
  - Stock `0x4015F1DC` (`0x40160AC4`) already syncs `bankA + 0x148` to `bankB + 0x148`.
  - Stock `0x401617CC` → `0x40193FF8` → `0x4016F04C` already invokes `ViewCB_RawData` (`+0x140 == 0` does not block it) and preserves `.JPG` output (`0x0288 -> 0x0289 -> 0x0382`) when `ViewCB_RawData` returns `0`.
- **Optional 1-word `.text` change ONLY if long-exposure (`>= 1.0 s`) with `NR == ON` must also arm `bankA + 0x148`:**
  - Changing `0x404A5F08` (`ebffff99 bl #0x404a5d74`) to `ea000000 b #0x404a5f10` (or `0x404A5F04` to `ea000001 b #0x404a5f10`) would bypass the clear-to-`0` fallthrough. **Caveat:** When `nShutSec >= 1 && NR == ON`, `View_ConfigCapParameter!` (`0x404A01EC..F4`) enables two-frame dark subtraction (`0x4049FF5C`); forcing `bankA + 0x148` non-zero on dark-frame shots was not analyzed for side effects on that 2-frame path.
- **Scope boundary regarding `.RAW` file creation:** Stock `ViewCB_RawData` (`0x4049F0C8`) calls `0x4051B340` (`0x4049F1CC`) and returns `0` without writing a `.RAW` file to SD on its own (see T-113 / T-116 for `ViewCB_RawData` internals / file-save hooks). While **no `.text` change is needed to make `ViewCB_RawData` run and preserve `.JPG`**, producing an actual `.RAW` file on SD still requires payload/hook logic inside (or replacing) the `0x4049F0C8` callback slot.

---

## 8. Open Unknowns & Bounded Negative Scopes

- **`gsUI.uwMode & 0xF000 == 0xE000` meaning (`UNKNOWN`):** No `MOVW` immediate `0xE000..0xE020` paired with `0x40E65950`/`0x1008` appeared in our scan; normal still modes write `0x2000`/`0x2060`/`0x2061`, so normal single-shot still capture never hits `0xE000`.
- **Bounded negative scope for `[0x40F81764 + 0x90]` writers:** Scanned all `4`-byte aligned words across `[0x40000000, 0x40E38400)` for literal `0x40F817F4` (`0` hits) and all `STR* [Rn, #0x90]` (`Rn != sp`) within `±0x1000` of every `0x40F81764` literal pool word (`0` hits). Indirect writes via computed pointer offsets outside `±0x1000` of a `0x40F81764` literal pool word are outside this bounded scan.
- **Bounded negative scope for `0x40185858` `r1 == 0` callers:** Scanned all 39 `BL` and 2 `B` direct callers across `[0x40000000, 0x40E38400)` looking back 32 bytes for `mov r1, #0` (`0` hits). Register-computed or indirect callers of `0x40185858` / `0x401AD970` (if any) are outside this bounded scan.
- **Bounded negative scope for `0x4015F1DC` / `0x404A6004` / `0x404A5D74` / `0x40449248` callers:** Full-image aligned scan of `[0x40000000, 0x40E38400)` for ARM32 `B`, `BL`, `BLX(imm)`, and aligned 32-bit word pointers; Thumb-2 encodings or register-indirect calls without aligned literal pool entries are outside scope (though the binary is ARM32).

---

## 9. Verification & Script Provenance

- **Script:** [`scripts/disassembly/t503_verify.py`](file:///Users/yiweigao/Code/scratch/xhalf-research/scripts/disassembly/t503_verify.py)
- **Script SHA-256:** `567b488ca9022f15c666a8e9030ea87a650f1098c546d3211882022860e4305f`
- **Command:** `.venv/bin/python3 scripts/disassembly/t503_verify.py`
- **Observed Result:** Exit code `0`, **`SUMMARY: 86 PASS, 0 FAIL`**, including:
  - Target binary size/SHA-256 verification
  - Exact hex-word, Capstone 5.0.7, manual branch, and literal-pool checks for Q1–Q4
  - Full-image censuses (`0x4015F1DC`, `#0x2a8->memcpy`, `0x404A6004`, `0x404A5D74`, `0x40449248`, `0x40185858`, `[0x40F81764+0x90]`)
  - Negative/mutant controls: `NegCtrl-1` (branch target mutant `0x4015F1DC -> 0x4015F1E0`), `NegCtrl-2` (pool base mutant `0x40E6592C -> 0x40E65930`), `Ctrl-3` (synthetic `BLX(imm)` detection), `Ctrl-4` (`#0x2a8` source-line-number `0x4005F170` exclusion)
