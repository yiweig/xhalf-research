# Fujifilm X half (`X-HF1`) — Live UART Rescue Execution, `.bss` Cave Discovery & Post-Rescue Status

**Date:** 2026-12-30  
**Outcome:** **100% RECOVERED — UNBRICKED, RESTORED TO GENUINE STOCK `2.00` (`3c1c6629…`), AND FULLY FUNCTIONAL** (autofocus, shutter, LCD, SD capture verified with `DSCF0022.JPG`, `5,343,741 B`, Dec 30 14:13).  
**Status:** Recovery **CLOSED** (post-rescue `LENS ERROR` diagnosed & resolved; ready for Phase 7 reassembly).  
**Transcripts (sanitized copies committed; Desktop originals untouched):**
- Boot 1 (3-word patch → `.bss`-zeroed C1 cave `UNDEF` crash): `research/captures/2026-12-30-uart-boot1-3word-bss-crash.log`
- Boot 2 (3-word patch + 6-word post-`.bss` C1 bypass → clean boot to stock UI; device serials, MACs, BLE keys redacted): `research/captures/2026-12-30-uart-boot2-6word-bypass-rescue.log`

---

## 1. Confirmed Hardware UART0 Pinout & Electrical Parameters (LIVE-PROVEN)

Measured with Fluke 107 + Probe Master `8017S`, probed with Sensepeek `PCBITE-7028` (`SP10` needles) and Bus Pirate 6 (`RP2350B`, firmware `main @ 2deb6a4`, Dec 16 2026) over macOS `cu`.

**Location:** Side B of the main PCB (after removing rear LCD cover + flat silver EMI shield; black `PCB SD CARD BD` left installed), 4-pad vertical edge group (`C2/C3`) descending from the top-right mounting screw hole:

| Bench Pad ID | Physical Position / Shape | Pass 1 (`R` to `GND`, batt OUT) | Pass 2 (`V_DC`, batt IN) | Confirmed Role |
|---|---|---|---|---|
| `C2/C3-P1` | 1st (top rect, nearest screw hole, exposed) | **BEEP `0.5–1.0 Ω`** | `0.000 V` | **CONFIRMED `GND`** |
| `C2/C3-P2` | 2nd rect (at `PCB SD CARD BD` edge) | `4.95–5.00 MΩ` | `3.041 V` | **CONFIRMED `UART0 RX`** |
| `C2/C3-P3` | 3rd rect (under `PCB SD CARD BD` overhang; reachable w/ `8017S`/`SP10`) | `4.95–5.00 MΩ` | `3.055 V` | **CONFIRMED `UART0 TX`** |
| `C2/C3-P4` | 4th (bottom oval, under `PCB SD CARD BD` overhang) | Drifting (capacitive) | `3.055 V` | `3.05 V` rail (untouched) |

*(Also measured unpowered in Pass 1: exposed round test points above `H274D` crystal — `TP1 ~14 kΩ`, `TP2 ~15 kΩ`, `TP3 ~5.11 MΩ`, `TP4 ~125 kΩ`; not needed once `C2/C3` yielded full UART0.)*

**Verified Bus Pirate 6 UART parameters:**
- **Framing & level:** **`115200 8N1`**, flow control `None`, **non-inverted**, **`~3.05 V`** logic (`W 3.0 10` internal buffer bias with Pin 1 `VOUT/VREF` physically taped off and disconnected from camera).
- **Bus Pirate 6 live pin mapping:** `IO4` (Pin 6) = `TX` → `1 kΩ` → `C2/C3-P2` (`RX`); `IO5` (Pin 7) = `RX` ← `1 kΩ` ← `C2/C3-P3` (`TX`); Pin 10 = `GND` direct to camera ground.
- **Battery note:** `NP-W126S` had drained to `4.8 V` (below PMIC UVLO, causing all rails to read `0.000 V`); the camera's hardware charging IC worked independently of booted firmware (`4.8 V → 6.9 V` in 30 min, then topped up to full charge before Phase 6).

---

## 2. Live Confirmation of Static Audit (`T-463` / `T-465` / `T-466` / `T-467` / `T-468`)

Every static prediction from the pre-rescue record matched live silicon byte-for-byte:

1. **Boot failure banner on `C2/C3-P3` (`UART0 TX`):**
   ```text
   3VNAND0
   cksum: da0e != 8e05
   can't recovery
   (1)ASSERT:load failed
   Entering SP-Boot

   SPBoot>
   ```
2. **Console gating & watchdog (`T-465`, `T-466`, `T-467`):** `SPBoot>` is 100% ungated in software, echoes and executes commands immediately on CR (`\r`), and sits indefinitely with no software watchdog reset.
3. **4/4 pre-patch readbacks exact (`T-468` live residual closed):**
   - `r l 0x40000b94 4` → **`00008e05`** (entry / stage 9)
   - `r l 0x40000ba0 4` → **`0000d350`** (stage 28 — C1 site)
   - `r l 0x40000ba4 4` → **`00009677`** (stage 29 — `V2`/`V3`)
   - `r h 0x3f000044 2` → **`8b36`** (**closes T-468's live bench residual**: confirms Sitting 2's APP FW1 updater wrote `checksum2 = 0x8B36` to NAND header `+0x44`).

---

## 3. Critical New Firmware Discovery — Boot 1 `PROGRAM DEAD` (`.bss` Zeroed the C1 Cave!)

### Observed Boot 1 failure (3-word checksum patch only)
With only `[0x40000B94]`, `[0x40000BA0]`, and `[0x40000BA4]` patched and `j 0x40000200` executed:
- All early stages passed (`bk OK(41031563)`, `LCDReInitOn` → MIPI DSI `CHECK a[2]0x9C` = Display ON in `26 ms`, `stg:11`, `stg:23`, `stg:28`, `stg:29`, `gsLensState.nLensErr:0`, `<VC> View Creat End`).
- On the very first preview OSD draw, the camera crashed into the `DEAD>` fault console:
  ```text
  ============DrawPreviewInfoEx 1, 1  0 0
  [FilmSimuFilter] eFilter:0, ScrYOfs:2052, CI=5, TI=10
  ##  View_PreviewInfoFilmSimulationFilter, Select(0) Par(14) ##
  stop trace!

  CORE#0 DEAD
  Program dead @[40e38584]4001fc78 SP:41854068
  Because(1) (UNDEF) undefined insn
  (epc)40e38584 (sr )8000001f (lr )404be9e4 (sp )41854068
  addr.sh[ERR]callstack 40e38584 not text
  ```
- The accompanying memory dump `..dump[40e38384]sz0x400` showed `[0x40E38384, 0x40E3855C)` was **all zeroes (`0x00000000`)**, followed immediately by a live ThreadX thread stack/control block (`crt_thr` at `0x40E385D4`, signature `"THRD"`, stack `[0x40E381CC, 0x40E385CB]`, size `0x400`).

### Root cause (byte-verified against `main-app_0x8FE3D20-0x9E1C120.bin`, SHA-256 `80350bd2…`)
1. The accept tail at **`0x40000684..0x400006C0`** reads `t[7] = [0x40000B1C] = 0x00E37C00` and `t[11] = [0x40000B2C] = 0x00E68858` (aligned up to `0x00E68880`) and **zeroes the entire `.bss` section `[0x40E37C00, 0x40E68880)`** immediately before handing off to APP (`0x4000078C`).
2. The C1 patch's cave at **`[0x40E38274, 0x40E38348)`** was placed **inside `.bss` — and inside `crt_thr`'s 1 KB stack `[0x40E381CC, 0x40E385CB]`**!
3. Therefore:
   - Startup zeroed our C1 cave at `0x40E38274` to `0x00000000` (`andeq r0, r0, r0` NOPs).
   - When `View_PreviewInfoFilmSimulationFilter` hit the flashed C1 trampoline (`0x4020F76C: 0xEA30A2C0` = `b 0x40E38274`), execution jumped into `0x40E38274`, NOP-slid through zeroes down to `0x40E3855C`, entered `crt_thr`'s stack frame, and died with `UNDEF` at `0x40E38584`.
4. **Permanent rule for all future firmware modifications:**
   - Never place persistent code/data caves anywhere inside `[0x40E37C00, 0x40E68880)` (or any zero-initialized `.bss` / ThreadX stack region).
   - Any future flashed mod must satisfy **both**: (a) all 6 stage checksums `[0x40000B94..0x40000BA8]` + header `+0x44` recomputed, **and** (b) code cave proven inside non-zeroed `.text`/loaded code memory (not `.bss` or stack).

---

## 4. Boot 2 Rescue Sequence & Stock `2.00` Restoration (SUCCESS)

### Volatile 6-word C1 bypass at `0x400006C4..0x400006D8`
Immediately after `.bss` zeroing finishes at `0x400006C0`, the stock accept tail executes `0x400006C4: 0xEA000016` (`b #0x40000724`), skipping 92 bytes of unreachable dead code (`0x400006C8..0x40000720`), all below `0x20000` (outside every checksummed range).

Using only dead scratch registers `r2`/`r3` (both immediately overwritten at `0x40000724 → bl 0x400008D4`), we wrote 6 volatile RAM instructions to bounce `0x40E38274` straight back to the original stock branch target `0x402093CC` (`0xEACF4454` = `b #0x402093cc`) *after* `.bss` zeroing and *before* ROM `0x0788` flushes caches:

```text
# Pre-checks (all 5 verified exact):
r l 0x40000b94 4              # -> 00008e05
r l 0x40000ba0 4              # -> 0000d350
r l 0x40000ba4 4              # -> 00009677
r h 0x3f000044 2              # -> 8b36
r l 0x400006c4 4              # -> ea000016

# 3 stage-sum patches:
w l 0x40000b94 0x0000da0e
w l 0x40000ba0 0x0000d2e6
w l 0x40000ba4 0x0000966b

# 6-instruction post-.bss C1 bypass (writes b #0x402093cc to [0x40E38274]):
w l 0x400006c4 0xe3082274     # movw r2, #0x8274
w l 0x400006c8 0xe34420e3     # movt r2, #0x40e3
w l 0x400006cc 0xe3043454     # movw r3, #0x4454
w l 0x400006d0 0xe34e3acf     # movt r3, #0xeacf
w l 0x400006d4 0xe5823000     # str  r3, [r2]
w l 0x400006d8 0xea000011     # b    #0x40000724

# Readback verification + I-cache sync + boot:
r l 0x40000b94 4              # -> 0000da0e
r l 0x40000ba0 4              # -> 0000d2e6
r l 0x40000ba4 4              # -> 0000966b
r l 0x400006c4 24             # -> e3082274 e34420e3 e3043454 e34e3acf e5823000 ea000011
cachef 0x400006c4 0x18        # -> sync cache 400006c4, 24 / flush done
j 0x40000200
```

### Live result & stock revert
1. Boot 2 passed **all** stages (`bk OK`, `stg29 OK`, `stg32 OK`), mounted the SD card (`D:`), booted Linux/Wi-Fi/BT IPC, drew `View_PreviewInfoFilmSimulationFilter` cleanly without crashing, and brought up the full Fujifilm shooting UI on the rear LCD.
2. Owner lifted all probes completely away while powered ON and ran the standard stock menu update (`2.00 -> 2.00`) from the host-verified SD card (`FPUPDATE.DAT` SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`, zero `.brn`/`firmware*` files).
3. Update completed cleanly (`"firmware update completed"`). Camera now powers on and boots genuine stock `2.00` on its own with no UART assistance.

---

## 5. Additional Live Hardware Observations (Bonus Evidence)

Observed in the sanitized live boot log (recorded here rather than editing `hardware/fcc-notes.md` per `AGENTS.md`):
- **Image sensor driver strings:** `[TG_Ver] $unp_tg_sonyimx283_mipi-00.01.40` / `[AFE_Ver] $unp_afe_sonyimx283_mipi-00.00.07` (strong runtime evidence for Sony **IMX283** MIPI sensor, 4 data lanes + clock lane, `BAYER_RGGB`).
- **Touchscreen controller:** `ST1633I_TupInit E` (Sitronix **ST1633I**).
- **Platform strings:** `KC36D10, HCE: v2.0006 HW VER:0`, `Base FW Ver: BR-07.01.03/BR26-37015`, `HW_KC36D10_B0`.

---

## 6. Post-Rescue `LENS ERROR` (`F_Rst_GoDef NG Err:1`) — DIAGNOSED & RESOLVED

- **Symptom:** After flashing genuine stock `2.00` and rebooting normally (including 2 hours away from bench magnets), no focus motor buzz was heard on startup and attempting to shoot displayed **`LENS ERROR`**.
- **Firmware root-cause trace (byte-verified against stock `2.00` APP `80350bd2…`):**
  - `FocusReset2DefProc` (`0x40045E30`) enables the focus home photo-interrupter (`0x40044F3C`), reads its GPIO (`[0x1000904E]` bit 4 via `0x40044FC0`), and calls `0x40045688` to step the focus stepping motor (`575` or `1144` steps) waiting for the home edge (event bit `0x10`).
  - When all steps completed without a photo-interrupter edge (event bit `0x20`), `0x40045688` returned `1` → `0x40045ED8` printed **`F_Rst_GoDef NG Err:1`** → `0x40045EF0..0x40045EFC` stored **`0x14` (`20`)** at `[0x40D65170 + 0xA]` and sent `0xF0000096` (`MSG_LENS_ERROR`) → `0x401F2150` printed **`W2 OK err Code:20`** → `View_GetCurViewState :0x80` (`LENS ERROR`).
- **Physical root cause & fix:**
  - Directly on the underside (Side A) of the main PCB beneath the three top ZIF ribbon connectors (FCC `p2-p05-f0.png` `(5.0, 0.8)`, adjacent to the `PT5111` motor driver IC) sits the snap-in board-to-board connector for the lens stepper motor + photo-interrupter flex (`p3-p04-f0.png`).
  - That underside snap-in connector had worked slightly loose while the three top ZIF ribbons were unplugged/replugged during disassembly.
  - Pressing the underside connector firmly back into place restored the focus stepper motor immediately.
- **Verification:** Camera booted genuine stock `2.00` with normal focus-motor startup, autofocused cleanly, captured **`DSCF0022.JPG` (`5,343,741 B`, Dec 30 14:13)** onto the SD card, and previewed it cleanly on the rear LCD. **Recovery 100% complete.**
