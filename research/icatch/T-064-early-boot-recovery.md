# T-064 — Early-boot and recovery architecture (X half / X-HF1)

**Task:** documentary evidence acquisition, no disassembly, no device interaction.
**Question:** can a credible recovery mechanism be identified that executes independently of a functioning X half main application? (H13)
**Date of retrieval:** 2026-11-12. All URLs read on that date unless stated.
**Scope limits:** no firmware copied, extracted, executed or re-analysed; no local photo re-inspection (owned by T-002); `yiweig/fujifilm-firmware-playground` not consulted. Prior local findings are used only as stated context (confirmed items 8, 12–15, 31).

**Headline result.** No public document describes the V50A boot architecture, a boot ROM, a first-stage loader, a service-boot selector, or corrupt-image handling for this SoC. The X half's own manufacturer documents describe **only** main-application-dependent update paths. Every concrete iCatch recovery *behaviour* found in the wild belongs to an older or different iCatch generation (SPCA6350/V35-era, V37/V39-era), not to V50. H13 therefore remains **UNKNOWN**, and this report's main product is a set of precisely-scoped architectural leads plus one cheap decisive check.

---

## 0. Direct answers to Q1–Q7

| # | Question | Answer | Grade |
|---|---|---|---|
| 1 | Boot architecture of V50A/V50AS | Nothing V50A-specific exists publicly. The only iCatch V50 document retrieved (V50M brief, 2019-03-08) lists capabilities only — no boot sequence, no ROM, no boot order, no security section. icatchtek.com live is unreachable; its archived product overview lists V33/V35/V9/V77/V57/Vi/CR/Ci, **no V50A SoC page**; the datasheet portal is login-gated. | **UNKNOWN** (absence documented) |
| 2 | Boot ROM / first-stage loader / service mode / recovery selector documented? | None for V50. No iCatch document retrieved names a boot ROM or recovery selector. FCC exhibits that could describe it are metadata-only under long-term confidentiality. | **UNKNOWN** (CONFIRMED that no public source exists) |
| 3 | Boot media and boot-order rules | V50M brief states *support* for NAND, SPI flash, SD/MMC, eMMC4.5/5.0 — capability, **not** order. X half's actual boot medium and order are not established. | **UNKNOWN** |
| 4 | Recovery entry via SD/USB/UART before main app | **Not documented for the X half.** Owner's manual documents only SETUP-menu and smartphone-app update. Third-party iCatch devices do show a pre-boot USB ISP mode (different SoCs); the same class of entry is explicitly reported *not* to work on Akaso V50 Pro. | X half: **UNKNOWN**; family: **PROVISIONAL leads** |
| 5 | Public sources on corrupt main image | None from iCatch. Fujifilm states a failed update may leave the camera inoperable and that rollback is impossible; its troubleshooting has no firmware path. One third-party iCatch project lists bootloader strings suggesting a card-ISP fallback — self-labelled "found, NOT verified". | **UNKNOWN** |
| 6 | Memory-controller / boot-ROM reset state | ARM's own TRM states PRRR and NMRR reset values are **UNK**. The question is closed as *not answerable from documentation*: CPU0 PRRR/NMRR cannot be derived, so the `0x3F000000` window's cacheability stays unresolved by paperwork. | **CONFIRMED negative** |
| 7 | Recovery mechanism not depending on calibration mode | No credible evidence for the X half. The nearest leads are a separate iCatch "second-stage bootloader" region inside the burn-file layout and a pre-boot USB ISP mode — neither demonstrated on a V50A, neither shown to survive a corrupt main image. | **UNKNOWN** |

---

## 1. Source ledger

Legend: **H** = hardware identity the source actually covers; **Applies?** = whether and why it can be transferred to the X half.

| ID | Source (URL) | Identity / version / date | H | Applies? | What it establishes | Access limits |
|---|---|---|---|---|---|---|
| S1 | https://fccid.io/W2Z-02100008 | FCC ID W2Z-02100008, Fujifilm, filed 2025-02-26, granted same date | X half FF240003 | Direct | The complete public exhibit list. Block Diagram, Schematics, Operational Description and Software Security Info are **"Metadata only"**; `Long-Term Confidentiality: Yes`. Boot/security documentation is not public and is expected to stay so. | Text page only; PDFs not fetched (not needed) |
| S2 | https://app.fujifilm-dsc.com/en/manual/x-hf1/technical_notes/firmware_version/ | FUJIFILM X-HF1 Owner's Manual, "Firmware Updates" | X-HF1 / FF240003 | Direct | Exactly two update routes: (a) `SETUP > USER SETTING > FIRMWARE UPDATE` with the file on card; (b) smartphone app manual update. No power-on key combination, no ISP/service mode, no rollback ("not possible to return to a previous version"). Warns interruption may leave the camera inoperable. | Full page read |
| S3 | https://app.fujifilm-dsc.com/en/manual/x-hf1/technical_notes/faq/ | Same manual, "Troubleshooting" | X-HF1 | Direct | "Camera does not turn on" → battery/charging steps only. "Camera is unresponsive" → remove/reinsert battery, check indicator. No firmware-recovery procedure exists in the manual. | Full page read |
| S4 | https://app.fujifilm-dsc.com/en/manual/x-hf1/technical_notes/warning_messages/ | Same manual, "Warning Messages and Displays" | X-HF1 | Direct | No firmware-update error message is documented; `FOCUS ERROR` / `TURN OFF THE CAMERA AND TURN ON AGAIN` route to "contact a Fujifilm dealer". | Full page read |
| S5 | https://www.fujifilm-x.com/global/support/download/firmware/cameras/x-hf1/ | X half firmware page, version 2.00, last updated 2026-09-30 | X-HF1 | Direct | Confirms the card file is `FPUPDATE.DAT` and the only install trigger is the in-camera menu; repeats "if firmware updating fails, the camera may no longer operate correctly". | Full page read |
| S6 | https://download.s21i.co99.net/7952334/0/0/ABUIABA9GAAg_Lih9AUo2In95wQ.pdf?f= | **iCatch V50M Product Brief**, doc ID `V50M-Product-Brief-20190308`, © 2019 iCatch Technology | **V50M** (not V50A) | Partially — same family, **different variant** | Capabilities: dual-core Cortex-A7 ≤800 MHz, 4 Gb LPDDR3 **in package**, 433-ball HSBGA 15×15×1.6 mm; memory interfaces "NAND and SPI flash memory", "SD/SDHC/SDXC, MMC, and eMMC4.5/5.0", "USB 2.0 device and host". Block diagram draws **"SPI NOR"** and **"NAND/eMMC"** as separate boxes. **No boot sequence, boot ROM, boot order or secure-boot text anywhere in the document.** | Direct fetch returns `application/octet-stream` and is rejected; document text obtained through the search integration's PDF/text extraction. Page images not inspected |
| S7 | https://dsdoc.icatchtek.com/ | iCatch "DataSheet Download Center" | all iCatch | n/a | Manufacturer datasheets exist but require an account created by iCatch Sales. | **Login-gated**; no anonymous access |
| S8 | http://web.archive.org/web/20260808004922/https://www.icatchtek.com/ProductOverview | iCatch official product overview, Wayback capture 2026-08-08 (32 captures, 2020-05-20 → 2026-08-08) | all iCatch | n/a | Public consumer line-up is V33, V35, V9, V77, V57; V50 appears **only** as a "3D TOF/RGB-D (V50) camera module", not as a listed SoC. iCatch's own site therefore publishes no V50A SoC page. Note: V33 = "32-bit MIPS CPU", V35 = "32-bit MIPS24K CPU". | Live site returns transport error; archived copy read |
| S9 | https://support.arm.com/documentation/ddi0464/f/System-Control/Register-summary/Virtual-memory-control-registers ; .../c10-registers ; TRM PDF: https://www.macs.hw.ac.uk/~hwloidl/Courses/F28HS/Docu/DDI0464F_cortex_a7_mpcore_r0p5_trm.pdf | **ARM Cortex-A7 MPCore TRM, r0p5, ARM DDI 0464F (ID051113)**, Tables 4-11 and 4-17 | Cortex-A7 core (architecture), not iCatch | Conditional — only if the V50A core is A7, which is PROVISIONAL | `PRRR` reset = **UNK**, `NMRR` reset = **UNK**, `DACR` = UNK, `TTBR0/1` = UNK, `CONTEXTIDR` = UNK; `SCTLR` reset = `0x00C50078` (assuming CFGTE/CFGEND/VINITHI = 0); `TTBCR` reset = 0. Revision history explicitly notes the PRRR/NMRR/MAIR reset values were *updated* in issue C. | Text retrieved via search-integration extraction of the ARM pages + TRM PDF; direct HTML fetch returned script shells in a prior task |
| S10 | https://github.com/TypeGuja/dicam850-mod (README, `main`, pushed 2026-10-22) | "DiCam 850 firmware mod"; Digma DiCam 850, described as **iCatch SPCA6500 / V35**, tested on HW4.0 | different device, contested SoC identity | **Architectural lead only** | `SPHOST.BRN` rev4 layout: `0x000000–0x0a7000` (~668 KB) = `SUNP BURN FILE` header + **second-stage bootloader** (`$unp_0.7.14_sysboot`, "iCatch sd/spi loader II") + `DRAMPARA` + `PHYTABLE`; HDR1/2 at `0xa7000–0xa8120`; disk `A:` RO_RES 4 MB; main firmware "DRAM CODE" ~10.5 MB **loaded at VA `0x40000000`**; HDR3 = per-unit calibration list. Bootloader section presents string-derived guesses (`Button pressed`, `skip load FW`, `card file %s`, `D:\firmware.brn`, `cardISP progress`, `FW boot error %x`, `Boot from priority %d`, `RawCBoot … chksum NG`, USB ISP vendor requests `0x76–0x79`, `0xFD`) and labels the whole recovery hypothesis **"found, NOT verified"**. | Read via raw.githubusercontent |
| S11 | https://raw.githubusercontent.com/TypeGuja/dicam850-mod/main/STAGE0.md | Same project, stage-0 planning note (Russian) | DiCam 850 HW4.0 | Lead only | Boot flash is a **16 MB SPI NOR, XMC QH128AH1G**; recommends a CH341A dump as brick insurance; states the firmware contains a UART debug shell `cmd>` with `mo dump`, `spirreg`, DRAM read/write and `chksum` on `PeriUART0/1/2Rx` at 115200 8N1. Does **not** say whether that shell is in the bootloader or the main firmware. | Read via raw.githubusercontent |
| S12 | https://github.com/mheistermann/spca-fun | "spca-fun": reversing SPCA6350 on EKEN H9, GPN16 talk | SPCA6350 (MIPS 24K per S13) | Lead only | Existence of a community reversing effort on an iCatch-era SoC. | `doc/` contains one PDF (`english_GPN16_...pdf`); not read (binary, and low marginal value) |
| S13 | https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html | Blog essay, 2017, "Czur, the SUNPLUS Burn file format" | SPCA6330 board (ET16 scanner) | Weak lead | Describes `SUNP BURN FILE`/`SPHOST.BRN` as "Card ISP" files, `RSV` ("read-save-verify") mode, and FRM's ability to read firmware back. Claims three partitions, the third being "a combination bootloader and kernel". Author states most of it is inference and guesses the CPU is "ARM A9" and the format "probably ELF" — both unverified and inconsistent with S8. | Full page read; **low evidentiary weight** |
| S14 | https://pluspda.ru/blog/china-stores/37501.html (2016-01-12) ; https://forum.donanimhaber.com/eken-h9-aksiyon-kamera-firmware-recovery-kurtarma--114694804 (2016-02-22) | Two third-party EKEN H9 recovery write-ups | EKEN H9, `SPCA6350` driver name | Lead only (older generation) | Procedure: remove battery **and** SD card, hold the "up" button, attach USB → host sees `Icatch Null Device 6350` / `Icatch` → run `FRM.exe`, set `FlashType → SPI`, press `ISP` → camera reflashed. Reported to recover cameras stuck on blue/white screen. Also: normal update = put `SPHOST.BRN` in card root and power on. | Full pages read; two write-ups, likely not independent |
| S15 | https://github.com/Linouth/iCatch-V50-Playground (README, `master`) | Hobbyist "iCatch V50 playground", calls the part "V50 chipset, or SPCA6500" | V50 / SPCA6500 | Lead only | Debug/service entry recipe: hold shutter, plug USB, click power, release shutter → `Icatch(X) KX Series Bulk Camera Device` + `Icatch(X) KX Series Null Device`, then `FRM.exe`. **Explicitly: "This does not work on the Akaso V50 Pro. It doesn't go into 'debug mode' with these steps."** | Full page read |
| S16 | https://acassis.wordpress.com/2025/11/14/ | Blog, 2025-11-14, "Akaso Brave 7LE reverse engineering" | Akaso Brave 7LE, iCatch **V39** | Lead only | Firsthand `lsusb`: battery removed, hold shutter, plug USB → `idVendor=2aad idProduct=6370`, product "General USB Device", manufacturer "General Ltd". Demonstrates a pre-normal-boot USB enumeration on a V39-class part. | Full page read; single observation, no recovery attempted |
| S17 | https://raw.githubusercontent.com/dropchop/actionCamController/main/docs/findings.md | `dropchop/actionCamController`, current-state doc, 2026 | Larkfly A6+ = iCatch V37/V39 family | Lead only | Confirmed-by-testing: uploading a file named `SPHOST.BRN` to the SD root **"triggers the bootloader's firmware-update menu on next boot"**; other magic filenames (24 tested) are inert. Also documents PTP quirks and a `G:\SPHOST.BRN` property. | Full page read; the word "bootloader" is the author's interpretation, not proven |
| S18 | https://github.com/dropchop/actionCamController/commit/e00535923f216e7f03970510affc6d10bf810ec8 | Commit message in same repo | V37M "sibling SoC" (author's wording) | Lead only | Names an FRM.exe ISP-mode trigger: `bmRequestType=0xC0, bRequest=0xB0, wIndex=0xAA55`, "documented on the V37M sibling SoC". | Commit text only — **not** a primary protocol document; treat as a pointer |
| S19 | https://www.dmprof.com/wp-content/themes/dmp/images/edge/V77_iCatch.pdf ; https://www.dmprof.com/wp-content/themes/dmp/images/edge/CR3_iCatch.pdf | iCatch V77A and CR3A datasheet extracts (third-party-hosted manufacturer text) | V77A / CR3A | No — newer, different family | These **do** advertise a Security Engine with "secure boot", OTP, AES/SHA/ECDSA. Their existence is the reason a V50 secure-boot assumption must be refused: the V50M brief (S6) has no security section at all. | Text via search-integration extraction |
| S20 | https://www.goprawn.com/forum/sunplus-cams/5859-sunplus-v50-soc | GoPrawn "Sunplus V50 SoC" thread | V50 | — | Cited by S15/S16 as the origin of the debug-mode recipe and the V50 Pro failure note. | **Dead**: fetch redirects to a parked-domain page (HTTP 403). Could not be read; not cited as evidence |
| S21 | https://www.icatchinc.com/filedownload/eng/Firmware/ | iCatch firmware download index (2012–2020 `.fw` files) | old iCatch devices | No | Directory listing only; no documentation. | Directory listing read |

---

## 2. CONFIRMED information

**C1. The X half's boot/security documentation is permanently confidential. CONFIRMED.**
FCC ID W2Z-02100008 lists `Block Diagram`, `Schematics`, `Operational Description` and `Software Security Info` as *Metadata only*, with `Long-Term Confidentiality: Yes` (S1). This is the same conclusion as `hardware/fcc-notes.md` §2, now with the explicit "long-term" field. Consequence: no research plan may depend on those exhibits becoming public.

**C2. Fujifilm documents no recovery path for the X half. CONFIRMED (manufacturer primary).**
The X-HF1 owner's manual and firmware page give exactly two update routes, both requiring a working main application (menu or app), state that a failed update may leave the camera inoperable, and state that rollback to a previous version is impossible (S2–S5). The troubleshooting chapter's power/unresponsive entries are battery-only; the warning-message list contains no firmware-update error (S3, S4). There is **no** documented power-on key combination, service mode, ISP mode, or card-based rescue for this model.

**C3. iCatch publishes no V50A boot documentation and no V50A SoC page. CONFIRMED (absence, bounded).**
The only V50 document retrieved is the V50M product brief (S6), which describes capabilities and interfaces and contains no boot, ROM, loader, boot-order or security text. The archived official product overview lists V33/V35/V9/V77/V57/Vi/CR/Ci and shows V50 only as a 3D TOF module (S8). The datasheet portal is login-gated (S7). "V50A" remains an identifier that appears only in the owner firmware's variant table and in the unverified photo reading.

**C4. ARM documents PRRR/NMRR reset values as UNK. CONFIRMED (primary architectural reference).**
DDI 0464F Tables 4-11 and 4-17 (S9) give `PRRR = UNK`, `NMRR = UNK`, `DACR = UNK`, `TTBR0/1 = UNK`; `SCTLR = 0x00C50078`, `TTBCR = 0`. The revision history records that these reset values were *changed* in issue C, i.e. they are implementation-defined and have varied. Therefore the memory type of the `0x3F000000` boot window (confirmed item 36, `TEX=0b101` → PRRR index 5) **cannot** be resolved from ARM documentation. Only the integrator's boot code or a runtime register read can settle it. This is a documented negative, not a gap that more searching will fill.

**C5. An iCatch burn-file contains a distinct first region that third-party analysis calls the second-stage bootloader. CONFIRMED for that device only.**
For DiCam 850, `SPHOST.BRN` bytes `0x000000–0x0a7000` hold `SUNP BURN FILE` header + a component whose own strings are `$unp_0.7.14_sysboot` and "iCatch sd/spi loader II", followed by `DRAMPARA` and `PHYTABLE`; the main firmware ("DRAM CODE") is a separate ~10.5 MB region loaded to VA `0x40000000` (S10). The X half container is the same burn-file family — confirmed item 27 records the X half parser checking `SUNP` / `ICAT BURN FILE` — and has the same broad shape (small first image, large `0x40000000`-linked main image). **This is a layout analogy, not proof of shared code.**

**C6. Pre-boot USB ISP entry is real on older iCatch silicon, and contested on V50. CONFIRMED as reports.**
EKEN H9 / SPCA6350: battery and card removed, hold "up", attach USB → `Icatch Null Device 6350`, then FRM ISP over SPI flash — used to revive non-booting cameras (S14). V39-class: same style of entry enumerates `2aad:6370` (S16). But the V50-class KX recipe is explicitly reported **not** to work on Akaso V50 Pro (S15). These are different silicon generations; none is a V50A.

**C7 (scope note).** No source retrieved — manufacturer, regulatory, or third-party — describes how a *corrupt main image* is handled on any iCatch V50-family device.

---

## 3. PROVISIONAL mechanisms (each with the check that would promote or kill it)

> Rule applied: a mechanism observed on another camera/SoC/firmware is an **architectural lead**. None of M1–M6 is evidence about the X half.

### M1 — The 666 KB X-half image is the iCatch "second-stage bootloader" partition (PROVISIONAL, medium)
Candidate A is `[0x200, 0xA2C00)`, 666,112 B, byte-identical across all four firmware versions (confirmed item 12); DiCam's bootloader region is `0x0–0xa7000` (~668 KB) including header (S10). The X half updater already contains card-path selection, `.brn` comparison, `:RAWCBOOT0..5` slot tokens and a `0x10001300` boot gate (confirmed items 25, 26, 31) — behaviour a *flasher*, not an application, would own. The container analogy plus the near-identical size class makes "candidate A = resident bootloader" the leading reading.
*Why it is not confirmed:* the same facts fit "static recovery/update utility shipped inside every update"; no partition map exists; the source's own SoC identity is contested (see §4, X1).

**Promote/kill check (cheap, local bytes, no hardware):**
1. Search candidate A for the DiCam bootloader identifiers `$unp_`, `sysboot`, `sd/spi loader`, `cardISP`, `skip load FW`, `FW boot error`.
2. Search both X-half images for the STAGE0 shell tokens `mo dump`, `spirreg`, `chksum`.
3. Compare the first `0x200` bytes of A with the DiCam header field layout (`0x0` magic, `0x1FC` additive checksum, HDR slots).
Any match promotes M1 to "same component class" (still not proof of independence or persistence); zero matches kills the analogy and reduces M1 to "similar size, unrelated code".

### M2 — Card-based ISP fallback (`D:\firmware.brn`, button-held at power-on) exists in the X-half first stage (PROVISIONAL, low–medium)
DiCam's bootloader strings are read as: press a button at power-on → `skip load FW` → flash `D:\firmware.brn` from card → `cardISP progress`; and/or on `FW boot error %x` (S10). The X half updater demonstrably builds a `D:\firmware.brn` path and calls into a parser (confirmed item 25), so the *filename and parser* are shared. What is missing is the trigger and the proof that the path runs when the main app is dead.
*Counter-consideration:* the X half's public update flow is `FPUPDATE.DAT` via menu (C2); a `D:\firmware.brn` card-ISP path may exist only for factory use.

**Promote/kill check:** local string/control-flow confirmation of the button/`skip load FW` branch and of what gates it (an MMIO strap read is already recorded — `0x10004054` bit tests, confirmed item 25). If the branch is gated on a key/strap that is *not* written by either image, it is a plausible cold entry. Behavioural proof still needs hardware and owner approval.

### M3 — Two-slot / priority fallback (`Firmware1`/`Firmware2`, "Boot from priority %d") (PROVISIONAL, low)
S10 reports these strings in the DiCam bootloader; the X half container parser has separate `Firmware1` and `Firmware2` guards (confirmed item 28). Two slots would be the classic survivor pattern (main corrupt → boot other slot).
*Why weak:* the X half `Firmware1/2` fields are parsed by the **update engine** and are conditional (`+0x1C != 0`, `+0x234 == 1`); that is compatible with "two images in the update package", not with "two resident slots".

**Promote/kill check:** a partition/region map of the boot medium (M6/H4). Strings alone cannot distinguish update-package slots from resident slots.

### M4 — Pre-boot USB ISP/service mode on V50A, reachable by key-hold + USB at power-on (PROVISIONAL, low)
Observed on SPCA6350 and V39-class parts (C6); the V50-class KX recipe fails on at least one V50 device (S15). A vendor-control trigger `0xC0/0xB0/0xAA55` is reported for V37M (S18) but presupposes the device already enumerated in ISP mode.

**Promote/kill check (read-only, low risk, owner approval required for any USB interaction):** with battery removed and card out, enumerate the USB device across a matrix of single-key holds at attach, recording VID/PID only. Existence of any `2aad:*` device pre-boot is the promotion signal; absence across the matrix is a bounded negative for *those* combinations only.

### M5 — UART debug console at 115200 8N1 (PROVISIONAL, low)
S11 reports a `cmd>` shell with `mo dump`, `spirreg`, DRAM read/write and `chksum` in the DiCam firmware, on UART, 115200. It does **not** state whether it lives in the bootloader or the application, so it is not yet a pre-main mechanism.

**Promote/kill check:** (a) string presence in the X half images and *which* image; (b) passive UART capture at power-on (see H1). A boot log appearing before any application output would be the single most informative read-only observation available.

### M6 — Boot medium is SPI NOR (and/or NAND/eMMC) with an unknown order (PROVISIONAL)
The V50M brief supports NAND, SPI flash, SD/MMC and eMMC, and its block diagram separates "SPI NOR" from "NAND/eMMC" (S6). DiCam 850 boots from a 16 MB SPI NOR (S11). The X half's own images contain both raw-NAND and eMMC code paths (confirmed item 31 / prior hardware work), so the medium is genuinely undetermined.
*Consequence for H13:* if a small SPI NOR exists and holds a first stage, that part is a plausible survivor **outside** `FPUPDATE.DAT`; if the design boots directly from NAND/eMMC, the first stage must live in the same device as the main image and slot layout becomes decisive.

**Promote/kill check:** board inspection for an 8-pin SOIC SPI NOR near the SoC versus NAND/eMMC BGA packages (H3). This is a photo/board question, not a web question.

---

## 4. Unsupported, contradicted, or retired leads

| ID | Lead | Status | Why |
|---|---|---|---|
| X1 | "DiCam 850 is an iCatch **SPCA6500 / V35**, therefore its bootloader analysis maps onto V50" | **Contradicted internally — retired as evidence** | iCatch's own page lists **V35 = 32-bit MIPS24K** (S8), yet the DiCam project builds a **Thumb/Cortex-A7** hook and reports a `0x40000000` load base (S10). Its SoC naming cannot simultaneously be right. The project is still useful as a *layout* analogue (same burn-file family), but its code-level claims must not be transferred. |
| X2 | "Put `SPHOST.BRN` on the SD card and the X half bootloader updates" | **Retired for this camera** | That behaviour is confirmed on a V37/V39-class Larkfly (S17) and routine on EKEN H9 (S14). The X half's documented file is `FPUPDATE.DAT` and its only documented trigger is the menu (S2, S5). No source names `SPHOST.BRN` for the X half. |
| X3 | "Fujifilm's DISP/BACK power-on firmware screen works on the X half" | **Retired** | The DISP/BACK procedure belongs to other X-series bodies (X-Pro1/X-E1-era instructions). The X-HF1 manual omits it entirely and lists only menu/app update (S2–S4). |
| X4 | "V50 has secure boot, so recovery is signature-gated" | **Unsupported — do not assume either way** | Secure boot/Security Engine appears in **V77A** and **CR3A** materials (S19), not in the V50M brief (S6). V50 secure boot is UNKNOWN; treating it as present or absent is speculation. |
| X5 | "The bootloader is separate from the main firmware and can flash on its own" | **Downgraded to author's hypothesis** | The DiCam README labels the whole section "found, **NOT** verified" and states the next step is to prove it with stock firmware (S10). It has never been demonstrated, even on its own device. |
| X6 | "Hold shutter + USB enters iCatch debug mode on V50" | **Contradicted for at least one V50 device** | The same source that publishes the recipe says it does not work on Akaso V50 Pro (S15). V50A entry is UNKNOWN. |
| X7 | "PRRR/NMRR reset values are known constants (e.g. 0x98AA98AA)" | **Refuted for Cortex-A7** | DDI 0464F lists both as UNK and records that the values changed between TRM issues (S9). Any constant quoted for A7 is an assumption. |
| X8 | John Willis's "three partitions / ARM A9 / probably ELF / bootloader+kernel" account | **Retired as fact, retained only for FRM/RSV concepts** | Author explicitly frames it as inference; the CPU guess is contradicted by iCatch's own V33/V35 MIPS listing (S8) and by the ARM A7 V50M brief (S6). |
| X9 | Qiita SPMF2800 photo-frame boot map (first 64 KB boot, FAT A:/C:, ThreadX LZO) | **Not applicable** | Different Sunplus family (MIPS, pre-iCatch). Surfaced during search; carries no iCatch V50 content. |
| X10 | GoPrawn "Sunplus V50 SoC" thread as a citable source | **Inaccessible** | Domain now parked; fetch returns HTTP 403 via a domain-sale redirect. Its content is only known second-hand through S15/S16. |

---

## 5. What the documentation does and does not say about the execution environment (Q6)

- **Documented:** Cortex-A7 reset leaves `PRRR`, `NMRR`, `DACR`, `TTBR0/1` undefined; `SCTLR` resets to `0x00C50078`; `TTBCR` to 0 (S9). The X half's reset path writes `SCTLR = 0x20C5187D` (confirmed item 36), i.e. software, not reset state, establishes the MMU/cache configuration — and with `TRE=1` the `TEX=0b101` descriptor is resolved through PRRR/NMRR.
- **Not documented anywhere:** any V50A DRAM map, DRAM-controller register set, boot-ROM DRAM init, or boot-ROM memory footprint. The V50M brief gives only "32-bit DRAM controller up to 800 MHz" and "4 Gb LPDDR3 in package" (S6) — and the in-package DRAM applies to **V50M**, so it must not be assumed for a `V50A` marking with external DRAM packages.
- **Consequence:** the `0x3F000000` boot window's cacheability and the physical meaning of "VA 0x3F000000" remain UNDETERMINED and are **not** resolvable by further document search. They require either a register read at runtime or iCatch boot code.

---

## 6. Missing evidence for H13 (ordered by decisiveness per unit effort)

1. **Region map of the X half boot medium.** Where is candidate A physically stored? Is there a protected/duplicate region? Does a region exist that `FPUPDATE.DAT` never contains? Without this, "survivor" is unfalsifiable.
2. **The complete first-stage image as resident**, not the container slice. Candidate A references `0x400A3A6C` / `0x400BB860` beyond its slice end (confirmed item 31), so the resident stage is assembled from more than `[0x200,0xA2C00)`. The appended tables (`DRAMPARA`/`PHYTABLE` analogues) are unexamined.
3. **V50A boot-ROM behaviour:** load source, order, fallback interfaces, and whether any strap/key/USB condition diverts it. No public source; datasheet is NDA-gated; FCC exhibits are confidential.
4. **Behavioural proof of any pre-main entry on this device:** USB enumeration matrix (M4) and a passive UART boot log (M5). Both are read-only and would discriminate sharply.
5. **Whether Fujifilm ships a service/factory image or tool** for FF240003 that is not the public `FPUPDATE.DAT`. No public trace found; would exist only in service channels.
6. **Whether the `0x500` trailer / signature is verified by ROM or by the bootloader** — decides whether a modified first stage can even be accepted.

---

## 7. Single highest-value artifact

**A complete physical read-back image of the X half's boot medium** — artifact type: full-device flash dump (chip-off, or iCatch "RSV"/ISP read-back if that mode exists on this part), which would exist only on the owner's bench; no public copy exists and none can exist publicly.

Why this one: it is the only artifact that can simultaneously answer (a) which medium boots, (b) whether a first stage occupies a region separate from the main image, (c) whether a second slot/duplicate exists, and (d) what is in the bytes that `FPUPDATE.DAT` does not ship. Every other candidate artifact answers at most one of those.

*If the question must be answered by a document rather than an artifact:* the **iCatch V50 SDK bootloader/`sysboot` source package** — the V50M brief states the SDK includes "Full source code of reference design" (S6); it exists only under iCatch NDA via `dsdoc.icatchtek.com` and would contain the boot order, trigger conditions and card-ISP code, though still not the mask-ROM itself.

---

## 8. Recommended hardware/analysis checks (exact, cheapest first)

- **H1 (read-only, highest information/risk ratio):** locate UART test pads near the SoC; capture at 115200 8N1 from power-on before touching any control. A pre-application boot log would establish whether a first stage exists at all.
- **H2 (read-only):** USB enumeration matrix with battery removed and card out — each single key held at cable attach; record VID/PID only (expect possible `2aad:*`). No control transfers, no writes.
- **H3 (passive):** board/photo triage for an 8-pin SOIC SPI NOR vs NAND/eMMC BGA near the SoC — resolves M6 and therefore where a survivor could live.
- **H4 (needs explicit approval, destructive risk):** chip-off or ISP read-back dump per §7.
- **H5 (no hardware):** the M1 string/header comparison against the X-half slices; run before any of the above.

---

## 9. Proposed corrections to `hardware/fcc-notes.md` (for coordinator review — file not edited)

1. §2: replace "These are not presently available as public documents" with the stronger, sourced statement: *"Block Diagram, Schematics, Operational Description and Software Security Info are listed as metadata-only exhibits with Long-Term Confidentiality: Yes (fccid.io/W2Z-02100008, retrieved 2026-11-12). They are expected to remain non-public permanently; do not plan work that depends on them."*
2. §3.1 research task 5 ("Investigate documented boot media and boot-ROM behavior"): add the outcome — *"Checked 2026-11-12 (T-064): no public iCatch V50/V50A boot-ROM, boot-order or recovery documentation exists; the V50M brief documents interfaces only. Do not repeat this search without a new source class (e.g. NDA datasheet or SDK)."*
3. §3.1 "Related research" currently implies iCatch V50-series reversing "may be relevant". Qualify it: *"Relevant at platform/container level only. No iCatch V50 boot or recovery mechanism has been demonstrated publicly; the KX-series service-mode recipe is reported not to work on Akaso V50 Pro."*

---

## 10. Reproducibility / access log

- Live `https://www.icatchtek.com/ProductOverview` → transport error (same as prior sessions). Archived capture `20260808004922` read successfully.
- `https://dsdoc.icatchtek.com/` → page read; login required, no anonymous datasheet.
- V50M brief PDF → direct fetch rejected (`application/octet-stream`); text obtained through search-integration extraction. Page images not verified.
- `goprawn.com` → HTTP 403 via parked-domain redirect; content unavailable.
- `mheistermann/spca-fun/doc/english_GPN16_...pdf` → not read (binary; low marginal value).
- No firmware, binary or container was downloaded into the workspace; no device was contacted.
- Source budget: 21 ledger entries, of which 15 were read in substance; the remaining 6 are access-limit records or pointers. Search classes exhausted: manufacturer site/portal, manufacturer briefs, regulatory filings, owner's manual, firmware-update pages, architecture TRM, third-party iCatch reversing projects, community recovery write-ups.
