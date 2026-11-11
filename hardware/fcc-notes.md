# Fujifilm X half — FCC Hardware Research Notes

**Camera:** Fujifilm X half (X-HF1)  
**Regulatory model:** FF240003  
**FCC ID:** W2Z-02100008  
**Status:** Preliminary hardware inventory  
**Last updated:** 2026-11-11

## 1. Purpose

This document tracks publicly available hardware evidence about the Fujifilm X half, with particular emphasis on information useful for firmware reverse engineering.

It is intended to serve as a shared reference for AI research agents.

### Evidence standards

Every hardware identification should have:

- Exact part number or observed chip marking
- Source document and photograph location
- Manufacturer documentation when available
- Confidence classification
- Implications for firmware analysis

Use these classifications:

- **CONFIRMED:** Directly established by primary documentation or independently verified visual evidence.
- **PROVISIONAL:** Plausible identification requiring additional verification.
- **UNKNOWN:** Not yet established.

Never promote a provisional identification to confirmed simply because multiple agents repeat it.

## 2. FCC Documentation

**FCC filing:** https://fccid.io/W2Z-02100008

Applicant: Fujifilm Corporation  
Testing laboratory: DEKRA Testing and Certification  
Certification date: 2025-02-26  
Internal photographs publicly available: 2025-08-25

### Internal photographs

| Document | FCC document ID | Pages |
|---|---|---|
| Internal Photos — Part 1 | 8068450 | 12 |
| Internal Photos — Part 2 | 8068454 | 11 |
| Internal Photos — Part 3 | 8068469 | 7 |

Links:

- [Internal Photos — Part 1](https://fccid.io/W2Z02100008/Internal-Photos/Internal-Photos-Part-1-8068450)
- [Internal Photos — Part 2](https://fccid.io/W2Z02100008/Internal-Photos/Internal-Photos-Part-2-8068454)
- [Internal Photos — Part 3](https://fccid.io/W2Z02100008/Internal-Photos/Internal-Photos-Part-3-8068469)

The FCC also lists block diagrams, schematics, operational descriptions and software security information. These are not presently available as public documents.

### Source-file integrity

Published SHA-256 hashes of the three photographic PDFs:

- Part 1: `3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257`
- Part 2: `4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac`
- Part 3: `79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee`

Verify downloaded copies against these hashes before analysis.

## 3. Preliminary Hardware Inventory

The following component identifications are candidates from earlier photographic investigation. Their manufacturer specifications have been researched separately, but their presence in the X half must be independently confirmed from the FCC photographs.

| Component | Candidate identification | Status |
|---|---|---|
| Main imaging SoC | iCatch V50A | PROVISIONAL |
| System RAM | 2× Nanya NT5CC256M16ER-EK | PROVISIONAL |
| NAND flash | Toshiba TC58NVG2S0H family | PROVISIONAL |
| Wireless module | AMPAK AP6256 | PROVISIONAL |
| Wireless chipset | Synaptics SYN43456 | PROVISIONAL |
| Image sensor | Unknown | UNKNOWN |

### 3.1 Main processor

**Candidate:** iCatch V50A  
**Status:** PROVISIONAL

Earlier examination suggested a processor carrying the `V50A` marking.

Potential implications:

- The camera may use an iCatch imaging SoC rather than Fujifilm's conventional X-Processor architecture.
- Existing research on iCatch V50-series firmware may be relevant.
- CPU instruction set, boot architecture, firmware packaging, and operating environment remain unverified.

Related research:

https://github.com/Linouth/iCatch-V50-Playground

**Important:** A matching processor family name does not establish firmware or tool compatibility.

**Research tasks:**

1. Obtain a close-up crop showing the full chip marking.
2. Independently identify the manufacturer and exact SoC.
3. Find original datasheets or SDK references.
4. Determine the CPU architecture using firmware evidence.
5. Investigate documented boot media and boot-ROM behavior.

### 3.2 System memory

**Candidate:** 2× Nanya NT5CC256M16ER-EK  
**Status:** PROVISIONAL

Manufacturer specifications for each device:

- Type: DDR3L SDRAM
- Density: 4 Gbit (512 MiB)
- Organization: 256M × 16
- Speed: DDR3L-1866

If both devices are present as identified, aggregate installed RAM is **1 GiB**.

Manufacturer documentation:

https://www.nanya.com/en/product/4248/NT5CC256M16ER-EK

**Research tasks:**

1. Verify both chip markings and physical locations.
2. Establish the memory configuration and bus topology.
3. Identify any documented memory-map constraints.

### 3.3 Nonvolatile storage

**Candidate:** Toshiba TC58NVG2S0H family  
**Status:** PROVISIONAL

Published specifications for this NAND family indicate:

- Technology: Raw NAND flash
- Density: 4 Gbit (512 MiB nominal data capacity)
- Supply: 2.7–3.6 V for the corresponding TC58NVG2S0H variants

Exact suffix and package must be verified.

Firmware implications:

The NAND may store firmware, persistent configuration, factory calibration, or other data. None of these uses has yet been demonstrated for this camera.

**Research tasks:**

1. Confirm the complete part number.
2. Determine storage interface and geometry.
3. Compare candidate NAND capacity against firmware update sizes.
4. Investigate whether multiple firmware regions or recovery images exist.
5. Avoid assuming the update file is a raw NAND dump.

### 3.4 Wireless hardware

**Candidate module:** AMPAK AP6256  
**Status:** PROVISIONAL

Manufacturer specifications:

- Wi-Fi: 802.11a/b/g/n/ac
- Bluetooth: 5.4
- Underlying chipset: Synaptics SYN43456
- Wi-Fi host interface: SDIO
- Bluetooth host interface: UART

Manufacturer documentation:

https://www.ampak.com.tw/product/WiFi-Bluetooth/stamp-type-1T1R/AP6256

**Research tasks:**

1. Confirm module marking from the photographs.
2. Identify host-facing interfaces.
3. Determine whether the wireless chipset uses separate firmware blobs.
4. Search extracted firmware for wireless driver and firmware references.

### 3.5 Image sensor

**Part number:** UNKNOWN

The FCC photographs include the lens and sensor assembly.

The exact image sensor manufacturer and model have not been established.

**Research tasks:**

1. Identify visible package markings.
2. Search for board or flex-cable identifiers.
3. Compare physical characteristics with commercially available sensors.
4. Search extracted firmware for sensor initialization tables and device identifiers.

Do not infer the exact sensor solely from the published sensor resolution and format.

## 4. Other Observed Assemblies

Previous review of the FCC photos identified these assemblies, pending page-by-page annotation:

- Main processor PCB
- Lens barrel and sensor assembly
- Wireless module and antenna system
- SD card interface board
- Rear display connections
- Secondary display connections
- Film-advance lever and spring mechanism
- Shutter/control PCB labeled `PCB SHUTTER BD`

Exact photo locations and board markings should be added during the next visual inspection.

## 5. Photograph Annotation Index

Use this format when recording findings:

| Document | PDF page | Photo / crop | Component | Observed marking | Status |
|---|---|---|---|---|---|
| Part 2 | TBD | TBD | Main SoC | V50A (candidate) | PROVISIONAL |
| Part 2 | TBD | TBD | RAM | NT5CC256M16ER-EK (candidate) | PROVISIONAL |
| Part 2 | TBD | TBD | NAND | TC58NVG2S0H (candidate) | PROVISIONAL |
| Part 2 | TBD | TBD | Wireless module | AP6256 (candidate) | PROVISIONAL |
| Part 3 | TBD | TBD | Image sensor | Unread | UNKNOWN |

Record PDF page numbers separately from photograph numbers printed in the FCC report.

Save useful cropped images under `hardware/crops/`, with filenames linking them to their source document and page.

## 6. Unknowns Relevant to Firmware Analysis

### High priority

- [ ] Confirm main SoC manufacturer and exact model
- [ ] Identify CPU instruction set and endianness
- [ ] Determine firmware update container format
- [ ] Identify bootloader and executable regions
- [ ] Establish whether firmware is compressed, encrypted, or signed
- [ ] Determine actual RAM and NAND configuration

### Medium priority

- [ ] Determine whether an RTOS or other operating system is used
- [ ] Identify image sensor
- [ ] Identify wireless firmware dependencies
- [ ] Investigate available debug interfaces
- [ ] Identify factory calibration and persistent storage regions
- [ ] Map physical camera controls to their software interfaces

## 7. Agent Instructions

Agents using this document must:

1. Treat provisional chip identifications as hypotheses.
2. Verify hardware claims against primary sources.
3. Include source URLs and precise photograph references.
4. Preserve exact part-number suffixes.
5. Distinguish hardware specifications from observed firmware behavior.
6. Never infer firmware compatibility solely from matching chipset families.
7. Record contradicting evidence rather than silently replacing earlier conclusions.

Hardware findings should be promoted to CONFIRMED only when independently reproducible.

## 8. Next Actions

1. Download and checksum all three FCC internal-photo PDFs.
2. Create high-resolution crops of every identifiable main-board IC.
3. Verify the iCatch V50A identification first.
4. Independently verify RAM, NAND, and wireless components.
5. Update the hardware inventory with precise photo references.
6. Feed confirmed hardware findings into firmware-format and architecture research.

**Critical dependency:** Do not assume an iCatch firmware architecture until the processor identification and firmware evidence agree.
