# X half (X-HF1) — Hardware Identity Evidence

**Task:** T-002 (Q2 main SoC; Q5 RAM/NAND/wireless/sensor scoping)
**Author:** chipset-researcher
**Date / all URLs accessed:** 2026-11-11
**Status of this document:** evidence audit + owner-firmware cross-check. **No candidate is promoted to CONFIRMED without direct visual or primary-document evidence.**

## 0. Headline

The primary photo evidence (FCC internal photos) is **still not readable in this workspace** — the PDFs are absent locally but **provably reachable and hash-verifiable via one public endpoint**, so T-006 is a 3-command job.

However, the question "is the iCatch hypothesis worth pursuing at all?" **can be answered now from primary local bytes**, and the answer is **yes at the platform level**:

> The owner-supplied firmware `FPUPDATE.DAT` contains iCatch platform code, an iCatch SoC-variant name table that includes `V50A`, the `SPCA6500` silicon designation, and a Sony `IMX283` sensor driver.

This does **not** identify the exact SoC suffix letter, and it **contradicts** two of the `hardware/fcc-notes.md` §3 component candidates. Details below.

---

## 1. Inventory of primary evidence: available vs missing

### 1.1 Local workspace — verified by listing

`hardware/` contains **only** `fcc-notes.md`. There are no PDFs, no `crops/`, no images of any kind.

```
$ ls -la /Users/yiweigao/Code/scratch/xhalf-research/hardware/
total 24
drwxr-xr-x@  3 yiweigao  staff    96 Nov 11 09:39 .
drwxr-xr-x@ 14 yiweigao  staff   448 Nov 11 09:52 ..
-rw-r--r--@  1 yiweigao  staff  9653 Nov 11 09:39 fcc-notes.md
```

→ **CONFIRMED (negative result): no local photographic evidence exists.** Every chip ID currently in `fcc-notes.md` §3 is therefore unbacked by an artifact in this repo.

### 1.2 Public FCC documents — reachability tested

The filing page and the three exhibit pages are reachable and machine-readable. **The PDFs themselves are reachable but were deliberately NOT downloaded** (T-006 requires coordinator approval).

| Document | FCC doc ID | Pages | Bytes | SHA-256 (from exhibit metadata) | Matches fcc-notes §2? |
|---|---|---|---|---|---|
| Internal Photos — Part 1 | 8068450 | 12 | 5,681,481 | `3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257` | **YES** |
| Internal Photos — Part 2 | 8068454 | 11 | 5,734,684 | `4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac` | **YES** |
| Internal Photos — Part 3 | 8068469 | 7 | 3,171,540 | `79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee` | **YES** |

*Source for the above: `https://fccid.io/document/<ID>` (metadata block: "Pages / File Size / File SHA-256"), accessed 2026-11-11.* All three published hashes in `fcc-notes.md` §2 are **CONFIRMED correct** — the doc is trustworthy on this point.

**Duplicate document IDs (new finding).** Each PDF is filed under **two** FCC document IDs, because the X half is a composite device with two application IDs (DTS 2402–2480 MHz and NII 5180–5240 MHz):

| Exhibit | ID under DTS application (`fb5oCOo4…`) | ID under NII application (`QLancD1y…`) |
|---|---|---|
| Part 1 | 8068439 | 8068450 |
| Part 2 | 8068440 | 8068454 |
| Part 3 | 8068441 | 8068469 |

Doc 8068439/8068440/8068441 report **identical byte size and identical SHA-256** to 8068450/8068454/8068469. → There are **3 unique internal-photo PDFs, 30 pages total**, not 6. Only 3 downloads are needed.

**Direct PDF endpoint (tested with HEAD only — no body transfer):**

```
https://fccid.io/pdf.php?id=8068450  → 200  application/pdf  Content-Length: 5681481
https://fccid.io/pdf.php?id=8068454  → 200  application/pdf  Content-Length: 5734684
https://fccid.io/pdf.php?id=8068469  → 200  application/pdf  Content-Length: 3171540
```

`Content-Disposition: inline; filename="3eaa871c…d257.pdf"` — i.e. **the server names each file after its own SHA-256**, which matches `fcc-notes.md` §2. A download from this endpoint is therefore self-verifying.

**Blocked endpoints (recorded so nobody wastes time):**

| URL | Result |
|---|---|
| `https://apps.fcc.gov/eas/GetApplicationAttachment.html?id=8068450` | `403` (from this environment) |
| `https://fcc.report/FCC-ID/W2Z-02100008` | `403` (also with browser User-Agent) |
| `https://fccid.ai/W2Z-02100008` | `403` on direct fetch; content visible via search index |

### 1.3 Confidential exhibits — sharpened finding

`fccid.io` marks these **"Metadata only"**, `fccid.ai` marks them **"Unavailable"**:

| Exhibit | Size | Status |
|---|---|---|
| Block Diagram | 627.82 KB | not public |
| Schematics | 503.31 KB | not public |
| Operational Description | 154.11 KB | not public |
| Software Security Info | 132.58 KB | not public |

**New, decision-relevant detail:** the application record shows **`Long-Term Confidentiality: Yes`** (short-term confidentiality expired 2025-08-25). Block diagrams and schematics are the exhibits that would name the SoC, RAM and NAND directly — and they are **expected to stay confidential permanently**. → *Do not plan any research step that depends on them ever becoming public.*

---

## 2. Component evidence table

**Visual evidence column:** "none available" means no readable image of that component exists in the workspace or was readable from any reachable source.
**Grade basis:** `CONFIRMED` = primary source or direct visual; `PROVISIONAL` = promising, with a stated falsifiable check; `UNKNOWN` = insufficient.

| Component | Direct visual evidence | Source URL / document / page | Manufacturer spec (with source) | Confidence | Firmware implications | Open questions |
|---|---|---|---|---|---|---|
| **Main SoC — iCatch V50 family** | **none available** (PDFs absent; not downloaded) | Owner firmware `firmware/original/*/FPUPDATE.DAT` (see §3); FCC docs 8068450/54/69 = the visual route, TBD | iCatch **V50M** product brief, *V50M-Product-Brief-20190308*: dual-core ARM Cortex-A7 ≤800 MHz, 6th-gen ISP, H.265/H.264 4K2Kp30, 32-bit DRAM controller ≤800 MHz, **"System in package 4Gb LPDDR3 SDRAM"**, 433-ball HSBGA 15×15×1.6 mm ([brief PDF](https://download.s21i.co99.net/7952334/0/0/ABUIABA9GAAg_Lih9AUo2In95wQ.pdf?f=)) | **Platform CONFIRMED; exact variant PROVISIONAL** | Firmware is iCatch platform code (`Supported by iCatchtek, INC`). Existing iCatch V50 research is **relevant at platform level**. Instruction set **NOT** established (do not infer from name). | Which suffix: `V50A`, `V50M`, `V50MS`, `V50AS`? Determines whether DRAM is in-package. |
| **System RAM — candidate 2× Nanya NT5CC256M16ER-EK = 1 GiB DDR3L** | **none available** | Candidate from fcc-notes §3.2; Nanya product page (accessed 2026-11-11) | Nanya: 4 Gb, x16 (256M×16), **96-ball BGA**, 1866 Mbps, 0–95 °C, commercial; datasheet Rev 2.8 (2025-06-27) — `https://www.nanya.com/en/product/4248/NT5CC256M16ER-EK` | **Candidate UNKNOWN / demoted.** Firmware contradicts it (see §4.1) | Firmware's only memory-type string is `LPDDR3`; no `DDR3L`, no `Nanya`. A 1 GiB DDR3L assumption must **not** be built into any memory map yet. | Is DRAM in-package (V50M) or external? If external, DDR3L or LPDDR3? |
| **NAND — candidate Toshiba TC58NVG2S0H family (4 Gbit)** | **none available** | Candidate from fcc-notes §3.3 | No part-number string in firmware (`TC58NVG` = 0 hits). Raw-NAND driver strings present (`nand` ×171, `Unknown nand rawc ipc option`), **and** eMMC strings present (`eMMC` ×70) | **UNKNOWN** | Boot/storage media type is **not** established. Both raw-NAND and eMMC code paths exist in the image. Do not assume the update file is a raw NAND dump. | Which media actually boots? 4 Gbit (512 MiB) vs update payload ~155–158 MiB (§4.4). |
| **Wireless module — candidate AMPAK AP6256 / Synaptics SYN43456** | **none available** | AMPAK product page, accessed 2026-11-11: `https://www.ampak.com.tw/product/WiFi-Bluetooth/stamp-type-1T1R/AP6256` | AP6256: stamp 12×12 mm, **IC = Synaptics SYN43456**, 802.11a/b/g/n/ac 1×1 (433.3 Mbps), **SDIO** Wi-Fi, **UART/PCM** BT, BT 5.4, drivers Linux/Android/**RTOS** | **UNKNOWN** (spec is CONFIRMED; presence is not) | No `Synaptics`, `synaptics`, `AP6256`, `AMPAK` string anywhere in the firmware. Weak negative only — Wi-Fi/BT stacks are often binary blobs. | Is there a module shield/label in the photos? A second FCC ID on the module would settle it. |
| **Image sensor — candidate Sony IMX283** *(was UNKNOWN)* | **none available** — identified from firmware only | Owner firmware strings, `IMX283` ×3 per version (§3.3); geometry vs Fujifilm official spec | Sony **IMX283CQJ**: 1-inch, active area **13.19 × 8.81 mm**, 5496×3672, 2.4 µm, MIPI CSI-2 4-lane, rolling shutter, 118-pin ceramic LGA, 20.30 M effective ([Sony flyer](https://www.sony-semicon.com/files/62/pdf/p-13_IMX283CQJ_Flyer.pdf)) | **PROVISIONAL (strong)** | Sensor init/MIPI/I2C/porch tables in firmware are IMX283-shaped; use them for register-map work. | Visual confirmation of package marking still absent (T-006). |

### 2.1 Why the sensor geometry match is meaningful (arithmetic, not vibes)

* Fujifilm official spec: 1-inch, **13.3 × 8.8 mm**, **17.74 M** effective pixels, single-frame 3:4 output **3648 × 4864** (`https://www.fujifilm-x.com/en-us/products/cameras/x-hf1/specifications/`, accessed 2026-11-11).
* IMX283CQJ active area **13.19 × 8.81 mm**, full readout **5472 × 3648** (3:2).
* A 3:4 crop of the rotated 5472 × 3648 array = width 3648, height 3648 × 4/3 = **4864** → **3648 × 4864 = 17.74 M**. Exact match to Fujifilm's published output.
* **Plausible alternative that had to be excluded:** Sony **IMX183** is also 1-inch, 20 MP, 5472 × 3648, 2.4 µm (13.13 × 8.76 mm). Geometry alone cannot separate them. The firmware discriminates: `IMX283` ×3, `IMX183` ×0, and the only `IMX[0-9]{3}` token in the whole 165 MB image is `IMX283`.

*Caveat, stated plainly:* the binary is shared SDK code and also references an unrelated older iCatch part (`SPCA6350ALCv1`, §3.2), so **a name in this file is not by itself proof of use**. The IMX283 case is stronger than a bare name because the associated strings are a real driver (power-on sequence, MIPI phase auto-scan, I2C read/write log messages).

---

## 3. The iCatch V50A candidate — what is established, from what

### 3.1 What would count as proof

| Level | Evidence that would establish it | Have it? |
|---|---|---|
| A. Firmware is iCatch platform code | iCatch vendor strings + iCatch HAL symbol names in the owner's hashed firmware | **YES — CONFIRMED** |
| B. SoC is a member of the iCatch **V50** family | V50-family part enumeration in the HAL | **YES — CONFIRMED (band of parts)** |
| C. SoC is specifically **V50A** (not V50M/MS/AS) | A readable laser marking `V50A` on the SoC package in a named FCC photo **+** knowledge of the package/footprint, **or** an iCatch datasheet naming `V50A` for this design | **NO — PROVISIONAL** |
| D. CPU instruction set / boot ROM behaviour | Executable-byte analysis (T-001/T-005), or an iCatch datasheet for the exact part | **NO — UNKNOWN** |

A GitHub repo describing "V50" reversing, or an iCatch family product brief, reaches **level B at best**. Neither can reach C or D.

### 3.2 Evidence found in the owner firmware (primary, local, hashed)

Source: `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 bytes,
SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (re-verified in this session; matches `research/task-board.md`).

| Observation | Exact byte range `[start, end)` | Note |
|---|---|---|
| NUL-separated SoC variant table `V50M\0V50A\0V50MS\0V50AS\0V38A\0` | `[0x9ABFFE2, 0x9ABFFFD)` | sits between `[31mUnknown nand rawc ipc option, opcode %d` and `OTP_NO_USE` / `OTP_INVALID` / `halFlashIrqReg` |
| `Supported by iCatchtek, INC` | `[0x9AC2011, 0x9AC202C)` | unambiguous vendor string |
| `SPCA6500` in `NO use. Please modify at SPCA6500.` | `[0x9AF9CE4, 0x9AF9CEC)` | `exif_ifdinit.c` source-comment style; bridges iCatch V50 ↔ **SPCA6500** silicon name |
| `EVB_LPDDR3_4G_MDP_400MHz.prm` (SDK build path, `D:\…`) | `[0x9B308F6, 0x9B30912)` | iCatch EVB reference config: **LPDDR3, 4 Gbit** |
| `IMX283` ×3 (driver log strings `IMX283 MIPI`, `IMX283_MIPI I2C Read=%x`) | `[0x9ADA0A1, 0x9ADA0A7)`, `[0x9ADA0D0, 0x9ADA0D6)`, `[0x9ADA0F3, 0x9ADA0F9)` | single sensor driver |
| `race.c … [31mUnknown nand rawc ipc option…` / `[0x%08x] MAGIC mismatch` / `Dram Param Error!!!` / `linuxboot/boot_trace.c` | near `0x9ABFxxx` | raw-NAND + DRAM param + **linuxboot** source paths present |

Reproduced identically in **all four** firmware versions:

| File | `IMX283` | `V50A` | `V50MS`/`V50AS`/`V38A` | `iCatch` | `ICATCH` | `icatch` | `SPCA` | `LPDDR3` | `DDR3L` |
|---|---|---|---|---|---|---|---|---|---|
| 1.01 | 3 | 2 | 1 / 1 / 1 | 15 | 6 | 3297 | 3 | 1 | 0 |
| 1.20 | 3 | 2 | 1 / 1 / 1 | 15 | 6 | 3297 | 3 | 1 | 0 |
| 1.30 | 3 | 2 | 1 / 1 / 1 | 15 | 6 | 3297 | 3 | 1 | 0 |
| 2.00 | 3 | 2 | 1 / 1 / 1 | 15 | 6 | 3297 | 3 | 1 | 0 |

The counts are **byte-for-byte identical across all four versions** — the SoC-variant table, sensor driver and memory-type string are stable release-to-release, i.e. platform code, not incidental. ~3.3 k case-insensitive `icatch` hits confirm the platform attribution is not riding on one lucky string.

**Caution about counting:** `grep -c` counts matching *lines*, and these binaries contain almost no newlines — an early count of "`V50M: 1`" was a line count, not an occurrence count. Use `grep -a -o … | wc -l`.

### 3.3 Manufacturer documentation for the V50 family (third-party where noted)

| Source | Type | What it establishes | Grade |
|---|---|---|---|
| [iCatch V50M product brief](https://download.s21i.co99.net/7952334/0/0/ABUIABA9GAAg_Lih9AUo2In95wQ.pdf?f=), `V50M-Product-Brief-20190308`, © 2019 iCatch Technology | **manufacturer** brief (hosted on a partner CDN, not icatchtek.com) | V50M capabilities: dual Cortex-A7 ≤800 MHz, **4 Gb LPDDR3 in package**, 433-ball HSBGA 15×15 mm, NAND + SPI + eMMC, SDIO Wi-Fi, MIPI-CSI2/sub-LVDS/HiSPI, 4K2Kp30 | "chip has these capabilities" |
| iCatch `icatchtek.com/ProductOverview` | manufacturer | lists V9 / V57 / V50 / V37… families | **not retrievable in this session** (TLS handshake / transport error); do not cite as read |
| iCatch datasheet portal `https://dsdoc.icatchtek.com/` | manufacturer | exists, **login required** (sales-issued accounts) | lead for a human |
| [CNX Software, 2019-01-27](https://www.cnx-software.com/2019/01/27/icatch-v37-4k-ai-camera-processor-npu/) | third-party press | naming convention: **V37A vs V37M, "V37M has an embedded DRAM in the package"** → `M` = in-package DRAM | third-party |
| [dmprof-hosted V77A/V57A datasheet extract](https://www.dmprof.com/wp-content/themes/dmp/images/edge/V77_iCatch.pdf) | third-party mirror of manufacturer doc | confirms `VxxA` naming exists across the family | third-party |
| [github.com/Linouth/iCatch-V50-Playground](https://github.com/Linouth/iCatch-V50-Playground) | **third-party hobbyist** | calls the target "iCatch V50 chipset, **or SPCA6500**"; Akaso action-cam firmware tooling (`FRM.exe`, `SPHOST.BRN`), `icatch_v3000_For_V37_V50_V35_V33_K33.7z`. **Not evidence about this camera.** | context only |
| [DashCamTalk, 2012](https://dashcamtalk.com/forum/threads/gs5000-fake.126/) | third-party forum | iCatch silicon of that era was marked `SPCA6330A-HB261` — iCatch parts have historically carried **SPCA** markings, not "Vxx" markings | third-party |
| [RunCam support article](https://support.runcam.com/hc/en-us/articles/7801015524887) | third-party vendor | an `icatch_v3000` ISP tool serves V37/V50/V35/V33 — same tool family, unrelated device | context only |

**No document anywhere was found that describes a part called "V50A".** No product brief, no datasheet, no distributor page. The *only* place "V50A" appears as a coherent identifier is (a) `fcc-notes.md`'s unverified photo reading and (b) the owner firmware's variant table. `icatchtek.com` was not machine-readable from this environment, so a V50A page there is neither confirmed nor excluded.

### 3.4 Two alternative explanations that must be excluded before "V50A" is promoted

1. **"V50A" as an SMD marking code, not a SoC name.** 3–5 character marking codes on small packages (SOT-23, DFN) are ubiquitous; a marking-code lookup site does carry a page titled "V50A 丝印" (`https://m.838dz.com/markingsiyin/V50A.html` — auto-generated SEO content, low weight). If the photographed `V50A` was on a **small package**, it is probably not the main SoC. → **Decisive check: record the package size and board location of the marking, not just the text.** `fcc-notes.md` currently records neither.
2. **Variant table ≠ installed part.** The HAL table lists five parts including `V38A`, a different SoC. Firmware for a product family commonly enumerates every supported variant and resolves at runtime from a chip-ID/OTP read. → a `V50A` entry proves *`V50A` is a real iCatch part name*, **not** that this camera has one.

---

## 4. Contradictions and proposed corrections to `hardware/fcc-notes.md`

I did **not** edit that file. Proposed changes below, each with evidence.

### 4.1 §3.2 RAM — the single strongest contradiction

`fcc-notes.md` proposes **2× Nanya NT5CC256M16ER-EK DDR3L = 1 GiB**.

Firmware evidence points the other way:
* The **only** memory-type identifier in 165 MB is `LPDDR3` (×1, at `[0x9B308FA, 0x9B30900)`). `DDR3L` occurrence count = **0**. (An earlier "`DDR3` ×1" count was the substring of `LPDDR3` at +2 bytes — not a separate string.)
* The SDK build path `EVB_LPDDR3_4G_MDP_400MHz.prm` names an **LPDDR3 4 Gbit** reference configuration, matching the V50M brief's "System in package 4Gb LPDDR3".

**Proposed correction:** change §3.2 status from `PROVISIONAL` to `UNKNOWN (candidate contradicted by firmware; pending photos)` and add: *"The firmware contains only an LPDDR3 memory-type string and an iCatch EVB `LPDDR3_4G` reference path. There is no DDR3L string and no Nanya string. A 1 GiB DDR3L configuration is currently unsupported by any evidence, and is in tension with the V50M brief's in-package LPDDR3."*

Note the internal tension this creates, which is worth recording rather than smoothing over: `A` suffix should mean *no* in-package DRAM (per V37A/V37M convention), which requires external DRAM — yet the firmware's only DRAM reference is LPDDR3. Either the suffix convention, the reference path, or the candidate RAM needs to be wrong.

### 4.2 §3 table — double-counting the wireless subsystem

`fcc-notes.md` lists **AMPAK AP6256** and **Synaptics SYN43456** as two separate candidate rows. The AMPAK product page states the module's IC *is* the Synaptics SYN43456. These are **one physical subsystem**, not two corroborating findings.

**Proposed correction:** merge into one row — *"Wireless module: AMPAK AP6256 (contains Synaptics SYN43456)"* — so future agents cannot mistake agreement for independent confirmation.

### 4.3 §2 confidentiality — sharpen, because it changes strategy

Current text: *"The FCC also lists block diagrams, schematics, operational descriptions and software security information. These are not presently available as public documents."*

**Proposed correction:** *"These exhibits are marked **Long-Term Confidentiality: Yes** on the application record; short-term confidentiality expired 2025-08-25. They should be assumed permanently unavailable, not merely delayed. Public hardware evidence is limited to the 3 internal-photo PDFs (30 pages) and the RF/antenna test reports."*

### 4.4 §3.3 NAND — add a quantitative cross-constraint

Update payloads are 162,254,474 / 163,727,242 / 163,630,698 / 165,795,434 bytes (≈ 155–158 MiB, from `research/task-board.md`). A 4 Gbit (512 MiB) NAND leaves ≈ 350 MiB for the entire rest of the system. This is *consistent* but does **not discriminate** between the 4 Gbit NAND candidate and eMMC; it only rules out anything smaller than ~2 Gbit. Record it as a constraint, not as support.

### 4.5 §5 annotation index — physical-evidence caveat (integrity flag)

The FCC **"Document Title"** metadata field for **all three** internal-photo exhibits reads:

> `24A0408R-Product Photos 佳能-Version (V1.0) - 投…`

`佳能` = **Canon**. This is DEKRA's own report number (`24A0408R`) and looks like a reused template or an internal folder name, but it is unexplained, and it is the *only* title on the exhibits. It does not show that the photos are of a Canon product, and nothing else in the filing is anomalous (applicant Fujifilm, FRN 0018418608, DEKRA LinKou). Source: `https://fccid.io/document/8068450` (and 8068454, 8068469), accessed 2026-11-11.

**Proposed correction:** add to §5, above the annotation table: *"Before any marking is read from these PDFs, confirm on-page that the photographed unit is the X half / regulatory model FF240003 (body shape, board silkscreen, e-label). The exhibit metadata title references '佳能' (Canon), which is unexplained."* This is a cheap check that protects every downstream claim.

### 4.6 Third-party disagreement about the processor (outside fcc-notes, but relevant)

Fujifilm's official specification page contains **no processor field at all** (verified: zero matches for "processor" in the spec body). Reviewers disagree: one claims "X Processor 5" (`shotkit.com`), another infers an older-generation processor from the limited film-simulation count (`phototrend.fr`), others say "not specified" (`tomsguide.com`, `dpreview.com`). **None of these is primary**, and none can outrank the FCC photos. Recorded so that no one cites a review as hardware evidence.

---

## 5. Verdicts per component

| Component | Verdict | Reason |
|---|---|---|
| Firmware is iCatch platform code | **PASS** | `Supported by iCatchtek, INC`, `SPCA6500`, iCatch HAL names, ×4 versions |
| SoC is an iCatch **V50-family** part | **PASS** | `V50M / V50A / V50MS / V50AS` enumeration next to flash HAL code |
| SoC is specifically **V50A** | **INCONCLUSIVE** | variant table lists 5 parts; no readable marking; package size/location unrecorded |
| RAM: 2× Nanya DDR3L, 1 GiB | **FAIL** (as stated) | firmware has no DDR3L/Nanya string; only LPDDR3 + EVB `LPDDR3_4G` |
| RAM: exact amount/type | **INCONCLUSIVE** | needs photos (or a runtime read) |
| NAND: TC58NVG2S0H family | **INCONCLUSIVE** | no part string; both NAND and eMMC code paths present |
| Wireless: AP6256 / SYN43456 | **INCONCLUSIVE** | module spec CONFIRMED; presence unsupported (no string; no photo) |
| Image sensor: Sony **IMX283** | **PROVISIONAL** (promoted from UNKNOWN) | driver strings ×3, single `IMX*` token, exact 17.74 MP 3:4 crop arithmetic, 13.19×8.81 mm vs published 13.3×8.8 mm |
| CPU instruction set / boot ROM | **NOT ATTEMPTED** | explicitly out of scope; requires executable-byte evidence (T-005) |

---

## 6. Commands run (verbatim, reproducible)

All read-only. Working directory `/Users/yiweigao/Code/scratch/xhalf-research`.

```bash
ls -la /Users/yiweigao/Code/scratch/xhalf-research/hardware/
```

```bash
# FCC metadata (HTTP via fetch): GET https://fccid.io/W2Z-02100008
#                                  GET https://fccid.io/document/8068450 | 8068454 | 8068469
#                                  GET https://fccid.io/document/8068439 | 8068440 | 8068441
# Reachability probes (HEAD only, no PDF body downloaded):
#   https://fccid.io/pdf.php?id=8068450|8068454|8068469        -> 200 application/pdf
#   https://apps.fcc.gov/eas/GetApplicationAttachment.html?id=8068450 -> 403
#   https://fcc.report/FCC-ID/W2Z-02100008                     -> 403
```

```bash
# Firmware identity cross-check (token counts; note: use -o | wc -l, NOT -c)
for f in firmware/original/*/FPUPDATE.DAT; do echo "== $f"; \
  for m in icatch ICATCH iCatch SPCA SPHOST Synaptics Nanya AP6256 AMPAK Toshiba TC58NVG V50M V50A IMX283; do \
    printf "  %-10s %s\n" "$m" "$(LC_ALL=C grep -a -o -- "$m" "$f" | wc -l | tr -d ' ')"; done; done
```

```bash
# Context extraction around a byte offset (example: the V50 variant table)
dd if=firmware/original/2.00/FPUPDATE.DAT bs=1 skip=162266990 count=190 2>/dev/null \
  | LC_ALL=C tr '\000' '\n' | head -30
```

```bash
# Exact byte ranges (decimal : hex-start : hex-end)
f=firmware/original/2.00/FPUPDATE.DAT
for m in V50M V50A V50MS V50AS V38A "Supported by iCatchtek, INC" IMX283 "SPCA6500" "EVB_LPDDR3_4G_MDP_400MHz.prm"; do
  LC_ALL=C grep -a -b -o -- "$m" "$f" | while IFS=: read off _; do \
    printf "  %-30s %10s : 0x%X : 0x%X\n" "$m" "$off" "$off" "$((off+${#m}))"; done; done
```

```bash
shasum -a 256 firmware/original/*/FPUPDATE.DAT
```

Two ready-to-run scripts live next to this file: `research/icatch/checks.sh` (re-runs the firmware checks) and `research/icatch/t006-download.sh` (**for the coordinator** — downloads and verifies the FCC PDFs; not run by me).

---

## 7. Missing evidence — exact, checkable, prioritised

### T-006 blocker (one command; needs coordinator/human approval)

The absence of local photos is **the only** thing preventing variant-level confirmation. No poppler/`pdftotext`/`pypdf` is installed on this machine (checked: all absent), so image extraction needs a tool install too.

```bash
brew install poppler                     # provides pdfinfo, pdftoppm, pdfimages
cd hardware && mkdir -p fcc && cd fcc
curl -sSL -o part1.pdf "https://fccid.io/pdf.php?id=8068450"
curl -sSL -o part2.pdf "https://fccid.io/pdf.php?id=8068454"
curl -sSL -o part3.pdf "https://fccid.io/pdf.php?id=8068469"
shasum -a 256 part1.pdf part2.pdf part3.pdf
```

Expected — and **stop if any differ**:

```
3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257  part1.pdf   (5681481 bytes)
4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac  part2.pdf   (5734684 bytes)
79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee  part3.pdf   (3171540 bytes)
```

Then, per page: `pdftoppm -r 400 -png part2.pdf out/p2` and `pdfimages -list part2.pdf` (the photos are probably embedded JPEGs — `pdfimages -j` may give the **original** camera resolution, better than rendering).

### What each unresolved component needs, specifically

| Component | Exact evidence that would settle it | Where to look | Cost |
|---|---|---|---|
| **V50A vs V50M/MS/AS** | Readable laser marking on the largest BGA + **package size** + **board reference designator**; plus whether 1 or 2 DRAM packages sit adjacent | Main-PCB close-ups; fcc-notes §5 guesses Part 2 — **that guess is unverified**, so triage all 30 pages first | 1 download + ~1 h |
| **DRAM type/count** | Count of DRAM BGA packages on the main board and their markings; in-package DRAM (V50M) means **zero** external DRAM parts | same pages, SoC surroundings | same pass |
| **NAND** | Package marking on the TSOP/BGA NAND or eMMC; the board silkscreen may name it | main PCB, reverse side | same pass |
| **Wireless** | Shield-can label or module marking; **any second FCC ID** silkscreened near the antenna | main PCB + `Antenna Specification` exhibit 8068496 (2.72 MB, public) | +1 small download |
| **Sensor** | Package marking on the sensor die/flex, or a flex-cable part number; corroborate `IMX283` | Part 3 (lens/sensor assembly per §4) | same pass |
| **Filing integrity** | Confirmation the photographed body is FF240003 (see §4.5, "佳能" title) | page 1 of Part 1 | first thing |

### Cheaper alternatives to the photos, if T-006 stalls

1. **Local string work (no approval needed, but T-001 owns it):** the firmware already produced the sensor and platform answers. A `strings`-driven sweep for peripheral drivers (`sdhci`, `dw_mmc`, sensor name tables near `IMX283`, DRAM size constants near `Dram Param`) can constrain the SoC variant without any download.
2. **Antenna Specification exhibit (8068496)** is public and is the document most likely to *name the Wi-Fi module and antenna vendor* in text — a one-file download that could settle the wireless row.
3. **RF test reports** (WLAN 8068554, NII 8068524, BLE 8068552) often carry an EUT description naming the radio module.
4. **iCatch datasheet portal** (`https://dsdoc.icatchtek.com/`) — requires a sales-issued account; a human lead, not an agent task.
5. **FCC request for the confidential exhibits** — expected to fail (long-term confidentiality), listed only for completeness.

---

## 8. Limits of this document

* **No image of any chip was read.** Every "visual evidence" cell says *none available*, because that is the truth.
* **The firmware strings are not architecture evidence.** `ARM Cortex-A7` appears in an iCatch **V50M** brief; that is a claim about a chip family, **not** about this camera, and it must not be used to pick a disassembly target. T-005's rule stands unchanged.
* The IMX283 and V50-family conclusions rest on **one** file family (four versions of the same product's firmware). They are strong because they are primary and mutually consistent, not because they are numerous.
* `icatchtek.com` was unreachable from this environment (TLS/transport error), so the manufacturer's own V50 page was not read and is **not** cited as evidence.
* Two fetches returned `403` (`apps.fcc.gov`, `fcc.report`); only the `fccid.io` mirror was usable. Mirror metadata is consistent with the published hashes, which is why I trust it, but it remains a mirror.
