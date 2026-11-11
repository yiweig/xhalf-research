# X half (X-HF1) — FCC internal-photo inspection

**Task:** T-008 (follow-up to T-002; blocker T-006 resolved)
**Author:** chipset-researcher
**Date:** 2026-11-11
**Scope:** what the FCC internal photographs actually show, with the main-SoC
identification prioritised.
**Evidence grades:** `CONFIRMED` / `PROVISIONAL` / `UNKNOWN` per `AGENTS.md`.

---

## 0. Headline

The photographs **are legible** — the earlier "PDFs unreadable locally" blocker is gone, and no
guessing was needed. **Five of the six** `hardware/fcc-notes.md` §3 candidates are now backed by
directly transcribed package markings in named photographs, and one of my own T-002 proposed
corrections is **wrong and must be withdrawn**.

1. **The main SoC carries the marking `V50A`** on the largest IC of the main board (Part 2 p. 8,
   photo **60**). It also carries a vendor house-mark. This **kills** the T-002 §3.4 "V50A is an
   SMD marking code on a small package" alternative: the marked device is a ~17 mm square
   area-array package, the widest IC on either side of the board, with DRAM and NAND routed beside
   it — not a SOT-23/DFN marking code.
2. **Two external DDR3L packages are fitted**, one on each side of the main board, both reading
   `NT5CC256M16ER-EK`. **This falsifies my own T-002 §4.1 correction and hypothesis H6**
   ("RAM is LPDDR3-based, possibly in-package"). `fcc-notes.md` §3.2 was right; the `LPDDR3`
   string I found is an SDK reference-config path, not evidence about the fitted board.
3. **Because DRAM is external, the `M`/`MS` variants are excluded** (they carry in-package
   DRAM). The fitted part is therefore `V50A` or `V50AS`, not `V50M`/`V50MS` — `PROVISIONAL
   (strong)`, resting on the V50M brief's in-package LPDDR3 plus two external DRAM packages; see
   §4.1 for the residual ambiguity. This is the single most decision-relevant result of the task.
4. **NAND** = `TC58NVG2S0H` (plus a 4-character code `BA16`), Toshiba mark, pin-1 dot visible.
5. **Wireless = AMPAK `AP6256`, marking `L3184034L` / `2415`**, with the shield removed in later
   photographs exposing a **Synaptics `SYN43456…`** die. Both are fitted in the camera (photo 37
   shows the module in situ beside the lens).
6. **Image sensor: not identified.** The die is behind a glass window in one photo and behind a
   metal can in another; no marking is readable. H5's falsifiable check was *attempted and
   failed to resolve* the part.

**DUT identity:** the photographed unit is a **Fujifilm** camera carrying the X half's exact lens
nameplate (`FUJINON ASPHERICAL LENS / SUPER EBC f=10.8mm 1:2.8`) and a **FUJIFILM NP-W126S**
battery. The `佳能` (Canon) PDF title is a **recycled DEKRA template string**, contradicted by
100 % of the visible branding. No page shows `W2Z-02100008`, `FF240003`, `X-HF1` or any FCC ID
label, so model-level identity remains **PROVISIONAL (strong)**, not CONFIRMED.

---

## 1. Input verification

### 1.1 Hashes, sizes, page counts

Recomputed in this session (`shasum -a 256`, `stat -f%z`, and page counts from the PDF page tree).

| Document | Bytes (expected / actual) | SHA-256 (expected / actual) | Pages (expected / actual) | Result |
|---|---|---|---|---|
| `Internal-Photos-Part-1-8068450.pdf` | 5,681,481 / **5,681,481** | `3eaa871c…0608d257` / **`3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257`** | 12 / **12** | **PASS** |
| `Internal-Photos-Part-2-8068454.pdf` | 5,734,684 / **5,734,684** | `4cc17d82…0371ac` / **`4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac`** | 11 / **11** | **PASS** |
| `Internal-Photos-Part-3-8068469.pdf` | 3,171,540 / **3,171,540** | `79097cd2…dcfee` / **`79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee`** | 7 / **7** | **PASS** |

**No mismatch → analysis proceeded.** Total 30 pages / 60 photographs, matching T-009's finding
that the three files are pp. 11–22, 23–33 and 34–40 of one 40-page report.

### 1.2 Report pagination and photo numbering (re-derived from the text layer, not assumed)

Every page's text layer contains a header and two captions:

```
Report No.: 24A0408R-Product Photos
Page: 11 of 40
(21) EUT Photo
(22) EUT Photo
```

Verified for all 30 pages. Mapping used throughout this document:

* **Part 1** = report pp. 11–22 = **photos 21–44**
* **Part 2** = report pp. 23–33 = **photos 45–66**
* **Part 3** = report pp. 34–40 = **photos 67–80**
* Photo number = `2 × report_page − 1` (upper figure) and `2 × report_page` (lower figure).

The text layer contains **nothing else** — no model name, no FCC ID, no applicant string. Two
pages carry extra annotations: Part 1 p. 9 and Part 2 p. 10 both read `RF Module` / `RF ANT`
(the only text in the whole set that names a component).

### 1.3 Tooling (this session)

| Item | Value |
|---|---|
| `python3` | 3.14.6 (stdlib only) |
| `sips` | sips-316 |
| macOS | 26.6.2 |
| poppler / PyMuPDF / PIL / numpy | **absent** (not installed; not needed) |

Scripts (all in `research/icatch/scripts/`, pure stdlib, written for this repo):

| Script | Purpose |
|---|---|
| `pdfimg.py` | object/page/xobject enumeration, per-page image inventory, Info dict |
| `pdftext.py` | content-stream text extraction (captions, headers) |
| `mkfig.py` | reassemble one photograph from its tiled JPEG strips, rasterise via `sips` |
| `mkcontact.py` | 60-photograph contact sheet + exact cell→(doc,page,figure) map |
| `measure.py` | **new in T-008** — stdlib PNG decode, grid pitch autocorrelation, dark-run/edge profiling, crop + draw |

### 1.4 Exact commands used (verbatim)

```bash
cd /Users/yiweigao/Code/scratch/xhalf-research
shasum -a 256 hardware/fcc-filings/*.pdf
stat -f%z hardware/fcc-filings/*.pdf

# page count + per-page image inventory (also proves tile geometry)
python3 research/icatch/scripts/pdfimg.py list hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf
python3 research/icatch/scripts/pdfimg.py list hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf
python3 research/icatch/scripts/pdfimg.py list hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf

# captions / report pagination
python3 research/icatch/scripts/pdftext.py hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf
python3 research/icatch/scripts/pdftext.py hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf
python3 research/icatch/scripts/pdftext.py hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf

# contact sheet + exact cell map
python3 research/icatch/scripts/mkcontact.py \
  research/icatch/pages/contact-all-30pages.png 6 300 \
  hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf \
  hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf \
  hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf \
  > research/icatch/pages/contact-map.txt

# per-photograph renders (native resolution, 1:1 with the embedded JPEG strips)
python3 research/icatch/scripts/mkfig.py hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf 1 0 research/icatch/pages/p1-p01-f0.png
python3 research/icatch/scripts/mkfig.py hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf 8 1 research/icatch/pages/p2-p08-f1.png
python3 research/icatch/scripts/mkfig.py hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf 7 0 research/icatch/pages/p3-p07-f0.png
#   … same form for every page/figure listed in §8 …

# measurement (grid pitch, edges, crops)
python3 research/icatch/scripts/measure.py grid research/icatch/pages/p2-p05-f1.png 1100
python3 research/icatch/scripts/measure.py crop research/icatch/pages/p2-p08-f1.png \
  research/icatch/crops/c-p2p08f1-soc-mark-wide.png 560 480 960 1060
sips -z 1160 800 research/icatch/crops/c-p2p08f1-soc-mark-wide.png \
  --out research/icatch/crops/c-p2p08f1-soc-mark-wide-2x.png

# manifest of every derived image
(cd research/icatch && shasum -a 256 pages/*.png crops/*.png) | sort -k2 \
  > research/icatch/photo-evidence-manifest.txt
```

Most renders were produced with loop forms of the same command (zsh; the `$pg` is zero-padded for
the filename only):

```bash
P1=hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf
P2=hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf
P3=hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf

for pg in 1 2 3 5 6 7 8 9 10 11 12; do for fi in 0 1; do
  python3 research/icatch/scripts/mkfig.py $P1 $pg $fi \
    research/icatch/pages/p1-p$(printf %02d $pg)-f$fi.png
done; done

for pg in 5 6 7 8 9 10 11; do for fi in 0 1; do
  python3 research/icatch/scripts/mkfig.py $P2 $pg $fi \
    research/icatch/pages/p2-p0$pg-f$fi.png
done; done

for pg in 1 2 3 4 5 6 7; do for fi in 0 1; do
  python3 research/icatch/scripts/mkfig.py $P3 $pg $fi \
    research/icatch/pages/p3-p0$pg-f$fi.png
done; done
```

Each invocation writes `<out>.png` plus a `.json` sidecar and a `<out>.png.src.pdf` throwaway
(kept so the strip geometry can be re-checked). `mkfig.py` calls
`sips -s format png <tmp>.pdf --out <png>` internally and prints the resulting pixel size
(1564 × 1168, or 1653-wide for Part 3).

### 1.5 Resolution ceiling — state this before believing any "zoom"

The PDFs do **not** store one JPEG per photograph. Each photograph is a stack of 10–20
`DCTDecode` strips of **1564 × 117 px** (Parts 1–2) or **1653 × 62 px** (Part 3), placed at
375–397 pt wide. That is **300 dpi as placed** and **it is the entire information content of the
file**. Reassembling the strips at 1:1 (what `mkfig.py` does) reaches the maximum real detail.
Anything beyond that (`sips -z`, or the `scale 16.67` crops left by T-002) is **interpolation**
and adds no information — several T-002 crops such as `crops/p2-p10-f1-synaptics.png` are
uselessly blurry for exactly this reason. **All markings reported below were read from 1:1
renders**, never from an upscale.

Practical consequence: the photos are macro shots of *areas*, not of the whole board. The whole
main board appears in Part 2 p. 5 (photos 53/54) at a scale where markings are **not** readable;
each IC is then given its own close-up. That is why the identification works.

---

## 2. DUT identity check (done first, gates every claim below)

### 2.1 What the pages actually show

| Evidence | Location | Reading | Weight |
|---|---|---|---|
| Lens nameplate | Part 1 p. 8, **photo 36** (`pages/p1-p08-f1.png`); also Part 1 p. 9 **photo 37** | `FUJINON ASPHERICAL LENS` / `SUPER EBC f=10.8mm 1:2.8` | **Strong.** 10.8 mm f/2.8 fixed lens is the X half's published lens; no other current Fujifilm body uses that combination. |
| Battery label | Part 3 p. 7, **photo 79** (`pages/p3-p07-f0.png`) | `FUJIFILM` / 產品型號 `NP-W126S` / 7.2 V 1200 mAh / 製造 2024年1月 / `JAPAN ONLY` / `LI-ion 20` / 中國製造 / importer 恆昶實業股份有限公司 | **Strong.** NP-W126S is the X half's battery; manufacture date 2024-01 is consistent with a 2025-02 FCC filing. |
| Board silkscreen | Part 1 p. 3 **photo 25**; Part 2 p. 5/7 **photos 53, 57**; Part 1 p. 11 **photo 41** | `PCB SHUTTER BD 2LM-J3 (V1.0)`; `PGS SD CARD BD KCS?G10-ALW-12 (V1.0) YG03A0QE40J8?10`; `YG03A0QE40J111`; `S0011A`; `94V-0 GTW18`; 2-D code `M9EQ4` | Corroborating `fcc-notes` §4 assemblies; none of these strings is a model number and I could not match them to Fujifilm documentation (no public source found). |
| Body / chassis | Part 1 pp. 1–3, 8–11; Part 3 pp. 3, 6 | Compact body with fixed lens, film-advance lever, shutter/motor PCB, SD sub-board — assembly set matches the X half's published description | Weak-to-moderate; describes a family of compacts. |

### 2.2 What is **not** present

* **No FCC ID label**, no `W2Z-02100008`, no `FF240003`, no `X-HF1`, no e-label screen with
  regulatory text, in any of the 60 photographs or anywhere in the text layer. Internal-photo
  exhibits normally do not show the label — that exhibit is a separate filing — so this is
  expected, not anomalous.
* I checked the text layer of all 30 pages (see §1.2) for those four strings: **0 hits**.

### 2.3 Disposition of the `佳能` (Canon) title anomaly

The three Info-dict `Title` fields read
`Microsoft Word - 24A0408R-Product Photos 佳能-Version (V1.0) - 投`.
`佳能` = Canon. This is **not supported by any page content** and is best explained as a
**recycled DEKRA Word template / internal folder name**:

* every branded item in the photos is Fujifilm (lens nameplate in Latin script, battery label in
  Traditional Chinese + `FUJIFILM`, Fujifilm Taiwan importer 恆昶實業);
* report number `24A0408R` and the header `Report No.: 24A0408R-Product Photos` are internally
  consistent across all 30 pages;
* the same `Title` string appears on all three files, i.e. it is a template property, not a
  per-exhibit description.

**Disposition: template artefact. `PROVISIONAL` that the DUT is the X half; `CONFIRMED` that it is
a Fujifilm camera whose lens and battery match the X half, and `CONFIRMED` that it is not a Canon
product as far as page content goes.** Because no regulatory identifier is legible on any page, I
have applied the T-009 caveat verbatim to every identification below and **capped the marking
claims at the level justified by the marking itself**, noting that the *model* link is the
remaining soft spot.

> Caveat applied: chip identifications below are "read from owner-supplied PDFs whose applicant
> identity is not yet corroborated from page content". Anything that would otherwise be
> `CONFIRMED` purely as a *model-level* claim is therefore `PROVISIONAL (strong)`; claims about
> *what is printed on the package in that photograph* are `CONFIRMED`.

---

## 3. Annotation table (`fcc-notes.md` §5 format, completed)

Markings transcribed exactly. `?` = character present but not resolvable; `[`…`]` = my note.
"Package" gives only what is **visible** (leads / no leads / approx. edge length); see §4.1 for why
absolute sizes carry ±8 %.

| Document | PDF page | Photo | Crop / render | Component | Observed marking (exact) | Package / designator | Status |
|---|---|---|---|---|---|---|---|
| Part 2 | 8 | **60** | `pages/p2-p08-f1.png`; `crops/c-p2p08f1-soc-mark-wide-2x.png` | **Main SoC** | `V50A` / `MIFKM96:00` [2nd char may be digit `1`; reads `M1FKM96:00`] / `2329` + house-mark (shield containing a dot/eye) | Square area-array, no leads, ≈**17 mm** edge (see §4.1); widest IC on either board side; **no reference designator legible** | **CONFIRMED** (marking) / **PROVISIONAL** (that this package is the application processor) |
| Part 2 | 5 | **54** | `pages/p2-p05-f1.png` | SoC in board context | (marking not legible at this scale; house-mark faintly visible) | Board side B; NAND + DRAM adjacent; silkscreen `YG03A0QE40J111` at left edge | CONFIRMED (topology) |
| Part 2 | 5 | **53** | `pages/p2-p05-f0.png` | Board side A | — | Shielded I/O connector (USB-C-class) + SD-card socket + one DRAM + 2 × QFP (with adjacent inductors); silkscreen `S0011A`, `94V-0 GTW18`; 2-D code `M9EQ4` | CONFIRMED (topology) |
| Part 2 | 8 | **59** | `pages/p2-p08-f0.png`; `crops/c-p2p08f0-nand-nanya.png` | **DRAM #1** | `NANYA 2227` / `NT5CC256M16ER-EK` / `21606100EP L TW` | Rectangular area-array, no leads, taller than wide (≈1.6:1); pin-1 dot | **CONFIRMED** |
| Part 2 | 5 / 7 | **53 / 58** | `pages/p2-p05-f0.png`; `crops/c-p2p05f0-nanya2-3x.png` | **DRAM #2** | `NANYA 2227` / `NT5CC256M16ER-EK` / `21606100EP L TW` | Same package/part; on the **opposite board side**, beside the SD socket | **CONFIRMED** |
| Part 2 | 8 | **59** | `crops/c-p2p08f0-nand-nanya.png` | **NAND** | `F` [Toshiba mark] `1927KLE` / `ZN3516 CHINA` / `TC58NVG2S0H` / `BA16` | Rectangular area-array, no leads, pin-1 dot bottom-left | **CONFIRMED** (marking); `BA16` semantics UNKNOWN |
| Part 2 | 10 | **63** | `pages/p2-p10-f0.png` | **Wireless module** | `AP6256` / `L3184034L` / `2415` on metal shield; module sits on a small blue carrier with 2 mounting holes + µ-coax connector | Shield ≈12 mm square on a ≈16–20 mm carrier; annotated `RF Module` in the text layer | **CONFIRMED** |
| Part 2 | 11 | **65** | `pages/p2-p11-f0.png`; `crops/c-p2p11f0-syn43456.png` | **Wireless chipset** | `SYNAPTICS` / `SYN43456XVUBG` [chars 10–14 least certain; could read `XKUB6`] / `2404003 P35` / `ST5GA` / `01-045-04` | Small leadless package (QFN/BGA class) on the module PCB, ≈4–5 mm, pin-1 dot | **CONFIRMED** (marking on that module) |
| Part 3 | 1 | **67** | `pages/p3-p01-f0.png` | Same wireless module, shield off, on cm mat | as photo 65 | Module PCB ≈1.2 cm square → consistent with AP6256's 12 × 12 mm stamp footprint | CONFIRMED (scale cross-check) |
| Part 1 | 9 | **37** | `pages/p1-p09-f0.png` | Wireless module **in situ** | `AP6256` / `L3184034L` / `241…` visible beside the lens | Report annotates this page `RF Module` / `RF ANT` | **CONFIRMED** (module is fitted in the camera) |
| Part 3 | 5 | **75** | `pages/p3-p05-f0.png` | **Image sensor** | die: **no readable marking** (viewed through glass window). Flex silkscreen: `OVL D1620ZA/X1 18` / `94VTM-0` / `mk1V3` | Package outline ≈1.8–1.9 cm across; dies/flex part numbers only; **flex PID is not a sensor PID** | **UNKNOWN** |
| Part 3 | 5 | **76** | `pages/p3-p05-f1.png` | Sensor shield | none | Stamped metal can, ~2.5 × 2 cm, 4 tabs | CONFIRMED (obscures die) |
| Part 1 | 2 | **23, 24** | `pages/p1-p02-f0.png`, `p1-p02-f1.png` | Main-board shield can | `YG3150_A 240819` / `3201-D240H200` / `F3+E4 37 S-1` / `6TF8040-0242H2` / `2015?09-5704802?` | Shielded region on the reverse of the main board | CONFIRMED (text) / meaning UNKNOWN |
| Part 1 | 3 | **25** | `pages/p1-p03-f0.png` | Shutter/control PCB | `PCB SHUTTER BD` / `2LM-J3 (V1.0)` / `KCS?G10` / `F100A0E40JG?10` | Long narrow flex-rigid strip in the top plate | CONFIRMED (matches `fcc-notes` §4) |
| Part 1 | 11 | **41** | `pages/p1-p11-f0.png` | SD interface board | `GTW 18 %` / `SKA?117` / `2449` / `PGS SD CARD BD` / `KCS?G10-ALW-12 (V1.0)` / `YG03A0QE40J8?10`; 2-D code `M9EQ4` | Separate small board; chip marked `ART` [rotated] | CONFIRMED (matches `fcc-notes` §4 "SD card interface board") |
| Part 2 | 7 | **57** | `pages/p2-p07-f0.png` | Unidentified QFP | `PT5111` / `PTG TCV18A` / `AC6766` | 48–56-pin QFP; silkscreen `S0011A` nearby | **UNKNOWN** (vendor not established; no guess offered) |

---

## 4. Per-component verdicts

Each verdict is `PASS` (identified from primary visual evidence), `FAIL` (evidence contradicts the
candidate) or `INCONCLUSIVE`.

### 4.1 Main SoC — **PASS for "V50A marking on the main SoC"; variant class PROVISIONAL**

**What is directly visible (photo 60, Part 2 p. 8):** a square area-array package occupying the
centre of the main board's component side, with three lines of laser-etched text read at 90° to
the package edge and a house-mark below them:

```
V50A
MIFKM96:00      (2nd character ambiguous: I or 1)
2329            (consistent with a 2023 week-29 date/lot code)
```

**The T-002 §3.4 alternative is excluded.** An SMD marking code (`V50A` in 3–5 characters) is a
device-identification code used on 3–6-pin packages (SOT-23, SOT-323, DFN). The marked device here:

* is a **square area-array with no visible leads** (BGA/LGA), not a leaded 3–6 pin part;
* is **the widest IC on either side of the main board** — in photo 54 (whole board on a
  cutting mat) it is visibly larger than both DRAM packages and the NAND;
* sits with the NAND and one DRAM immediately adjacent (photo 59) and the other DRAM directly
  opposite on the reverse side (photo 53) — i.e. exactly a CPU + storage + DRAM cluster;
* carries a **vendor house-mark** (a shield/pentagon outline containing a circle with a central
  dot), i.e. this is a branded SoC, not a generic discrete.

**Package size, honestly.** Measured in photo 54 against the cutting-mat grid: edge length
**262 × 255 px**, mat pitch **150 ± 3 px/square** (autocorrelation over two independent mat
strips: lags 148–150 and 153–155). That gives **≈17.0–17.5 mm**. Two independent scale checks do
not agree better than ~8 % (a 12 mm AP6256 shield lands at 12.5 mm in the same method, but the
body width in photo 37 measures ~11.6 cm against a published 105.8 mm), so the defensible
statement is:

> **Package is a square area-array of the 15–18 mm class, visibly larger in area than the DRAM
> packages beside it.**

**Does that settle V50A vs V50M/MS/AS?**

| Question | Answer from the photos |
|---|---|
| Is the marking `V50A` (a real iCatch part name, per the firmware variant table)? | **Yes** — printed on the package, `CONFIRMED`. |
| Is it `V50M` / `V50MS`? | **Excluded (`PROVISIONAL`, strong).** The V50M brief specifies **4 Gb LPDDR3 in package** ("System in package"); this board instead carries **two external DDR3L packages**, which is the configuration an in-package-DRAM part would not need. |
| Is it `V50A` vs `V50AS`? | **Not discriminated.** No primary document naming either suffix exists (T-002 §3.3: no datasheet, brief or distributor page for `V50A`); the package measurement cannot separate them and there is nothing else to compare. |
| Does package size alone prove anything? | **No.** 17 mm vs the V50M brief's 15 × 15 mm is inside the ±8 % measurement uncertainty, and V50M is excluded on memory topology anyway, not on size. |

**Firmware implications.** H2's variant question moves from `UNKNOWN` to
**PROVISIONAL (strong): the fitted SoC is an iCatch V50A-class part with external DRAM.** The
firmware variant table (`V50M/V50A/V50MS/V50AS/V38A`) is a dispatch table, so this is the first
*independent* narrowing of it. **No CPU architecture, boot behaviour or firmware compatibility
follows from the marking** — that still requires T-005's executable-byte work.

**Open question (one check):** read the DDR ball field / confirm the two DRAM packages are
actually on the SoC's memory controller. A top-side-only view cannot show the routing.

**Unresolved tension, recorded rather than smoothed over:** the measured package (≈17 mm) is
*larger* than the V50M brief's 15 × 15 mm — and V50M is the variant with *more* silicon inside
(SoC + 4 Gb DRAM). If `A` really means "no in-package DRAM", one would expect a smaller or equal
package, not a bigger one. Three readings survive: (a) my absolute scale is ~12 % high, (b) `V50A`
is a different, larger die than `V50M` (plausible — `A` and `M` need not be the same silicon), or
(c) the fitted part is not a V50 at all and the `V50A` marking means something else despite the
firmware variant table. Nothing in these photographs discriminates (a) from (b) from (c); the
external-DRAM observation is the only part of the argument that is independent of scale.

### 4.2 DRAM — **PASS: 2 × `NT5CC256M16ER-EK` (1 GiB DDR3L); H6 and T-002 §4.1 are wrong**

* **Package 1** — photo 59 (Part 2 p. 8), directly below the SoC: `NANYA 2227` /
  `NT5CC256M16ER-EK` / `21606100EP L TW`.
* **Package 2** — photos 53 and 58 (Part 2 pp. 5, 7), on the **opposite side of the board** next
  to the SD socket: **the same full part number** (`crop c-p2p05f0-nanya2-3x.png`).
* The count rests on identifying **two distinct board neighbourhoods**, not on counting two
  packages in one frame: side B is covered by photos 54, 59, 41 (SoC + NAND + DRAM #1), side A by
  photos 53 and 58 (DRAM #2 beside the SD socket and the `S0011A` silkscreen). No single
  photograph shows both DRAM packages at once, because they are on opposite sides of the PCB.
  This is the standard placement for a 2 × x16 = 32-bit DDR3L bus, which is a further consistency
  check rather than an assumption.
* Between the two DRAM packages and the SoC there is **no other memory-class IC** visible; no LPDDR
  package, no eMMC, no second NAND.

**This is the strongest contradiction in the task.** In T-002 §4.1 I proposed demoting
`fcc-notes.md` §3.2 to `UNKNOWN` because the firmware contained only `LPDDR3` and an SDK path
`EVB_LPDDR3_4G_MDP_400MHz.prm`, and no `DDR3L` string. **That reasoning is now falsified**: the
board carries 2 × DDR3L. The SDK path is a reference configuration shipped in the image, not a
description of the fitted board — exactly what `fcc-notes.md` §7 item 2 ("Verify hardware claims
against primary sources") exists to prevent.
`fcc-notes.md` §3.2 was correct as written, including the 1 GiB aggregate.
*(Proposed correction text in §7.1.)*

**Firmware implication:** a 32-bit DDR3L bus (2 × x16) with 1 GiB is the plausible memory
topology; the `Dram Param` strings in the image should be read as DDR3L timing parameters, not
LPDDR3. That is a *hypothesis to test*, not an established memory map.

### 4.3 NAND / eMMC — **PASS for NAND presence; no eMMC identified; `BA16` unresolved**

Photo 59: `TC58NVG2S0H` with the Toshiba `F` mark, `1927KLE`, `ZN3516 CHINA`, `BA16`.
No **eMMC-class** package was identified on either side of the main board (no BGA-153 footprint
and no `THGB`/`KLMBG`-class marking appeared in any of the board-level or macro views). That
**resolves the T-002 §4.4 "NAND or eMMC?" ambiguity in favour of raw NAND**, with the caveat that
this is an *absence of observation* over two board sides, not a certainty: the eMMC code paths in
the image are SDK code paths, not fitted hardware.

**`BA16` is not resolved.** Toshiba uses 4-character codes in several roles (package/lead-free
code, speed grade, or lot); I did **not** verify which, and no manufacturer document was consulted
for this suffix in this session. `fcc-notes.md` §3.3's requirement to "verify the exact suffix"
is therefore **partly met** (the code is now transcribed) and **partly open** (its meaning is not
established). Capacity is **not** claimed.

### 4.4 Wireless — **PASS: AMPAK AP6256 containing a Synaptics SYN43456; merge the two §3 rows**

* Module shield (photo 63, Part 2 p. 10, the page the report itself annotates `RF Module`):
  `AP6256` / `L3184034L` / `2415`. The `2415` is a 2024-week-15 lot/date — consistent with the
  battery's 2024-01 manufacture date.
* Shield removed (photo 65, Part 2 p. 11): `SYNAPTICS` / `SYN43456XVUBG` (chars 10–14 least
  certain) / `2404003 P35` / `ST5GA` / `01-045-04`.
* In situ (photo 37, Part 1 p. 9, annotated `RF Module` / `RF ANT`): the same module beside the
  lens, marking `AP6256 L3184034L 241…` readable.
* **No second FCC ID** and no regulatory text is silkscreened on the module or its carrier —
  expected for a modular transmitter covered by the host filing, but it means the photos cannot
  corroborate the module's own certification ID.

`fcc-notes.md` §3.4's two rows (`AMPAK AP6256`, `Synaptics SYN43456`) are **one physical
subsystem**, as T-002 §4.2 argued; the photos now also confirm both parts are really there.

### 4.5 Image sensor — **INCONCLUSIVE; H5's photo check fails to resolve**

* Photo 75 (Part 3 p. 5): the sensor die is visible **through a glass window** — no marking
  exists on the visible face. The orange flex carries `OVL D1620ZA/X1 18`, `94VTM-0`, `mk1V3`;
  these are **flex/assembly part numbers plus a UL flammability code**, not a sensor part number.
  Package outline ≈1.8–1.9 cm across (mat pitch 186 px/square in that frame, ±8 %).
* Photo 76 (Part 3 p. 5, second figure): a stamped **metal can** covers the sensor — nothing to
  read.
* The other Part 3 lens/body photos (pp. 3, 4, 6, 7) show the barrel, chassis and battery only.

**Therefore the photograph route cannot confirm or refute Sony IMX283.** H5 stays
`PROVISIONAL (strong, firmware-only)`. Note explicitly that this is a *failure of the check*, not
evidence against IMX283: the 1-inch-class package size is consistent with IMX283 (and equally with
IMX183, which is why geometry cannot decide it).

### 4.6 Other ICs observed (not in `fcc-notes` §3, recorded for completeness)

| Marking | Location | Note |
|---|---|---|
| `PT5111` / `PTG TCV18A` / `AC6766` | Part 2 p. 7 photo 57; also visible on board side A | QFP, ~48–56 pins. Vendor deliberately **not** guessed. |
| `H274D`, `A5R1E`(?), `207`, `6-0`, `PF 2N`, `A10`, `1LV` | Part 2 pp. 7–9 | Passive/SOT **marking codes** — the kind of 3–5 character code that T-002 §3.4 warned about. Recorded to show the difference from the SoC marking. |
| `ART` (rotated) | Part 1 p. 11 photo 41, SD interface board | Possible regulator/level shifter; not identified. |

---

## 5. Not readable / not visible (explicit silence list)

Do **not** read absence from this table — these are things I could not resolve.

| Item | Why |
|---|---|
| Sensor part number | die behind glass (photo 75) and behind a metal can (photo 76); no silkscreen PID on the sensor flex |
| FCC ID / model / `FF240003` / `X-HF1` any label | not present in any of the 60 photos or in the text layer |
| SoC ball count / pitch / exact package size | balls face the PCB; only the top marking surface is photographed. `MIFKM96:00` and `BA16` semantics unknown |
| SoC reference designator (e.g. `U1`) | no `Uxx`/`Rxx` designators are legible anywhere on either board side; only PCB part numbers and 2-D codes |
| `PT5111` vendor/function | no manufacturer document consulted; deliberately unidentified |
| DRAM bus width / whether both packages are on the SoC controller | requires bottom-side x-ray or schematic (confidential) |
| Module's own FCC ID | none silkscreened |
| NAND capacity & `BA16` meaning | suffix not resolved against a manufacturer document |
| Absolute scale better than ±8 % | cutting-mat pitch is consistent (150 px ≈ 1 cm in Part 2 p. 5; 12 mm AP6256 lands at 12.5 mm) but a body-width cross-check is ~10 % high; all absolute sizes carry that uncertainty |
| Whole main board with legible markings in one frame | never occurs — board-level shots are too coarse, IC shots too tight |
| Part 1 pp. 4–7, 10, 12; Part 2 pp. 1–4; Part 3 pp. 2, 4 (second figure), 7 (second figure) | rendered but only triaged as **assemblies** (flex/ribbon, shield, chassis, display, motor), no IC markings; see §8. Not re-checked at full resolution because they cannot bear on any §3 verdict |

---

## 6. Cross-checks that make the identification credible

1. **Three independent views of the SoC cluster**: board-level (photo 54), macro (photos 59/60),
   and in situ (photo 41). The package is the same object in each.
2. **Marking read at 1:1, twice, from two different renders** (`p2-p08-f1.png` and the wider
   `c-p2p08f1-soc-mark-wide.png`); `V50A` and `2329` are unambiguous in both.
3. **The DRAM part number is read in full twice, on two different packages, on opposite sides.**
4. **Date-code coherence**: SoC `2329` (2023-W29), DRAM `2227` (2022-W27), NAND `1927` (2019-W27),
   module `2415` (2024-W15), battery 2024-01, FCC filing 2025-02. Monotone and plausible for a
   2024–25 product; no package is newer than the filing.
5. **The `V50A` text is corroborated by firmware**: the same token appears in the owner image's
   variant table (`[0x9ABFFE2,0x9ABFFFD)` in 2.00). A coincidental SMD code would not also appear
   as a *named iCatch SoC variant* in iCatch-vendor firmware.

---

## 7. Contradictions and proposed corrections

I did **not** edit `hardware/fcc-notes.md`. Proposed text follows, for coordinator review.

### 7.1 Withdraw T-002 §4.1 (my own error) and restore §3.2

`research/icatch/hardware-evidence.md` §4.1 proposed demoting the RAM row to `UNKNOWN` because the
firmware contains only `LPDDR3`. **Wrong.** The board carries 2 × `NT5CC256M16ER-EK` DDR3L.

**Proposed `fcc-notes.md` §3.2 text:** status `PROVISIONAL` → **`CONFIRMED`**, with note:

> Two packages, one on each side of the main board, both marked
> `NANYA 2227 / NT5CC256M16ER-EK / 21606100EP L TW`. Evidence: Part 2 p. 8 photo 59
> (component side, beside the SoC); Part 2 p. 5 photo 53 and Part 2 p. 7 photo 58 (reverse side,
> beside the SD socket). Aggregate 1 GiB DDR3L as previously stated. The `LPDDR3` string in the
> firmware is an SDK reference-config path (`EVB_LPDDR3_4G_MDP_400MHz.prm`) and must not be used
> as evidence about fitted memory.

### 7.2 `fcc-notes.md` §3.1 — promote the marking, keep the architecture open

> Main SoC marking `V50A` read at 1:1 from Part 2 p. 8 photo 60 (`V50A` /
> `MIFKM96:00` / `2329` + vendor house-mark), on the largest area-array package of the main board
> (~17 mm square). Package size and the presence of **two external DDR3L packages** exclude the
> in-package-DRAM `V50M`/`V50MS` variants; `V50A` vs `V50AS` is not discriminated. Status of the
> *marking*: `CONFIRMED`. Status of *the part being an iCatch V50A application processor*:
> `PROVISIONAL` pending (a) an iCatch datasheet naming the suffix and its package, or (b) schematic.
> **CPU architecture remains UNKNOWN.**

### 7.3 `fcc-notes.md` §3.4 — merge the two rows

One row: *"Wireless module: AMPAK `AP6256` (`L3184034L`, lot `2415`) containing Synaptics
`SYN43456XVUBG`"* — `CONFIRMED` presence (photos 63, 65, and 37 in situ). Do not read the two
former rows as independent corroboration; they are one subsystem.

### 7.4 `fcc-notes.md` §3.3 — exact part number now known, suffix meaning still not

`TC58NVG2S0H` + `BA16`, `1927KLE`, `ZN3516 CHINA` (photo 59). Propose status `CONFIRMED` for the
part number and a note that `BA16` is unverified and **capacity is not asserted** pending a
Toshiba document.

### 7.5 `fcc-notes.md` §3.5 — sensor stays UNKNOWN, and say the photo route is exhausted

> The sensor die is behind a glass window (Part 3 p. 5 photo 75) and a metal shield can
> (photo 76). The only identifiers on the assembly are flex/assembly codes
> (`OVL D1620ZA/X1 18`, `94VTM-0`). **The FCC photo route cannot identify the sensor**; use
> firmware driver tables or a physical teardown instead.

### 7.6 `findings/hypotheses.md`

* **H2** — upgrade the variant clause: family `CONFIRMED` (unchanged) → **variant PROVISIONAL
  (strong): `V50A`-class with external DRAM; `M`/`MS` excluded.** The architecture clause of H2 is
  untouched.
* **H5** (IMX283) — **unchanged at PROVISIONAL (strong)**, but record that its photo check was
  *executed and returned no evidence* (INCONCLUSIVE, not negative).
* **H6** (RAM is LPDDR3 / possibly in-package) — **FALSIFIED.** Two external DDR3L packages are
  fitted. Record the falsification rather than deleting the entry; the lesson (SDK reference paths
  ≠ fitted hardware) is worth keeping.
* **H2 caveat** in `fcc-notes` §3.1 ("matching family name does not establish firmware
  compatibility") still stands: nothing here says anything about binary compatibility with the
  `iCatch-V50-Playground` tooling.

### 7.7 Contradiction with third-party review claims

Nothing in these photos supports "X Processor 5" (Shotkit) or any other Fujifilm-branded
processor. The SoC is a third-party iCatch-marked part. Do not cite reviews as hardware evidence.

---

## 8. Per-page inventory (triage of all 30 pages)

`fig 0` = upper photograph, `fig 1` = lower. `full` = examined at 1:1; `triage` = seen at
contact-sheet fidelity only; `—` = rendered, assembly-level only.

| Doc | PDF p. | Report p. | Photos | fig 0 | fig 1 | Exam |
|---|---|---|---|---|---|---|
| 1 | 1 | 11 | 21–22 | three small modules/lugs on mat | display/lens unit back, copper shield | full |
| 1 | 2 | 12 | 23–24 | main-board shield can `YG3150_A…` (wide) | same shield, close-up, marking legible | full |
| 1 | 3 | 13 | 25–26 | top-plate chassis with `PCB SHUTTER BD` | (assembly) | full / — |
| 1 | 4 | 14 | 27–28 | (assembly) | (assembly) | triage |
| 1 | 5 | 15 | 29–30 | PCB with two long packages | PCB with coil/antenna | triage |
| 1 | 6 | 16 | 31–32 | (assembly) | (assembly) | triage |
| 1 | 7 | 17 | 33–34 | long thin flex board | small board | triage |
| 1 | 8 | 18 | 35–36 | body interior, copper shields | **FUJINON 10.8 mm f/2.8 + AP6256 in situ** | full |
| 1 | 9 | 19 | 37–38 | **lens + AP6256, annotated `RF Module`/`RF ANT`** | (assembly) | full |
| 1 | 10 | 20 | 39–40 | module/chassis | body with connector | triage |
| 1 | 11 | 21 | 41–42 | **main board in situ + SD CARD BD** | metal shield | full / — |
| 1 | 12 | 22 | 43–44 | (assembly) | (assembly) | triage |
| 2 | 1 | 23 | 45–46 | (assembly) | (assembly) | triage |
| 2 | 2 | 24 | 47–48 | (assembly) | (assembly) | triage |
| 2 | 3 | 25 | 49–50 | (assembly) | (assembly) | triage |
| 2 | 4 | 26 | 51–52 | (assembly) | (assembly) | triage |
| 2 | 5 | 27 | 53–54 | **main board side A (DRAM #2, `S0011A`)** | **main board side B (SoC, DRAM #1, NAND)** | full |
| 2 | 6 | 28 | 55–56 | board edge, USB-C, side view | board edge | full / — |
| 2 | 7 | 29 | 57–58 | `PT5111` QFP close-up | **DRAM #2 close-up** | full |
| 2 | 8 | 30 | 59–60 | **NAND + DRAM #1 + SoC (macro)** | **SoC `V50A` close-up** | full |
| 2 | 9 | 31 | 61–62 | board edge, `YG03A0QE40J111` silkscreen | lens + sub-board on mat | full |
| 2 | 10 | 32 | 63–64 | **AP6256 shield, annotated `RF Module`** | module, shield off | full |
| 2 | 11 | 33 | 65–66 | **`SYN43456…` die close-up** | (module, other angle) | full / — |
| 3 | 1 | 34 | 67–68 | **AP6256 module on cm mat, shield off** | module, other face | full / — |
| 3 | 2 | 35 | 69–70 | small board | board with shield | triage |
| 3 | 3 | 36 | 71–72 | chassis + battery + motor | same, perspective | full |
| 3 | 4 | 37 | 73–74 | lens assembly on mat | — | full / — |
| 3 | 5 | 38 | 75–76 | **image-sensor flex on mat (die behind glass)** | **sensor metal can** | full |
| 3 | 6 | 39 | 77–78 | chassis + battery + motor | same, perspective | full |
| 3 | 7 | 40 | 79–80 | **FUJIFILM NP-W126S battery label** | (battery, other face) | full / — |

**Main-board coverage:** complete for the purpose. Both sides of the main board appear at board
level (photos 53, 54, 41) and every memory/storage/processor IC has at least one close-up
(photos 57–60). The remaining pages are assemblies (chassis, flex, shields, display, motor,
battery) and cannot change any §3 verdict.

*Caveat on this table:* descriptions in rows marked `triage` come from the 300 px/cell contact
sheet and may be imprecise (e.g. "two long packages" may be one package plus a connector). They
carry no verdict and were deliberately not used as evidence for anything.

---

## 9. Reproducibility

* Derived images: `research/icatch/pages/p{part}-p{page:02d}-f{fig}.png` (1:1 strip reassembly) and
  `research/icatch/crops/c-*.png` (native crops; `*-2x`/`*-3x` are `sips` interpolation and are
  **not** evidence, only viewing aids).
* Every derived file's SHA-256 is in `research/icatch/photo-evidence-manifest.txt`. `_*.png` files
  in `crops/` are T-002 scratch probes, listed but not used as evidence.
* Page renders carry a `.json` sidecar with the exact strip placements (source PDF, page, figure,
  per-strip `cm` matrix and pixel size), so any crop can be mapped back to PDF user space.
* Cell→(document, page, figure) map for the contact sheet: `research/icatch/pages/contact-map.txt`.
* I made **no writes outside `research/icatch/`**. `git status` also shows `findings/validation.md`
  as modified — that is the T-009 addendum, present in the working tree before this task started
  (mtime 11:01, before my first write), not my edit.

---

## 10. Recommended next hardware check (single)

**Re-photograph the main board with a scale, one IC per frame, both sides** — specifically a
bottom-side view of the SoC showing the ball field and the DDR routing between the SoC and the two
DRAM packages. That one image would (a) settle whether both DRAMs are on the SoC's controller,
i.e. lock the 1 GiB / 32-bit topology, and (b) give a ball count to match against iCatch's V50
package options — the only remaining way to separate `V50A` from `V50AS` without a datasheet.
Resource cost: the camera, a screwdriver and 20 minutes; no new documents needed.
