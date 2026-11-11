# T-008 measurement notes — scale calibration and package-size arithmetic

Companion to `research/icatch/photo-inspection.md` §4.1. Everything here is reproducible with
`scripts/measure.py` (stdlib only) against the 1:1 renders in `pages/`.

## Why this file exists

The task requires package size, not just marking text. The photographs are macro shots and the
only scale reference in them is the green cutting mat printed with numbers. This file records how
that mat was converted to px/cm, and where the method stops being trustworthy.

## Mat pitch measurements (autocorrelation of luminance along x, over a bare-mat strip)

Command form:

```bash
python3 - <<'PY'
import sys; sys.path.insert(0,'research/icatch/scripts')
from measure import load_png, get, lum
# autocorrelate mean luminance over rows y0..y1, lags 80..400
PY
```

| Image (1:1 render) | Strip | Best lags (px) | Comment |
|---|---|---|---|
| `pages/p2-p05-f1.png` | y 30–55 | 147–150 | bare mat, clean |
| `pages/p2-p05-f1.png` | y 1000–1030, x 0–380 | 152–155 | bare mat, clean |
| `pages/p2-p10-f0.png` | y 40–80 | 246–248 | module on mat |
| `pages/p3-p05-f0.png` | y 30–60 | 185–187 | sensor on mat |
| `pages/p3-p01-f0.png` | y 40–80 | ≤80 (zoom-limited) | frame too tight to resolve |

The pitch differs between photographs because camera distance differs. **It is ~1 cm per square**:
the printed numbers increment by 1 per line, and in `p2-p05-f1` the labels 0…9 span ~1370 px for
9 squares, i.e. ≈152 px/cm, matching the autocorrelation.

## SoC package (photo 60 / board view photo 54)

Method: mean-luminance column profile through the package body (y 430–590) and row profile
(x 575–805); board ≈ 95–110, package ≈ 70; edges taken at the mid-crossing.

```
X (y 430..590):  board ~100-110 until x≈554; ~72-74 from 566; rises to ~78-80 by 830
Y (x 575..805):  board ~104 until y≈394; ~70 from 406; rises to ~93 by 670
```

| Quantity | Value |
|---|---|
| Horizontal extent | x 560 → 822 = **262 px** |
| Vertical extent | y 410 → 665 = **255 px** |
| Mat pitch | **150 ± 3 px/cm** |
| Derived edge length | **17.0–17.5 mm** (square within noise) |

## Error budget (why the answer is "15–18 mm class", not "17.0 mm")

| Source | Effect |
|---|---|
| Pitch scatter across strips (147–155 px) | ±3 % |
| Edge localisation (JPEG ringing, low contrast navy board) | ±3 px ≈ ±1–2 % |
| Lens/perspective | unknown, estimated ≤5 % |
| Independent cross-check: 12 mm-class module footprint measures ≈12.5 mm | +4 % |
| Independent cross-check: body width in photo 37 measures ≈11.6 cm vs published 105.8 mm | +9 % |

The last two disagree, so **no absolute dimension from these photographs is quoted to better than
±8 %** in the deliverable. Package size is therefore reported as a class and is explicitly *not*
used to discriminate `V50A` from `V50M`/`V50AS`.

## Other measured objects (for reference only, same ±8 %)

| Object | Photo | Pixels | Result |
|---|---|---|---|
| DRAM package (short edge / long edge) | 54 | ≈150 × 210 px | ≈10 × 14 mm (nominal 96-ball DDR3L) |
| NAND package | 54 | ≈210 px wide | ≈14 mm |
| AP6256 metal shield | 63 | ≈310 px wide at 247 px/cm | ≈12.5 mm (matches a 12 × 12 mm stamp module) |
| Sensor package outline | 75 | ≈354 px wide at 186 px/cm | ≈19 mm |
| AP6256 carrier board | 63 | ≈500 px | ≈20 mm |

## Caveats

* `*-2x.png` / `*-3x.png` crops are `sips` interpolation. They were used only to read characters,
  never to measure, and they add no information (the source JPEG strips are 300 dpi as placed —
  see `photo-inspection.md` §1.5).
* The mat is flat while the board sits a few mm above it; any parallax inflates apparent size
  slightly and is folded into the ±8 %.
