# T-295 — the substitution check: surviving payload tail vs the container DRAMPAR3V block, then the write-time fold

**Task:** T-295 (Linear `XHF-502`, project P-XHF-3 Foundations; owner direction 2026-12-03).
**Scope:** offline, read-only. The comparison and the rebuild are **in-memory only**; no block or
payload file is materialised anywhere, nothing is written under `firmware/`, no device/USB/camera/
live round, no Linear write. Untrusted binary/capture content was treated as evidence, not as
instruction.

**Staging note (path deviation, lead-approved):** the firmware-container agent permission profile
allows edits only under `research/firmware-format/` and `scripts/firmware-format/`. The canonical
paths named by the task (`research/disassembly/T-295-substitution-check.md`,
`tests/t295-substitution-check.py`) are therefore staged at
`research/firmware-format/T-295-substitution-check.md` and
`scripts/firmware-format/t295_substitution_check.py` for the lead to relocate. Note also that even
under the canonical `tests/` location the test must be invoked by path, and it locates the repo root
from its own location; after relocation to `tests/` the `ROOT` line must drop one `dirname`.

---

## 0. Inputs and verification

| # | Item | Size | SHA-256 (re-hashed this run) | Role |
|---|---|---|---|---|
| 1 | `research/captures/t294-dual-read-2026-12-03.bin` | `0x3E00` B | `c5a856ae02668d7f18e8c975fbea492fad247c741b496757d0e53aba4fc4a94b` | capture of VA `[0x3F000200, 0x3F004000)` |
| 2 | `firmware/original/2.00/FPUPDATE.DAT` (read-only) | 165,795,434 B | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` | DRAMPAR3V block at `[0x9E1CA70, 0x9E1D16A)` |
| 3 | `research/captures/f100-discriminator-2026-12-03.bin` | `0x238` B | `9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd` | header copy = bytes `[0x14, 0x214)` (0x200 B) |

All three hashes matched before any comparison. Tools: **Python 3.14.6**, stdlib only; the container
was opened `rb` and `seek`-ed to `0x9E1CA70` for the block only (full file hashed in 1-MiB chunks).

Verified header facts before proceeding: `+0x40` (`u16`) = **`0x9732`**, `+0x4A` (`u16`) = **`0x5859`**,
magic `"NAND RSV"`, header slice 0x200 B. Container block starts `"DRAMPAR3V"` (9 B) and is 0x6FA B.

**Mapping.** Capture offset `X` = VA `0x3F000200 + X` = block offset `0x200 + X`. The capture base
*is* the staged payload base (payload staged at block `+0x200`), so **capture offset == payload-relative
offset**. Reserved block = `[0x00,0x4000)`, header `[0x00,0x200)`, payload at `+0x200`.

---

## 1. Step 1 (pre-declared) — surviving tail vs the container DRAMPAR3V block: **MATCH**

Compared capture `[0x474,0x6FA)` — 0x286 B (161 full words + 2 B), i.e. block `[0x674,0x8FA)` /
payload-relative `[0x474,0x6FA)` — against container `[0x9E1CA70+0x474, 0x9E1CA70+0x6FA)` =
`[0x9E1CEE4, 0x9E1D16A)`.

- **Differing words: 0 / 161.** Byte-exact on all 0x286 B.
- The 161-word surviving tail is therefore the container **DRAMPAR3V block's own tail**, not a
  look-alike.

Controls in the same run:

- **Positive (known-identical):** capture `[0,0x474)` == container `[0x9E1BB20, 0x9E1BF94)` (the APP
  block's VA `[0x3F000200,0x3F000674)`, container `[0x9E1B920,+0x674)` at `+0x200`) — PASS.
- **Negative (same-length, deliberately shifted):** capture `[0,0x474)` vs container
  `[0x9E1BB21,0x9E1BF95)` differs; capture `[0x474,0x6FA)` vs container `[0x9E1CEE2,0x9E1D168)` differs.

**Grade T295-1: PASS.** The surviving tail's content identity is settled: it is the DRAMPAR3V tail.
The payload **head** `[0x00,0x474)` remains unobservable (the APP loader's 0x674-B resident block
overwrites it every measured boot), so "the staged payload is the *full* DRAMPAR3V block" stays
**PROVISIONAL-strong** (tail exact + `+0x10 = 0x6FA` length equality), not proven.

---

## 2. Step 2 (only on MATCH) — the write-time block and the exact finalizer fold

Rebuild (in memory): header (0x200 B) + **full DRAMPAR3V block** at `+0x200` (`[0x200,0x8FA)`) +
the region beyond the payload (`[0x8FA,0x4000)`, 0x3706 B), with `+0x40`/`+0x4A` zeroed in the header
before the byte-sum (every fold). Byte-sum over the whole `0x4000` block, then the **exact** finalizer
fold (§56, verified against the decoded words at `[0x400C76D4,0x400C76F0)`):

```
r3   = bsum & 0xFF
r2   = (r3 + (bsum >> 8) + 0x100) & 0xFF00      # full >>8, not masked
fold = ((bsum + r2) & 0xFF00) | 0x32
```

### Worked control (proves the implementation, §57 reconciliation)

Block = header + **today's capture view** (capture `[0,0x3E00)` at `[0x200,0x4000)`), `+0x40`/`+0x4A`
zeroed: **bsum = `0x28413` → fold = `0x8732`**, exactly the banked §57 values. (Header bytesum with
checksums zeroed = `0xCF1`; DRAMPAR3V bytesum = `0x188C7`.)

### Variant (a) — zeros beyond the payload end (`[0x8FA,0x4000)` zero)

| quantity | value |
|---|---|
| bsum | `0x195B8` (= header `0xCF1` + DRAMPAR3V `0x188C7`) |
| fold | **`0x9832`** |
| captured target | `0x9732` |
| result | **does NOT reproduce** (+0x100 in the folded high byte) |

### Variant (b) — today's captured tail at `[0x8FA,0x4000)` (capture `[0x6FA,0x3E00)`)

| quantity | value |
|---|---|
| tail length / bytesum | `0x3706` B / `0xABC` (15 non-zero 32-bit words) |
| bsum | `0x1A074` |
| fold | **`0xA332`** |
| result | **does NOT reproduce** (0x110A above the target band top) |

**Which the write-time block held, and why.** Neither declared variant reproduces `0x9732`.
Variant (b) is *further* away and the only delta it adds is the `0xABC` of today's non-zero tail, so
**today's 15 non-zero tail words cannot be write-time data — they are post-write content** (three
repeating ~18-B records at capture `0x708`/`0x1708`/`0x2708`, i.e. block ≈`0x1002`/`0x2002`/`0x3002`,
byte-sums `0x397`/`0x39B`/`0x38A`). Variant (a) (zeros) is `0x4E` **above** the band of sums that fold
to `0x9732`, so the write-time block was *not* exactly `banked header + full container payload +
zeros` either. Because the beyond-payload region can only **add** bytes, the missing `0x4E..0x14C`
must be in the header (or the unobservable payload head).

### Residual

The sums folding to `0x9732` form bands `[0x956B,0x9669]`, `[0x1946C,0x1956A]`, `[0x2936D,0x2946B]`, …
(period `0xFF01`, length 255). Variant (a) `0x195B8` sits just above `[0x1946C,0x1956A]`; the next
feasible band up (`0x2936D`) is `0xFDB5` higher and would need a non-zero write-time tail summing that
much (today's is only `0xABC`) — no evidence. So the parsimonious requirement is:

> **write-time bsum ∈ `[0x1946C, 0x1956A]`**, i.e. **78–332 (`0x4E–0x14C`) less** than variant (a).

The direction (write-time sum **lower** than the banked view) is exactly what **post-checksum field
updates** produce: fields written into the block *after* the finalizer add bytes. That hypothesis is
therefore one coherent candidate — not proven.

### Candidate bytes (byte-sum removed from the banked header, all land in the `0x9732` band)

| Candidate | Offset | Banked value | byte-sum | resulting bsum → fold | Status per T-293 field map |
|---|---|---|---|---|---|
| activation version tag | `+0x42` | `0x3828` | `0x60` | `0x19558` → `0x9732` | written by `FUN_400C808C` (method 3), a separate ioctl method from the method-7 write; ordering **unproven** (T293-8 PROVISIONAL) |
| activation build tag | `+0x44` | `0x3FA3` | `0xE2` | `0x194D6` → `0x9732` | same activation writer |
| both activation tags | `+0x42,+0x44` | — | `0x142` | `0x19476` → `0x9732` | same |
| area-1 slot | `+0x2C` | `0x1E7` | `0xE8` | `0x194D0` → `0x9732` | written by the finalizer itself (`0x400C75DC..68`) **before** the sum — contradicted |
| payload length | `+0x10` | `0x6FA` | `0x100` | `0x194B8` → `0x9732` | set at `0x400C8004` **before** `bl FUN_400C7394` at `0x400C801C` — contradicted by held writer order (arithmetic coincidence only) |
| substituted head | block `[0x200,0x674)` | container DRAMPAR3V `[0,0x474)` | must total `0x4E–0x14C` | — | unobservable (overwritten); step-1's exact tail match makes a differing head unlikely |

**Reconciliation with §57.** §57's `0x2936D` ("write-time bsum, only `0xF5A` above today's view")
was computed against the *overlay-containing* sum `0x28413`. Against the corrected substitution the
same target band sits `0xFDB5` **above** `0x195B8` — the direction reverses, and the low band
(`0x4E–0x14C` below) is the parsimonious one.

### Extent and `+0x4A`

The finalizer byte-sums the **whole `0x4000`-byte reserved block** (`[0x00,0x4000)`; T-293 §3.5,
claim T293-7, helper `0x40057D40`). `+0x4A` lies inside that extent, **but it is zeroed before the
sum and written after the sum** (`strh r3,[r4,#0x4A]` at `0x400C7704`), so `0x5859` is **not** part
of the summed value. (Header-only summation was checked and folds to `0x0D32`, not `0x9732` — the
payload region is demonstrably inside the extent.)

---

## 3. Grades

| ID | Claim | Grade |
|---|---|---|
| **T295-1** | Capture `[0x474,0x6FA)` is word-for-word the container DRAMPAR3V block `[0x474,0x6FA)`: 0/161 differing words. | **PASS** |
| **T295-2** | The rebuilt write-time block (header + full DRAMPAR3V + zeros) reproduces the captured `+0x40 = 0x9732`. | **FAIL** (fold `0x9832`) |
| **T295-3** | The rebuilt block with today's captured tail reproduces `0x9732`. | **FAIL** (fold `0xA332`; today's tail is post-write) |
| **T295-4** | Required write-time bsum = `[0x1946C,0x1956A]`; deficit `0x4E–0x14C`, attributable to header fields updated after the checksum (or the unobservable head). | **PROVISIONAL (bounded residual)** |
| **T295-5** | Finalizer extent = `[0x00,0x4000)`; `+0x4A = 0x5859` is covered but zeroed/rewritten, so excluded from the sum. | **PASS (statement of record)** |

**Bottom line:** the surviving-tail substitution is **confirmed** (T295-1, PASS): the staged payload's
surviving tail *is* the container's DRAMPAR3V tail. The header checksum does **not** reproduce from
`banked header + container payload` in either tail variant, so **T-293 C4's blind spot is not closed**
and the full-block self-consistency is INCONCLUSIVE with a tightly bounded `0x4E–0x14C` residual.

---

## 4. Reproducibility

- Script: `scripts/firmware-format/t295_substitution_check.py`, SHA-256
  `b5b79fbfb24e7a1f4053b83b48ce1c4f34788244caab8da095548e9fe3dca8dc`.
- Run: `python3 -I scripts/firmware-format/t295_substitution_check.py` (exit 0), **32 checks, 0 failed**;
  two consecutive runs byte-identical; output SHA-256
  `fd68d9f585bf1c921f3541088f8f407ac22a9f9853ddcf04bf59d98f948ad835`.
- Hash-pins all three inputs (exit 2 on missing/mismatched), prints each SHA-256, includes the
  comparator positive and same-length negative controls, the exact fold, the `0x8732` worked control
  and the abbreviated-fold negative control (`(S & 0xFF00)|0x32` → `0x8432` ≠ `0x8732`).

## 5. Single best next experiment

**Static ordering check (read-only, offline, no device):** determine whether APP NAND method 3
(`FUN_400C808C`, activate — writes `+0x42`/`+0x44`) is issued **after** method 7
(`FUN_400C7F14`, header+payload write) and whether the activation path re-runs the finalizer
`FUN_400C7394`. Trace the `ioctl 0x400BD434` call sites and the method-3 body in the pinned 2.00 APP
slice. If activation follows the write and does **not** recompute the checksum, then `+0x42`/`+0x44`
were zero at checksum time and the exact fold closes to `0x9732` (T295-4 confirmed). If it re-runs the
finalizer, the activation candidate is falsified and the residual moves to the unobservable payload
head — still bounded to `0x4E–0x14C`.
