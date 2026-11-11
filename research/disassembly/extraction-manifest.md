# T-015 extraction manifest — two owner-approved executable candidates (2.00)

**Task:** T-015. **Date:** 2026-11-11. **Status:** extraction complete; both outputs PASS.
**Approval:** owner approved exactly two outputs under `firmware/extracted/2.00/` (T-015 scope,
`research/task-board.md`). No other range, version, or component was materialized.

All source ranges are absolute file offsets in `firmware/original/2.00/FPUPDATE.DAT`,
hex, `[start, end)`, end-exclusive. Output byte 0 corresponds to the source `start` offset.

---

## 1. Source (immutable input)

| Field | Value |
|---|---|
| Path | `firmware/original/2.00/FPUPDATE.DAT` |
| Size | 165,795,434 bytes (`0x9E1D66A`) |
| SHA-256 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| mtime | `Nov 11 09:30:15 2026` (unchanged before and after) |

**Input gate:** size and SHA-256 re-verified immediately before extraction — **PASS**, no STOP.
Re-verified again after extraction — **PASS**, unchanged (same size, SHA-256 and mtime).

---

## 2. Outputs

| # | Candidate | Source range `[start, end)` | Length | Destination | Output size | Output SHA-256 | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | A "updater" | `[0x000200, 0x0A2C00)` | 666,112 (`0xA2A00`) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` | **PASS** |
| 2 | B "main application" | `[0x8FE3D20, 0x9E1C120)` | 14,910,464 (`0xE38400`) | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` | **PASS** |

Both outputs are byte-identical to the in-place ranges validated in T-012/T-014 (same ranges and
digests). `firmware/extracted/` is git-ignored; these files are regenerable from this manifest.

---

## 3. Tool and verbatim commands

**Primary (writes files):** deterministic Python script, run from the repository root.

```
python3 scripts/disassembly/extract_candidates.py
```

- Script SHA-256: `816f0360186e3db63f99bf45c2a5a93376a88d19c49c9349ad16369958e44ee7`
- Runtime: Python 3.14.6, macOS 26.6.2 / arm64.
- Behaviour: verifies source size+SHA-256 before reading; bounds-checks each range; opens the
  source `rb` and the destination `xb`; copies exactly `end-start` bytes from `seek(start)`;
  re-hashes the output and the source; **refuses to overwrite** an existing output whose bytes
  differ (it reports and leaves the file in place); exits non-zero on any failure. It never
  deletes, renames or modifies the source.

**Second, independent toolchain (read-only, no output file):**

```
dd if=firmware/original/2.00/FPUPDATE.DAT bs=512 skip=1 count=1301 2>/dev/null | shasum -a 256
# -> 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976   (candidate A)

tail -c +$((0x8FE3D20+1)) firmware/original/2.00/FPUPDATE.DAT | head -c 14910464 | shasum -a 256
# -> 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923   (candidate B)
```

`shasum` 6.02 (Perl SHA), BSD `dd`/`tail`/`head`. The candidate-B command is 1-based
(`0x8FE3D20+1` = byte 150,879,521) and length-limited to 14,910,464 bytes.

---

## 4. Assumptions carried with the files (not provenance facts)

| Assumption | Status | Notes |
|---|---|---|
| Image byte 0 maps to runtime address `0x40000000` | **ASSUMPTION (PROVISIONAL, H9a)** | Statistical evidence only in T-012/T-014; T-015 adds one dereference chain (§5 of `rea-first-pass.md`) that supports it but does not prove the physical address. |
| Instruction set: 32-bit ARM (A32), little-endian | **CONFIRMED over the decoded head/reset windows** (`confirmed.md` item 13) | Big-endian / Thumb-from-0 / AArch64 fail on the same bytes. |
| Core version | **UNKNOWN (H9b)** | Baseline ARMv7-A is excluded by the banked-MSR encodings; ARMv7VE vs ARMv8-A A32 is undecided. `ARM:LE:32:v7` / `ARM:LE:32:v8` are *decoder settings*, not silicon claims. |
| File has no ELF/PE header | Observed | Raw binary; both files must be imported with an explicit base and decode language. |

Extraction does not depend on the base or language assumptions: the byte ranges are fixed by the
container's own boundaries and their digests match independently.

---

## 5. Reproduction outcome (condensed from the first run; hashes elided with `…` only here)

```
source size    : 165795434 (expected 165795434)
source sha256  : 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
input gate     : PASS
[A updater]  written : size 666112, sha256 4bdcdb06…4048976  VERDICT : PASS
[B main application] written : size 14910464, sha256 80350bd2…2f1d923  VERDICT : PASS
[post-write source re-check] PASS source unchanged
OVERALL: PASS
```

Re-running the script leaves the existing (identical) files untouched and reports
`PASS (already materialized)`; `--check` verifies without writing.
