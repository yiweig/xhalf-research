# T-111 — Discovery CLI benchmark: three feature questions

**Task:** T-111 (documentation corrections + benchmark). **Date:** 2026-11-14.
**Scope:** measurement only — the existing read-only CLI was run. No firmware analysis,
extraction, execution or mutation. Corrections to the CLI/index docs and AGENTS.md guidance
are companion changes in `scripts/analysis/INDEX.md`, `scripts/analysis/README.md` and
`AGENTS.md`.

## Artifacts and environment

| Item | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B (`0xE38400`) |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Index | `research/tooling/firmware-2.00-app-index.json`, 13,410,674 B, 27,683 records |
| Index SHA-256 | `323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5` |
| CLI | `scripts/analysis/locate.py` at `36400c6` (working tree) |
| Runtime | Python 3.14.6, Capstone 5.0.7, macOS (Apple silicon), warm page cache |
| VA convention | `va = 0x40000000 + file_offset` (PROVISIONAL; physical load address UNKNOWN) |

## Measurement method

Each command was timed as a fresh process from the repository root: one warm-up run, then
five timed runs, wall clock from Python `time.perf_counter()` around `subprocess.run`. The
median is reported with the observed min–max range. Stdout was captured; bytes are the exact
stdout length and lines count `\n` (both include the four `#` header lines). All runs exited 0.

```python
import subprocess, time, statistics

cmd = ["python3", "scripts/analysis/locate.py", "locate", "RAW", "--limit", "20"]
subprocess.run(cmd, capture_output=True)                 # warm-up
ts = []
for _ in range(5):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True)
    ts.append(time.perf_counter() - t0)
print(statistics.median(ts), len(p.stdout), p.stdout.count(b"\n"))
```

Wall time includes interpreter start, index load (~0.11 s) and — for `locate` only — the
14.9 MB string census. Address queries (`func`, `callers`) skip the census and sit at the
process-plus-index floor of ~0.15 s.

## Benchmark table

| Question | Commands | Median wall (min–max) | Stdout lines | Stdout bytes |
|---|---|---|---|---|
| Q1 RAW image processing | 2: `locate RAW --limit 20`; `func 0x40167190` | 0.478 s (0.473–0.481) | 40 | 3,999 |
| Q2 Film-simulation selection | 1: `locate FilmSimu` | 0.322 s (0.319–0.322) | 25 | 3,111 |
| Q3 JPEG metadata / file writing | 2: `locate Exif`; `callers 0x40169F14` | 0.477 s (0.472–0.480) | 31 | 3,376 |
| **Total** | **5** | **1.276 s** | **96** | **10,486** |

## Q1 — RAW image processing

`locate RAW --limit 20` reports `9 name | 591 string-ref | 1398 string hit(s)` — 1,998 hits
pre-truncation, 20 shown. The follow-up `func 0x40167190` targets the first name hit,
`snapBufRawAlloc` (validated/snapshot, 100 B), and returns its record: two literal-pool
strings, `callers 0 | callees 4`, and the limitation `0 BL callers, 0 word references
(T-103, bounded)`.

Interpretation: discovery and record retrieval take two commands. The zero-caller field is
exactly the documented edge limit — a pointer-loaded or indirect call is not a recorded
edge — so it must not be read as "unreachable". The remaining ~1,978 hits are mostly
string-level noise around the token `RAW`; narrowing is a query-design choice, not missing
tooling.

## Q2 — Film-simulation selection

`locate FilmSimu` reports `0 name | 28 string-ref | 50 string hit(s)`. All 28 string-ref
records are `disassembler` grade; there is **no validated film-simulation seed**
(`by_name("FilmSim")` and `by_name("Setting")` both return 0, per T-110). Typical hits are
UI/log string owners: `FUN_40208310` (`ViewMenuFilmSimuFilterVirtualKeyCb_Return`),
`FUN_40208cb0` (`ViewMenuFilmSimuFilterDrawer`), `FUN_40209cf8`
(`ViewMenuFilmSimuSwipeActionCb`).

Honest verdict: discovery succeeds **as string search, not as function discovery**. The CLI
finds suppliers of film-simulation UI/log text; it does not identify the selection logic,
enumerate the setting, or promote any of these records. The 28 `string-ref` records are the
clustering candidates named in T-110's follow-up, and they remain `disassembler` until
independently validated.

## Q3 — JPEG metadata / file writing

`locate Exif` reports `1 name | 74 string-ref | 148 string hit(s)` (223 pre-truncation, 20
shown); the single name hit is the validated writer `snapYuv2ExifJpgWrite` at `0x40169F14`.
`callers 0x40169F14` returns two direct edges:

```text
0x4016B0C4  snapshot_request   [validated/snapshot]
0x402AE8AC  FUN_402ae8ac       [disassembler]
```

This is *a* caller path, not the whole caller set: computed, table-dispatched, `BX`/`BLX Rn`
and tail-call (`B`) edges are not recorded. Two commands answer "where is the validated
writer and what calls it directly"; proving exclusivity would still require bespoke work.

## Pre-sprint comparison (documented in T-104, not re-measured)

T-104 §3 documents a nine-step workflow; steps 4–7 are the manual feature hunt:

1. **Find feature strings** — no committed APP-wide string index. Compose `t041_inventory`
   (boot vocabulary, 12-hit cap per term), `t072_strings` / `t088_strings` (both the updater),
   `t079_strings` (one window), or write report-local scan code for an APP-wide regex (what
   T-024 did).
2. **String → referencing sites** — `t092_xref` gives literal-pool slots, not function
   ownership.
3. **Site → function** — paste the site into a hardcoded `SITES` list in `t092_modes.py`
   (one of three `find_prologue` copies), or run `t048_scan.py funcs` and scan backwards by eye.
4. **Read the code** — `t092_probe` / `t048_scan` (eight near-equivalent disassembly drivers
   existed).

T-104's own conclusion: "nothing in it is a query"; a few hours per feature, which is why
T-024's ten entrypoints consumed a whole task. At that time the persisted state was a 6-row
function list (`research/disassembly/function-index.md`), an empty `ghidra/` directory, and
no call graph.

| Dimension (proxy) | Pre-sprint (T-104) | This benchmark |
|---|---|---|
| Steps per question | 4 manual steps (strings → xref → attribution → code read), plus report-local scan code | 1–2 CLI commands |
| Persisted index | none usable (a 6-row list; `ghidra/` empty) | 27,683 records, 38.5% byte coverage |
| Attribution | edit a hardcoded `SITES` list; 3 `find_prologue` copies | `func` / `callers` resolved to index records |
| Intermediate volume to inspect | e.g. 3,325 prologue lines for one 1 MiB window (T-104 §2 row 5), then manual backward scan | 25–40 lines, ≤4 KB per question |
| Coverage statement | unsupportable from a heuristic | stated 38.5%, direct edges only |
| Output form | per-task scripts and report prose | stable human/JSON envelopes |

**No timings or token counts are claimed for the old workflow** — T-104 records none. The
comparison uses only step counts, script/config-edit counts and output volumes it documents;
those are workflow-complexity proxies, not measurements.

## What still needs bespoke work (T-110 fitness verdict)

- **Film-sim/settings discovery** is string-led; `by_name` is thin outside the 95 validated
  seeds. Clustering the 28 `FilmSimu` string-ref records is the proposed next step.
- **Addressing and control-flow blind spots:** computed/table/`MOVW` string addressing, tail
  calls, and the ~61.5% of slice bytes outside every indexed extent.
- **Code/data purity** inside `disassembler` bodies: data-overlapping records and 1,761
  fragments under 16 B; "callees" there can be mask noise.
- **Index integrity:** `--check` samples 20 records and does not hash the index or re-derive
  names (T-110 Defect 1); a `--check --full` verifier is the recommended fix. Until then,
  compare the index SHA-256 with `INDEX.md`.
- **Scoped negatives:** "0 callers" / "no indexed function" must stay scoped claims, never
  "never called" / "no code".

## Caveats

- One host, warm page cache, no CPU pinning. Absolute times are machine-specific; the useful
  result is the shape — `locate` ≈ 0.32 s (census included), address queries ≈ 0.15 s.
- Stdout counts include the four header lines and the default `--limit`; `--json` output
  differs in size and was not benchmarked.
- This report measures workflow, not new firmware behaviour. Correctness bounds are those
  independently checked in `research/validation/T-110.md`.
