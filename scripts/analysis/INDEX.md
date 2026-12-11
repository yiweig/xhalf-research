# 2.00 APP function index — format, provenance and coverage (T-108; T-376 multi-range fix)

`research/tooling/firmware-2.00-app-index.json` is a **persisted, deterministic function
index** for the already-extracted 2.00 main-application slice. It is consumed by
`xhalf.FunctionIndex` (`scripts/analysis/xhalf.py`, T-107) and generated only by
`scripts/analysis/build_index.py` (T-108).

The index says **where code boundaries are according to a disassembler or a validated
report**, and which direct calls and literal-pool strings touch each boundary. It does
**not** establish what any function does, whether it runs on the camera, or which module
owns it.

| Fact | Value |
|---|---|
| Slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` |
| Slice SHA-256 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| Slice size | 14,910,464 B (`0xE38400`) |
| VA base | `0x40000000`, **PROVISIONAL** — `va = 0x40000000 + file_offset` |
| Index SHA-256 (this build) | `4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9` |
| Index size | 16,233,947 B |
| Records | 27,683 (sorted by `va`, unique) |
| Address ranges (all records) | 34,446; **4,347 records are multi-range** |
| Ghidra | 12.1.4 headless, `raw-binary`, `ARM:LE:32:v7`, base `0x40000000`, default analyzers |

The generator verifies the slice size **and** SHA-256 through `xhalf.load_slice()` and
fails closed on any mismatch. It never writes to the firmware, the Ghidra project, or any
other repository file.

## Regenerating

```bash
# 1. Reuse an existing Ghidra export (fast, ~40 s)
python3 scripts/analysis/build_index.py --slice app --version 2.00 \
    --ghidra-export /path/to/export.tsv

# 2. Run Ghidra from scratch (~5 min analysis + ~40 s build)
python3 scripts/analysis/build_index.py --slice app --version 2.00 \
    --run-ghidra --ghidra-home /path/to/ghidra_12.1.4_PUBLIC

# 3. Structural self-check of the committed index (20-record sample; not a hash check)
python3 scripts/analysis/build_index.py --check
```

`--check` loads the file through `xhalf.FunctionIndex`, confirms schema/structure (including
every record's range list and the entry-range/`end_va` agreement), and re-derives the strings
and callees of a 20-record sample over **all** ranges using the generator's own helpers.
It does **not** hash the index file and does not re-derive names. Index integrity therefore
rests on the published SHA-256 above and on the Ghidra export SHA-256 recorded in
`header.sources`.

With neither `--ghidra-export` nor `--run-ghidra`, the builder auto-detects a Ghidra
install (`GHIDRA_INSTALL_DIR`, `GHIDRA_HOME`, `/opt/ghidra*`, `/usr/local/ghidra*`,
`/Applications/ghidra_*`) and runs the full pipeline. If none is found it builds the
validated + heuristic layers only, prints a warning, and records
`sources.disassembler.status = "unavailable"` in the header. `--require-ghidra` turns that
fallback into an error. In that fallback mode only the 15 seeds that carry an explicit
report-derived extent survive (the other 80 have no boundary without a disassembler), and
the 32.9 k prologue candidates are listed with `source: "heuristic"` — expect
over-segmentation, so do not mix that index with the committed one.

**Determinism.** Two consecutive builds from the same export are byte-identical
(`sha256sum` equal). The JSON contains no timestamps and is written with `sort_keys=True`;
every list is sorted and every record is ordered by VA.

The **Ghidra layer is not perfectly reproducible across fresh analyses**. Two independent
full runs differed in exactly one respect: one run had a separate `FUN_4002b818` entry that
the other absorbed as a third address range of `FUN_4009a788` (27,684 vs 27,683
procedures; the entry-containing extent of every other procedure was identical). The
export's SHA-256 is therefore recorded in the header, and an index is reproducible from
*that* export. A re-analysis can shift a handful of entries/edges while every validated
seed extent stays the same.

The committed T-376 build is a **fresh 12.1.4 analysis** (export SHA-256
`15b044ae147775a2a3be1fc43d72c9936ae09b74d55b8ced00ffe40f01bc6810`), not the T-108 export
(`9c201ad9…`). It produced the same 27,683 procedures and the same entry-containing
extents, but a different set of non-entry ranges and therefore different edges/strings
from the old file. That is expected; the new file's own numbers are below.

## Schema

Top level: `{"header": {...}, "functions": [ {...}, ... ]}`.

`header`:

| Key | Meaning |
|---|---|
| `schema_version` | `1` |
| `artifact`, `slice`, `firmware_version` | `"app"`, `"app"`, `"2.00"` |
| `sha256`, `size` | verified slice digest and length |
| `va_base`, `va_base_status` | `0x40000000` and the PROVISIONAL wording |
| `generator` | exact generator command |
| `tool_versions` | Python, library commit, Ghidra install/language |
| `sources` | per-layer record counts, tool settings, export SHA-256, seed resolution, prologue census |
| `coverage` | function/byte/edge coverage counters (below) |
| `limitations` | header-level caveats that apply to whole layers |

Each record (`end_va` is **end-exclusive**; `size == end_va - va`):

```json
{"va": 1075211972, "file_offset": 444356, "end_va": 1075212416, "size": 444,
 "ranges": [[1075211972, 1075212416]],
 "name": "snapshot_request", "name_source": "role label; T-024/T-028 + T-103 ...",
 "strings": [], "callers": [1079236760], "callees": [1075240724],
 "subsystem": "snapshot", "source": "validated", "confidence": "validated",
 "limitations": ["request role PROVISIONAL (item 20)"]}
```

`ranges` (T-376, an additive field on schema 1) lists **every** address range of the
function body, sorted, non-overlapping, `[start, end)`. `va`/`end_va`/`size` keep their
original meaning: the record entry and the Ghidra range that contains it. A schema-1 record
without `ranges` is read as the single range `[[va, end_va)]`. Containment
(`FunctionIndex.by_addr`) is over `ranges`, not over the entry range.

* `source` ∈ `validated` | `disassembler` | `heuristic`; `confidence` mirrors it.
* `name_source` cites the report+item for validated records, and names the tool for
  disassembler records. Candidate roles say **candidate**.
* `strings` are values of LDR-literal pool words **inside the extent** that equal an ASCII
  string start VA (max 8 per record; the header counts truncation).
* `callers`/`callees` are direct `BL` / `BLX(immediate)` edges whose target is **exactly**
  an indexed function entry. A call site inside a function is attributed to that function's
  entry (`xhalf.FunctionIndex.by_addr` resolves it back).

## Layers

| `source` | Records | What it is |
|---|---|---|
| `validated` | 95 | Curated seed list in `build_index.py`: entries named/bounded in `findings/confirmed.md` (items 16–39), `T-103`, `T-074`, `T-081`, `T-076`. `name_source` cites the report; report-graded PROVISIONAL roles stay in `limitations`. All 95 seeds resolved to a disassembler entry (70 already present, 25 created by disassembling/seeding that entry). |
| `disassembler` | 27,588 | Ghidra-created procedures. Name is Ghidra's `FUN_xxxxxxxx`; nothing is inferred. `ranges` is every Ghidra address range, each truncated at the next Ghidra entry if one lies inside it (0 ranges needed truncation). 4,347 procedures have more than one range; the largest has 42. |
| `heuristic` | 0 | `push {…, lr}` prologue candidates are counted (32,923) but **not materialized** while a disassembler layer exists, because T-104 measured ~63 % more prologue hits than Ghidra procedures over the same bytes. `--include-heuristics` forces them in, each labelled `prologue-shaped, unverified boundary`. |

The 95 validated seeds include the reset/MMU/cache path, ThreadX (T-018/T-019), the
USB ingress and RAM-boot handoff (T-040/T-045/T-081), VFS/storage (T-034–T-049), the
snapshot/JPEG pipeline (T-024–T-028), the RAW toolchain (T-103), calibration (T-061) and
`HceWiFi_LinuxCommand` (T-074).

## Coverage

| Metric | Value |
|---|---|
| Functions | 27,683 |
| Code bytes (union of **all** ranges) | 7,506,725 / 14,910,464 = **50.35 %** |
| … union of the entry-containing ranges only (the old rule) | 5,736,433 (38.47 %) |
| … bytes added by the non-entry ranges | 1,770,292 |
| Functions with ≥1 literal-pool string | 8,575 |
| Functions with ≥1 caller | 18,904 |
| Direct call edges recorded | 93,117 |
| `BL`/`BLX`-immediate sites scanned in the whole image | 264,926 |
| … attributed to a non-entry range | 49,471 |
| … of those outside every indexed record | 75,745 (not attributed anywhere) |
| … whose target is not an exact indexed entry | 66 |
| Strings dropped at the 8-string cap (records holding 8) | 9,260 (799) |
| Non-contiguous Ghidra bodies | 4,352 |
| Ghidra thunks | 289 |
| Entries not 4-byte aligned | 3 (2-mod-4 inside string/table data; not Thumb code) |

`code_bytes_union` includes data bytes that fall inside a Ghidra body (literal pools,
jump tables, rodata) and excludes code in regions no record covers. There is no
section/segment map for a raw image, so this is an extent union, not a code/data split.

**The multi-range fix is not a coverage fix.** The 4,347 non-contiguous bodies are now
fully recorded, which moves byte coverage from 38.47 % to 50.35 %; the remaining 49.65 %
is code Ghidra never identified as any function, and a site there is still "outside every
indexed extent". The T-370 slot census is the live example: 7 of its 8 formerly
"unindexed" store sites remain outside every record after the fix (only `0x405690C4`
became contained, by the 42-range `FUN_404db31c`). State a negative against the index
only as "outside the index", never as "not code".

### The D1 example (why the fix exists)

`FUN_4041AB6C` (the view/message dispatcher) has three ranges:
`[0x4041AB6C,0x4041BB1C)`, `[0x4041BCBC,0x4041DC94)`, `[0x4041DE64,0x4041F874)`. Its
`MSG_KEY_L2` arm calls the playback open orchestrator at `0x4041C984` (`BL 0x404470BC`) in
the **second** range. Under the old entry-range-only rule the index recorded
`FUN_404470BC` with 0 callers and the call site had no owner; now the edge and the
containment both resolve (`FUN_4041AB6C → FUN_404470BC`). `tests/t376_index_extents.py`
re-derives the word and both directions.

### Cross-check against the validated reports

For the 15 seeds whose report gives an explicit body end, Ghidra's entry range agrees
**exactly** in 10 cases, e.g. `0x4016D110 → 0x4016D75C`, `0x40164800 → 0x4016519C`,
`0x4053E898 → 0x4053EA44`, `0x405E5EAC → 0x405E5EF0`, `0x4051F210 → 0x4051F710`. The five
differences are explained by the reports themselves: a hand-picked head
(`0x401E1280`), an assumed 0x800-byte stub (`0x401ED070`), a deliberately non-contiguous
body (`0x40169F14`, whose first range ends exactly at Ghidra's 0x4016AF30), and bodies that
Ghidra splits at an inline jump table (`0x4049F0C8`, `0x4051E3A8`). Where they differ the
report's validated extent is stored and the difference remains visible in `limitations`.

## Querying

```python
import sys; sys.path.insert(0, "scripts/analysis")
import xhalf

idx = xhalf.FunctionIndex()                 # loads and validates the index (0.1 s)
rec = idx.by_addr(0x4016B0C4)               # innermost record containing a VA
idx.by_name("snap")                         # substring match, case-insensitive
idx.callers(0x4016B0C4)                     # raw caller VAs (resolve with by_addr)
idx.callees(0x4016B0C4)
idx.all()                                   # every record, sorted by VA
```

`by_addr` returns the innermost record range containing the VA (greatest range start ≤ VA),
resolved back to its record; a validated seed nested inside a larger Ghidra body still
wins. `record["ranges"]` lists the full body; `end_va` describes the entry range only. `FunctionIndex` raises on a missing file, an empty
index, a duplicate VA, or a `size`/`end_va` mismatch — never a silent empty result.

## Known limitations (also in the JSON header)

1. **Direct edges only.** Callers/callees come from `BL` and `BLX(immediate)`; computed,
   table-dispatched, `BX`/`BLX Rn` and tail-call (`B`) edges are excluded. Absence of a
   caller is **not** proof that a function is never called (e.g. `halusbBulkDataRx` has
   0 direct callers because its address is loaded from a literal pool). A function's
   callers are a set of entry VAs, not a site count.
2. **75,745 `BL`-shaped sites lie outside every indexed record** and are not attributed.
   That is Ghidra coverage, not the multi-range rule: see "The multi-range fix is not a
   coverage fix" above. Raw-byte branch masks also match data words, so the 264,926 total
   is a census, not a count of real calls.
3. **Strings** come only from LDR-literal pool words inside the extent, capped at 8 per
   record. `MOVW/MOVT` and computed string addresses are not covered.
4. **Ghidra on a raw image.** There is no code/data map, so Ghidra also creates
   procedures over data-heavy regions, and 3 entries are 2-mod-4 inside string/table data
   (verified: not Thumb code); their edges are mask noise. Bodies are Ghidra's own; only the
   entry/ranges are used. A 42-range group (`FUN_404db31c`) is disassembler-confidence,
   not validated: a multi-range body can over-attribute a site to one function.
5. **Reset handler is short.** Ghidra 12.1.4 cannot decode the four banked-MSR startup
   words (confirmed item 16), so `reset_handler` (0x40000EC0) stores a 32-byte extent —
   a lower bound, flagged in `limitations`.
6. **`subsystem`** is a coarse report-derived label for validated seeds only. It is not
   module ownership and is `null` for disassembler records.
7. **`va_base` is PROVISIONAL** (strong) and the physical load address is UNKNOWN.
8. **No behavioural claim.** A boundary, a string association or a call edge does not
   establish a function's purpose, its reachability, or that the camera executes it.
