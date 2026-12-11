# `locate.py` — unified firmware discovery CLI (T-109)

Read-only discovery over the verified **2.00 main-application slice** and the
persisted **T-108 function index**. It answers four questions quickly and with
provenance: *where does this name/string occur*, *what is this function*,
*who calls it*, and *where is this value referenced*.

It does **not** disassemble, decode instructions, execute anything, extract
files, or write to the repository, the index or the firmware.

| Input | Path | Verified by |
|---|---|---|
| Slice `app` | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` (14,910,464 B) | SHA-256 on every invocation via `xhalf.load_slice` |
| Slice `upd` | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` (666,112 B) | same |
| Function index | `research/tooling/firmware-2.00-app-index.json` (27,683 records) | `FunctionIndex` structural checks only; no index hash check. To verify index integrity, compare `sha256sum research/tooling/firmware-2.00-app-index.json` with the value in `INDEX.md` and run `python3 scripts/analysis/build_index.py --check` (which samples 20 records and never re-derives names). |

The slice hash is pinned in `xhalf.py`. A mismatch, a missing file or a missing
index is a **hard error**: the CLI never turns "input unavailable" into "no
results". The index has no self-hash check here. `build_index.py --check` samples 20
records and does not hash the index or re-derive names; index integrity currently rests on
the SHA-256 published in `INDEX.md` and the Ghidra export SHA-256 recorded in the index
header.

**Address convention.** `va = 0x40000000 + file_offset` under
`xhalf.VA_BASE`. The base is **PROVISIONAL (strong)** and the physical load
address is **UNKNOWN**. Every human-mode run prints this in its header; every
JSON payload carries it under `address_convention`. File offsets are reported
alongside VAs so evidence can be referenced without the convention.

## Invocation

```bash
python3 scripts/analysis/locate.py <command> ...      # human mode
python3 scripts/analysis/locate.py <command> ... --json
```

| Command | Question | Key flags |
|---|---|---|
| `locate <term>` | String / name / string-reference occurrences | `--regex`, `--limit N`, `--slice app\|upd` |
| `func <addr\|name>` | Full record for one address or name substring | `--limit N` (name lists, default 5) |
| `callers <addr>` | Direct callers, resolved to records | `--limit N` |
| `callees <addr>` | Direct callees, resolved to records | `--limit N` |
| `refs <addr>` | LDR-literal sites whose pool word equals the value | `--limit N` |

Defaults: `--limit 20` (locate/callers/callees/refs), `5` (func name lists);
maximum 1000. Addresses must be `0x`-prefixed hex or decimal; anything else is
a name substring. `locate` substring matching is case-insensitive; `--regex`
is applied as written (case-sensitive) to names, index strings and census text.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Query ran. **Zero matches is still 0**, and prints `# no matches` (or `# 0 direct …`) |
| 1 | Artifact/hash/index failure, or a VA outside every indexed extent |
| 2 | Usage error: missing/empty term, malformed address, bad `--limit`, bad `--slice`, invalid regex |

Success never writes to stderr. Human output starts with `#` comment lines, so
it can be filtered or read directly; JSON is one object with stable top-level
keys (`command`, `query`, `options`, `artifact`, `address_convention`, `index`,
`notes`, `total`, `shown`, `truncated`, `results`).

## Worked examples

Headers are abbreviated below (`# slice app … sha256 80350bd2… VERIFIED`);
they are printed in full on every human-mode run. Timings are from the
committed artifacts on one M-series macOS host, Python 3.14.6.

### 1. Imaging — find the RAW capture/save code

```console
$ python3 scripts/analysis/locate.py locate RAW --limit 4
…
# query 'RAW' (case-insensitive substring) | 9 name | 591 string-ref | 1398 string hit(s)
function   0x40167190  0x00167190  snapBufRawAlloc [validated/snapshot] 100 B (0x64) name="snapBufRawAlloc"
function   0x401C4020  0x001C4020  saveRaw_task_entry_2 [validated/raw-capture] 728 B (0x2D8) name="saveRaw_task_entry_2"
function   0x401C4310  0x001C4310  saveRaw_task_entry_1 [validated/raw-capture] 728 B (0x2D8) name="saveRaw_task_entry_1"
function   0x401C5F0C  0x001C5F0C  saveRaw_task_entry_3 [validated/raw-capture] 760 B (0x2F8) name="saveRaw_task_entry_3"
# showing 4 of 1998; raise --limit (max 1000) or use a longer term to narrow
```

The `function` rows are name hits; `string-ref` and `string` hits follow them
until `--limit` is reached, so the totals line tells you what you are *not*
seeing. `locate RAW --limit 200` is the usual next step for the un-edited list.

### 2. Imaging — JPEG encode path

```console
$ python3 scripts/analysis/locate.py locate jpg --limit 7
…
# query 'jpg' (case-insensitive substring) | 3 name | 75 string-ref | 224 string hit(s)
function   0x4016947C  0x0016947C  icat0001_jpg_writer [validated/snapshot] 1528 B (0x5F8) name="icat0001_jpg_writer"
function   0x40169F14  0x00169F14  snapYuv2ExifJpgWrite [validated/snapshot] 4528 B (0x11B0) name="snapYuv2ExifJpgWrite"
function   0x4016D110  0x0016D110  jpgEncode_candidate [validated/jpeg] 1612 B (0x64C) name="jpgEncode_candidate"
string-ref 0x400051A4  0x000051A4  FUN_400051a4 [disassembler] 276 B (0x114)      "MJPG" str@ambiguous(2 occurrences)
string-ref 0x400483EC  0x000483EC  FUN_400483ec [disassembler] 88 B (0x58)        "Warning!!! set over JPG clock MAX!, no change JPG clock" str@0x40AE4076
```

`jpgEncode_candidate` is a **candidate** role; that word comes from the index's
`name_source`/`limitations`, not from this tool. Confirm with `func` before
relying on it.

### 3. Metadata — Exif writer and its referenced strings

```console
$ python3 scripts/analysis/locate.py locate Exif --limit 4
…
# query 'Exif' (case-insensitive substring) | 1 name | 74 string-ref | 148 string hit(s)
function   0x40169F14  0x00169F14  snapYuv2ExifJpgWrite [validated/snapshot] 4528 B (0x11B0) name="snapYuv2ExifJpgWrite"
string-ref 0x4016861C  0x0016861C  FUN_4016861c [disassembler] 3576 B (0xDF8)     "exifCB" (+1 more) str@0x40B09898
string-ref 0x40169F14  0x00169F14  snapYuv2ExifJpgWrite [validated/snapshot] 4528 B (0x11B0) "snapYuv2ExifJpgWrite" str@0x40B096EB
string-ref 0x4016F418  0x0016F418  FUN_4016f418 [disassembler] 100 B (0x64)       "#E#CB#N#exifPre_CB e" (+1 more) str@0x40B0A70B

$ python3 scripts/analysis/locate.py func snapYuv2ExifJpgWrite
…
function  0x40169F14..0x4016B0C4  size 4528 B (0x11B0)  file_off 0x00169F14
  name        snapYuv2ExifJpgWrite
  layer       validated  subsystem=snapshot
  name_source image string "snapYuv2ExifJpgWrite"; T-026/T-028 + T-103
  strings     8 (literal-pool attributions; not a call graph)
    "%s, LINE:[%d], option ERROR!!"
    "Can not Open File! [%s]"
    …
  edges       callers 2 | callees 49  (direct BL / BLX(imm) only)
  limitation  body is non-contiguous: [0x40169F14,0x4016AF30) plus
              [0x4016AF7C,0x4016B0C4) (item 21); the single extent spans the gap
```

`strings 8` is exactly the index cap; extra strings may have been dropped (see
limitations). Use `refs <string VA>` to find every site that loads one, not
just the record that owns it.

### 4. Settings — film-simulation menu callbacks

```console
$ python3 scripts/analysis/locate.py locate FilmSim --limit 3
…
# query 'FilmSim' (case-insensitive substring) | 0 name | 28 string-ref | 50 string hit(s)
string-ref 0x40208310  0x00208310  FUN_40208310 [disassembler] 84 B (0x54)        "ViewMenuFilmSimuFilterVirtualKeyCb_Return" str@0x40B1D95B
string-ref 0x40208CB0  0x00208CB0  FUN_40208cb0 [disassembler] 128 B (0x80)       "ViewMenuFilmSimuFilterDrawer" str@0x40B1DCE6
string-ref 0x40209CF8  0x00209CF8  FUN_40209cf8 [disassembler] 412 B (0x19C)      "ViewMenuFilmSimuSwipeActionCb" str@0x40B1DD57
```

Names are thin outside the 95 validated seeds (`by_name("Setting")` returns 0
records), so settings discovery usually starts from UI/log strings and follows
`callers`/`callees`.

### 5. UI discovery — enumerate a view-menu family

```console
$ python3 scripts/analysis/locate.py locate ViewMenu --limit 3
…
# query 'ViewMenu' (case-insensitive substring) | 0 name | 193 string-ref | 238 string hit(s)
string-ref 0x402082B4  0x002082B4  FUN_402082b4 [disassembler] 84 B (0x54)        "ViewMenuSubVirtualKeyCb_Return" str@0x40B1D93C
string-ref 0x40208310  0x00208310  FUN_40208310 [disassembler] 84 B (0x54)        "ViewMenuFilmSimuFilterVirtualKeyCb_Return" str@0x40B1D95B
string-ref 0x40208394  0x00208394  FUN_40208394 [disassembler] 68 B (0x44)        "ViewMenuNoiseReduceDrawer" str@0x40B1D985
```

The string-ref hits are dense because these functions reference their own
`ViewMenu*` names. Increase `--limit` or use `--regex 'ViewMenu.*Drawer'` to
isolate a family.

### 6. Call graph — direct callers of the Exif/JPEG writer

```console
$ python3 scripts/analysis/locate.py callers 0x40169F14
…
# callers of 0x40169F14 snapYuv2ExifJpgWrite [validated/snapshot]  (innermost record containing the requested VA)
0x4016B0C4  0x0016B0C4  snapshot_request                       [validated/snapshot]
0x402AE8AC  0x002AE8AC  FUN_402ae8ac                           [disassembler]
```

Two direct `BL`/`BLX(imm)` edges. This is **not** the whole caller set:
computed, table-dispatched and literal-loaded targets are not recorded. Use it
to find *a* path, never to conclude exclusivity.

### 7. Value references — every pool word pointing at a string

```console
$ python3 scripts/analysis/locate.py refs 0x40B08DD3
…
# literal references to value 0x40B08DD3  (LDR-literal pool words equal to it, both U directions)
literal    0x401649DC  0x001649DC  0x40164800 snapBufAlloc [validated/snapshot]   rt=r0  pool 0x401651B8 (0x001651B8)
```

`refs` takes the **value** in the pool (a string VA, a function pointer, a
constant), not the address of the load. The pool slot (0x401651B8) may sit
outside the referring function's extent in the next literal pool.

### 8. Machine-readable output

```console
$ python3 scripts/analysis/locate.py locate Exif --limit 1 --json | jq '{total, counts, first: .results[0] | {kind, va, name: .function.name}}'
{
  "total": 223,
  "counts": { "function": 1, "string_ref": 74, "string": 148 },
  "first": { "kind": "function", "va": 1075224340, "name": "snapYuv2ExifJpgWrite" }
}
```

Every result carries `kind`, `artifact`, `va`, `file_offset`, `function`
(or `null`) and the match text where applicable. `total` is pre-truncation;
`shown`/`truncated` describe the list actually returned.

## How to read the result kinds

| `kind` | Evidence level | Meaning |
|---|---|---|
| `function` | index record | The **name** contains the term. A validated name is report-derived; a `FUN_*` name is Ghidra's and says nothing about role. |
| `string_ref` | observed bytes + index attribution | A **literal pool word inside that function's extent equals an ASCII string start VA** whose text contains the term. It does not prove the load executes or that the string is used. |
| `string` | observed bytes | A printable run in the slice contains the term. Function attribution is `by_addr` containment; `no indexed function` means the byte is outside all 27,683 extents (61.5% of the image). |
| `literal` | observed bytes | An `LDR` literal-pool word equals the requested 32-bit value. Lexical census; `MOVW/MOVT` and computed addresses are not covered. |

Confidence layers (`source` / `confidence`):

* **`validated`** — entry and/or extent derived from a report and resolved to a
  disassembler entry. The *role* may still be PROVISIONAL; read `limitations`.
  Never upgrade a role to confirmed from a name match.
* **`disassembler`** — a Ghidra 12.1.4 procedure on a raw image. The extent can
  contain inline data/jump tables; 3 entries are 2-mod-4 inside
  string/table data (not Thumb code); the reset handler extent is a lower bound.
* **`heuristic`** — **absent from the committed index** (0 records). If you
  swap in an index built with `--include-heuristics`, treat every such record
  as an unverified prologue candidate, not a function.

A hit is never a behavioural claim: boundaries, string association, a call
edge and a literal reference are all *static observations*. See
`research/firmware-format/container-map.md` for the container-level picture;
the canonical "what is established" registry is the Notion Confirmed Findings
database linked from `AGENTS.md`, and `findings/confirmed.md` is a frozen
historical snapshot, not a live authority.

A human-mode `string_ref` row shows only the first matched string of that
function plus `(+N more)`; JSON `matched_strings` carries up to the index's
8-string cap, and `counts`/`total` always describe the pre-truncation set.

## Known limitations

1. **Direct edges only.** Callers/callees come from `BL` and `BLX(immediate)`
   whose target is exactly an indexed entry. Computed, table-dispatched,
   `BX`/`BLX Rn` and tail-call (`B`) edges are absent. `halusbBulkDataRx` has
   0 recorded callers because its address is loaded from a literal pool.
   **"No callers" is not "never called."**
2. **50.35% byte coverage.** 7,506,725 of 14,910,464 bytes are inside an
   indexed extent (all ranges of every body; the entry ranges alone are
   38.47%); 75,745 `BL`-shaped sites lie outside every record and are
   unattributed. A `string` hit labelled `no indexed function` is normal in
   data/rodata regions, not an error. A site can also be *inside a function*
   yet outside its entry range: use `record["ranges"]` (T-376).
3. **String attribution is literal-pool-only.** `string_ref` needs an
   `LDR rX, [pc, #imm]` inside the extent whose pool word equals the string
   start VA. `MOVW/MOVT`, computed addresses and strings loaded by other
   registers are missed. The index caps at **8 strings per record**; 9,260
   strings were dropped across 799 records holding 8, so a record showing
   exactly 8 may reference more.
4. **String census floor is 4 printable bytes.** Shorter standalone runs are
   not enumerated (terms shorter than 4 still match inside longer runs).
   Matching is case-insensitive substring; `--regex` is case-sensitive.
5. **String VA recovery is conditional.** A `string_ref` hit reports
   `str@0x…` only when the text occurs **exactly once** in the census;
   otherwise it says `str@ambiguous(N occurrences)` and you must disambiguate
   from the referring pool word (use `refs`/a bespoke scan), not from the text.
6. **Name search is substring over all names**, but only 95 records carry
   report-derived names; the rest are `FUN_xxxxxxxx`. Absence of a name match
   is a naming gap, not evidence about the code.
7. **VA base is PROVISIONAL.** `va = 0x40000000 + file_offset` is strongly
   supported but not a physical load address. Do not treat a VA as a runtime
   address.
8. **The index is not hash-pinned by this CLI.** It validates schema and
   structure only. `build_index.py --check` re-derives strings and callees
   for a 20-record sample using the generator's own helpers, but it does not
   hash the index file or re-derive names; compare the file's SHA-256 with
   `INDEX.md` for integrity. Ghidra's layer is not perfectly reproducible
   across fresh analyses (one
   extra/absorbed `FUN_` entry was observed; see `INDEX.md`).
9. **`--slice upd` has no function index.** String-census search works, but
   results never carry function attribution and the command says so.
10. **No behavioural or reachability claim.** Static containment and direct
    edges do not establish execution, purpose or module ownership.

## Performance

Measured with the committed artifacts (Python 3.14.6, macOS, warm page cache):

| Command | Wall time |
|---|---|
| `locate RAW` (1,998 hits, limit 20) | 0.33 s |
| `locate FilmSimu` | 0.31 s |
| `locate Exif` | 0.31 s |
| `func snapBufAlloc` | 0.15 s |
| `callers 0x40169F14` | 0.15 s |

Index load is ~0.11 s; the 14.9 MB string census is ~0.11 s and is cached
in-process for the duration of one invocation (never written to disk). Both
`locate` and `func` are single-shot; there is no daemon and no cache file.

## When to stop using this CLI

Escalate when the question is no longer "where/what is attributed":

* **Instruction semantics, branch targets, register liveness, indirect call
  resolution** → REA / Ghidra on the approved component (see the
  `disassembly-analyst` workflow). The CLI has no decoder.
* **Transitive call graphs, cross-version joins, coverage statistics,
  clustering by string, or repeated bulk queries** → write a small script
  against `xhalf.FunctionIndex` / `xhalf.Slice` directly; loading the index
  once per process beats one process per query.
* **Proving a claim** → cite the original SHA-256, absolute byte ranges
  `[start, end)`, the index record and an independent check. CLI output is a
  pointer, not proof.
* **Anything involving execution, extraction or device writes** → not this
  tool; follow the approval gates in `AGENTS.md`.

## Related files

* `scripts/analysis/xhalf.py` (T-107) — verified slices, A32 word decoder,
  literal-reference index, `FunctionIndex`.
* `scripts/analysis/build_index.py` + `INDEX.md` (T-108) — index generation,
  schema, layer counts, coverage and cross-checks.
* `tests/analysis/test_locate.py` — subprocess tests against the real slice and
  index (skips with a reason if either is absent).
* `research/tooling/firmware-2.00-app-index.json` — the index itself.
