# `scripts/version-diff/` — deterministic cross-version differ (T-004)

`fpdiff.py` 1.0.0 — read-only comparison utility for the four owner-supplied
Fujifilm X half `FPUPDATE.DAT` images. Its output feeds
`research/version-diff/changed-ranges.md`.

It is intentionally separate from `scripts/firmware-format/fpupdate_inspect.py`
(T-001's single-file structural inspector): `fpdiff.py` never needs the
container map to be right about anything except the offsets it validates at
run time, and every pointer it uses is re-checked against its expected magic.

## Guarantees

* Images are opened with `mmap(..., ACCESS_READ)`. Nothing is written to
  `firmware/original/` or `firmware/extracted/`; nothing is extracted, executed,
  decompressed, decrypted or disassembled.
* Every read is bounds-checked. An out-of-range read raises `BOUNDS ERROR` and
  exits 2; a pointer that does not land on its expected magic raises
  `STRUCTURAL FAIL` and exits 2; a missing input exits 1.
* The only file the tool can write is an optional `--out` report, and its
  parent directory must be `research/version-diff/` or `scripts/version-diff/`
  of this repository. That check is in `check_out_path()`.
* No third-party dependency; CPython 3.14.6 (stdlib only). Deterministic: no
  time, randomness, locale or hash-order dependence (all dict iteration that
  reaches output is sorted or over lists built in file order).

## Usage

```sh
# provenance / header fields / HDR3 count / trailer presence
python3 scripts/version-diff/fpdiff.py manifest firmware/original/*/FPUPDATE.DAT

# validated structure map + per-region SHA-256
python3 scripts/version-diff/fpdiff.py regions  firmware/original/1.30/FPUPDATE.DAT

# same-offset difference report (prefix/suffix, block classes, changed runs)
python3 scripts/version-diff/fpdiff.py diff A B [--block 4096] [--top N] [--out PATH]

# structure-aligned metadata comparison (header/HDR3/trailer, relative offsets)
python3 scripts/version-diff/fpdiff.py regiondiff A B --regions header HDR3 trailer

# shift-tolerant exact-string anchors and their delta histogram
python3 scripts/version-diff/fpdiff.py anchors A B [--min-run 64]

# 4 KiB block identity map: shared/moved/new content, per-delta extents
python3 scripts/version-diff/fpdiff.py mapblocks A B

# measure identity at specific shifts
python3 scripts/version-diff/fpdiff.py shift A B --delta 0x7000 [--domain S:E]
```

`fpdiff.py --version` prints `fpdiff 1.0.0`.

`sh scripts/version-diff/run-all.sh` reproduces every number in
`research/version-diff/` into `research/version-diff/evidence-log.txt` plus
`research/version-diff/diff-<A>-<B>.txt`.

## Definitions used (and why)

* **Same-offset comparison** — byte *i* of A vs byte *i* of B. With four files
  of four different lengths this is the only comparison that needs no
  assumption. It is reported first and always.
* **`common_prefix`** — longest `L` with `A[0:L] == B[0:L]`.
* **`common_suffix_eof`** — longest `L` with `A[lenA-L:lenA] == B[lenB-L:lenB]`
  (right-aligned at end-of-file). Reported, but *not* used alone: for 1.01 vs
  1.20 it aligns 1.01's payload end against 1.20's trailer and returns 0.
* **`common_suffix_content`** — the same, right-aligned at the header-field-0x10
  content end (trailer excluded). This is the meaningful payload-tail number.
* **Block granularity 4096 B** — divides every validated structure boundary
  (`0x200`, `0xA2C00`, `0xA3D20`, `0x7800000`, `0xA00000`), so a block never
  straddles a structure boundary; and it is small enough to localise a change
  inside a 120 MiB volume. 1 MiB is reported only as a coarse cross-check of
  T-001 §7.3.
* **Constant-fill ("fill") block** — a block whose bytes are all identical
  (`0xFF` erase fill, or the `0x00` run in 2.00). Two fill blocks are trivially
  equal, so fill is counted and reported separately everywhere and excluded
  from "shared content" statistics.
* **Movement-invariant content accounting** — hash every 4096-B block of each
  file, look each block of A up in B. A block found at a different offset means
  content *moved*; not found means content is changed/removed in B (or is
  byte-identical but shifted by a non-multiple of 4096 — see the limitation
  below). This is the only measure here that is not confounded by re-layout.

## Known limitations (measured, not hand-waved)

1. **Block identity is only shift-tolerant for 4 KiB-multiple shifts.** A
   region shifted by `+0x1674B8` (1.01→1.20 payload tail) or `-0x17C80`
   (1.20→1.30 payload tail) cannot produce identical 4 KiB blocks, so such
   regions are classified as "A only"/"B only" by `mapblocks`. The `anchors`
   and `shift` commands do handle arbitrary byte deltas and are used to correct
   for this in the report.
2. **Anchors are distinct-string keys, not content volume.** `anchors` uses the
   first 64 bytes of each maximal printable run as a SHA-256 key and drops keys
   that occur more than once in either file (874–945 dropped per file). It
   measures *distinct strings*, which is why it can report ~99 % string
   retention where `mapblocks` reports 0 % block retention for the same region
   (the bytes around the strings differ).
3. **`regiondiff` compares structures at relative offsets only when both files
   have that structure.** 1.01 has no trailer, so `trailer` is reported absent
   for any pair with 1.01 rather than silently compared against payload.
4. **HDR3 = name list only.** `parse()` asserts
   `HDR3 + 0x20 + count*0x70 == DRAMPAR3V` and fails loudly if it does not
   hold, but it makes no claim about the *contents* of the named files (none
   were extracted).

## Special cases encountered on the four real files

| Case | Observed behaviour |
|---|---|
| four different file lengths (162,254,474 … 165,795,434) | handled; same-offset grid is `[0, min(lenA,lenB))`, the remainder is reported as "length-only tail" |
| 1.01 has no 0x500 trailer | `manifest` prints `trailer absent`; `regiondiff` prints `absent in at least one file`; `diff` reports `common_suffix_eof = 0` and uses `common_suffix_content` |
| HDR3 record count 19 vs 21 | count read from `HDR3+0x10`; stride identity still holds 4/4; regions differ in length by `0xE0` (2 records × 0x70) |
| 2.00 has a 2,109,333-byte `0x00` run (`[0x84C0D8B,0x86C3D20)`) | counted as fill; excluded from shared-content statistics |
| `--domain` end beyond the shorter file | exits 1 with `domain end … beyond min file size …` |
| `--out` outside the two allowed roots | exits 1 and prints the allowed roots |
