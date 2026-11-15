# T-104 — Tooling & capability assessment for feature-oriented analysis

**Task:** T-104 (inventory + gap analysis; not a build task).
**Scope:** read-only review of this repository as it stands at `8d5b8c9`. No firmware
re-analysis beyond re-running three existing read-only scripts / five invocations (all listed
in §2 with exit codes). No extraction, no mutation, no legacy playground, no network, no Notion writes.
**Written:** 2026-11-14. **Sole output of this task.** Sibling task T-103 (RAW) is unrelated;
its concurrently-created `scripts/disassembly/t103_lib.py` and `ghidra/T103Decomp.java` are
ignored throughout.

**Question:** is the project's existing tooling sufficient for **feature-oriented** analysis
("where is feature X implemented and what data drives it?") as opposed to the
boot/execution analysis it was built for?

**Answer in one line:** no — discovery is possible but *manual*, attribution and enumeration
are missing, the data side (resources/configs) is a stub, and cross-version work is
byte-level only. The tooling is excellent at proving a *pre-identified* address; it has
almost nothing that *finds* one.

---

## 0. Evidence base used (not re-derived here)

Format facts are taken from the frozen ledger and existing reports; this report makes no new
firmware claim.

| Fact | Source |
|---|---|
| Container header `[0x000,0x200)`, magic `"SUNP BURN FILE"` at `[0x000,0x010)`, six absolute-offset slots `0x14/0x18/0x1C/0x20/0x24/0x28`, content length at `0x10`, checksum word at `0x1FC` | `findings/confirmed.md` items 1, 4, 15; `research/firmware-format/container-map.md` §3 |
| Updater `[0x200,0xA2C00)` = 666,112 B, byte-identical 4/4 versions; APP `[0x8FE3D20,0x9E1C120)` = 14,910,464 B (2.00) | items 4, 12 |
| A32-LE over decoded windows; link/virtual base `0x40000000` PROVISIONAL (strong); physical base UNKNOWN | item 13 |
| Two FAT16 volumes A `[0xA3D20,0x78A3D20)`, B `[0x78A3D20,0x82A3D20)`; 2,457 files in 2.00; `A:\RO_RES` / `B:\USER_RES` | items 2, 9 |
| HDR3 name list: count 19/19/21/21, records `count × 0x70` from `+0x20`, **path string only** (no offset/length/hash); not a complete file index | items 3, 10 |
| zImage `[0x82C3D20,0x84C0D90)`, SquashFS `[0x86C3D20,0x8FD2820)`; 2.00 = piecewise re-layout + payload rebuild | items 14, 11 |
| 2.00 8 KiB block/trailer/region accounting | `research/version-diff/changed-ranges.md` |

**Per-version container slots (observed, from `container-map.md` §2):**

| Version | slot `0x1C` | HDR3 slot `0x24` | span `0x1C → 0x24` (DERIVED) |
|---|---|---|---|
| 1.01 | `0x8D43D20` | `0x9ABBF20` | `0xD78200` = 14,123,520 B |
| 1.20 | `0x8EA3D20` | `0x9C23320` | `0xD7F600` = 14,153,216 B |
| 1.30 | `0x8E83D20` | `0x9C0B920` | `0xD87C00` = 14,187,520 B |
| 2.00 | `0x8FE3D20` | `0x9E1C120` | `0xE38400` = 14,910,464 B |

The spans are arithmetic, **DERIVED**, not verified component boundaries: only 2.00's span is
a validated executable candidate (item 12). They are consistent in size (13.5–14.2 MiB),
which is why "the APP exists in all four versions at a shifted offset" is a plausible
hypothesis — but no report tests it, and no tool materialises it. This single fact drives
investment #2 below.

---

## 1. Capability matrix

Fitness is graded **STRONG** (validated, reusable, documented), **ADEQUATE** (works, needs a
driver or a caveat), **PARTIAL** (works only by hand-rolling inside a report), **ABSENT**.
Evidence = the file and what it actually does, read from its own docstring/code, not guessed.

| # | Capability | Fitness | Evidence (exact path → actual behaviour) | Limiting fact |
|---|---|---|---|---|
| 1 | Hash/inventory of originals | STRONG | `scripts/firmware-format/fpupdate_inspect.py inventory` — prints path, bytes, SHA-256 and re-checks `SHA256SUMS` (`[OBSERVED]`). Verified here, exit 0 | — |
| 2 | Container header / region map / per-region SHA-256 | STRONG | `fpupdate_inspect.py header\|hdr3\|trailer\|entropy\|runs\|magics\|blocks`; `scripts/version-diff/fpdiff.py manifest\|regions` (validated pointer targets, refuses on magic mismatch, exit 2) | Region map is container-level only |
| 3 | FAT enumeration (names, size, first cluster, absolute offset, chain check) | STRONG | `scripts/firmware-format/fat_parse.py IMAGE --volumes 0xA3D20,0x78A3D20 --depth N` — BPB→geometry→FAT audit→root+tree **metadata only** | Explicitly prints no file bytes; no content accessor exposed |
| 4 | FAT **file content** access / resource identification | ABSENT | `fat_parse.py` contains `read_chain()` and `follow_chain()` (internal) but no subcommand emits content and no format catalogue exists | Blocked twice: unexposed + extraction approval gate |
| 5 | Resource/data-format documentation (IQ/UI `.BIN`, `COLD.BIN`, `TOUCH.BIN`, `BPVIDEO*`, `UIDATA.BIN`) | ABSENT | Only names, sizes and cluster offsets exist (`research/firmware-format/fat-parse.md` §6.1, 62 `RO_RES` children) | No magic/format IDs, no per-file header decode, no notes |
| 6 | Whole-file string census with VA | PARTIAL | `scripts/disassembly/t072_strings.py` (UPD slice only, `t072_common.load`); `t088_strings.py` (UPD slice only despite generic name); `t079_strings.py VA [upd\|app] [window]` (single window, both slices); `t041_inventory.py` §S7 keyword census (whole 2.00 file, **12-hit cap per term**, boot vocabulary only) | **No committed APP-wide, address-annotated, filterable string index** |
| 7 | String/data → referencing code (literal-pool xref) | ADEQUATE | `t092_xref.py TARGET` (APP, LDR-literal + pool-word census, states blind spots); `t079_xref.py TARGET [upd\|app]` (per-address resync decode); `t087_scan.py litrefs/wordrefs/xref` | Answers "which slots hold this VA", not "which function owns the site" |
| 8 | Site → enclosing function | PARTIAL | `t092_modes.py::find_prologue(d, va, budget=0x600)` and `t092_modes2.py` (budget `0x1000`), duplicated a third time in `tests/t095-validate.py` | **Only reachable through hardcoded `SITES = [...]` lists**; not callable as a query |
| 9 | Function enumeration / boundaries over the 14.9 MB APP | PARTIAL (heuristic) | `t048_scan.py funcs <lo> <hi>` — aligned-word sweep for `push {…,lr}`. Measured here: **3,325 hits in 1 MiB** `[0x40000000,0x40100000)`, 0 duplicates, exit 0 | No bounds validation, no dedup against call targets, includes data words and mid-function pushes. Ghidra on the same slice reports 29,031 procedures (`T-026` §"REA settings") ≈ 2,042/MiB — i.e. the heuristic finds ~63 % more entries than Ghidra's functions; the two definitions are not comparable and neither is committed |
| 10 | Persisted function index / call graph | ABSENT | `research/disassembly/function-index.md` = **6 rows** (reset routine + callees, T-015/T-016). `ghidra/` is an **empty directory**; no `.gpr`, no exported CSV/JSON anywhere | Ghidra/REA state is per-task and thrown away: "re-import discards session annotations", "target closed, no snapshot" (`T-026`, `T-027`, `T-041` headers) |
| 11 | Bounded disassembly of a window | STRONG (scattered) | `t072_dis.py`, `t072_dis2.py`, `t088_dis.py`, `t093_udis.py`, `t092_probe.py`, `t048_scan.py dis`, `t031_fn.py dis`, `t079_desc.py` — all A32-LE, several annotate literal pools | 8 near-equivalent drivers; each is slice-specific (UPD vs APP), none takes a generic slice |
| 12 | Decoder correctness (self-tested A32 primitives) | STRONG | `t081_lib.py`: `is_bl/branch_target/ldr_lit_target/movw_imm/movt_imm/is_strb_imm/find_bl_calls/find_ldr_lit_to/_selftest`; deliberately re-derived after `T-077` §9 found real defects in `t076_lib.py` | Best-in-repo core, but reachable only by `import t081_lib` with `sys.path` hacks from the script dir |
| 13 | Cross-version byte/block/string diff | STRONG | `fpdiff.py diff\|mapblocks\|anchors\|shift\|regiondiff` — shift-tolerant, fill-excluded, validated by T-011 | Byte/string identity only; **no code awareness** ("no range is claimed to implement a feature") |
| 14 | Cross-version **function-level** comparison | ABSENT | Only 2.00 is materialised (`firmware/extracted/2.00/`, 4 files). 52 scripts hardcode the 2.00 APP path+SHA; 26 the UPD | Building the other three APP slices needs a new owner extraction approval; also needs #10 to exist first |
| 15 | Rootfs / SquashFS inspection | ABSENT (as repo tooling) | `linux_components.py` verifies only the SquashFS superblock in place. The unpack was done manually with Homebrew `unsquashfs` 4.7.5 into a **session scratchpad** (`research/firmware-format/linux-rootfs.md` §1, §9) — the tree is not committed and not regenerable by any committed script | No `unsquashfs` wrapper, no rootfs inventory, no config-file parser |
| 16 | Config-format documentation (rootfs `.conf`/`.sh`, `USB_CAM5000.ini`) | ABSENT | `linux-rootfs.md` §3–5 narrates `icatchtek_mount_root.sh`, `/etc/upgrade.conf` in prose. `T-067` read `USB_CAM5000.ini` host-side ad hoc | No parser, no schema, no key inventory |
| 17 | Offline behaviour modelling (emulation-free) | PARTIAL (per-claim) | Method exemplars: `t079_dispatch_test.py` (reconstructs an indirect dispatch from bytes with negative controls), `t061_cfg.py` (proof-by-inventory of branch structure), `t092_verify.py`/`t094_runtime.py` (word-level assert harnesses with "controls that can fail") | No reusable model artefact: each question = a new 200–600-line harness. 114 of 126 scripts are task-specific |
| 18 | Synthetic fixtures for tool testing | ABSENT | Every test reads the 162–166 MB originals; no `tests/fixtures/`, no crafted negative images | Parser edge cases are untestable; a refactor cannot be validated except against production data |
| 19 | Test execution / regression | PARTIAL | 50 tracked files in `tests/`; each is a standalone `PASS/FAIL` printer with exit codes (e.g. `t042-boot-path.py`, `t062-verify.py`) | No runner, no CI config, no expected-output files, no pinned environment |
| 20 | Provenance gating inside tools | STRONG | 36 files define their own SHA-256-checked loader that refuses to run on mismatch (`load()` in `t072_common/t074_common/t079_lib/t081_lib/t087_scan/t088_lib/t092_lib/t098_lib`, …) | Duplicated 36× (see §7) |
| 21 | REA / Ghidra | AVAILABLE, EPHEMERAL | Documented settings: Ghidra 12.1.4, `raw-binary`, `ARM:LE:32:v7`, entry `0x40000000`, one segment `[0x40000000,0x40E38400)`, default analyzers, 29,031 procedures (`T-026`, `T-027`). Evidence IDs `ev_…` are session-scoped | Not re-used across tasks; not inspectable after the session; known decode gap on four banked-MSR startup words (item 16) |

---

## 2. What was actually executed here (honest log)

Read-only; no writes outside this file.

| # | Command | Exit | Observed |
|---|---|---|---|
| 1 | `python3 scripts/firmware-format/fpupdate_inspect.py inventory firmware/original/2.00/FPUPDATE.DAT` | **0** | size 165,795,434, SHA-256 `3c1c…5d68`, `SHA256SUMS: OK [OBSERVED]` |
| 2 | `python3 scripts/disassembly/t079_strings.py 0x4016D110 app 0x40` | **0** | no output (no ≥6-byte printable run in that 0x80-byte window) — tool works, window was empty |
| 3 | same command from `cwd=scripts/disassembly` | **1** | `FileNotFoundError: 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'` — cwd-dependent path (§7) |
| 4 | `python3 scripts/disassembly/t088_strings.py SNAP_TASK_INIT 6` | **0** | no output — **expected**: `t088_lib.SLICE` is the *updater*; the string lives in the APP |
| 5 | `python3 scripts/disassembly/t048_scan.py funcs 0x40000000 0x40100000` | **0** | 3,325 prologue lines, no duplicates (used for row 9) |

(An earlier invocation of #5 piped into `head -5` died with `BrokenPipeError` — that is a
harness artefact of the pipe closing, not a script defect.)

No other firmware-reading command was run. REA was **not** opened for this task.

---

## 3. Q1 — What a feature investigator can do **today**, concretely

Working from the repo root, with `python3` (3.14.6) and Capstone 5.0.7 installed:

1. **Establish provenance / locate the APP.**
   `python3 scripts/firmware-format/fpupdate_inspect.py header firmware/original/2.00/FPUPDATE.DAT`
   → slot `0x1C` = `0x8FE3D20`, slot `0x24` = `0x9E1C120`. Same command per version gives the
   four spans in §0.
2. **Confirm the slice is the approved one.**
   Any `*_lib.load()` (e.g. `t081_lib.py`) verifies size `0xE38400` and SHA-256
   `80350b…d923`, exiting on mismatch.
3. **Enumerate the resource tree** (names/sizes/offsets, no content):
   `python3 scripts/firmware-format/fat_parse.py firmware/original/2.00/FPUPDATE.DAT --label 2.00 --depth 2`
   → 62 `A:\RO_RES` children with size, first cluster, absolute cluster offset.
4. **Find candidate feature strings.** Only by composing existing pieces:
   `t041_inventory.py` (boot vocabulary, capped), `t072_strings.py`/`t088_strings.py` (UPD),
   `t079_strings.py VA` (one window). For an APP-wide regex scan there is **no committed
   tool**; T-024 did exactly this with report-local code.
5. **Resolve a found string address to referencing sites:**
   `python3 scripts/disassembly/t092_xref.py 0x40B072BE` (string VA) → literal-pool sites and
   the `ldr` that consumes each.
6. **Resolve a site to its function:** read `t092_modes.py::find_prologue` and paste the site
   into its `SITES` list, or run `t048_scan.py dis <lo> <hi>` and scan backwards by eye.
7. **Read the code around it:**
   `python3 scripts/disassembly/t092_probe.py 0x4015F728 0x4015FD90` (APP, literal-annotated)
   or `t048_scan.py dis/bl/refs/xref/funcs` (APP), `t093_udis.py` (UPD).
8. **Answer "what changed in 2.00":** `fpdiff.py diff|mapblocks|anchors` — at 4 KiB block,
   exact-string and shift level. No function-level answer.
9. **Audit your own claim:** copy the method of `t079_dispatch_test.py` (assert every cited
   word; add controls that *can* fail).

**Net:** steps 1–2 and 8 are productised. Step 3 is productised but stops at the front door of
the data. Steps 4–7 are a manual pipeline that a competent investigator can drive in a few
hours per feature — which is exactly why T-024's ten entrypoints took a whole task — and
nothing in it is a query.

---

## 4. Q2 — What breaks first

Ordered by the point at which the query actually dies:

1. **Seed discovery is not a tool.** "Feature X" starts with a vocabulary guess; there is no
   committed APP-wide string index with VAs and no filterable dump. `t088_strings.py` and
   `t072_strings.py` *look* like the answer and are both the updater. The repo's only
   whole-file census (`t041_inventory.py` §S7) is boot-vocabulary and caps each term at 12
   hits. **This is the first break.**
2. **Attribution is not a tool.** Given a string VA you get pool slots (`t092_xref.py`) but
   the "which function owns this site" step lives inside a hardcoded `SITES` list. The query
   dies at hop 2.
3. **There is no unit of implementation.** Underneath 1–2: no committed function boundary
   set for the 14.9 MB APP. The offline alternative (`t048_scan.py funcs`) is an unvalidated
   alignment heuristic (3,325/MiB) that cannot tell "function start" from "mid-function push"
   or from a data word. So even after locating code you cannot state coverage ("this is the
   only implementor"), and you cannot enumerate candidates for a feature with no distinctive
   string (RAW, burst, UI layout).
4. **The data side ends at a filename.** `fat_parse.py` stops at metadata by design, `read_chain()`
   is unexposed, and no resource format is documented. "What data drives it?" answers
   `A:\RO_RES\IQ\LSCIQ.BIN` + size + cluster, and nothing about its header, tables or units.
   The rootfs half is worse: no committed unpack step at all.
5. **Cross-version questions have no code-level answer.** Only 2.00 is materialised; the
   older APP spans are DERIVED arithmetic; `fpdiff` is byte/block/string. "Did the JPEG
   encoder change between 1.30 and 2.00?" currently reduces to "those bytes moved".
6. **Nothing can be tested without 166 MB of input.** No fixtures, no runner, no pinned
   dependency. Any refactor of the parsers is unverifiable except against production images.

---

## 5. Q3 — Reusable cores worth extracting (file → functions)

Ranked by value. All are read-only and already carry provenance checks.

| Core | Where | What to keep | Why it generalises |
|---|---|---|---|
| **A32 field decoders + self-tests** | `scripts/disassembly/t081_lib.py` | `is_branch, is_bl, is_blx_imm, branch_target, is_ldr_lit, ldr_lit_target, is_movw/movt, movw_imm, movt_imm, is_strb_imm, is_ldr_imm, is_str_imm, is_blx_reg, is_bx_reg, find_bl_calls, find_ldr_lit_to, find_ldr_lit_to_any, _selftest` | The only **deliberately re-derived and self-tested** decoder set; explicitly written because `t076_lib` was found defective. It is the correct substrate for any index. |
| **Bounded scanner with MMIO peephole** | `scripts/disassembly/t087_scan.py` | `load(which), direct_calls, ldr_literal, litrefs, word_refs, strings, store_sites, cstr` | Only existing "which register/MMIO does this code touch" primitive (`store_sites` does `ldr rB,=CONST` → `str rS,[rB,#off]`). Directly reusable for "what hardware does feature X configure". |
| **Resync linear iterator** | `scripts/disassembly/t048_scan.py` | `iter_insns(lo, hi)` | One-instruction-at-a-time decode that survives data, unlike Capstone's generator (T-012 §2 records the same lesson). Needs to become slice-agnostic. |
| **Provenance loader + VA mapping** | `t081_lib.load/f/va/orig`, `t072_common.load/va/foff/u32`, `t092_lib` | the `(sha256, size, VA_BASE, ORIG_BIAS)` tuple + three conversions | 36 near-identical copies exist; one registry would remove all of them. |
| **Prologue/backward scan** | `t092_modes.py::find_prologue` (dup `t092_modes2.py`, `tests/t095-validate.py`) | the backward scan with `budget` | Turns "site" into "function" — the missing hop 2. Three copies must not become four. |
| **Container parse** | `scripts/firmware-format/fpupdate_inspect.py` | `Image` (bounds-checked reads), `cmd_header`, `cmd_hdr3`, `cmd_blocks` | Bounds-checked reader every future tool should use instead of `open().read()`. |
| **FAT walk + chain** | `scripts/firmware-format/fat_parse.py` | `Geometry`, `DirEntry`, `parse_dir_region`, `follow_chain`, `read_chain`, `walk_dirs` | `read_chain()` is 90 % of a future resource reader — it already returns the exact cluster→absolute mapping needed for provenance. |
| **Cross-version identity** | `scripts/version-diff/fpdiff.py` | block map + `anchors` + `shift` + `check_out_path()` write guard | The re-layout-tolerant measurement; reusable unchanged for any future version pair. |
| **Whole-file vector census** | `scripts/disassembly/t041_inventory.py` | §S6 strict/loose vector scan | The only whole-file A32 scan of 2.00 that already distinguishes strict vs loose signature. |
| **Claim harness pattern** | `tests/t079_dispatch_test.py`, `scripts/disassembly/t061_cfg.py` | structure: assert raw words → derive → add a control that *can* fail | This is the repo's actual intellectual asset; it should be a template, not 114 copies. |

**Do not reuse:** `scripts/disassembly/t076_lib.py` — `T-077` §9 records a dead BLX-imm path and
missing MOVW/MOVT/ADR/Thumb classes; `t081_lib.py` exists as its corrected replacement.
Also `tests/t028-still-graph-audit.py` §9 contains a faulty ADD/SUB absence detector, preserved
on purpose.

---

## 6. Q4 — Five prioritised investments

Effort classes: **S** = small script (<≈150 lines, one session), **M** = medium tooling
(300–800 lines + tests + docs), **L** = large (multi-session, touches several tasks).

### 1. `locate` — seed→attribution query over the APP  · **S**
- **Capability gained:** one command answers "which functions mention `<regex>` and who
  references them": APP-wide string index with VAs (cached to a committed JSON in
  `research/`), literal-pool xrefs, enclosing-function via a validated backward scan.
  Expected shape: `python3 scripts/analysis/locate.py '<regex>' [--slice app|upd] [--version 2.00]`.
- **Build from:** §5 cores (A32 decoders, resync iterator, `find_prologue`), no new logic.
- **Unblocks:** every feature hunt — still/JPEG (ledger items 20–22), sensor/ISP (item 20,
  entrypoints 3–5), mode and UI strings, movie/RAW vocabulary triage, Linux IPC (T-074)
  string side.
- **Acceptance:** reproduces T-024's ten entrypoint addresses from their own strings with no
  hardcoded `SITES`; reports an explicit "0 matches" vs "slice not loaded" distinction.

### 2. APP function index as a committed artefact (and the three sibling spans) · **L**
- **Capability gained:** a persisted, hash-stamped `functions-2.00.json` (entry, end, owning
  strings, direct callers/callees, source `file`/`orig` ranges) exported once from
  Ghidra/REA **plus** an independent bounded check (prologue + call-target consistency) in
  the style of `t081_verify.py`. Then the same for 1.01/1.20/1.30 after an owner extraction
  approval of the three spans in §0.
- **Why it must be a real export, not another heuristic:** the measured heuristic gap
  (§1 row 9) is ~63 % over Ghidra's procedure count; without a durable index, "coverage" and
  "only implementor" statements are unsupportable, and every task re-derives 29k functions.
- **Unblocks:** function-level cross-version diff (feature #4 in §4), "who calls this",
  coverage claims for any subsystem, and a stable naming substrate for later findings.
- **Acceptance:** index regenerates deterministically from a documented command; a random
  sample of N entries is independently re-derived from raw words; the same sample on 1.30
  matches by call-graph signature where `fpdiff` says blocks moved.

### 3. Shared `scripts/analysis/` core (slice registry + bounds-checked reader + decoders) · **M**
- **Capability gained:** one `Slice` object (`path, sha256, size, va_base, orig_bias`) with
  bounds-checked `u32/hw/by/bytes_at`, the `t081_lib` decoders, the `iter_insns` resync
  iterator, `read_chain` from `fat_parse`, and `find_prologue`. Every later tool is ~50 lines.
- **Removes:** 36 loaders, 41 branch decoders, 3 `find_prologue` copies, 8 disassembly drivers,
  the absolute-path and cwd bugs (§7).
- **Unblocks:** everything; specifically makes investment #4 cheap and makes multi-version
  tooling possible at all.
- **Acceptance:** existing verifiers still pass when their `load()` is swapped for the core;
  runs correctly from any cwd; refuses a mismatched hash; no script under `scripts/` contains
  `/Users/`.

### 4. Resource & config layer: in-place content classifier + catalog · **M**
- **Capability gained:** for every FAT entry, emit (path, size, cluster chain, SHA-256 of the
  chain-reassembled bytes, first-256-byte signature, entropy, ASCII/UTF-16 string preview) —
  **read in place, materialise nothing**, so it stays inside current permissions. Then a
  `research/firmware-format/resource-formats.md` documenting the real containers
  (`IQ\LSCIQ.BIN`, `IQ\BOOTLSC.BIN`, `UIDATA.BIN`, `TOUCH.BIN`, `BPVIDEO*.BIN`,
  `GaussianFilter3x3_dsp1.bin`, `COLDDATA.BIN`) — magic, header fields, table strides.
  A second, separate sub-task wraps `unsquashfs` so the rootfs tree is regenerable and its
  `/etc` configs get a key inventory.
- **Unblocks:** the "what data drives it" half of every feature question; IQ/UI/lens-shading
  roadmap areas; calibration (`COLDDATA.BIN`, item 39) which is currently only inferred from
  path constants.
- **Acceptance:** every file in `2.00` gets a hash and a format class; ≥3 classes have a
  documented header with at least one falsifiable field (e.g. dimension pair = decoded size);
  classifier output is byte-for-byte stable across runs. **Materialising any file still needs
  separate owner approval** — the classifier does not.

### 5. Fixtures + runner for the parsers · **M**
- **Capability gained:** `tests/fixtures/` with tiny crafted images (a 4 KiB synthetic `SUNP`
  header; a synthetic FAT16 volume with one fragmented file, one LFN, one bad chain; a
  synthetic HDR3 with wrong stride) and a `run-tests` entry point that executes every
  `tests/t*.py` plus the fixture suite and prints a single pass/fail table.
- **Unblocks:** safe iteration on investments #1–#4; converts 50 standalone scripts into a
  regression suite; makes parser failure modes (bounds, truncation, bad stride) testable at all.
- **Acceptance:** fixtures total <1 MiB; negative fixtures must produce the documented FAIL
  exit codes; a deliberately broken parser makes the runner go red.

**Not in the top five but noted:** a `requirements.txt` pinning Capstone 5.x (5 minutes), and
folding `research/audits/*.py` + `research/icatch/scripts/` into the tool roots.

---

## 7. Q5 — Hygiene issues (measured)

| Issue | Measurement |
|---|---|
| Sheer sprawl | 126 `.py` files in `scripts/disassembly` (12 libs, 114 task-specific) + 5 container tools + 8 probe variants `t018_probe{,2..8}.py`. Counts are for the tree as surveyed; sibling task T-103 added `t103_lib.py` / `T103Decomp.java` during this review and they are excluded |
| Three tool roots | `scripts/disassembly/`, `scripts/firmware-format/`, `scripts/version-diff/` **plus** `research/audits/*.py` (8) and `research/icatch/scripts/` (9) |
| No import guard | 85 / 126 scripts have `if __name__ == "__main__"` → importing 41 files **executes** them (several load and hash the 14.9 MB slice at import: `t048_scan.py`, `t031_fn.py`, …) |
| Absolute user paths | 8 files hardcode `/Users/yiweigao/…` (`t048_scan.py`, `t048_verify.py`, `t048_instance_writers.py`, `t044_dis.py`, `tests/t019-verify.py`, `tests/t016-verify.py`, `tests/t049-storage-controller.py`, `tests/t067-verify.py`) |
| cwd-dependent paths | 52 files use relative `"firmware/…"` literals; `t079_strings.py` **fails with exit 1** outside the repo root (verified, §2 row 3) |
| Duplication | 41 files define their own branch-target decoder; 36 define their own SHA-checked loader; 3 define `find_prologue`; ~8 disassembly drivers |
| Single-slice hardcoding | 52 files hardcode the 2.00 APP path+SHA; 26 the UPD path; only 5 scripts mention 1.01/1.20/1.30 at all (`fat_parse`, `fpupdate_inspect`, `linux_components`, `fpdiff`, `t041_inventory`) |
| No dependency declaration | no `requirements.txt`/`pyproject.toml`; Capstone is required by 71 scripts and only named in prose |
| No runner / no CI / no expected outputs | `.github/` absent; `run-all.sh` exists only for `fpdiff` |
| No fixtures | zero synthetic images; every test needs 162–166 MB originals |
| Silent-empty results | tools that filter print nothing on no match and exit 0 (`t088_strings`, `t079_strings`) — indistinguishable from "wrong slice" without reading the source (this cost one run above) |
| One script leaves the repo | `scripts/disassembly/t074_repro.py` runs `unsquashfs` into `$T074_TMP` (writes outside the repo by design; the only subprocess dependency) |
| Stale artefacts | `__pycache__/` present for 20 modules (untracked, harmless, but they reveal which modules are meant to be importable) |

---

## 8. Detection vs verification in this assessment

- **Observed (ran or read):** script paths, docstrings, exit codes and counts in §2; file
  counts, path conventions and duplication counts in §7 (all from `grep`/`wc` over the working
  tree at `8d5b8c9`); the 3,325-prologue measurement.
- **Derived:** the four APP spans in §0 (slot `0x1C` → slot `0x24` arithmetic over observed
  header values). They are *not* verified component boundaries.
- **Inherited, not re-verified here:** every firmware fact in §0 (cited to the frozen ledger).
- **Not established by this report:** that the 1.01/1.20/1.30 spans begin with a vector table
  or are the same component; that the 3,325 prologues are functions; that Ghidra's 29,031
  procedures are correct; that any resource file is an "IQ table" in the photographic sense.

**Cheapest next validation (≈5 minutes, read-only, no approval):** for each of the four spans,
read 32 bytes at the span start and compare against the 2.00 vector-table signature (7 `B`
words + `E24EE004` at `+0x1C`) and search `SPCA6500 V000` near the start. That turns §0's
DERIVED rows into OBSERVED or refutes them, and decides whether investment #2 can be scoped to
four versions or only one.

---

## 9. Bottom line for the lead

- **Sufficient today** for: proving a pre-identified address, container/FAT provenance,
  bounded disassembly with self-tested decoders, byte-level cross-version accounting.
- **Not sufficient** for: finding the implementor of a feature, attributing data to code,
  enumerating or bounding functions, reading resource content, comparing functions across
  versions, or testing a parser without 166 MB of firmware.
- **The single cheapest high-value change** is investment #1 (a `locate` query built from
  existing cores, ~150 lines), because it converts the manual four-step hunt that consumed
  T-024 into a repeatable command — and it is the first thing that breaks today.
- **The structural change** that makes the rest cheap is #2 + #3 together: a persisted function
  index on a shared slice core. Without #2, no "where is X implemented" answer can claim
  coverage; without #3, every new tool re-pays the duplication tax documented in §7.

---

## 10. Reproduction of this assessment

```sh
git rev-parse HEAD                      # 8d5b8c9
find scripts tests -type f | wc -l      # files under scripts/ and tests/ (153 / 53 at survey)
grep -rln "/Users/yiweigao" scripts tests          # 8 files
grep -rln '"firmware/' scripts --include=*.py | wc -l   # 52
grep -rln "def bl_target\|def btarget\|def branch_target" scripts tests | wc -l  # 41
grep -rln "def load(" scripts tests | wc -l          # 36
grep -rln "def find_prologue" scripts tests          # 3
python3 scripts/firmware-format/fpupdate_inspect.py inventory firmware/original/2.00/FPUPDATE.DAT ; echo $?
python3 scripts/disassembly/t048_scan.py funcs 0x40000000 0x40100000 | wc -l   # 3325
```

No files under `firmware/`, `findings/` or `research/` other than this report were modified.
