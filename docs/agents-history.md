# AGENTS.md history (moved out 2026-12-06)

These sections were moved verbatim out of `AGENTS.md` on 2026-12-06, when the owner re-aimed the
project at safe, reversible firmware modifications and asked for a lean rules file for the next
session. **Nothing here was repealed by the move**: rules still in force were kept in `AGENTS.md`;
what is below is the record of earlier phases and the reference tables that `AGENTS.md` now points
to. Text is copied as it stood at commit `74de493`.

---

## The pre-re-aim mission statement (in force until 2026-12-06)

Research the owner-supplied Fujifilm X half (X-HF1) firmware and publicly available hardware documentation. The immediate goal is **an evidence-backed route toward volatile (RAM-only) firmware execution (H12)**, which is the **primary line**. Independent cold recovery (H13) is a **parallel, independent objective, not a prerequisite**: it is prioritized separately, it does not gate H12, and if safe or independent recovery cannot be established, H12 work still proceeds on its own merits. Understanding the container, architecture and camera functions remains foundational; none of those findings alone proves safe execution or recovery, and **volatile execution is not by itself reversible, harmless, or recoverable** (T-101) — every on-device experiment remains behind the explicit owner-approval gates below regardless of H13's status. See `research/decisions/h12-h13-priority-decoupling.md` for the owner direction that set this.

## The ID-series rule and the colliding-number table (rule still in force; see `AGENTS.md`)

- **ID series (owner direction, 2026-12-04, after the second checkpoint).** Findings keep the `F` prefix. **From the next Failure on, Failures use the `X` prefix** with their own continuing number series: the last pre-change Failure is **F111** (XHF-538); the next Failure is **X112**. Failures F001–F111 predate the change and keep their `F` numbers — do NOT rename or renumber any existing record, commit, report or file. **Disambiguation rule, effective now:** in all NEW prose (reports, Linear comments, README, checkpoints, commit messages), write the series out in full for every pre-X Failure — "Failure F107", never a bare "F107" — and qualify Findings in the colliding range likewise ("Finding F107"). Colliding numbers (present in BOTH live Linear series), with issue IDs and one-line titles:

  | # | Finding | Failure |
  |---|---|---|
  | F69 | XHF-328 — the kdeb 2 halt-config consumer is a boot-armed watchdog | XHF-431 — the T-249 Phase-A corrections (the reset-path page-table structure) |
  | F71 | XHF-340 — the arm-selection condition is a single persistent bit | XHF-440 — the T-256 amendments (the long-name store's layout impact) |
  | F72 | XHF-347 — the RTC record is writable via the rtcreg diagnostic | XHF-445 — the T-259 amendments (the VA 0xB34 alias claim refuted) |
  | F73 | XHF-355 — the message dispatcher's composed indirect-call primitive | XHF-450 — the T-262 amendments (T-258 section 3.1's store form) |
  | F99 | XHF-482 — the complete runtime L1 map, live-dumped pop-free | XHF-483 — the L1[0x100..0x104] entry-type mislabel corrected |
  | F100 | XHF-487 — the resident block's writer (the APP loader's tail copy) | XHF-495 — the m2w w45 encoding defect |
  | F101 | XHF-489 — the complete second-level map (the live L2 at 0x3F006400) | XHF-499 — the T-291 Q2 scope correction |
  | F102 | XHF-493 — the boot ROM observed (PA 0 populated executable memory) | XHF-501 — the staged-payload capture reading corrected |
  | F103 | XHF-498 — the staged boot header is the NAND reserved-block header | XHF-504 — the fold model's UXTH truncation |
  | F106 | XHF-515 — the strap word's bit 8 has no consumer (55 accessor sites) | XHF-516 — the T-301 exact-set defect |
  | F107 | XHF-537 — the H13 model-gap closure (heap bound, 0xB34, handoff, tail) | XHF-521 — the blank-strap default routes to 0x4000F270, NOT the card ISP |
  | F108 | XHF-539 — the APP-to-next-boot mechanism mapped (no live-demo channel) | XHF-522 — the ISP reject-after-write over-generalisation |

## Linear reference lines (projects, reports index, migration map)

- Projects: `P-XHF-1` H12 — Volatile RAM-only execution (primary line); `P-XHF-2` H13 — Independent cold recovery (parallel line); `P-XHF-3` Foundations — container, filesystem, architecture.
- Reports index document: `Reports index — X half research` — generated from the repo; new reproducible reports continue as versioned GitHub artifacts, linked from Linear.
- Migration map: `research/linear-import-manifest.json` — every source record (Notion page → `XHF-N`), the verified 2026-11-20 import, and the incident log.

## The Notion → Linear cutover record (2026-11-20)

**Cutover record (2026-11-20):** The Notion → Linear migration is complete with owner approval: 235 records verified imported (127 tasks + 1 sprint summary, 14 hypotheses, 56 findings, 37 failures), parity PASS, source→target map in `research/linear-import-manifest.json`, decision in `research/decisions/linear-cutover.md`. From cutover, Linear (team `XHF`) is the only live registry: STOP writing to Notion (its MCP write actions are denied in `opencode.json`; reads stay for history) and to `research/task-board.md`, `findings/confirmed.md`, `findings/hypotheses.md`, and `findings/failed-attempts.md`; retain all four plus the Notion workspace as read-only historic evidence. The frozen `findings/validation.md` remains immutable. The post-migration consolidation pass is deliberately deferred pending owner direction.

## The prior north star (2026-12-06 re-aim retained it as history)

*The prior north star (retained as history):* identify and remove specific evidence gaps on the **H12 (volatile RAM-only execution) route** — executable-byte ingress, memory destination, preparation and handoff — as the **primary** line. Cold recovery (H13) and early-boot selection are pursued **opportunistically and in parallel, and do not gate H12.** These are different milestones: application-dependent RAM execution does not establish recovery after main-firmware failure, and recovery is no longer a precondition for advancing execution. A detailed report is not a substitute for a decision-enabling result.

## The early-phase workflow guide (container → components → executables)

### Workflow and handoffs

1. **Container and filesystem:** map verified container boundaries and enumerate any filesystem structures in place; create reproducible manifests without extracting file contents unless approved.
2. **Component map and cross-version diff:** identify logical files/regions, compare the same component across versions, and distinguish changed bytes from padding, relocations, and repacking.
3. **Executable candidates:** investigate candidate code regions using alignment, structural evidence, plausible control flow, and competing architecture tests. Do not assume instruction set or load address from an SoC family name alone.
4. **Approved extraction and static analysis:** request narrowly scoped extraction approval before materializing a candidate; confirm its provenance and format before importing it into a disassembler.
5. **Targeted reverse engineering:** focus on a bounded set of functions or subsystems, record references and evidence, and pass consequential claims to the validator.

This sequence is a dependency guide, not a mandate to serialize all work. Independent documentation and read-only comparisons may proceed in parallel.

## The prior phase's success criterion (closed by checkpoint 3, 2026-12-06)

**Success criterion for the current research phase:** a validated, bounded execution/recovery feasibility map that separates demonstrated primitives from missing edges and persistent-write hazards, and identifies the smallest decisive next experiment. Do not declare RAM-only execution or cold recovery until the corresponding end-to-end evidence exists; retain explicit owner approval gates for any hardware experiment.
