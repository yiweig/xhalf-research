# The dual-read session — the F103 staged payload + the PA-0 invalidate discriminator

2026-12-03. The plan for ONE owner-gated session carrying both menu items. NOTHING here
runs without the explicit go.

## Why one session works
Both are PURE READS on disjoint pages through the same proven zero-pop transport:
- Experiment 1 reads the **0x3F000000 page** ([0x3F000200, 0x3F004000)) via the
  UNCHANGED, live-proven mode-2 image (its own L2 pre-check verifies the page's
  descriptor 0x3F005415 before every read; PL1 RW, reads fine).
- Experiment 2 reads **PA 0** ([0, 0x160)) via a C'-invalidate VARIANT of the proven
  mode-4 image: the same map/read/restore flow with a DCCIMVAC sweep inserted.
Neither writes PA 0 nor any MMIO; neither touches the other's page; both end with the
verified L1[0] restore; the worst case remains the volatile-only class (the battery
pull recovers stock, as three pulls and dozens of clean rounds have proven).

## Experiment 1 — the F103 staged-payload read (ready now: the unchanged m2 image)
- Target: **[0x3F000200, 0x3F004000) = 0x3E00 B** — the staged payload plus the
  remainder of the gate-consumed 0x4000 block over which the +0x40 checksum is
  computed (the validator's extension of the analyst's [0x200,+0x900) proposal —
  this closes the C4 high-byte blind spot AND the payload-length question in one
  capture).
- Chunks: **46 rounds** — 45 x 0x160 + one 0x20 tail (4-aligned; the last full chunk
  ends 0x3F003FE0; the tail [0x3F003FE0, 0x3F004000)).
- Pre-declared outcomes (offline-verifiable after the capture): the payload head at
  +0x200 matches the container's own DRAMPAR3V bytes; +0x10 == 0x6FA consistent with
  the payload's actual length; and the C4 checksum recomputed over the assembled
  [0, 0x4000) (zero +0x40/+0x4A, byte-sum, AND #0xFF00, ORR #0x32) equals the
  captured 0x9732/0x5859.

## Experiment 2 — the invalidate-then-read C' variant (the H-c discriminator)
- The image: the mode-4 C' PA-0 read with **DCCIMVAC (c7,c14,1) over the 64-B-aligned
  [0, 0x180)** inserted between the map's ISB and the read loop, then DSB; ISB; the
  read as now. Cache maintenance on a PL1-RO page is a cache op, not a memory write.
- Rounds: **1-2** (the [0,0x160) read against the banked zeros; a repeat for
  determinism if the first surprises).
- Pre-declared outcomes: (a) **still zeros** -> H-c ELIMINATED — the page is
  genuinely zero at steady state, and the NEXT discriminator (a separate
  owner-gated session) becomes the early-cold-boot read separating H-a from H-b;
  (b) **non-zero** -> H-c live — the stale-cache explanation confirmed, and the PA-0
  content is revealed in the same capture.
- **THE GATE (the only pre-work):** the variant is NEW BYTES. It flies only after
  the full S4/S5 pipeline — the build per the already-precise spec (the T-292
  analyst's + the validator's: the insertion point, the c7,c14,1 op, the [0,0x160)
  64-B-aligned coverage, the DSB/ISB barriers), the structural audit, the
  instruction-level emulation (every session request + the refusal + the negative
  controls), and the independent validation. Exactly the pipeline that caught the
  m2w store-back defect before it flew.

## The session shape (one fresh boot, the owner at the camera)
0. The exclusivity preconditions (icdd SIGTERM; no clients).
1. The S4 pre-flight (automatic): BOTH images' checks + emulations. Any FAIL -> no arm.
2. Round 0: the re-pin (the original m2 image; the live boot-state verification).
3. **EXPERIMENT 2 FIRST** — the smallest decisive exposure; stop-and-verify after
   its rounds before proceeding.
4. **EXPERIMENT 1** — the 46 m2 rounds: the read-back, the strict free-head
   contract (saved_r1 == free_head), the restore+verify throughout.
5. The offline aftermath: the checksum recomputation, the payload-head comparison,
   the capture files + SHAs, the runbook record.
Stops unchanged (no blind retries): any 0x1027 code != 0x2001; any verdict != PASS;
any n != 2; saved_r1 != the P0 free head; any restore-verify failure; any transport
failure -> stop -> record -> the owner decides. The camera ends the session stock.

## The honest volume note
Experiment 1's 46 rounds exceed any single prior session's count — but each round is
the byte-identical proven m2 class (dozens flown across T-287/T-288/today's
four-second arc). The variant is the only new-bytes element, and it carries the full
gate. At the observed pace the live ops total well under a minute per handful of
rounds; the session's wall-clock is dominated by the preconditions, as always.
