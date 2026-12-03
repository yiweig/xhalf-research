# The F100 discriminator's remaining rounds — ONE plan for the owner's go

2026-12-02, after the external-review fix (commit `6d02d8a`). Nothing in this
plan runs without the owner's explicit go.

## The state
- **Branch 1 (the loader never ran) is ELIMINATED on three boots:** the gate
  outputs read identically each time — `AD0=0x00063600`,
  `AD4=0x000071C2` (= the exact APP image size ÷ 512), `AD8=0x200`,
  `ADC=0x39310` — the loader's gate ran on a real header on every boot
  sampled.
- **Branches 2 vs 3 (the window snapshot) are UNREAD:** the three attempts
  crashed at the entry-2 payload's P3 trigger — the committed w45 defect
  (`ldr ip` instead of `ldr r3`), now FIXED and GATED (§48).
- **The fixed image:** 107 words / 428 B, SHA `108d1ad9…0ce7f`; the §4
  emulation gate green (58/0) for all five session requests + the
  non-matching refusal + the negative controls; the structural audit 50/0;
  the driver's pre-flight enforces the gate mechanically before any arm.

## The session (one fresh boot, the owner at the camera)
0. The exclusivity preconditions (quit Image Capture/Photos; `SIGTERM icdd`;
   verify the clientless idle).
1. The §4 pre-flight (automatic in the driver): the tool's image checks +
   the emulation gate. Any FAIL → no arm, nothing sent.
2. Round 0 — the re-pin via the ORIGINAL mode-2 image (the live boot-state
   re-verification; the unchanged image's TTBR0/TTBCR/L2[0] pre-checks).
3. Round 1 — `gate_outputs` (entry 1): the CANARY. The entry-1 path is
   instruction-identical to the sequence proven live three times; if anything
   about the new image's install is wrong, it shows here at the safest
   request. PASS + read-back before proceeding.
4. Rounds 2-5 — `adc_snapshot` (entry 2 — the first entry>1 execution of the
   fixed loop), `window_snapshot_p1/p2` (entry 3), `second_snapshot`
   (entry 4). After each: the read-back, the strict `saved_r1 == free_head`
   contract, n==2, restore+verify.
5. The PRE-DECLARED decision table (`research/disassembly/T-288-predecl.json`):
   branch 2 (gate-consistent, `AD4 != 0`) → (a) CONFIRMED, T267-S1n flips;
   branch 3 (== the blob head) → the T-284 §5.3 loophole; branch 1 (zeros)
   already eliminated three times; anything else → ANOMALY, stop, record.

## The stop conditions (unchanged; no blind retries)
Any `0x1027` code != `0x2001`; any verdict != PASS; any n != 2;
`saved_r1 !=` the P0 free head; any restore-verify failure; any transport
failure → stop → record → **the owner decides**. On any ANOMALY verdict:
the read-only recovery pass FIRST (the §46 lesson) before any device-failure
diagnosis. Nothing armed at any stop; the camera ends the session stock
(the volatile-only class; the battery pull recovers stock, as three pulls
have proven).

## The honest risk statement
The fixed image's bytes have never flown. What stands behind it: the
instruction-level emulation of every request the session will send (plus the
refusal and the negative controls), the upgraded structural audit (50/0,
the literal-target and store-back pins), the m4c precedent (the same
107-word / 428-B install class, live-proven at five start addresses), and
the entry-1 canary first. A crash in round 2 would mean something the
emulation does not model — the stop discipline applies and the §4 gate's
modeling assumptions get reopened before any further attempt.
