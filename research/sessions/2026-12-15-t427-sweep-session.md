# The T-427 sweep sitting — the round report (2026-12-15)

**The go:** the owner's fresh go (2026-12-15, on XHF-652): the §5 sweep payload
`468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` (456 B, UNCHANGED) +
**the FIXED driver `b73fb417…` @ `0d5353b`** (the T-427 wr_data 4-word integration fix,
Failure X123's); the R0 gate via the composed procedure `721f9103…` over the untouched
T-422 pair; the GONOGO NOT repeated (answered 2026-12-15, boot-bounded per F2); the host
timeout 3600 s; the critic's sign-off `ec1fcb5` with F1–F4 applied. The day-of: the owner's
attestation ("ready. confirming the card is good to go") recorded in the logs verbatim.

## The legs

| Leg | Result |
|---|---|
| **R0 — the gate** | **PASS — 124/124 live == held** (two rounds 34/24 ms, status 1, restore PASS both; the capture SHAs `91e9de43…`/`95be6d6c…` identical to the earlier sitting — the L1 window deterministic across boots) |
| **The §5 sweep** | **COMPLETE — 62/62 chunks, ~4.0 s total (per-round 60–70 ms, well under the 30 s ceiling); every round status 1 / resume exact / hook restored+verified.** |
| **Rfinal** | Skipped-with-reason — the F1-accepted limitation: the full hit PAs are not in this driver's log; the exact-PA/pattern-class follow-up is the swap session's in-session work per the owner's binding new build requirement. |

## THE OUTCOME: THE KEY-PATTERN CONTENT IS RESIDENT — 4 candidates in 2 chunks

- **R40: 2 candidates in the chunk `[0x7CE00000, 0x7D000000)`** (the sentinel low-bytes
  `00 1b` — per F1, never read as PAs).
- **R60: 2 candidates in the chunk `[0x7F600000, 0x7F800000)`** (the sentinel low-bytes
  `3e 59`).
- **The grade: RESIDENT — NOT the NO HIT row.** The priming makes the key-pattern
  content resident in the Linux window and the in-payload matcher finds it — the scan's
  primary question is settled. The candidate STRUCTURE (whether a chunk's 2 = one key's
  PEM+DER pair under the merge rule, two copies, or a PEM+B64 pair — and why TWO chunks)
  is NOT distinguishable from this log; the full PAs + the pattern classes are the swap
  session's in-session reporting, now a BINDING build requirement from the owner
  (full hit PAs + pattern class + the go/no-go re-run on that boot).

## What the sitting also proved live (the fix chain's hardware test)

- **The X123 fix (the wr_data 4-word overlap blocks): 62/62 rounds, zero crashes** —
  the exact live call sequence the contract test predicted (`18/18` offline → flawless live).
- **The X122 fix's writer-safe REQ placement + the T-426 rewrite discipline:
  live-proven on every round** — "REQ rewritten post-warm-up + re-read before arm PASS"
  ×62, and every HDR magic post-round re-read intact (`53575031` ×62): the request
  survived every round's own file operations; the clobber class is dead on hardware.
- **The sweep's speed:** ~4.0 s for the full 124 MiB (the declared ~15 s was an
  interpreter-based pessimistic estimate; the silicon scan beat it ~4×).

## The post-sitting state

Nothing armed at any point past a verified restore — 64 rounds this sitting (2 R0 + 62
sweep), each ending hook-restored+verified. The owner powers the camera off at the close
and removes the stock `FPUPDATE.DAT` after the power-off per the standing procedure. The
drivers return fail-closed per process as built.

## The C3a read-session phase is COMPLETE

1. **The R0 gate: PASS on two boots** (124/124 live==held both).
2. **The SMP go/no-go: GO** (the clean triple — the NORMAL path, the static
   `ACTLR=0x6040` chain holds; "no evidence of SMP-off").
3. **The residency: RESIDENT** (4 candidates in 2 chunks post-priming; the structure
   and exact PAs assigned to the swap session's in-session verification).

**The swap is the next phase — the owner's separate decision, with the scan facts in
hand and his binding build requirements recorded: full hit PAs + pattern class reported,
and the go/no-go re-run on that boot.**

*The raw logs are the primary evidence: `research/sessions/logs/t427-r0-2026-12-15.log` +
`t427-sweep-2026-12-15.log` (committed herewith).*
