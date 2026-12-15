# T-424 — T-417 §5 in-payload sweep build (build record + §5-conformity)

**Task:** T-424 (Linear `XHF-669`). **Tier 1: build only, never deployed; nothing sent to any camera.**
Payload bytes are git-ignored (`build/payloads/t424_*`); this record, the
builder, the gates and the adapted driver are committed. No firmware was
flashed or executed.

**Artifacts:** sweep payload `build/payloads/t424_sweep_code.bin`, 488 B code +
REQ+pattern blob 128 B at `0x40E4ECE0` (output-adjacent gap, clear of the
canary/output and the code span); driver `scripts/patches/t424_session_driver.py`;
manifest `research/patches/T-424-build-manifest.json`.
The validated T-422 sweep numbers (21 ms overhead, unmasked confirmations) are
the live record `research/sessions/2026-12-14-t422-read-session.md`.

## §5-conformity — "this implements §5 because…" (one line per requirement)

| T-417 §5 requirement | Built mechanism |
|---|---|
| Rejected: brute-force 124 MiB at 352 B/invocation (~370k invocations — not a session) | Sweep rounds carry **2 MiB chunks** (124 MiB / 2 MiB = **62 rounds**); the driver arms chunk + resume index and the payload scans on the fly (failure X121 is the XMM precedent for why driver-side chunking of 352 B is not this) |
| In-payload pattern sweep | The payload binary-searches/slides the pattern over its chunk and reports hit PAs + resume into the 352 B output area (S1S sparse-dump shape) |
| Patterns: PEM header primary, DER prefix secondary | The three locator literals are the payload REQ blob's constants (PEM `-----BEGIN PUBLIC KEY-----` 26 B, DER prefix 24 B `3000…0F00`, base64 32 B `MIIBIj…`); the payload matches **in payload** and emits only hits |
| Read word-by-word through the already-mapped window, never buffering the chunk | Byte-loop `ldrb` with no chunk buffer: cursor advances, hits appended at `OUT+0x40+count*4` (saturated at 72, total count still exact) |
| Bounded number of rounds / fits layout B | Code 488 B in the m-series `0x200` (512 B) span (`0x40E4EF10`, the proven span ceiling); output hits/count/resume fit `0x160` (up to 72 PAs); REQ+patterns 128 B in the output-adjacent gap (0x40E4ECE0) |
| Read-only / no remap / no descriptor write | The sweep is pure reads (no `TLBIMVA`/DCC*/L1 stores) over already-mapped PL1 sections; one base-section full-word check + host-side pair check (driver `sweep_pair_descs`) |
| Order R0 → sweep → R-final → restore/verify | Round order reused; sweep resume advances by the chunk inside one round; hit classification stays per §3.2(b)/§4.1 (payload never decides) |

**Remaining honest gap:** the payload descriptor-checks the chunk's **base**
section only; the second 1 MiB section's descriptor is proven host-side per
round (driver pair check against the held map) — the held window is all
`0x<idx>1D406` sections, so a wrong base fails closed at the first check;
a second-section surprise mid-chunk would fault to the established
power-cycle recovery, not silently scan junk (no fault was seen in the
183k-round run).

## Declared numbers (card §8-card delta applied — lead-owned copy)

| Number | Declared value | Basis |
|---|---|---|
| Chunk | **2 MiB** (0x200000), aligned 1 MiB, 2 sections (pair-checked host-side) | few-MiB per directive; 62 exact rounds; ≪30 s ceiling with margin |
| Rounds | **62** (124 MiB / 2 MiB, exact) | window arithmetic |
| Per-round estimate | **~0.25 s** (payload scan est. ~0.2 s for 2 MiB + ~21 ms measured round overhead, T-422 live run) | ESTIMATE (interpreter steps 25.2M/2 MiB as a pessimistic proxy; silicon unmeasured offline) |
| Total sweep time | **~15 s scan** (62 × 0.25 s) | estimate |
| Total sitting time | **~5–15 min** incl. priming (~20 s staging + menu), R0, R-final, GONOGO/DOUBLEREAD | order-of-magnitude estimate |
| Host-tooling fit | **lead's host-script timeout must exceed the declared total; recommend ≥ 1800 s** | attempt 2's timeout (3600 s) shows the failure mode (leader kill, not camera fault); the 30 s ceiling is per-round, not total |

## Card delta — exact replacement text for the lead (card edit denied in this session; lead applies)

Insert after "The session (one sitting)" paragraph:

> **Sweep payload + declared numbers (T-424):** 2 MiB chunk per round
> (62 rounds over 124 MiB, exact); PEM/DER matching in the payload;
> per-round ~0.25 s est. (payload scan + ~21 ms measured overhead);
> sweep ~15 s; sitting ~5–15 min incl. priming. **The lead's host-script
> timeout must exceed the declared total (recommend ≥ 1800 s).** The
> six-address leg (`79f8e71d…` + driver `453f54a3…`) is unchanged; the
> sweep payload is `t424_sweep_code.bin` `ad41a50a…` and the adapted
> driver `a1d30888…`.

## Gates (byte-level, biting mutants)

`t424_gates.py` **22 checks**: dual decode; M1 byte-proof (zero CPSR ops over
code *including* pool; T-367 control finds the word); branch-in-spans;
write-set (no r4–r11/sp); literal presence (PEM/DER/B64 in REQ at
+40/+66/+90); S4 emulation: planted 3 HIT at exact PAs with count 3 +
resume `0x78200000`, CPSR untouched, canary intact, COLDDATA untouched;
mutants: REQ magic/len/L1-low-bit ⇒ `0xE0`; DER byte-5 corruption ⇒
3→2. Deterministic (two runs identical). T-422 gates **30/30** unchanged;
T-420 **101/102** and T-417 **65/65** regressions still green.
