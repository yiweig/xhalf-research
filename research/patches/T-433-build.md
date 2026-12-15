# T-433 Tier-1 Build Report — the dry-run sitting's artifacts

**Task:** T-433 (Linear `XHF-680`). **Role:** `patch-engineer` (Tier 1:
build only, NEVER deployed; nothing sent to any camera; bytes out of
git in `build/images/` + `build/payloads/` only). **Date:** 2026-12-15.
**Spec:** the signed-off design `research/patches/T-430-swap-design-rev2.md`
@ `e8b626c` (re-signed @ `71a4eef`) + the owner's split (T-432) + the
T-428/T-429/T-431 foundations. **Design prose was not changed** in this
pass; this report records what was built, what the gates prove, and —
plainly — the one spec-vs-bytes contradiction that stops the payload.

> **A note on what "PASS" means here.** The candidate tooling, the
> driver and the gates are complete and green. The swap payload is
> **logic-complete but does NOT fit the proven writer-safe span**
> (688 B vs 472 B) and is therefore **not built as a deployable
> artifact** — it is quarantined as `t433_swap_code-OVERSIZE.bin`
> with a STOP manifest. That is the design's own stop condition
> ("a contradiction between the design's spec and the bytes"),
> reported below with measured numbers and the three variance
> options for the lead. **Nothing in this report is represented as
> live-proven or deployable.**

## 1. What was built

| Artifact | File (committed) | Output (git-ignored) | Status |
|---|---|---|---|
| Candidate tooling (builder + verifier) | `scripts/patches/t433_candidate_build.py` | `build/images/t433-unsigned.dat`, `build/images/t433-signed-data.bin`, `build/payloads/t433-manifest.json` | **COMPLETE** (`--self-test` green; `build` green) |
| Swap payload (source + builder) | `scripts/patches/t433_swap.s`, `scripts/patches/t433_swap_build.py` | `build/payloads/t433_swap_code-OVERSIZE.bin` (quarantined, NOT deployable) | **STOP (size contradiction, §3)** |
| Session driver | `scripts/patches/t433_session_driver.py` | — (driver file committed) | **COMPLETE** (`--simulate` 19/19, `--self-test` green) |
| Gates | `scripts/patches/t433_gates.py` | — (gates file committed) | **36/39** (3 FAIL are the contradiction itself, §4) |

## 2. The candidate tooling (two-phase; the owner's keypair stays his)

Reuses the **pinned T-396 machinery** (SHA-256 checked in-run; the
builder never re-implements it) and applies the **version-scheme-only**
image (V1 `0x36→0x37`, V2/V3 `→0`, recomputed `0x1FC` — **no functional
edit**: the dry-run candidate is re-signed stock, §4.1).

- **`build`** (Phase 1, no private material): F117 round-trip, V1/V2/V3,
  `0x1FC` recompute (both additive impls == 0), diff map exactly the four
  declared classes, gate matrix (2.00.07 > 2.00.06 installs; 2.00.06 >
  2.00.00 rolls back), trailer `T`, signed-data `[0,T) ‖
  [T+0x100,T+0x500)` → `build/images/t433-unsigned.dat` +
  `t433-signed-data.bin` + `build/payloads/t433-manifest.json` (the
  manifest carries the exact owner signing commands + the sitting-1 go
  gate text).
- **Owner step (offline; private key NEVER committed):** `openssl
  genpkey` → `openssl rsa -pubout` → `openssl dgst -sha256 -sign
  owner_priv.pem -out V.bin signed-data.bin` (assert 256 B) →
  `splice V.bin` → `verify owner_pub.pem`.
- **`verify`** (Phase 2, the critic's F5 sitting-1 go gate): re-runs the
  camera's own check (`openssl dgst -sha256 -verify owner_pub.pem
  -signature V.bin signed.bin` over the signed data vs the owner's key)
  plus the stock-key cross-check (which MUST fail), printing
  **"Candidate passed the offline verify"** — the sitting-1 go requires
  that line on the exact built bytes. Fail-closed on missing files.
- **`--self-test`** (T-417 D7 precedent): the digest-then-sign flow
  passes, the retired `pkeyutl -in signed.bin` message form fails,
  wrong-key fails, torn-`V` fails, signed-data length == T+0x400.
  Ephemeral key material is never printed or persisted.

**Hashes.** Unsigned container and signed-data SHAs are in
`build/payloads/t433-manifest.json` (byte hashes only; the file bytes
themselves are git-ignored and drift-checked by sha on every run).
The final candidate SHA is **PENDING** (two-phase) — no private material
was ever held.

## 3. The swap payload — STOP: the size contradiction (exact numbers)

The payload (`t433_swap.s`, 181 lines, ARM state — the proven vehicle's
state; Thumb would be a vehicle redesign and is not attempted) implements
the §3.1 sequence exactly: counter guard (before any `cpsid`) → CPSR
save + mask → pre-checks (magic, `len==451`, low-12 `0x000`/`0x33E`,
section window, kernel-span, section-straddle, L1 full-word) → remap
(`STR` + `DCCMVAU` → `DSB` → `TLBIMVA` → `DSB` → `ISB`) → 451 B write
(256+195 split across the writer-safe spans) → PoC clean (R40 8 / R60 9)
→ memcmp → restore + maintenance + verify → CPSR restore → tail-call.

**Measured facts (assembled, disassembly-verified):**

- **688 B** of code (157 ARM instructions + literal pool) at `0x40E4EF10`,
  ending `0x40E4F1C0`.
- The proven writer-safe span admits **[0x40E4EF10, 0x40E4F0E8) = 472 B**
  (T-425: `0xF0E8` starts the OBJ1 metadata writer `[0xF0E8,0xF114)`).
  **Overage: 216 B.** Placing the image would overlap the metadata
  writer by 216 B — the exact T-425 clobber class that wedged the
  2026-12-15 card path. **It was therefore quarantined, never placed:
  `build/payloads/t433_swap_code-OVERSIZE.bin` (sha `cddd9610…9001c`),
  manifest status `STOP`, "DO NOT DEPLOY".**
- **The logic is complete and branch-clean:** disassembly confirms zero
  unresolved `b`/`bl` (offset −2 count 0), zero `bl` (maintenance
  inlined — the toolchain's relocatable-`.o` extraction resolves `b`
  but leaves link relocations for `bl`; the proven payloads avoid `bl`
  for the same reason), `refuse_common` defined, and the literal pool
  byte-exact. The gap is purely the span budget: the §3.1 sequence
  needs ~688 B of ARM; the T-424-class writer-safe span admits 472 B
  (the 456 B sweep payload does ~1/3 of this work).
- The micro-squeeze was attempted in full (shared slot/MVA computation,
  folded refusal codes, inlined maintenance) and **stopped after three
  size failures at the same gate** (644 → 692 → 688 B; two consecutive-
  failure rule honored throughout). The remaining blocks are all
  design-required gates/sequences; cutting them would violate the spec
  the validator checks (notably the F4 "authoritative in-payload"
  requirement and the §3.1 ordering).

**Three variance options for the lead (none taken unilaterally):**

1. **Enlarge the code-mapping proof** — a new writer-safe mapping
   beyond `[0xEF10,0xF0E8)` (e.g., MOVING code into the 496 B OBJ1
   middle from its start `0xEEF8` buys 24 B — not enough; a bigger
   region needs a fresh T-425-class ownership proof).
2. **Authorize a two-phase payload** — phase-1 checks+remap+write+clean,
   phase-2 memcmp+restore (each fits), with a revised death-table
   window for the inter-phase RW exposure (the §3.3 S1 window becomes
   two rounds wide; the §4.7 minimisation claim is restated).
3. **Move the in-payload memcmp host-side** (the T-422 re-read) with a
   revised two-copy-verification argument (the TOCTOU/F5 trade is
   stated explicitly).

**What the validator should check:** the CONTRADICTION NUMBERS (the
688 B measurement, the 472 B span derivation from the T-425 map, the
216 B metadata overlap); that the quarantine is honest (no
`build/payloads/t433_swap_code.bin` exists, the oversize file's
manifest says DO NOT DEPLOY); and that no other artifact's green
depends on the payload's bytes. **The Tier-1 build chain cannot
complete (no deployable payload, no sitting-1 go) until the lead
picks a variance.**

Corrections made in the payload source while building (all applied,
none hidden): the undefined `refuse_common` label (assembler-emitted
self-branches — caught by disassembly); the `bl maintain` link
relocation (`bl` avoided, maintenance inlined — the proven-payload
pattern); the REQ+PEM blob overlapping the output/status words
(REQ narrowed to 32 B in the HDR gap; the PEM split 256+195 across
the writer-safe PLACE and OUT-spare spans); the destroyed straddle
compare (rewritten as `PA+451 > section_end`); the dead `cmp r1,#0`;
the record-elimination (the original is re-read from REQ+8).

## 4. The session driver (`t433_session_driver.py`)

- **Phases:** R0 → SCAN → GONOGO → REVERIFY → SWAP_R40 → SWAP_R60
  (pinned order) → REREAD → RESTORE → DOUBLEREAD. The menu verify
  (OK/CANCEL/power-off, §4.6) is the owner's step, never a driver
  round.
- **O1 fixed vs the T-427 driver:** the sweep payload stores full PA
  words; the driver logs `{full PA, pattern class, L1 idx}` per hit
  (pattern class derived host-side from the proven sweep output: PEM/
  B64 pairs at +27, R40 `&0xFFF==0x000`, R60 `&0xFFF==0x33E` — the
  derivation is fail-closed and its low-byte-only input provably
  fails it; the build report's deviation note records that no new
  payload bytes were added and the T-424/T-422 payloads are
  sha-pinned by reference, not rebuilt).
- **Fail-closed discipline:** `SESSION_APPROVED=False`, pinned go
  string, 30 s ceiling (strict), 4-word `write16` contract,
  COLDDATA refusal, `.brn` guard + C-3 re-guard wired through the
  proven tooling (read-only import, never edited).
- **`--simulate` 19/19 PASS** (the O1 low-byte-only mutant, the
  low-12 mutants and the refusal mutants all bite; the R60 test PAs
  were corrected to true low-12 `0x33E` — the initial `0x03E` data
  was a test bug that made the sweep's own R60 hits read as OTHER).

## 5. The gates (`t433_gates.py` — 36 PASS, 3 FAIL)

G1 (candidate: pins, sums, diff map, versions, gate matrix, mutants) —
PASS. G2 (descriptor XOR + WORD mutants) — PASS. G3 (PoC counts,
straddle with exact-boundary pass, low-12 mutants) — PASS. G6 (driver
fail-closed, O1, contracts) — PASS. G7 (manifest honesty: the STOP
status is recorded, overage documented, git-ignored) — PASS. **The 3
FAILs (G4 payload existence/decode, G5 remap order) name exactly one
cause: there is no size-fitting payload binary to decode** — they will
pass when the lead's variance yields a fitting payload (the order
check already proves the oversize source's remap sequence correct by
reading, pending the fittable binary).

## 6. What remains (the chain after this handoff)

1. **Lead picks a variance (§3)** → the payload is rebuilt and the
   G4/G5 gates pass on the fitting binary.
2. **Independent validation** (the lead launches it): byte/mode/span
   derivation + fresh address/base mutants (the T-431 M1–M8 family),
   with the §12.10 + D1–D11 regression.
3. **The critic** → the dry-run plan (the C2 visual criterion + the
   key-leave residual as GO-BLOCKING bench items; the owner's
   keypair commands; the outcome rows) → the owner's Tier-3 go.

**Grades:** candidate tooling — PASS (build + self-test green);
driver — PASS (simulate 19/19); gates — PASS except the contradiction
(G4/G5); swap payload — **STOP (spec-vs-bytes contradiction, reported
with measured numbers; the artifact is quarantined, not built)**.
*Offline, read-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record.*

---

## Artifact hashes (the handoff pins)

| Artifact | Location | SHA-256 |
|---|---|---|
| Unsigned candidate | `build/images/t433-unsigned.dat` | in `build/payloads/t433-manifest.json` |
| Signed data | `build/images/t433-signed-data.bin` | in `build/payloads/t433-manifest.json` |
| Swap source (quarantined image) | `build/payloads/t433_swap_code-OVERSIZE.bin` | `cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c` (688 B) |
| Candidate builder | `scripts/patches/t433_candidate_build.py` | — |
| Swap builder | `scripts/patches/t433_swap_build.py` | — |
| Session driver | `scripts/patches/t433_session_driver.py` | — |
| Gates | `scripts/patches/t433_gates.py` | — |
