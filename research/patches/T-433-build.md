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
> with a STOP manifest. (That sentence describes the **one-shot**
> payload only. The two-phase variance below made both phases
> buildable, and T-434 (Appendix D of the design) completed the
> driver; the grades at the end of this file carry the current
> numbers.) That is the design's own stop condition
> ("a contradiction between the design's spec and the bytes"),
> reported below with measured numbers and the three variance
> options for the lead. **Nothing in this report is represented as
> live-proven or deployable.**

## 1. What was built

| Artifact | File (committed) | Output (git-ignored) | Status |
|---|---|---|---|
| Candidate tooling (builder + verifier) | `scripts/patches/t433_candidate_build.py` | `build/images/t433-unsigned.dat`, `build/images/t433-signed-data.bin`, `build/payloads/t433-manifest.json` | **COMPLETE** (`--self-test` green; `build` green) |
| Swap payload, phase-1 (steps 1-6) | `scripts/patches/t433_swap_p1.s`, `scripts/patches/t433_swap_build.py` | `build/payloads/t433_swap_p1.bin` (472 B) | **COMPLETE** (fits; gates green on real-stream emulation) |
| Swap payload, phase-2 (steps 7-9) | `scripts/patches/t433_swap_p2.s` | `build/payloads/t433_swap_p2.bin` (472 B) | **COMPLETE** (fits; gates green) |
| Swap payload, one-shot (quarantined) | `scripts/patches/t433_swap.s` | `build/payloads/t433_swap_code-OVERSIZE.bin` (688 B) | **STOP (size contradiction, §3)** |
| Session driver | `scripts/patches/t433_session_driver.py` | — (driver file committed) | **COMPLETE** (`--simulate` 24/24, `--self-test` green) |
| Gates | `scripts/patches/t433_gates.py` | — (gates file committed) | **75/75** (every gate green incl. G6 two-phase emulation + tamper probe) |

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

## 3. The swap payload — STOP (one-shot) → two phases (lead's variance, option 2)

The one-shot §3.1 payload assembles **688 B** (157 ARM instructions +
literal pool, ending `0x40E4F1C0`); the proven writer-safe span admits
**[0x40E4EF10, 0x40E4F0E8) = 472 B** (T-425: `0xF0E8` starts the OBJ1
metadata writer `[0xF0E8,0xF114)`). **Overage 216 B** → quarantined as
`build/payloads/t433_swap_code-OVERSIZE.bin` (sha `cddd9610…9001c`),
manifest status STOP, **"DO NOT DEPLOY"**. The logic is complete and
branch-clean (disassembly: zero unresolved branches, zero `bl` — the
proven no-link-relocation pattern; the toolchain's relocatable-`.o`
extraction resolves `b` but leaves link relocations for `bl`, which is
why the maintenance is inlined and `bl` is absent fleet-wide).

**The two-phase variance (lead's option 2, T-433 — §3.1 splits at the
PoC-clean boundary):** the sequence becomes **phase-1** (steps 1-6:
guard, CPSR, pre-checks, record, one-bit remap, maintenance, 451 B
write, PoC clean, ending with the remap live) then **phase-2**
(steps 7-9: live-remap check → memcmp → bit-exact restore +
maintenance + verify). Per copy the driver runs **R40-P1, R40-P2,
R60-P1, R60-P2**. **Every phase-2 refusal after a passed live-check
restores first, then refuses (F0 memcmp-fail / F1 restore-fail); a
failed live-check refuses with no write.** The new death row **S6a**
(dies between the phases: remap live, hook restored, power-cycle
recovery, nothing armed, nothing flashed) is design §3.3's new honest
row; the inter-round gap is the seconds-wide inter-round interval
(T-429 eviction semantics apply inside it; an in-gap eviction fails
the phase-2 memcmp → the F0 restore + window-missed grade).

**Measured (assembled, disassembly-verified):** phase-1 **472 B** +
phase-2 **472 B**, each within `[0x40E4EF10,0x40E4F0E8)` (the T-433
builder's size/writer-safe FAIL-CLOSED checks green). Both are
branch-clean (zero unresolved `b`/`bl`, zero `bl`), guard-first (no
`msr` in the first 12 instructions), MCR-ordered per phase
(DCCMVAU→DSB→TLBIMVA→DSB→ISB), CPSR-family words exactly the
guard+exit class, tails present, layout-B caps verified (see §5).

**Fix pass (validator F1–F7, 2026-12-15 — all seven applied, the
quarantine preserved):** F1 the low-12 compare now compares the AND
result against `0x33E` (P1 R60 no longer refuses outright); F2 the
post-write clean recovers PA arithmetically (the r0-clobber spin
eliminated); F3 the OUT/REQ overlap removed (REQ narrowed to a 32 B
header in the HDR gap; the PEM split 336 B PLACE + 115 B OUT spare —
no pre-write store lands in the PEM span); F4 the §4.4 re-scope
(TTBR/TTBCR/DACR + stock-byte checks → driver-side pre-arm; the L1
original is payload-recorded at OUT+0x34 and phase-2 restores the
CONSTANT stock word while comparing the record against REQ+8 — no
record-restore remains anywhere; the L1 gate is no longer
driver-tautological); F5 O1 implements
the §4.2 rule exactly; F6 the cross-check is two-directional and
fail-closed; F7 `real_run` is wired through `run_round` and S6a is
reworded (inertness → UNMEASURED exposure, bounded unknown). The
gates now **execute the real instruction stream** with the gates' own
ARM interpreter (the hand-model is retired as evidence).

Corrections made in the payload sources while building (all applied,
none hidden): the undefined `refuse_common` label (assembler-emitted
self-branches — caught by disassembly); the `bl maintain` link
relocation (`bl` avoided, maintenance inlined — the proven-payload
pattern); the REQ+PEM blob overlapping the output/status words
(REQ narrowed to a 32 B header in the HDR gap; the PEM split
336 B PLACE + 115 B OUT spare, so no pre-write store lands in the
PEM span); the destroyed straddle compare (rewritten as `PA+451 >
section_end`); the remap-word base (idx<<20, not PA&~0xFFF);
the F1–F3 validator defects (low-12 compare, r0-clobber, OUT/REQ
overlap — all fixed and interpreter-proven); the record restored
(the original is payload-recorded at OUT+0x34; phase-2 restores the
CONSTANT stock word after comparing the record against REQ+8 — the
L1 gate is not driver-tautological and is tamper-evident).

## 4. The session driver (`t433_session_driver.py`)

- **Phases (design leg order, T-420 §2.2):** R0 → SCAN → REVERIFY →
  GONOGO (LAST among new-address reads) → SWAP_R40_P1 → SWAP_R40_P2
  → SWAP_R60_P1 → SWAP_R60_P2 (each copy's two phases sequential; the
  remap is live across the inter-round gap: the design's S6a state) →
  REREAD → DOUBLEREAD (the final stability double-read: both spans
  re-read once more, byte-exact + parse-valid, recorded — implemented
  in T-434; the sitting ends there; the RESTORE name is dead: restores
  happen per round inside the vehicles). Each swap round
  writes the 32 B REQ
  header (HDR gap) + the split PEM (336 B PLACE + 115 B OUT spare)
  before arming (the pre-arm discipline). The menu
  verify (OK/CANCEL/power-off, §4.6) is the owner's step, never a
  driver round.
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
- **`--simulate` 24/24 PASS** (the O1 low-byte-only mutant, the
  low-12 mutants and the refusal mutants all bite; the R60 test PAs
  are true low-12 `0x33E`).

## 5. The gates (`t433_gates.py` — 75 PASS, 0 FAIL)

G1 (candidate: pins, sums, diff map, versions, gate matrix, mutants) —
PASS. G2 (descriptor XOR + WORD mutants) — PASS. G3 (PoC counts,
straddle with exact-boundary pass, low-12 mutants) — PASS. G4
(both phases' binaries: ≤472 B, writer-safe, capstone decode, guard-
first, zero BL, tails) — PASS. G5 (DCCMVAU→DSB→TLBIMVA order in both
phases; CPSR-family words exactly the guard+exit class) — PASS. G6
(model-machine emulation: both phases end-to-end — phase-1 ends
PoC-clean with the remap live; phase-2 ends memcmp-exact + restored +
verified; F0 restores-first; not-live refuses with no write; every
address/base mutant bites) — PASS. G7 (driver fail-closed, O1,
contracts, two-phase order) — PASS. G8 (manifest: both phases' hashes,
sizes, spans; the oversize quarantine STOP preserved; PENDING; git-
ignored) — PASS.

## 6. What remains (the chain after this handoff)

1. **Independent validation** (the lead launches it): byte/mode/span
   derivation + fresh address/base mutants (the T-431 M1–M8 family),
   the §12.10 + target-11 two-phase check, and the D1–D11 regression.
2. **The critic** → the dry-run plan (the C2 visual criterion + the
   key-leave residual as GO-BLOCKING bench items; the owner's
   keypair commands; the outcome rows) → the owner's Tier-3 go.

**Grades:** candidate tooling — PASS (build + self-test green);
driver — PASS (simulate 24/24); gates — **PASS (75/75)**; swap
payload — **two-phase PASS (472 B + 472 B, each fitting, branch-clean,
model-emulated end to end)**; one-shot payload — STOP preserved as the
quarantined record (688 B, never placed, never sent).
*Offline, read-only. Report defects; do not fix. The lead owns
canonical grades and the Linear record.*

---

## Artifact hashes (the handoff pins)

| Artifact | Location | SHA-256 |
|---|---|---|
| Unsigned candidate | `build/images/t433-unsigned.dat` | in `build/payloads/t433-manifest.json` |
| Signed data | `build/images/t433-signed-data.bin` | in `build/payloads/t433-manifest.json` |
| Swap phase-1 binary | `build/payloads/t433_swap_p1.bin` | `60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed` (472 B) |
| Swap phase-2 binary | `build/payloads/t433_swap_p2.bin` | `66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4` (472 B) |
| Swap source (quarantined image) | `build/payloads/t433_swap_code-OVERSIZE.bin` | `cddd9610e63763c8709323627fee2698b70889f63a31091710c14a08f269001c` (688 B) |
| Candidate builder | `scripts/patches/t433_candidate_build.py` | — |
| Swap builder | `scripts/patches/t433_swap_build.py` | — |
| Session driver | `scripts/patches/t433_session_driver.py` | — |
| Gates | `scripts/patches/t433_gates.py` | — |

## Appendix — T-434 driver completion + hygiene (2026-12-15, XHF-681)

This report's hashes/sizes above now name the frozen file truth
(phase-1 472 B `60abdfb6…`, phase-2 472 B `66147bc2…`, gates 75/75,
simulate 24/24). **No payload bytes were changed by T-434.** The
driver now runs its full session for real (design Appendix D):
pre-arm slot table fixed (`desc_for(slot_va)`) with
`TableConstructionRefused → PREARM_REFUSE`; the `stock_pem =
owner_pem` placeholder deleted (stock PEM pinned, fail-closed);
`tests/t433-roundtrip.py` transports BOTH phases through
`wr_data_exact` with readback and drives `run_round` (no
re-injection, no direct-RAM reseed); the payload verdict is read at
OUT+0x24 with the real restore result recorded; `real_run` executes
R0 → SCAN → REVERIFY → GONOGO → SWAP → REREAD with
`classify_hits` on the harvested context and aborts on any non-1
verdict; §4.4 states the TOCTOU honestly (a quantified residual, not
a bound-by-low-12). Evidence: `python3 tests/t433-roundtrip.py`,
`python3 tests/t434_fake.py`, `python3 tests/t434-session.py`
(all offline, no camera). Nothing here ran live.
