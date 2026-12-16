# The alias-route dry-run sitting (sitting 1 of the swap phase, the seventh live sitting) — the session plan + the Tier-3 go request (2026-12-16)

**Status:** Rev 2 — the plan-critic's EDITS REQUIRED (F1–F6, prose-only; no pin or artifact
change) applied; the critic's pre-commitment: after F1–F6 the package is READY. The build
validated **PASS with corrections** (`d21368e`); the wrapper pin fix applied (`0cc351c`). **This plan is the Tier-3 proposal: NOTHING runs
without the owner's explicit go for this exact plan and its pins. The camera stays off and stock
until that go, with the owner at it.**

## The route, in the owner's own framing (binding on every statement)

**UNKNOWN as a sequence, composed of live-sampled parts:** the unused-slot map/unmap is C' x9
(masked, the same `0x124A` slot); the write plus line-wise PoC clean through an RW mapping of
Linux RAM is run-5 P1 (451 B, completed); the A7 D-cache is PIPT, so a same-attribute alias is
coherent. The novelty is the combination plus the alias VA — and the design removes the one step
common to both wedge hangs (the live entry's RW->RO restore): **the live Linux-window entry is
never written, in any round, by construction.** Not (a): run-5 P1 already survived the same
maintenance classes on the live entry after its remap STR — low information for a sitting's
wedge risk. **The contingency (the owner's own, qualified to the leg): if the ALIAS LEG wedges — stop,
record, and option (b), his remap+restore discriminator, comes back to him as its own decision.
A READ-leg wedge is NOT (c)'s test result — it leaves the alias class untested (INCONCLUSIVE)
and (b) still held (the run-5 warm-pop precedent keeps the unexplained wedge class in scope
for any leg).**

## The pins (the go's coverage; any camera-side change voids the go)

| Artifact | Pin |
|---|---|
| **The alias swap payload** | `e30892594ca5d1b3537a9fdc27959423bd3ffdf9ade74989a61b2eba13150249` (464 B, `build/payloads/t440_alias.bin`) — per invocation: install alias (`L1[0x200] = (idx<<20)|0x15406` from the shared `0x3F004800` slot literal) -> the C'-shaped quintet (`DCCMVAU, DSB, TLBIMVA(0x20000000), DSB, ISB`) -> the bounded-slice write via the alias VA -> the line-wise PoC clean (`DCCIMVAC`) by alias MVA -> `DSB/ISB` -> clear alias (STR 0) -> the same quintet -> **the alias-zero read-back, F1 the loud abort on any failure**; ends cleared — no round ever ends with the alias installed |
| **The verify payload (REUSED UNCHANGED — the T-437 leg)** | `1b6877c5052e99c6ae0f820e01e9fee409cd73c2b39ed3b11b316fe9c8f82eda` (316 B, `build/payloads/t437_verify.bin`) — zero MCR, never remaps, read-only through the stock mapping; the alias payload preserves its record semantics (`OUT+0x34 == REQ+8`, validated V5). **Load-bearing: a slice's status 1 is NOT content proof — the verify + the REREAD are; no SWAP_OK without VERIFY** |
| **The session driver** | `afe0182d5a6572d32da573625b62ed5b5df8702f842c1f414239ba1bfbd8c1d7` (`scripts/patches/t440_session_driver.py`; the go string `OWNER-GO-T440-DRYRUN`) — the T-437 read legs (R0/SCAN/REVERIFY/GONOGO/REREAD/DOUBLEREAD) reused unchanged; the alias leg: the **pre-arm alias-slot zero read before any table write** (fail-closed on any non-zero), the per-round **read-only live-slot invariant** (aborting `SWAP_LIVE_SLOT_FAIL`), the driver-side compensations for the two disclosed payload-budget deviations (`check_pa_window` refusing `pa+451` straddles; `make_req_slice` refusing `length<=0` — refusal mutants gated) |
| **The imported T-437 driver (delegated by the T-440 driver; now WRAPPER-PINNED)** | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` (`scripts/patches/t437_session_driver.py`) |
| **The live wrapper (the only entry point; the invocation pin)** | `fc7047c113c4becfe98fa3bafcadccf3cdc320852abc32fc8f85182c9a407c5c` (`scripts/patches/t440_live_wrapper.py`) — the pre-flight enforces **the complete seven-file pin set, fail-closed BEFORE the link**: the alias `e3089259…`, the verify `1b6877c5…`, the T-440 driver `afe0182d…`, **the imported T-437 driver `90330acd…`** (the validation's correction 1, fixed @ `0cc351c`), the candidate tooling `606f629b…`, the resigned-stock candidate `866dbd8d…`, the sidc tool `5cc2c9b5…`; then `link.reconnect(...)` -> `real_run(mod, io, link, owner_pem)` — the reconnect is part of the pinned invocation; the new session log states every SHA before the first round |
| **The candidate tooling** | `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` (`scripts/patches/t433_candidate_build.py`) |
| **The candidate (SIGNED — the owner's signature; unchanged from every prior sitting)** | `866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92` (`build/images/t433-resigned-stock.dat`) — the two-directional offline verify re-run in the sitting's pre-flight (PASS vs `owner_pub.pem`, the required refusal vs the stock key) |
| **The sidc tool (read-only, wrapper-pinned)** | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` (`tools/h12/sidc-payload.py`) |
| **The superseded payloads (retained as the census's failing reference / the retired route)** | the frozen `60abdfb6…`/`66147bc2…` (the ICIALLUIS-class reference the decode gate FAILS) and the T-437 slice `0414a294…` (the real-ISB live-entry route, retired by this alias route — the live entry is no longer written at all) |

**The pin arithmetic (the critic's F6): 7 wrapper-enforced files + the wrapper itself = the
8 package pins of this go.** Transitively covered: the vehicle payloads (the read/sweep/HDR/
DER/B64 images) pinned by SHA inside the pinned driver; the stock-PEM constants it carries;
the L1 map evidence (`a3a49196…`, the absent-range claim's source).

## The validator's corrections, carried (validation §11, binding on this plan's statements)

1. **The wrapper pin set is COMPLETE** (the fix @ `0cc351c`): all seven pins enforced pre-link,
   the imported T-437 driver included.
2. **The wrong-PA / mismatched-attribute safety is cited from DECODE, not emulator mutants** —
   the emulator catches those classes only as exact-word drops (F0/E1), not hardware behaviour;
   the load-bearing evidence is the decoder-verified store census and entry-value construction.
3. **The REQs are driver-only:** the payload alone has no `len>0` and no slice-straddle check
   (the disclosed budget deviation) — the driver's compensated refusals are the sole gate, and
   their refusal mutants are gated green.
4. **The alias-zero-after-round rests on the payload's own read-back** (the F1 path); the
   driver's live-slot invariant is a live-only second layer, not an offline proof.

## The sitting's shape (the legs and the round composition)

**R0 -> SCAN -> REVERIFY -> GONOGO -> SWAP(alias) -> REREAD -> DOUBLEREAD** — the validated order
unchanged; every read leg identical to the six prior sittings — **the vehicle and the leg logic
live-proven through GONOGO in runs 1–6 (and the composed T-426 sitting); the REREAD/DOUBLEREAD
legs' first live execution follows the completed swap leg** (their targets exist only
post-swap). **The SWAP leg is the alias route: 16 composed rounds — 8 per copy (2 pre-arm read
rounds + 3 swap RunRounds + 3 invariant read rounds); 4 alias-payload armed pops (A1/A2 x 2
copies) + 2 verify pops.** **The armed-pop count is UNCHANGED from the T-437 structure: 4 alias pops + 2 verify pops = 6
total (the T-437 shape: 4 slice pops + 2 verify pops); the class NEW, the per-pop risk
UNKNOWN; the +6 invariant read rounds net-new.** Each swap round is
self-contained (the S6a property): install -> write -> clean -> clear -> read-back — **no round
ends with the alias installed, and the live entry is never written in any round** (the three-layer
gate: the decode census — no store with any live-slot base; the emulation — zero stores to any
live slot, zero live-VA write attempts; the driver's per-round read-only live-slot invariant).

**The refusal map (the named exits):** the read legs unchanged (R0->10, SCAN->7, REVERIFY->9,
GONOGO->8, REREAD->9, DOUBLEREAD->9); the alias leg's own exits, **split by token**: the DRIVER's pre-arm refusals (the alias-slot
non-zero; the descriptor-mapping refusal) -> `PREARM_REFUSE`/`SWAP_PREARM_FAIL` -> **rc 6, no
swap round armed**; the PAYLOAD's in-image refusals -> `SWAP_REFUSED` -> **rc 5** (E1: the alias
pre-check refusal, no table writes; F1: the clear's read-back non-zero — the loud abort, the
driver aborts, the power cycle clears); a dropped write -> the VERIFY's F0 -> **rc 5**; the
per-round live-slot invariant -> `SWAP_LIVE_SLOT_FAIL` -> **rc 5**; the SHA/restore failures ->
**rc 5**;
the in-round fault -> the power-cycle/battery-pull recovery (**a model claim**, T-430 §3.4,
consistent with the five observed recoveries). **Any refusal, abort, pre-arm mismatch, or
restore failure = STOP — no patch-and-rerun in the sitting** (the owner's standing rule); the
drivers lock fail-closed. **THE WEDGE PROTOCOL (the owner's standing rule): if the sitting
WEDGES, record EXACTLY which round and phase it hit (from the log's last lines — the leg, the
round index, the pop: which copy, A1 or A2, the op) and STOP — no re-run that night; the
recovery the power-off/battery-pull; the round+phase the datum for the wedge record — and if the wedge is in the ALIAS LEG, option
(b) returns to the owner as its own decision (a read-leg wedge instead leaves (c) untested,
INCONCLUSIVE, and (b) still held).**

## Step 0 — the priming, the owner's offline preparation, and the button card (ALL UNCHANGED from the sixth sitting's plan)

The owner's keypair and signing flow, the candidate's identity (container version 2.00.07,
stock-sourced content — even a completed install would be a stock reinstall), the card state
(the signed candidate as `D:\FPUPDATE.DAT` + `EnablePTPAP.txt` at the root; **no
`.brn`/`firmware*` of any name anywhere**; the genuine stock file NOT on the card), the priming
sequence (power on -> the update menu -> OK at eStage=1 -> ~20 s -> the expected refusal screen),
**the eight-step button card, the forbidden presses, the O-VIOL split, the go-blocking bench
items (the detach landing, the C2 visual criterion, the key-leave `+0x44` residual), the outcome
table (the design's §8, 16 rows), and the standing conditions (the day-of attestation, the
3600 s host kill, the `.brn` ban, the no-opening rule, the drivers locked fail-closed
afterward, any camera-side change voids the go)** — all carried verbatim from
`research/plans/2026-12-16-dryrun-sitting1.md` (the sixth sitting's plan), which this plan
supersedes ONLY in its SWAP leg and its pins. If any statement here conflicts with that plan's
priming/card/outcome sections, that plan's text governs and this plan's conflict is an error to
report.

**The sixth plan's statements RETIRED for this sitting (the critic's F3):** (a) the 3600 s
kill's "~93 rounds" justification — the kill stays 3600 s (the owner's standing statute),
restated for THIS sitting's composition (the read legs + the ~16-round alias leg); (b) the S6a
inter-phase residual (the remap live across inter-round gaps) — OBSOLETE: the alias leg has NO
inter-round table state at all (no round ends installed; the live entry never written); (c) the
"first live round = the first hardware proof of the session flow" split — RETIRED: the session
flow is live-proven across six sittings; **the first live alias pop is the first hardware test
of the ALIAS CLASS itself**; (d) the M3/M4/C-3 bench residuals — SETTLED live in runs 2–6 (the
handle value, the silent-arm proof, the reconnect path all ran live repeatedly). **The bench
items that REMAIN: the detach landing after a completed swap leg (never yet observed live —
every prior sitting ended at or before the swap leg), the C2 visual criterion, the key-leave
+0x44 residual.**

## Sitting 2 — NOT licensed by this go

Its own Tier-3 go, after this sitting's result: fresh power-on, re-prime, re-swap, verify,
confirm, install — **the candidate's content pinned at THAT go as an install decision.**

## The evidence trail

The T-440 alias build (`9f7b4ca` + `research/patches/T-440-alias-build.md`, the 117-gate suite) ·
the T-440 independent validation (`d21368e` + `research/validation/T-440.md`, 96 + 39 checks,
the four corrections) · the wrapper pin fix (`0cc351c`) · the T-439 alias design
(`b713838`, validated in `research/validation/T-438-T-439.md`) · the T-438 wedge execution diff
(`1510622`, the corrected split: P2 hung having written nothing; the correlate PROVISIONAL n=3) ·
the wedge-analysis package critique (`182447c`, E1–E7 applied) · the inherited sitting
apparatus: the T-430 design rev2 (the outcome table), the T-435 button-card census, the T-437
sitting plan (the priming, the card, the statutes). **Nothing here is live-proven for the alias
class: the offline PASS covers the build as designed, not silicon (validation V6) — the wedge
cause UNKNOWN; the first live alias round is the test.**

---

*The ask — **OWNER-GO-T440-DRYRUN: your Tier-3 go for the seventh dry-run sitting, the alias
route, on these exact pins** — the alias payload `e3089259…` (464 B) + the verify `1b6877c5…`
(316 B, reused unchanged) + the driver `afe0182d…` + the imported T-437 driver `90330acd…` +
the wrapper `fc7047c1…` (all seven pins enforced pre-link); the candidate `866dbd8d…` (your
signature) + the tooling unchanged. **The risk in your own framing, accepted with eyes open:
UNKNOWN as a sequence, composed of live-sampled parts** (C' x9; run-5 P1's write+PoC through an
RW mapping; PIPT same-attribute alias) — with the live entry never written, the one step common
to both hangs removed by construction, and the validator's four corrections carried above. **4
alias pops + 2 verify pops = 6 total — the count UNCHANGED from the sixth sitting (4 slice + 2
verify); the class NEW; the per-pop risk UNKNOWN; 16 composed rounds (+6 net-new invariant
reads); the wedge cause UNKNOWN either way. THE WEDGE PROTOCOL STANDING: a wedge records the exact round + phase (the copy, A1
or A2, the op) and STOPS — no re-run that night; the recovery the power-off/battery-pull
(in-RAM only, nothing flashed; the power-cycle recovery a model claim). If the ALIAS LEG wedges: option
(b) comes back to you as its own decision — a read-leg wedge instead leaves (c) untested
(INCONCLUSIVE) and (b) still held.** The sitting: the button card's eight steps
(unchanged), a NEW log, the day-of attestation, you at the camera, the 3600 s kill, the stop
conditions, sitting 1 only, NO INSTALL under any outcome, the only flash path the forbidden
O-VIOL engine firing. Your go for this sitting, on the day you choose.*
