# T-367 — the snapshot round plan (the owner's GO 2026-12-08 §2; plan + validation → the owner's go)

**Task:** T-367 (Linear `XHF-600`) · **Author:** research lead · **Date:** 2026-12-08
**Status: PLAN — the round runs only on the owner's explicit go plus the day-of attestation.** The payload (T-367's artifacts) is validated separately (T-368/XHF-601); this plan is validated alongside it before the go request.

**Inputs:** the owner's direction §2 (the priority list, verbatim below); the T-367 payload design (@ `eae8c70`); the T-363 read set (the 68-B rank decider + the confirmatory reads); the T-364/T-365 CodeSentry register map (the MMIO citations and exclusions); the T-361 elimination (the wedge cause); the provisional mechanism (XHF-594/S77).

---

## 1. The round's question

**Read the live state that decides the route:** (a) the CodeSentry configuration as the camera runs it — the regions, the masks, the enable — closing the T-365 scoped negative and confirming/refuting the provisional mechanism's fence line; (b) the 68-B rank decider — which dispatch slot the live view actually uses; (c) the confirmatory descriptor/table reads. **The pre-declared outcome of record: whether each planned write target — the window wrapper, `0x413D2014`, element 25's slot `0x413D2180` — lies inside or outside each live region.**

## 2. The session (~5 minutes host-side; the owner at the camera)

The driver (`scripts/disassembly/t367_read_driver.py`, the go string **`OWNER-GO-T367-SNAPSHOT`**): 12 invocations of the generalized read payload, per the validated arithmetic (2465 B total):

| Round | Address | Length | What it answers |
|---|---|---|---|
| R1 | `0x413B5B94` (the global) | 4 B | the descriptor pointer |
| R2 | `[0x413B5B94]` (the live descriptor) | 64 B | **the 68-B rank decider: `[desc+0x20]` — which slot the live view draws through** |
| R3–6 | `0x413D1C28` (the CommBtPair descriptor) | 1376 B | the 27-callback copy incl. element 4 @ `+0x3EC` and element 25 @ `+0x558` |
| R7–8 | `0x413D228C` | 576 B | the 23-pointer sibling descriptor |
| R9–10 | the sibling bases `0x413D2504/0x413D2550/0x413D259C/0x413D2640/0x413D21F4` | 320 B | the per-menu callback copies |
| R11 | `0x40D7BCE0` (the OSD context) | 64 B | the layer/geometry block |
| R12 | **the CodeSentry configuration** `[0x10015873, 0x100158A0)` + the alias `[0x3F00F840, 0x3F00F850)` | 61 B | **the regions, the masks, the enable — the fence line** |

**The MMIO discipline carried:** the status/ack registers `[0x10015800]` and the hit addr/info are **EXCLUDED** (the ack-by-write semantics; no held reader of the status; the fence-line answer needs the region registers only — all cited firmware-read by the dump handler `FUN_400052D8`).

Each invocation: the table-typed payload image written + verified → the merged-gadget publish pop → the payload pop (read-only; the counter guard; the descriptor checks; the byte copy) → the capture → the slot restore + verify. Fail-closed at every gate.

## 3. The pre-declared outcomes

- **(a) The fence line:** the region registers' live values vs the loader's registered pair (slot 0 `[0x40001820, 0x40D5EFD1)`, slot 1 `[0, 0x951)`) — **whether each planned write target lies inside or outside each live region**:
  - the window wrapper spans `[0x40E4E900, +432)` — if OUTSIDE every region (the expected reading, matching the T-361 W-target CLEAN): **the mechanism's fence confirmed; the data-pointer route's wrapper is installable-by-fence**.
  - `0x413D2014` and `0x413D2180` (the descriptor slots) — if OUTSIDE every region: **the W-data round proceeds per the owner's §3** (the same-value compare-then-store to element 25's slot); if INSIDE any region: **STOP AND REPORT — the data-pointer route needs rethinking.**
  - The masks/enable: whether the CPU's write mask is permissive or restrictive on each region — the mechanism's live posture (the hit→hang delivery remains UNKNOWN either way; this round reads the layout, not the response).
- **(b) The rank:** `[desc+0x20]` — if `0x404E05DC` (the FSIM-preview): **Rank 2 confirmed as the live dispatch**; if another VA: the confirmatory reads identify what it is and the rank decision re-opens with the data in hand.
- **(c) The confirmatory reads:** the descriptor copies' live values vs the T-363 static map; any divergence reported as observed.
- **Anything else** (a read fails; the payload refuses; the guard rejects): fail-closed stop, the log preserved, the report as observed.

## 4. The standing rules

The owner's go + the day-of attestation (the scratch card: `EnablePTPAP.txt` at the root, no `.brn`); the owner at the camera; no ops `0x1021–0x1026`; no writes to `[0x000,0x400)`; Image Capture/Photos quit, `icdd` stopped; fail-closed before and after; **read-only: no stores outside the payload's own output area — the gates prove it**; the battery pull as the escape if anything hangs (the read payload class has never wedged — stated, not assumed). A wedge at any round stops the sequence.

## 5. What this plan does NOT do

No writes to any target (the W-data round is its own plan/go, decided by THIS round's fence-line reading); no CodeSentry disable/reprogram (the parked new-risk-class route); no fix work; no unplug arc; nothing past the read set.

## 6. For the validator (the plan's check alongside T-368)

(1) The 12-round list vs the T-363 read set and the T-367 arithmetic — nothing missing, nothing extra; (2) the MMIO exclusions carried (the status/ack out; the region registers in with the `FUN_400052D8` citations); (3) the outcomes' routing matches the owner's §2/§3 verbatim; (4) the write targets' inside/outside test is the declared outcome of record; (5) the standing rules restated.

---

> **Dated reading addendum 2026-12-09 (the owner's GO message; a READING change only — no payload or driver change):**
>
> **(1) THE MECHANISM TEST added to the outcomes:** classify `0x4043B580` (the address
> that wedged) against the live configuration read by R12.
> - **Inside a region whose CPU write mask restricts writes, with the unit enabled:**
>   the CodeSentry mechanism is **CONFIRMED as the fence** (the hit→hang delivery still
>   UNKNOWN).
> - **Outside every region, or a CPU-permissive mask, or the unit disabled: the mechanism
>   is REFUTED or weakened — STOP AND REPORT before any W-data planning** (the
>   data-pointer route's safety argument rests on it).
>
> **(2) THE CONTROL BYTE `[0x10015860]` — the exclusion is DELIBERATE and answered:**
> R12's range starts at `0x10015873`, so `[0x10015860]` (the updater's `0x22` set/clear
> byte) is **not read**. The exclusion follows the MMIO discipline: **the only held-image
> accessor of `[0x10015860]` is the UPD's read-modify-write** (`0x4006AC8C ldrb / |= 0x22
> / strb` then `&= 0xdd`) — there is **no held-image pure reader** whose behavior
> establishes read-safety (the dump handler `FUN_400052D8` reads `+0x873` and
> `[0x10015880..0x100158A0)`, not `+0x860`), and the register's own semantics (a control
> byte whose bits the updater sets and clears) make a read-side perturbation plausible.
> **The "enable" this round reports is `[0x10015873]` — the region enable mask — which
> IS inside R12's range and IS read.** `[0x10015860]`'s role (a global/unit-level control
> the updater toggles around flash operations) remains PROVISIONAL from the static bytes;
> if the fence-line reading needs it, the resolver is a future round with a cited reader
> or the datasheet.

---

> **Dated outcome record 2026-12-09 (ATTEMPT 1): INCONCLUSIVE — the payload refused fail-closed; zero bytes captured; the camera safe throughout. THE GO IS SPENT.**
>
> The round ran three times under the go `OWNER-GO-T367-SNAPSHOT`. Run 1 crashed host-side
> at an invalid f-string in the driver's refusal print (before the status could be
> reported); run 2 read the status at the wrong window word (untouched memory, reported
> `0x0`); run 3 read the true payload block `[0x5a5a0002, 0x000000e0, 0, 0]`. Every
> invocation: R1's image written and read back PASS, the gadget pop and the payload pop
> fired, the hook slot restored+verified, the camera responsive. The payload ENTERED (its
> counter consumed), ran its checks, and REFUSED `0xE0` — the fail-closed design held: no
> read outside the declared table, no wedge, no write outside the output area.
>
> **Root cause (the bytes):** the payload's two pre-walk sanity checks compared the CONTENT
> of `L1[0]` against the TTBR0 register VALUE `0x3F00404A`, and `L1[0x10]` against `0x21` —
> a category error (register value vs table content). Live, `L1[0]` is a fault entry, so
> the checks were unsatisfiable and every round refused before the walk. **The validation
> gap:** the gates harness hand-placed `0x3F00404A`/`0x21` in its fake L1 to satisfy those
> same checks — 22/22 gates green while the payload could never run on-camera. A harness
> that synthesizes memory to satisfy the payload's assumptions validates nothing about the
> camera; the fake L1 is now loaded from the held live dump
> (`research/captures/l1-map-complete.json`).
>
> **The fix (commit `aceb6f5`):** (1) ONE grounded pre-check — `L1[0x3F0] == 0x3F006401`
> (the F101-validated L2 coarse-table pointer from the held live map); the per-entry
> descriptor checks (unchanged) remain the walk's safety mechanism. **New payload: code
> 344 B, SHA `f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849`, table VA
> `0x40E4F068`, example round 384 B, SHA
> `0efbf440c42074e2c598c4249c7e3b019af51c5542ad1fd7971f0d737a61ab79`.** (2) Gates 22/22
> with the new payload against the held-map emulator. (3) The driver's per-round seed now
> CLEARS the status/count words and acceptance requires the counter advanced past the
> seed AND status==1 AND the payload's own count == the declared total (the stale-success
> hole closed). Self-test 12/12.
>
> **The sealed package's payload hash changed (`854a8f96…` → `f0f7174b…`), so
> `OWNER-GO-T367-SNAPSHOT` no longer covers the exact artifact. No further live
> invocation without (a) the scoped re-validation of the changed payload (T-369,
> independent) and (b) a FRESH owner go naming the new hashes.** None of the pre-declared
> outcomes (the fence-line classification of `0x4043B580`, the rank decision at
> `[desc+0x20]`, the write targets' inside/outside status) was tested — zero bytes were
> captured. The mechanism test and the `0x10015860` exclusion statement recorded above
> stand as static claims, untested live.

---

> **Dated go record 2026-12-09 (THE FRESH GO — the round's authorization):** `OWNER-GO-T367-SNAPSHOT2-F0F7174B`, pinned to:
> - the payload code SHA-256 `f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849` (344 B; table VA `0x40E4F068`);
> - the example round SHA-256 `0efbf440c42074e2c598c4249c7e3b019af51c5542ad1fd7971f0d737a61ab79` (384 B);
> - **the driver at the re-pin commit `dc974f3` (driver file SHA-256 `5ee7192a9120f5ebcd3777d2aa246b83691761d4a4c38cbb4b8f760e5bb27721`), stated in the session log before the first round.**
>
> The day-of attestation (re-attested 2026-12-09): `EnablePTPAP.txt` at the card root, no `.brn` of any name; the owner at the camera; Image Capture and Photos quit; `icdd` stopped.
>
> **The new standing rule applies (AGENTS.md, the S78 process note, XHF-600): any change to the payload or the driver after this go VOIDS it — including host-side-only fixes: stop, fix, validator re-confirmation, fresh go. The re-pin commit `dc974f3` is the last change to either before the round; commits after it touch documentation only. On any payload refusal or driver error: STOP — no patch-and-re-run.** The 12-round list, the declared read set (2465 B), the MMIO INCLUDED/EXCLUDED split and every pre-declared outcome are unchanged.
