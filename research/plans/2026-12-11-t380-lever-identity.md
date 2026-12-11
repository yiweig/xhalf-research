# T-380 — the lever-identity session plan (XHF-616): two sittings, one go, the proven read instrument

**Status: PLAN + DRIVER DELTA COMPLETE, PENDING VALIDATION AND CRITIQUE — nothing runs until the owner's go.**
**Tier 2 (the owner's routing: an already-proven class — the same vehicle, the same payload image, writes only to proven-safe targets, nothing left armed).**

## The question and why it matters

Finding F120 located the lever-review small-screen draw's fix-site candidate: the
`MSG_KEY_L2` arm's direct call to `PB_DrawFilmSimuFilter` with a zeroed buffer (the
`+0x1A0` gate fails → Provia). The fix design (T-379) is validated and rests. **The one
decisive unknown is which UI message the physical film lever produces — `MSG_KEY_L2` or
`MSG_KEY_SNAP2`.** If L2, the validated fix site is the review's draw (the build gate
closes); if SNAP2, the hunt continues on the SNAP2 side. This round resolves it cheaply
by reading the **persisted key byte** the lever/key thread stores at
`[*(0x40D65428)+0x6C]` (the store `strb r0,[sl,#0x6C] @0x401F1580`, with
`sl = *(0x40D65428)` — a slot deref).

## The instrument (the proven class — nothing new on the camera side)

- **The payload image is UNCHANGED**: code `f0f7174be63230cbfe37119d4918079e8e3eca190c0c5fce9cf208e0e6481849`
  (344 B, table VA `0x40E4F068`), example round `0efbf440c42074e2c598c4249c7e3b019af51c5542ad1fd7971f0d737a61ab79`
  — the same code that captured the T-371 round.
- **The driver delta** (@ `c27ab7d`, file SHA `632bff5b91a8923e0659a6905e02f4ad4ef8dee670594e2a8774d1d1031c7ba6`):
  two DEPENDENT rounds per sitting — **R1** the static slot read
  `(0x40D65428, 4, desc_for(0x40D65428))`; **R2** the dependent key-block read
  `(P+0x60, 16, desc_for(P+0x60))` with `P` = R1's captured slot word, built after R1's
  capture and BEFORE any R2 camera traffic, with the T-371-class fail-closed refusal
  (P null / misaligned / section absent / block crossing a section or 2^32 ⇒ INCONCLUSIVE,
  nothing sent for R2, slot restored, session closed). Both images 384 B (≤432, 16-B
  multiples). The `--sitting control|lever` tag affects only the log header and the output
  filename — nothing camera-facing differs.
- **Nothing is armed during the owner's actions.** The owner presses buttons with the
  camera unplugged, on battery; the reads happen only while tethered. The hook slot is
  restored+verified after every round; the read class has never wedged in five live
  rounds.

## The protocol (TWO sittings under ONE go, one day-of attestation)

**Sitting 1 — the positive control (the owner's requirement, same sitting as the lever read):**
1. With the camera UNPLUGGED, on battery: press a **known non-lever button** of your
   choosing (record which one — e.g. the playback or menu button).
2. Plug in. The driver (invoked `--sitting control`) runs the two reads and prints the
   slot word P and the key block.

**Sitting 2 — the lever:**
3. Unplug. Press the **film lever** (review the latest photo — the natural lever action).
4. Plug in. The driver (`--sitting lever`) runs the same two reads.

Then the lead maps both captured bytes offline through the source→key table
(`0x401F121C` / `0x40B18AF6`) and reports which message arm each byte names.

## The pre-declared outcomes

| # | Observation | Reading |
|---|---|---|
| 1 | The control byte reflects the pressed button (a non-lever code) AND the lever sitting's byte differs and maps to **MSG_KEY_L2** | **Candidate A confirmed as the review's draw** — the T-379 build gate closes |
| 2 | The control byte reflects the pressed button; the lever byte maps to **MSG_KEY_SNAP2** | **The hunt continues** (the SNAP2-side drawer — the data-installed blind spot) |
| 3 | **The control byte shows a USB-entry code** (the byte was overwritten by USB-mode entry) | **INCONCLUSIVE** — the method fails (the owner's pre-declared branch); report, no improvisation |
| 4 | The lever byte equals the control byte (the byte did not update on the lever press) | **INCONCLUSIVE** — the persistence assumption is suspect; report |
| 5 | Either byte is 0/garbage, or the driver's fail-closed refusal fires (P null/unmapped/section-crossing) | **INCONCLUSIVE** (fail-closed; nothing sent for the refused round) |

Outcomes 3–5 end the round with a report and no re-run; the interpretation table is
applied only on outcomes 1–2.

## The safety case and the standing rules

- The pins (the payload hashes + the driver @ `c27ab7d`, SHA `632bff5b…`) are stated in
  the session log **before each sitting** (the go-pinning rule). The proposed go string:
  **`OWNER-GO-T380-IDENTITY`** (substitutions before validation follow the re-pin +
  scoped re-confirmation path).
- The `.brn` guard runs at each sitting's session open; the day-of attestation (no
  `.brn` of any name; `EnablePTPAP.txt` at the root; the owner at the camera; Image
  Capture/Photos quit; `icdd` stopped) covers both sittings on the day.
- **Stop on any refusal or driver error — no patch-and-re-run.** The battery pull remains
  the (never-needed for this class) wedge escape. A power cycle after each sitting is the
  normal hygiene.
- Camera time: two sittings × about a minute each; between them, your two unplugged
  actions.

**Nothing runs until: the independent validation of this package, the plan-critic
review, and the owner's go with the day-of attestation.**
