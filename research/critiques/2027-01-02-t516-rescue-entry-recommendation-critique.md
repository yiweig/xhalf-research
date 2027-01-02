# T-516 (XHF-774) — Plan-Critic Adversarial Review of Built-in Rescue Entry Study Recommendation

**Date:** 2027-01-02  
**Role:** Fresh-context `plan-critic` (Tier 0 offline read-only adversarial critique; zero Linear writes, zero `firmware/` modifications, zero builds, zero edits to existing reports/scripts).  
**Target Under Review:** `research/recovery/2027-01-02-rescue-entry-study-recommendation.md` (SHA-256 `fe68b3875f4e0f9782084b40ad3c473f06e19bf434f5e47fc81fd32f949a9d3b`).

**Primary Evidence & Reference Inputs Checked (all read-only, SHA-256 recorded):**
- `research/recovery/T-512-spboot-recovery-feasibility.md` (`6b9d068ef54b8cf01db345c781363eeedf7c7423a877143c27799dc5d126a9c4`)
- `research/recovery/T-513-rescue-entry-designs.md` (`130b879576733e5e99ab0d502858c9d26c4638a741f501eea0ee801304f3db04`)
- `research/recovery/T-514-forced-load-and-interrupted-flash.md` (`b43fb12bdffcf5f03845c0480ca786c46bb33432eab0424ec43e35c3c1d18c8e`)
- `research/validation/T-515-rescue-entry-validation.md` (`050e24c6e7736a2d35debc52ad46e76aca7bdae093057247905bafdf98cdc38f`) + `tests/t515-rescue-entry-validation.py`
- `research/plans/2027-01-01-t510-raw-stage1-session-plan.md` (`71d96cd392694c15f92c661a718e4b46a673e26026c02e4241f94da847839a0e`; frozen commit `e482b4aa9285f34c5b303cd25bc733e173de06ff`, T-511 `CONVERTED READY` at `HEAD = 5325e7b`)
- Direct read-only byte spot-checks against `firmware/extracted/pa0-page-composed-2026-12-05.bin`, `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, `research/recovery/T-465-rescue-path-verification.md`, `research/recovery/T-486-ondemand-spboot-entry.md`, `research/captures/f100-discriminator-2026-12-03.txt`, `research/captures/2026-12-30-uart-boot2-6word-bypass-rescue.log`, and `research/validation/T-508-raw-stage1-flash-readiness.md`.

---

## Verdict: **EDITS REQUIRED**

The lead's **core strategic recommendation** — *proceed with the frozen `T-510` RAW Stage-1 package (`239519df…`) first, without flashing or bundling a pre-Stage-9 rescue entry* — **holds cleanly under adversarial scrutiny**. However, **4 blocking accuracy/premise issues (`E1`–`E4`)** must be corrected before presenting the one-page summary to the owner so that no false premise, mis-cited code path, over-graded chain, or understated hazard reaches a Tier-3 decision.

---

## Blocking Issues (`E1`–`E4`) — Must Be Fixed Before Presenting to the Owner

### `E1` — Silent Boot-Model Conflation (`PA-0 Direct` vs `UPD First-Stage`) Across §§1 and 4 + Omitted Mid-Burn Calibration-Loss Hazard

**Defect:** The draft switches silently between the UPD first-stage boot model (`PA-0 -> UPD -> APP`) and the PA-0 direct boot model (`PA-0 -> APP`) across §§1 and 4, creating an internal contradiction and false reassurance on `T-510` mid-burn safety:

1. **§1 bullet 1 states four UPD-only claims unconditionally as `CONFIRMED`:**
   > *"Clean pre-APP state: `L1[0]` maps PA-0 (`0x0001D406`), CodeSentry disarmed by UPD `0x400874E8(0)` at `0x4000F1C8`, HW timer ch3 cleared by UPD `0x4007A840`, GIC IDs 0..223 quiesced..."*
   - **Primary-byte & live-capture conflict:** `0x0001D406` exists in UPD (`0x40000694`, `0x400007EC`) and APP (`0x4000186C`), **never in PA-0** (PA-0 maps `L1[0] = 0x3F006001` via L2 table `0x3F006000`). More importantly, live captures on **this unit** point to **PA-0 direct APP load** rather than UPD first-stage: `research/captures/f100-discriminator-2026-12-03.txt` recorded NAND header `+0x1C` (`fw1Size`) = `0x00E38400` (Main APP, not UPD `0xA2A00`), `+0x42 = 0x3828`, `+0x44 = 0x3FA3`; and the Dec-30 live UART capture (`2026-12-30-uart-boot2-6word-bypass-rescue.log`) printed PA-0's `3VNAND0` (`0xDC74` + `0xDC1C`) immediately followed by APP's `cksum: da0e != 8e05` / `can't recovery` / `(1)ASSERT:load failed` / PA-0 `Entering SP-Boot`, with zero UPD output.
   - Under **PA-0 direct boot**, UPD never runs before `0x40000200`: `L1[0]` is `0x3F006001` (still maps PA-0 cleanly), CodeSentry and HW timer ch3 are off only by **hardware reset default (`PROVISIONAL`)** (PA-0's own 16-timer clear `0x2D0..0x30C` is skipped on cold boot `[0x10000838]==0` per T-465 §4.3 — supported empirically by Dec-30 live rescue), and PA-0 `0x47C/0x480` masks peripheral IRQs with `VBAR=0` (PA-0's safe null table).
   - Conversely, under the **UPD first-stage model**, §1 omits T-465's `INCONCLUSIVE` IRQ-vector caveat (`VBAR=0x40000000` pointing at uninitialized APP vectors) from §1's feasibility conditions (leaving only a terse fragment in the top block).
2. **§4 overclaims `CardUpdate`'s `+0x42` mid-burn protection for `T-510` and omits the volatile `H:/IBACKUP` wipe hazard:**
   > *"...guarded against mid-burn interruption by `CardUpdate`'s `+0x42` transaction guard (`T-514`)."*
   - **Boot-model omission:** T-514 §0 / §4.3 explicitly separates the two models: under PA-0 direct boot, `+0x42` mismatch drops into Window B `SPBoot>`; under UPD `:DEF_FW*`, it stops in UPD `cmd>` + USB ISP (not `SPBoot>`); and under UPD `:MB_FW1`, `+0x42` is skipped completely (hitting the 48-block `thrMboot` `b .` hang).
   - **No-false-confidence omission:** Citing `+0x42` in §4 as reassuring mid-burn protection for `T-510` without repeating T-514's **confirmed calibration-loss hazard** right alongside it hides the worst consequence of a mid-burn power cut: any power loss after Phase 4 Disk A/B format permanently wipes the 21 per-camera calibration/user files (`COLD.BIN`, `DEFTPXL0/1.BIN`, `LSCIQ.BIN`, etc.) sitting only in volatile RAMDisk `H:/IBACKUP` — even if `SPBoot>` is reachable.

**Required Fix:**
- In **§1 bullet 1**, explicitly present both boot models (noting live captures favor PA-0 direct while T-465/T-514 analyze both): under PA-0 direct (`L1[0]=0x3F006001`, `VBAR=0` safe null table, CodeSentry/ch3 off by hardware reset default `PROVISIONAL` + Dec-30 live precedent); under UPD first-stage (`L1[0]=0x0001D406`, UPD `0x400874E8(0)` / `0x4007A840` / GIC IDs 0..223 quiesced `CONFIRMED`, with T-465's `VBAR=0x40000000` IRQ-safety caveat `INCONCLUSIVE`).
- In **§4**, qualify the `+0x42` guard statement with both the boot-model split (PA-0 direct -> Window B `SPBoot>`, UPD `:DEF_FW*` -> UPD `cmd>`, `:MB_FW1` -> skips `+0x42`) **and** the explicit caveat that a mid-burn power cut after Phase 4 still permanently destroys the 21 calibration files in volatile `H:/IBACKUP`.

---

### `E2` — False `PA-0 0xAF00` / `0xAC4C(0x53)` Cold-Boot Premise in §2 + Undisclosed Testing Gaps & Misstated Trigger in §5 (Design B)

**Defect (two linked Design B errors):**

1. **False citation in §2 (table & Pick paragraph):**
   - The draft states: *"PA-0 itself already calls `0xAC4C(0x53)` pre-APP!"* and *"Design B's PA-0 `0xAC4C` RTC bridge is already called by PA-0 `0xAF00` pre-APP, avoiding the GPIO clock-gate hazard"*.
   - **Direct byte-level refutation:** An exhaustive direct-branch census of PA-0 shows `0xAF00` (`0xAED8 -> 0xAC4C(0x53)`) has exactly **4 callers**:
     - `0xB84`: **dead** (`0xB80` wrapper has 0 callers across PA-0/UPD/APP, T-465 §4.2);
     - `0x302C`: inside `0x2FFC`, executed **only on warm reset (`[0x10000838] != 0`)**, never on cold boot (`[0x10000838] == 0` branches `0x2CC beq 0x324 -> 0x418 -> 0xD9C`);
     - `0x1340`: executed **only on PA-0 load failure** (`0x132C bne 0x1340`);
     - `0x1330`: executed **only after `0xBA4` returns `0`**, which **never executes on PA-0 direct APP boot** because APP `+0x200` (`0x40000200 -> 0x40000338`) never returns to `0x5208`!
   - **Verified cold-boot site to substitute:** Direct disassembly of PA-0 `0xD9C` proves the RTC bridge *is* exercised unconditionally on **every** cold boot before media loading via a **different** call chain: **`0x0DC8 bl 0xAEA4 -> 0xAEB0 bl 0xAC4C(0x59)`** (reading `RTC[0x59]` for the `0xB7` boot-reason test at `0x0DD4`), and UPD never writes a disabling clock-gate mask to `[0x10000060..0x6C]` (and even re-enables `[0x10000980]=1` in `0x40069374` on `[0x10001300]==0`).
2. **Incomplete Design B test-on-purpose plan & misleading trigger mechanism in §5:**
   - §5 states: *"set `RTC[0x48..0x49]=(0xA5,0x5A)` via volatile PTP/UART write -> power-cycle -> confirm `SPBoot>` opens and clears `RTC[0x48..0x49]` -> `j 0x40000200` -> stock UI -> menu-revert via `V3`."*
   - **Unreported coverage hole:** Writing `RTC[0x48..0x49]` externally and manually power-cycling tests **only** battery-backed RTC retention and the entry-verifier receiver (`0x40000340 -> 0x400006C8`). It does **NOT** test:
     - the `thrMboot` failure trigger stub `[0x4000F270, 0x4000F28C)` / `0x4000F33C` (nor calling `0x40057484` inside `thrMboot`),
     - the `[0x1000003C] = 1` hardware warm-reset store, OR
     - whether `[0x1000003C] = 1` clears CodeSentry (`0x10015000`) or which PA-0 `[0x10000838]` arm it enters.
   - **Misstated trigger mechanism:** Calling this a *"volatile PTP/UART write"* is inaccurate on two counts: (i) UART `rtcreg` is unavailable on a healthy sealed camera (same catch-22 as Design C Step 0), and (ii) `RTC[0x48..0x49]` is behind the indirect `[0x10000980..0x1000098C]` RTC bridge (not a direct RAM word), so writing it over H12 PTP requires designing, validating, and getting **Tier-3 owner approval for a new ARM payload class** that calls `0x40057484(0x48, 0xA5)` / `0x40057484(0x49, 0x5A)` (hardware RTC register writes, outside previously proven read-only/RAM-only H12 classes).

**Required Fix:**
- In **§2**, replace the `0xAF00`/`0xAC4C(0x53)` citation with the actual unconditional cold-boot call **`0x0DC8 -> 0xAEA4 -> 0xAC4C(0x59)`** (plus note UPD does not clock-gate the RTC bridge).
- In **§5**, explicitly state that the external-RTC-write + manual-power-cycle test exercises only the **verifier receiver + RTC retention** and leaves the **`thrMboot` trigger (`0x4000F270`/`0x4000F33C`) and `[0x1000003C]=1` warm reset completely untested live**; and describe the external write accurately as requiring a new Tier-3 H12 ARM payload invoking `0x40057484` (not a generic volatile RAM/UART write).

---

### `E3` — Factual Misstatement of Frozen `T-510` Delta Scope in §4

**Defect:** §4 states:
> *"Frozen `T-510` (`239519df…`) has zero boot-path edits (`flash_gate.py` exit `0` `VERDICT: PASS`), zero cave, zero `.bss`, and **only 5 Stage-29 `.text` instructions in `ViewCB_RawData` (`0x4049F0C8`)** — which only run after UI boot when the shutter is pressed..."*

**Primary-evidence refutation (`T-510 §2`, `T-508`, `T-509`):**
1. Frozen `T-510` (`239519df…`) modifies `282` bytes across `10` contiguous runs — not "only 5 Stage-29 `.text` instructions": it also modifies **`V1`** (`0x400009A0`, `'6'->'7'`, below `0x20000`, updating `+0x42` to `0x3896`), **`V3`** (`0x40486228`, Stage 29 `SetupMenuVersionUpCheck`), Stage-29 expected sum `0x40000BA4` (`0x9677->0x91E9`), container correction word `0x1FC`, and the 256-byte `V` signature `[0x09E1D16A, 0x09E1D26A)`. (Both `V1` and `V3` are already live-proven on silicon in `T-500`.)
2. Of the 5 `RAW-1..RAW-5` Stage-29 `.text` edits, **only 2 lie inside `ViewCB_RawData` (`[0x4049F0C8, 0x4049F2EC)`)**: `RAW-1` (`0x4049F1D8`) and `RAW-2` (`0x4049F1E8`). The other **3 instructions** — `RAW-3` (`0x4051F254`), `RAW-4` (`0x4051F450`), and `RAW-5` (`0x4051F604`) — lie inside the built-in raw saver **`0x4051F210`** (whose only stock direct caller is `0x4051F77C`, plus `RAW-2` from `ViewCB_RawData`; still shutter-only and never executed on boot).

**Required Fix:** Correct §4 to state accurately that frozen `T-510` (`239519df…`) has zero boot-path code edits (`flash_gate.py` exit `0` `VERDICT: PASS`), zero cave, zero `.bss`, carries live-proven `V1` (`0x400009A0`) + `V3` (`0x40486228`) (from `T-500`) + Stage-29 sum/container sum/RSA signature, and adds 5 shutter-only Stage-29 `.text` edits (`RAW-1..RAW-2` in `ViewCB_RawData` `0x4049F0C8`, `RAW-3..RAW-5` in raw saver `0x4051F210`).

---

### `E4` — Over-Graded End-to-End Context-1 Stock-Reinstall Chain in §1 Bullet 4 (`CONFIRMED` vs `PROVISIONAL`)

**Defect:** §1 bullet 4 states:
> *"Allowing stock SD reinstall: Patching RAM `V3` (`0x40486228: 0xE3530006 -> 0xE3530000`, Stage-29 sum `0x40000BA4: 0x9677 -> 0x9671`), `cachef`, `j 0x40000200` -> stock UI -> standard SD `FPUPDATE.DAT` reinstall (**`CONFIRMED`**)."*

**Why this violates `AGENTS.md`:** `AGENTS.md` requires an end-to-end chain to carry the weakest grade of its links. Bullets 2 and 3 immediately above it rightly grade 14.9 MB `uartld` throughput/overrun and full-OS boot under the 3-field RAM-only override (`[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, `[0x3F000044]=0x0000`) as **`PROVISIONAL`** (never run live; Unicorn stopped at `thrMboot` Hook 3 and did not emulate ThreadX/UI/`CardUpdate`). Only the `V3` patch bytes/Stage-29 delta (`-6`) and stock-UI `V3` menu reinstall (`T-500`) are individually `CONFIRMED`; the combined `RAM-uploaded stock + 3-field override + V3 -> stock UI -> SD reinstall` chain is **`PROVISIONAL`**.

**Required Fix:** Split the grade in §1 bullet 4 explicitly: `V3` patch/Stage-29 delta and `T-500` stock menu reinstall `CONFIRMED`; full boot from the 3-field RAM-only override through stock UI to `CardUpdate` `PROVISIONAL`.

---

## Non-Blocking Notes (`N1`–`N5`) — Worth Sharpening or Carrying as Caveats

1. **`N1` — Stage-2 Catch-22 Resolution Path in §6 Is Passive:** §6 bullet 2 suggests resolving Design C's `PROVISIONAL` pre-APP GPIO clock-gate risk *"if we ever do open the camera at Context-1 `SPBoot>` in the future."* Because a healthy camera has no on-demand Context-1 `SPBoot>` entry (`T-486`), waiting for an unrelated Stage-9 brick or forced failure is not an actionable Stage-2 plan. Worth sharpening §6 to name the real Stage-2 choices: (a) keep Stage 2 off the boot-to-UI path too if feasible, (b) investigate offline which specific bit(s) in `[0x10000064..0x6C]` gate Group 0 / Group 5 GPIO (and whether Design C can prove them already enabled or safely enable them), or (c) fall back to Design B (whose RTC bridge `0xAC4C` is already executed on every cold boot at `0x0DC8 -> 0xAEA4`).
2. **`N2` — Design C False-Positive Recovery (`§5`) Verified Sound (Worth One-Line Checksum Explanation):** Direct byte check confirms stock `0x40000340` is `0xEB000135` (`bl 0x4000081C`), `< 0x20000` (outside Stage 9 `[0x20000, ...)` and `+0x44` `[0x40000, 0xE38400)`), and `j 0x40000200` never re-checks `+0x42` (only PA-0 `0x5208` / UPD `0x4000F270` checked `+0x42` before calling `+0x200`). Adding a 1-phrase note to that effect (and noting `V3` is already flashed in the `V1+V3` test image, so no extra RAM `V3` patch is needed) strengthens §5.
3. **`N3` — Chunked `uartld` Wall-Clock Time (~21.6 min Raw vs ~22.6+ min Chunked):** The top block and §1 cite `~21.6 min` (`14,910,464 / 11,520 = 21.57 min` raw wire time), whereas `T-512 §7.1` notes `~22.6 min` for 29 verified chunks (`28 × 512 KB + 0x38400 B`) including the mandatory 2 s idle exit per chunk (plus `chksum` turnaround). Clarifying `~21.6 min raw / ~22.6+ min chunked` avoids underestimating recovery time.
4. **`N4` — Frozen `T-510` Provenance Detail:** `e482b4aa9285f34c5b303cd25bc733e173de06ff` is confirmed exact (`git rev-parse e482b4a`), and `git status` confirms `T-510` and `firmware/` are untouched. Worth citing the full 64-hex SHA of the signed image (`239519dfb2a6de8f0cc963cc79cc880a4911894502edec711810b890748fe3d0`) and noting that `T-511` (`5325e7b`) already recorded `CONVERTED READY` on `e482b4a`.
5. **`N5` — Source-Doc Errata Cross-Links (`T-512` / `T-513`):** The draft cleanly incorporates all 5 `T-515` corrections into its own prose, but `T-512` (`[0x400006C4, 0x40000720)`, `0x401EB2F8`) and `T-513` (`0x6977` "magic", Step 0 PTP peek, Step 1 "zero other mods") still contain the uncorrected text on disk. Recommend adding a 2-line errata note at the top of `T-512`/`T-513` pointing to `T-515` before committing so future fresh-context readers cannot pick up stale caveats.

---

## Confirmed Strengths (Holds Cleanly Under Scrutiny)

- **Core risk-trade-off conclusion (`Proceed with T-510 first; do NOT flash or bundle a rescue entry`) is sound:** Any pre-Stage-9 edit at `0x40000340` (`MODEL_BASIS`, `flash_gate.py` exit `3` `INCONCLUSIVE`) executes on every cold boot *ahead* of `SPBoot>` and adds an unrecoverable pre-`SPBoot>` failure mode that `T-510` does not currently have. Even against the strongest counterargument ("what if `RAW-1..RAW-5` crashes on capture?"), `T-510` already covers that cleanly via power-cycle without shutter press -> stock UI -> Phase B `V3` menu revert (`R-SHOT-HANG`).
- **All 5 `T-515` validation corrections were faithfully carried into the synthesis:** `P2-08` pre-APP clock-gate catch-22, `V1+V3` requirement in any stock-test image, `[0x400006C8, 0x40000724)` cave bounds, `0x6977` 1 ms prescaler, and `0x401EB2F8` USB-vendor loader identity.
- **Exact numeric, address, and check-count fidelity across `T-512`..`T-515`:** Check counts (`38/37/29/33 PASS, 0 FAIL`, 12/12 mutants), Design A2/B/C footprints and `+0x42` deltas (`40 B / 0x38BE`, `120 B / 0x383F`, `84 B / 0x3137`), Design C normal-boot delta (`6` insns, `1` MMIO load, `0` stack writes, `~199 ms` hold), 3-field RAM-only override (`[0x3F00000C]=0x01000000`, `[0x3F00C530]=0x01000000`, `[0x3F000044]=0x0000`), `V3` (`0x40486228`, Stage-29 `0x9677 -> 0x9671`), CodeSentry 2-region T-364 correction, `thrMboot` `0x700` B stack, and T-514 Windows A/B/C & 10-phase `CardUpdate` sequence all match primary reports and binaries.
- **Completeness & safety compliance:** Includes a plain `"What was NOT emulated or tested"` block near the top, answers all 5 required one-page items plus Parts 1–3, keeps frozen `T-510` untouched under HOLD (`git status` verified), and contains zero bench procedures, pin-shorting instructions, or hardware-faulting recipes.
