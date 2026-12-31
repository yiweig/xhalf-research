# Batched V1+V3 proving-flash live session plan and Tier-3 go proposal (2026-12-31)

**Status:** REV 1 — submitted to `plan-critic` gate (not yet ready for owner go; HOLD stands on all hardware/card actions). T-483 flash-readiness review complete (`READY WITH CONDITIONS`, 175 PASS / 0 FAIL @ `e2dae30e73fee67965d6dcd85ea4ec56c5dc9d1c`); T-485 op-3 header-write chain traced (`PASS`, 48/48 @ `89e392eaa4fa5b31a1a7fa603e0ea0ac62dca673`); T-483 flags/op-3 addendum PASS (`132 PASS, 0 FAIL` @ `df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0`). All are offline-only; none authorizes deployment by itself. **Tier 3 — HOLD stands on all camera, SD card, and flash actions.** Nothing in this plan runs, and no image or `EnablePTPAP.txt` is copied to any SD card, until the owner gives an explicit go on this plan and its exact pins, plus the day-of attestation on the day of the sitting, with the owner physically at the camera. The camera stays off and stock until then.


> **TOP RISK FLAG — THE UNRECOVERED "NEITHER" BOOT-HANG CLASS (T-483 `research/validation/T-483.md` @ `e2dae30`):**
> If the candidate passes the **stage-9 entry verifier** (expected on V1+V3: stage-9 sum and expected word are both unchanged `0x8E05`) but later fails a **`thrMboot` stage sum** (stages 11/23/28/29/32 — UART TX prints `stg%d chksum err` then CPU enters **`0x4000F290: b .`** infinite self-loop) or the **final whole-APP checksum check** against NAND header `+0x44` (`+0x48` if flags bit 1 set) (**`0x4000F35C: b .`** infinite self-loop; sentinel `0x12345678` reset request still hangs), **NEITHER power cycle, NOR `SPBoot>` UART console, NOR H13 recovers it** under any validated route today:
> - power cycle re-runs stage 9 (passes) and re-enters the same `b .` hang;
> - `SPBoot>` is entered **only on stage-9 entry-verifier failure** — never from `0x4000F290` or `0x4000F35C`;
> - H13/card route does **not** trigger because NAND load already succeeded and handed off to APP before the hang (`0x100040B4..B8 == 0` also disables the cold-boot button bypass), and the standing `.brn` ban forbids `.brn` cards anyway.
>
> **This is a brick-class risk with no validated software rescue in the project today** — distinct from the Dec-30 `SPBoot>` rescue the owner previously accepted (which worked only because Dec-30 failed at stage-9 entry: `cksum: da0e != 8e05`). **Owner must explicitly accept this specific "NEITHER" risk at this go — or decline/defer the flash.** Scope context (not minimization): all three changed APP bytes (`0x9A0`, `0xBA4`, `0x486228`) lie outside `.bss` and outside unverified D-band (`>=0xE68880`) ranges (so D-band input bytes are 100% byte-identical to stock); all six expected words match recomputed sums (`175/175` fresh checks); and Sitting-2 live proved this exact stock FW1 updater wrote its computed `checksum2` to NAND header `+0x44` (`0x3F000044` live read `0x8B36` == Sitting-2 computed `0x8B36`). A "NEITHER" hang therefore requires either a physical NAND write mismatch in a checked band or the updater failing to write `+0x44 = 0x3F9D` (op-3 handler now statically traced in APP by T-485, independent Unicorn re-verification in T-483 addendum).

**Owner authorization scope requested (one batched go, one sitting):**
1. Phase A — key-swap (proven T-443 volatile RAM class) and install of ONE signed candidate image (`V1+V3` proving candidate) via the camera's own `MENU → Firmware Update` menu path.
2. Phase B — cold-boot the installed candidate from NAND, prove on the rear LCD that the V3-patched version gate is executing by offering genuine stock `2.00` (reaching the `2.00 -> 2.00` confirm instead of stock's `OlderVer` refusal), and complete the menu revert to **genuine stock `2.00`** in the same sitting. **No key-swap and no UART needed for Phase B in the nominal path** (reboot clears the RAM key-swap; genuine stock is signed by Fujifilm's own key).
3. Phase C — post-revert boot and normal-function check on genuine stock, plus an optional read-only version-gate negative control.
4. Conditional fallback ONLY on the pre-declared stage-9 entry-verifier `SPBoot>` trigger in §9 (narrow stored-word `0xB94` mismatch with silicon `<computed>` == `0x8E05` — NOT `thrMboot` or `+0x44` hangs, which have no `SPBoot>` rescue). Opening the rear for `C2/C3` access is authorized **only if that exact §9 trigger fires and the owner elects to proceed under this go** — never during Phases A–C nominal flow.

**What this go does NOT license:** any second modification image; any mod×mod reflash (e.g. flashing candidate over candidate after a revert without a fresh Tier-3 go); installing any image other than the two exact hashes pinned below; any `.brn` file on any SD card at any point (H13 `.brn` recovery is NOT staged or pre-authorized here — it would be a separate explicit owner emergency decision); vendor PTP ops `0x1021–0x1026`; writes to `0x1027` window offsets `[0x000, 0x400)` (the COLDDATA record); any live test of payloads beyond the pinned T-443 key-swap wrapper.

---

## 1. What was NOT emulated or tested (read first — plain list of unmodeled assumptions)

1. **No full camera or updater emulation.** The candidate image was built, signed by the owner offline, spliced, and checked with static byte analysis, `flash_gate.py`, and (T-483) Unicorn 2.1.4 emulation of the version-gate slice and signature checks. **The full on-camera FW1 updater was not emulated end-to-end:** NAND page/erase writes, wear/bad-block handling, power-management behavior during the ~5-minute burn, and post-flash NAND header state transitions are NOT modeled by software here.
2. **`+0x42` and `+0x44` are written by the on-camera updater's op-3 handler (now statically traced end-to-end in APP, T-485), not stored as bytes in `FPUPDATE.DAT`; boot final check consumes `+0x44` (or `+0x48` by header bank flags).** Expected values are `+0x42 = 0x3823` and `+0x44 = 0x3F9D`. T-483 pinned APP updater `0x405EF200..0x405EF5A8` computing them via byte-sum helper `0x40057D40`; T-485 (`research/disassembly/T-485-op3-header-write.md` @ `89e392eaa4fa5b31a1a7fa603e0ea0ac62dca673`, 48 PASS / 0 FAIL) traced the callback chain **inside APP**: setter `0x405EF86C` stores NAND driver object into `*(0x413E4684)`; descriptor `+0x60` = dispatcher `0x400BD434` (registered at `0x400BD608`) → jump table index 3 → stub `0x400BD4F0` → handler `0x400C808C`. Final call args (T-485 correction to T-483's `r2` note): `r0=3` (op), `r1=[sp+0x20]` (size `0xE38400`), `r2=[sp+0x18]` (bank index — FW1 caller `0x405F03D4` passes index `0`), `r3=sl=checksum1`, `[sp]=checksum2`. Handler `0x400C808C` unpacks `sl=checksum1`, `r8=checksum2` and performs read-modify-write of the `0x4000` reserved-header page: index-0 arm **`strh sl,[r4,#0x42]`** (`checksum1 → +0x42`) and **`strh r8,[r4,#0x44]`** (`checksum2 → +0x44`) (index-1 arm writes `+0x46`/`+0x48`), commit `0x400C7394` writes header sectors. Independent Unicorn re-verification of this chain in T-483 addendum: `research/validation/T-483-flags-addendum.md` @ `df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0` ([report](https://github.com/yiweig/xhalf-research/blob/df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0/research/validation/T-483-flags-addendum.md); `132 PASS, 0 FAIL`, script SHA-256 `d149b6e9438adb832e1b4b4c09bd0280220dec9a1b79889daf085ad353a4ed53`). Still NOT executed on real silicon here: low-level `[dev+0x30]` NAND programming, and dynamic split (`0x405EF204..0x405EF230`) pinned to `0x40000` numerically by stock `0x3828` ground truth. Mitigating live anchor: Sitting-2's updater on this unit wrote `0x8B36` to NAND `+0x44` (live readback == Sitting-2's computed `checksum2`). **If `+0x44` still mismatches on boot (`final chksum err`), the result is the unrecovered `0x4000F35C` "NEITHER" hang — NOT `SPBoot>`.**
3. **Key-swap persistence and USB detach behavior are assumed from Sitting-2's live precedent** (2026-12-17: T-443 wrapper rc=0 → unplug → camera detached to shooting screen with swapped RAM key still active → menu install succeeded). We assume `MENU → Firmware Update` staging, RAM key-copy initialization on cold boot from NAND, and USB detach landing behave the same on this hardware state. Pre-declared checks below catch deviations before the engine fires.
4. **Screen appearance and button timing are code-mapped and Sitting-2-proven, not captured live for this exact image.** Both the install confirm and the revert confirm display **`2.00 -> 2.00`** (major.minor only; the rev digit `7` vs `6` is NOT shown on the confirm line). The **only** discriminator between candidate and stock on a card is the **host-verified SHA-256 of the card's `FPUPDATE.DAT`**, never the screen text. The exact English wording of the `OlderVer` refusal screen (`0xF6000032` / Fail drawer path) has not been live-captured — we pre-declare its observable property: **does NOT reach the `2.00 -> 2.00` confirm (`eStage=2`)**.
5. **UART `SPBoot>` assumptions (only relevant if §9 triggers):** static T-465 analysis found no active software watchdog timer at the `SPBoot>` prompt under the first-stage boot model, but **IRQ safety at the prompt remains INCONCLUSIVE (T-465)**; 8N1 framing is not byte-programmed in the PA-0 page (115200 baud is confirmed, 8N1 live-proven on Dec 30); prompt entry for V1+V3 only occurs naturally on a boot verifier/gate failure — there is **no proven on-demand key combo to enter `SPBoot>` on a healthy boot**, and this plan **never** deliberately corrupts flash or RAM boot tables to force entry. H13 / `.brn` does **not** apply to a post-load APP crash and does **not** apply to NAND load that succeeds and hands off (`0x100040B4..B8 == 0` disables the cold-boot button bypass on this unit; rescue notes).
6. **Post-load APP crash is NOT covered by H13.** The owner explicitly stated he understands H13 does not cover a post-load APP crash and accepts UART rescue if needed. This candidate changes **zero `.bss` bytes, zero code caves, zero UPD/first-stage bytes, zero header bytes (outside the `0x1FC` correction word)** and only ONE immediate byte in the version-check function — so normal boot/init/UI paths are byte-identical to stock — but that is a static argument, not a live guarantee.
7. **Unicorn emulation limits and unmodeled boot links (T-483):**
   - **Flags-path `0x404861B4` (`ModelErr`) update beyond T-483:** lead static trace showed all three menu callers pass flags with bit `0x20` set (`r2 = 0x2b` at `0x40486B88` or `0x2f` at `0x40498ECC`/`0x40499040` → `r5 = r2` at `0x40485F28`), so `0x404861B4 tst r5,#0x20` takes the `ModelErr` pre-check branch on every menu call — which skips `ModelErr` to decision tree `0x404861F8` iff parser 4th out byte `[r4,#0xa] != 0` (parser sets it `=1` iff candidate's `HW_KC36D10_B0` string at header `+0xE` matches literal `"HW_KC36D10_B0"` via `0x40059228` — **identical for stock and candidate** since V1 only changes `'6'→'7'` earlier in `v2.0x00.0x06`) **AND** `r6` (= parser return `r0` = `minor | (major<<16)` = `0x20000` for `(2,0)`) `!= 0` → `bne 0x404861F8` taken. Independent Unicorn emulation by validator addendum `research/validation/T-483-flags-addendum.md` @ `df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0` ([report](https://github.com/yiweig/xhalf-research/blob/df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0/research/validation/T-483-flags-addendum.md); `132 PASS, 0 FAIL`, script SHA-256 `d149b6e9438adb832e1b4b4c09bd0280220dec9a1b79889daf085ad353a4ed53`) emulated **full gate `0x40485F08` through return (all 5 early environment flag checks + parser `0x405AE6E4` + `ModelErr` block + decision tree)** on real stock/candidate strings for flags `0x2b`/`0x2f`: stock code gives stock `(2,0,6)` → `rc 1 (8,5)` (`OlderVer`) and candidate `(2,0,7)` → `rc 0 (0,0)`; V3 code gives stock `(2,0,6)` → `rc 0` and candidate `(2,0,7)` → `rc 0`; HW-string mutant (`0x9AE`) and parser-failure mutant hit `ModelErr` `0x404861D0` with `rc 1 (8,6)` (proving ModelErr block really runs in normal path and is skipped in positive runs); address/base/branch mutants (`#7` on `(2,0,7)`→1, wrong-address patch `0x40486224`→1, rev-load `[r4,#9]→[r4,#8]`→1, branch invert→`(8,6)`) all bite.
   - Parser `0x405AE6E4` was pinned statically and (in the addendum) emulated on the real format `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0\0` → `...0x07...`; stores `[r4+7]` major, `[r4+8]` minor, `[r4+9]` rev at `0x40486134..0x4048613C`), not executed in Unicorn. Menu caller state machines (`eStage` transitions, `FW_TEMP.DAT` copy) and pre-install verify (`0x40583FC0`) were not executed end-to-end in Unicorn; ThreadX↔Linux IPC bridge PROVISIONAL (T-405).
   - `thrMboot` Unicorn validation used the documented RAM-leg model substitution (`[0x40000E98]=0xE38400`) rather than the real beyond-limit NAND callback, stubbed D-band helpers (`0x4002A7BC`, `0x4002AB54`, `0x4002ABD0`, `0x4002A9E8` — D bands start `>=0xE68880` outside APP slice; stock anchor implies 0 mod 2^16 contribution and this candidate's D-band bytes are byte-identical to stock), and stubbed `hook+4` cache/MMU config. Low-ROM `0x4E34` modelled. External BL stubs in Unicorn are listed in `research/validation/T-483.md`.
8. **Hardware/electrical assumptions for UART fallback:** assumes the Dec-30-proven `C2/C3` pad mapping and Bus Pirate 6 wiring remain correct on the reassembled camera and that the owner can open the rear, keep `PCB SD CARD BD` (battery contacts + SD slot) and rear LCD/top-plate flexes connected and battery secured, and lift all probes before flashing. Not electrically re-verified since Dec 30 reassembly.

---

## 2. Exact pins (full-length SHA-256 — any camera-side change voids the go)

### 2.1 Image pins

| Artifact | Path | Size (B) | Full SHA-256 |
|---|---|---|---|
| **THE SIGNED CANDIDATE (install content — the only mod image this go licenses)** | `build/images/t482-v1v3-proving-signed.dat` | 165,795,434 | `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4` |
| Unsigned candidate (reference only — **NEVER put on any card**) | `build/images/T-469-v1v3-proving-t482-candidate.dat` | 165,795,434 | `f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7` |
| **GENUINE STOCK (revert content — byte-identical stock container)** | `firmware/original/2.00/FPUPDATE.DAT` | 165,795,434 | `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` |
| `flash_gate.py` (pre-flash floor script identity) | `scripts/images/flash_gate.py` | — | `57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0` |

**Candidate byte content vs stock (CONFIRMED by T-482 dual verification, subject to T-483 fresh-code confirmation):**
- Signed candidate vs stock differs in **exactly 260 bytes**: four byte positions outside the trailer —
  - container `0x08FE46C0` = APP `0x9A0` (VA `0x400009A0`): **`0x36 ('6') → 0x37 ('7')`** (V1 — candidate `FFSD_BRN` string `...v2.0x00.0x06...` → `...v2.0x00.0x07...` → parsed `NewVer.rev = 7`);
  - container `0x08FE48C4` = APP `0xBA4`: **`0x77 → 0x71`** (stage-29 expected-word LSB: `u32LE 0x00009677 → 0x00009671`; builder-recomputed expected word only);
  - container `0x09469F48` = APP `0x486228` (VA `0x40486228`): **`0x06 → 0x00`** (V3 — instruction word `0xE3530006 cmp r3,#6` → `0xE3530000 cmp r3,#0`);
  - container `0x1FC` (`0x1FC..0x200` correction word; byte diff at `0x1FC` `0xC0 → 0xCB`) — container additive sum over `[0, 0x09E1D16A)` is `0`;
  plus **256 bytes in the V slot `[0x09E1D16A, 0x09E1D26A)`** (`V` SHA-256 `57985a4054034ce243f643db840fd9dca3940328d3b4715ea738d54f248e2015`, owner's RSA-2048 signature over `[0,T) ‖ [T+0x100,T+0x500)` with `T = 0x09E1D16A`, verified under `owner_pub.pem` and refused under stock key / wrong key / torn V).
- Six expected stage words at VAs `0x40000B94..0x40000BA8` (stages `9, 11, 23, 28, 29, 32`): **`[0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757]`** (stock has `0x9677` at stage 29 — only stage 29 changes). Updater-written NAND header fields expected after install: `+0x42 = 0x3823` (`0x3828 + 1 (V1) − 6 (stage-29 word LSB at 0xBA4 < 0x40000)`), `+0x44 = 0x3F9D` (`0x3FA3 − 6`).
- **Untouched:** UPD / first stage, container header `[0, 0x1FC)`, HDR1/HDR2/HDR3, DRAMPar3v, all non-V trailer bytes, boot-check/verifier code, and APP `.bss` (zero `.bss` diff vs stock file; no caves anywhere).
- `flash_gate.py` on the **exact signed hash** `579872bb…`: **exit `0`, `VERDICT: PASS`** (verbatim output in §10 Appendix A; V slot is explicitly in gate `SANCTIONED`, zero INCONCLUSIVE items). Unsigned hash also exit `0`. T-469 `verify` exits `1` on signed image solely on its own internal `P10_trailer` rule (requires whole trailer == stock's signed trailer); documented in T-482 report, builder unedited — `flash_gate.py` is the authoritative floor for V-slot sanction.

### 2.2 Key-swap wrapper and all runtime dependency pins (full length, re-verified 2026-12-31)

The wrapper (`scripts/patches/t443_live_wrapper.py`) checks its own embedded 10-file `pins` dict fail-closed **before opening USB**. Below are those 10 files **plus** the transitive files read at import/run time by T-443's `real_run` path that are outside `wrapper.pins` — all pinned by the plan and all checked fail-closed by the lead's read-only `scripts/patches/t482_session_preflight.py` (SHA-256 `691eeeac90eb0e3a1cbc483c409309c822222ebde110a7456d4abc74f316ec3d`):

| File | Role | Full SHA-256 |
|---|---|---|
| `scripts/patches/t443_live_wrapper.py` | Wrapper entry point (calls `D.real_run` import path; enforces 10 pins pre-link) | `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85` |
| `build/payloads/t443_slice.bin` (468 B) | `lr`-clean key-swap slice | `03ca7e22149e5e9d86d9c22fac9c711800662fd85a2a002853e410bc06198629` |
| `build/payloads/t443_verify.bin` (324 B) | Verify payload (`memcmp` proving owner key in RAM) | `7d57610cd00a88a82b7baaf5bb18de104b71fc62a44cbe941c38bce6c13e2ada` |
| `scripts/patches/t443_session_driver.py` | T-443 session driver (`real_run`) | `b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8` |
| `scripts/patches/t437_session_driver.py` | Delegated T-437 driver imported by T-443 | `90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152` |
| `build/payloads/t422_read_code.bin` | Read vehicle | `79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2` |
| `build/payloads/t424_sweep_code.bin` | Sweep vehicle | `468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f` |
| `scripts/patches/t433_candidate_build.py` | Candidate tooling | `606f629b68c4e40a2c66b989b5389a739198245311ac4490d01b8f44fec8d6bd` |
| `build/images/t433-resigned-stock.dat` | Resigned stock reference | `866dbd8d6282f62ffb2de8c33daf83035d96583f5b307ca48d6d6d30da021d92` |
| `tools/h12/sidc-payload.py` | SIDC tool module | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` |
| `owner_pub.pem` (451 B) | Owner **public** key (pinned bytes — what the wrapper swaps into RAM key slots) | `14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608` |
| `tools/h12/sidc-write.py` *(supplementary)* | `PtpUsb` transport loaded via `_load_writer()` | `136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c` |
| `firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem` *(supplementary, 451 B)* | Stock Fujifilm public key (`load_stock_pem`) | `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` |
| `research/captures/l1-map-complete.json` *(supplementary)* | L1 map JSON loaded by T-437 driver at import | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` |
| `build/payloads/t424_example_hdr.bin` *(supplementary, 40 B)* | Sweep pattern HDR template (also internally SHA-pinned by `load_sweep_inputs`) | `71ebc24a89ee16abf53b12d8a3f694fb3adb488d64a001f599c2e2adcc5d2b12` |
| `build/payloads/t424_example_der.bin` *(supplementary, 24 B)* | Sweep DER pattern (internally SHA-pinned) | `1bdfab9a657d2ef25ff540bef938b0fb78808ee5f95b611df832f4f589d570b8` |
| `build/payloads/t424_example_b64.bin` *(supplementary, 32 B)* | Sweep B64 pattern (internally SHA-pinned) | `21c53cc2da50ff3fb1421a608026d76b71a286006dde0f28e8a965eadff42bdf` |

**Go token and `SESSION_APPROVED` handling (exact):**
- Committed `t443_session_driver.py` has `SESSION_APPROVED = False` and `GO_REQUIRED = "OWNER-GO-T443-DRYRUN"` (lines 65–66). Its CLI `--run` path refuses while `SESSION_APPROVED` is `False`.
- The wrapper **never** invokes CLI `--run`; it imports `t443_session_driver as D` and calls `D.real_run(mod, io, link, owner_pem)` where its local `owner_pem` variable holds the **public** key bytes read from `owner_pub.pem` (pinned 451 B). Therefore the CLI `GO_REQUIRED` string and `--attestation` flag are **not runtime arguments checked on this path**; they are paper/log gates. **Authorization for this sitting is the owner's explicit go message naming this plan, the signed image SHA `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4`, and wrapper SHA `93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85`**, recorded verbatim at the head of a NEW session log **before** the wrapper is launched, together with the day-of attestation. `SESSION_APPROVED` is **never edited** (`False` in source before and after; verified by AST in pre-flight).
- **Host interpreter pin:** use **`/usr/local/bin/python3`** for the live wrapper (verified 2026-12-31: has `usb.core` / pyusb and a working `usb.backend.libusb1` backend). Do **NOT** use `.venv/bin/python3` for the live wrapper (`.venv` lacks pyusb). `.venv/bin/python3` is used only for offline `flash_gate.py`. Record `/usr/local/bin/python3 --version` output in the session log.

**Fresh-code flash-readiness review (T-483):**
- T-483 report: https://github.com/yiweig/xhalf-research/blob/e2dae30e73fee67965d6dcd85ea4ec56c5dc9d1c/research/validation/T-483.md @ commit `e2dae30e73fee67965d6dcd85ea4ec56c5dc9d1c` (script `tests/t483-flash-readiness.py` @ same commit; reproduce `.venv/bin/python3 -B tests/t483-flash-readiness.py` → exit 0, `SUMMARY: 175 PASS, 0 FAIL`).
- **Verdict: `READY WITH CONDITIONS` (artifact correctness PASS on T483-C1..C8).** The five T-483 conditions and how this plan meets or explicitly puts them to the owner are in **§11 (T-483 conditions and dispositions)** below — including Condition 3's mandatory **owner acceptance of the "NEITHER" unrecovered-hang risk**.
- The go is valid **only** for signed image hash `579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4`. Any re-splice, re-sign, or byte change produces a new hash and **voids both the flash-readiness verdict and this go**.

---

## 3. Pre-flight gates (all fail-closed; nothing touches USB camera link until every one passes)

### 3.1 Host exclusivity and pins (day of sitting, before camera powers on)
1. Quit **Image Capture** and **Photos** completely. Close any Finder windows/previews of the SD card. Stop `icdd` by SIGTERM: `sudo killall icdd`. Verify `pgrep -x icdd` returns nothing immediately before running the wrapper (and re-check after plugging USB cable in, since attaching USB can respawn `icdd` — if `icdd` reappears while USB is plugged, re-run `sudo killall icdd` before starting wrapper; never kill mid-round).
2. Confirm unmodified pinned sources: `python3 -B scripts/patches/t482_session_preflight.py` → must print `SUMMARY: 25 PASS, 0 FAIL` and exit `0`. Also confirm `git diff --quiet -- scripts/patches/ tools/h12/`.
3. Offline floor re-confirmation on the exact files (read-only):
   - `.venv/bin/python3 -B scripts/images/flash_gate.py build/images/t482-v1v3-proving-signed.dat` → exit `0`, `VERDICT: PASS`, SHA line `579872bb…`.
   - `.venv/bin/python3 -B scripts/images/flash_gate.py firmware/original/2.00/FPUPDATE.DAT` → exit `0`, `VERDICT: PASS` (stock control).

### 3.2 SD cards — prepared in advance with camera OFF, checked on full filesystem

**Standing `.brn` / `firmware*` rule:** no card inserted into the camera during this sitting may contain any `.brn` file (any case, any folder) or any `firmware*` file/folder (any case). `FPUPDATE.DAT` at the root is the designed firmware-update filename (Sitting-2 precedent; does NOT match `firmware*` or `*.brn`).

**Camera-side PTP listing is format-filtered** (may not expose non-media files — T-307). Therefore:
- The **owner's day-of attestation** plus the **host full-filesystem `os.walk` sweep** in `t482_session_preflight.py --card` (which enumerates every directory entry, including non-media/hidden files, with fail-closed handling of walk errors) are the authoritative card checks, backed by the driver's runtime `brn_guard` (standard PTP ops `0x1007`/`0x1008` only — fail-closed on hit, listing error, no handles, failed GetObjectInfo, or USB reconnect mid-sweep — plus per-round C-3 re-guards).

**Prepare Card A (install card — candidate only):**
1. Format Card A in camera, then **shoot at least one ordinary JPEG photo** so `DCIM` contains a camera-created `.JPG` (`real_run` refuses with `rc=1` if the card has no JPG handle; `brn_guard` also refuses on zero PTP handles). Power camera **off**.
2. Put Card A in a host SD reader on the Mac. Copy `build/images/t482-v1v3-proving-signed.dat` to the **root** of Card A named exactly **`FPUPDATE.DAT`** (capital letters; do not copy any other update image anywhere on Card A — **genuine stock `FPUPDATE.DAT` must NOT be on Card A**).
3. Create root **`EnablePTPAP.txt`** with exact 2-byte content `1\n` (0x31 0x0A; non-empty satisfies the existence/size gate T-212; SHA-256 `4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865`). Presence of `EnablePTPAP.txt` at USB attach enables the PTP-AP vendor command gate (`D:\EnablePTPAP.txt` existence flag `[0x40E139D8]`) used by the proven H12 key-swap legs; standing rule: only ops the pinned driver sends are used — no vendor ops `0x1021–0x1026`, no `0x1027` COLDDATA `[0x000,0x400)` writes.
4. Safe-eject Card A cleanly. Run the read-only pre-flight sweep (re-mount if needed, run, then safe-eject again):
   `python3 -B scripts/patches/t482_session_preflight.py --card /Volumes/CARD_A --expect candidate`
   (substitute the actual mounted volume path for `/Volumes/CARD_A`) → must print exactly `SUMMARY: 8 PASS, 0 FAIL`, exit `0` (verified on a hardlinked real candidate fixture: walk errors 0, zero `.brn`, zero `firmware*`, exactly one `FPUPDATE*` at root `FPUPDATE.DAT`, SHA == `579872bb…`, size 165,795,434 B, non-empty `EnablePTPAP.txt` = 2 B SHA `4355a46b…`, ≥1 `.jpg` = 8 checks). Record the full stdout verbatim in the session log. Safe-eject and reinsert Card A into the powered-off camera.

**Prepare Card B (revert card — genuine stock only, separate physical card strongly preferred):**
1. On a **second** SD card: format in camera, shoot at least one ordinary JPEG, power off, put in host SD reader.
2. Copy `firmware/original/2.00/FPUPDATE.DAT` to Card B's root as **`FPUPDATE.DAT`** (and **nothing else** named `FPUPDATE*`; candidate is NOT on Card B). Put non-empty `EnablePTPAP.txt` (`1\n`, same hash above) at root for uniform preflight.
3. Run:
   `python3 -B scripts/patches/t482_session_preflight.py --card /Volumes/CARD_B --expect stock`
   → must print exactly `SUMMARY: 8 PASS, 0 FAIL`, exit `0` (verifies card root `FPUPDATE.DAT` SHA == `3c1c6629…`). Record verbatim stdout in session log. Label Card B case "STOCK" and set aside **outside the camera** until Phase B.
- **One-card contingency (only if owner has no second SD card):** do **not** touch the card between priming and the end of Phase A install. After Phase A completes its post-install reboot and camera is **powered OFF**, mount Card A on the host reader, **delete** root `FPUPDATE.DAT` and copy `firmware/original/2.00/FPUPDATE.DAT` to root `FPUPDATE.DAT` (no candidate copy or `FPUPDATE*` backup left anywhere on card), leave `EnablePTPAP.txt` and DCIM JPEGs, run `--expect stock` (`SUMMARY: 8 PASS, 0 FAIL`), safe-eject, insert into still-powered-off camera. Card swapping of ANY kind is forbidden while camera is powered on (owner procedure 2026-12-14: card-door pull can cut power / void priming).

### 3.3 Day-of attestation and session log open (before wrapper launch)
Create a **NEW** session log file that does **not** already exist, at repo-relative path:
`research/sessions/logs/t484-v1v3-proving-YYYYMMDD-HHMMSS.log` (wrapper appends lines to `os.path.join(REPO, LOG)`; check `test ! -e` on that path before starting).

Record into the log header BEFORE launching the wrapper:
- Timestamp, `/usr/local/bin/python3 --version` output, and output of `python3 -B scripts/patches/t482_session_preflight.py` (`SUMMARY: 25 PASS, 0 FAIL`) and the `--expect candidate` card sweep (`SUMMARY: 8 PASS, 0 FAIL`).
- Owner's exact go message verbatim (naming this plan's commit SHA, signed image SHA `579872bb…`, wrapper SHA `93afa3ba…`).
- **Owner's day-of attestation (verbatim quote):** *"I attest: Card A holds only FPUPDATE.DAT (SHA-256 579872bb… verified on host) at root plus EnablePTPAP.txt and camera JPEGs; no .brn or firmware* file exists anywhere on Card A; Card B (stock, SHA-256 3c1c6629… on FPUPDATE.DAT) is host-verified and set aside outside the camera; battery is fully charged; Image Capture and Photos are quit and icdd is stopped; I am physically at the camera and understand the H13 post-load-crash exclusion and the engine-firing OK presses."*
- Full battery confirmed in camera (battery indicator full bars; spare charged battery on bench for pre-sitting swap ONLY, never swap battery while powered on).
- Run wrapper under the **3600 s host total kill** using standard-library Python subprocess timeout (macOS lacks GNU `timeout` by default). Note wrapper writes both to stdout and appends to its `<session-log-file>` — redirect console stdout/stderr to a **separate** console capture file so lines are not duplicated in wrapper's canonical log:

```sh
cd /Users/yiweigao/Code/scratch/xhalf-research
/usr/local/bin/python3 -B -c '
import subprocess, sys
try:
    rc = subprocess.run(sys.argv[1:], timeout=3600).returncode
except subprocess.TimeoutExpired:
    sys.exit(99)
sys.exit(rc)
' /usr/local/bin/python3 -B scripts/patches/t443_live_wrapper.py research/sessions/logs/t484-v1v3-proving-YYYYMMDD-HHMMSS.log > research/sessions/logs/t484-console-YYYYMMDD-HHMMSS.log 2>&1
echo "wrapper rc=$?"
```

(`rc=99` from this outer launcher = **3600 s host kill fired** — outer launcher kills wrapper child on `TimeoutExpired` and exits 99. Pre-flight card refusal inside wrapper is `rc=2` from wrapper; `real_run` codes are 0–10 below. Both log files — wrapper `LOG` and console capture — are preserved together after sitting.)

---

## 4. The sitting's physical flow (Phases A → B → C in one go)

**Menu path:** `MENU → Firmware Update` (the owner's proven Sitting-1/Sitting-2 menu path; reach the update screen `eStage=1`). Both install and revert confirms display **`2.00 -> 2.00`** (major.minor only). **Never use the screen text alone to tell candidate from stock — card hash and physical card identity are the discriminator.**

### Phase A — Install V1+V3 candidate (button card: every press named)

| # | State / screen | Action / exact press | What must happen | If anything else → pre-declared branch (see §6 readouts) |
|---|---|---|---|---|
| A0 | Fresh power-on from OFF, **on battery, USB unplugged**, Card A in camera, nothing armed in RAM (cold boot guarantees clean hook baseline) | Power on → `MENU → Firmware Update` to update screen (`eStage=1`) | Normal update screen appears; version display `2.00` | Any boot/LCD error before update menu → power off, STOP, report (no flash attempted) |
| A1 | Update screen (`eStage=1`) | **Press OK once** | Copy + verify + version staging runs (~20 s) — **do not touch any button during these ~20 s** | — |
| A2 | **Priming refusal screen: `"FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA"`** (expected on stock key — candidate's owner-key `V` fails stock RSA verify) | **PRESS NOTHING — keys are inert here. Plug USB cable into Mac with THIS screen showing.** Camera must **never power off** and **card must never be removed** between A2 and A6. | Refusal state holds; cable in brings up USB / PTP connection (`USB` screen or USB session state — wrapper calls `link.reconnect` to open PTP session over USB) | Any screen OTHER than the expected corruption refusal after A1 (including an offer to proceed to `2.00 -> 2.00` on stock before key-swap): **do NOT plug/run key-swap**; if `2.00 -> 2.00` confirm appeared, press **CANCEL** once (write-free abort at `eStage=2`) and power off; if other refusal screen, power off per screen to exit and STOP, record screen photo |
| A3 | USB connected, refusal/USB screen showing (cable stays in) | **No camera buttons.** Host: confirm `pgrep -x icdd` empty (re-run `sudo killall icdd` before launch if needed), launch the 3600 s-bounded wrapper command in §3.3 ONCE. | Wrapper pre-flight: 10 pins PASS pre-link → opens PTP link / `link.reconnect` → `real_run`: `brn_guard` + JPG handle check → `R0` → `SCAN` (62 Linux chunks) → `REVERIFY` (advisory) → `GONOGO` → `SWAP` (`lr`-clean slice, both RAM key copies, all hook restores verified) → `REREAD` → `DOUBLEREAD` → logs `session complete: swap legs + re-read + double-read verified (...)` → wrapper exits `rc=0` (host kill at 3600 s) | **Any `rc != 0`, `PIN ... FAIL` pre-flight abort, `rc=99` host kill, or wedge/unresponsive PTP:** **STOP — never re-run wrapper on the same boot** (see §6 rc map and §5 wedge protocol). A power cycle clears all RAM state back to stock and is the recovery for RAM-only key-swap faults |
| A4 | Host wrapper finished with **`rc=0`** | **Unplug USB cable from camera.** | USB disconnect → camera detaches to **shooting screen** (or playback screen) with swapped RAM key still active | **Detach-landing check:** if landing is shooting or playback → proceed to A5. **Anything else** (stuck USB screen, error drawer, black screen, frozen UI) → **do NOT enter update menu**; power off (battery pull ONLY if power switch unresponsive), which restores stock RAM → STOP and report; no same-night retry |
| A5 | Shooting screen (unplugged on battery, nothing tethered) → `MENU → Firmware Update` → update screen (`eStage=1`) | Navigate `MENU → Firmware Update` → **Press OK once** at `eStage=1` | Copy + verify + version (~20 s) **now against swapped owner RAM key** → advances to `eStage=2` confirm | Forbidden presses at `eStage=1`: Cancel/Return (`B:\USER_RES` write class per T-431), Return anywhere, any extra press during the ~20 s staging. If result is NOT `2.00 -> 2.00` confirm: **STOP** — on `FIRMWARE FILE IS CORRUPTED` or `OlderVer` Fail drawer, power off via power switch (or follow screen power-off instruction) and report exact screen; do not retry update entry |
| A6 | **Confirm `2.00 -> 2.00` (`eStage=2`, `VerMsgDrawer`)** | **Press OK once (DESIGNED ACTION #1 — NOT CANCEL).** | Opens **eStage=3 power-message drawer** | **Write-free abort still available here:** if anything looks wrong or owner hesitates → **press CANCEL once** (no flash, power off cleanly, report). Only press OK if screen is the expected `2.00 -> 2.00` confirm and Card A (candidate `579872bb…`) is in camera |
| A7 | **Power-message drawer (`eStage=3`, `PowerMsgDrawer`)** | **Verify full battery / never-touch rule → Press OK once (ENGINE-FIRING, DESIGNED ACTION #2 — fires update engine `0x40485D00`).** | Starts the ~5-minute NAND update. **CANCEL here is the last write-free abort** | **FROM THIS OK ONWARD: FULL BATTERY, NEVER TOUCH THE CAMERA, NEVER PRESS ANY BUTTON, NEVER POWER OFF, NEVER OPEN BATTERY/CARD DOOR** (O-VIOL inversion: what was forbidden in dry runs is the designed action under this go, for Card A hash `579872bb…` ONLY). If stall → §6 row R-MID |
| A8 | Update completes → camera performs post-install reboot | **No button press** | Camera reboots itself from NAND into installed candidate | If updater reports explicit failure message instead of rebooting: photograph message; follow screen's own power-off instruction if given and STOP/report before any further update attempt. If post-install reboot fails to boot / black screens / loops → §6 rows R-BOOT-STG9 / R-NEITHER (and §9 only if `SPBoot>` prompt actually appears) |

### Phase B — Prove V3 is executing on LCD + clean menu revert to genuine stock `2.00` (nominal: no key-swap, no UART)

Why Phase B needs no key-swap: candidate now runs from **NAND flash**. Its reboot loaded **Fujifilm's stock public key** back into RAM (Phase A RAM key-swap was volatile and cleared on reboot). Genuine stock `FPUPDATE.DAT` is signed by **Fujifilm's stock key**, so its signature verifies natively on the running candidate.

Why reaching confirm proves V3 is executing: `SetupMenuVersionUpCheck` (`0x40485F08`) rewrites `CurrVer.major/minor/rev` from immediates `(2,0,6)` on every call (T-480 §1.1) and compares offered `NewVer` against them. On stock (`cmp r3,#6`), genuine stock `NewVer.rev=6` fails `6 > 6` → `bls` to `OlderVer` (return `1`, refusal before worker). On V1+V3 (`cmp r3,#0` at `0x40486228`), `NewVer.rev=6` gives `6 <= 0` false → falls through to OK (`0x40486230`, return `0`) → reaches `eStage=2` confirm. Therefore **reaching `2.00 -> 2.00` confirm with stock-only Card B cannot happen on stock code** — a direct on-screen execution proof of our patched APP instruction.

| # | State / screen | Action / exact press | What must happen | If anything else → pre-declared branch |
|---|---|---|---|---|
| B0 | After A8, camera booted into installed candidate on battery, USB unplugged | Take **ONE ordinary test photo** (shutter/AF/LCD check on candidate). Then **power camera OFF cleanly** with power switch. With camera OFF, insert **Card B** (or perform §3.2 one-card stock reload with camera OFF). Never touch card while powered on | Clean power-off; card inserted only while OFF | If `LENS ERROR` or other hardware error appears: STOP, power off, report (Dec 30 `LENS ERROR` was a loose lens flex connector — do NOT reflash blindly for hardware faults) |
| B1 | Cold power-on **from OFF** on battery with Card B (`FPUPDATE.DAT` SHA `3c1c6629…`) inside | Power on normally (USB unplugged, nothing on UART) | Camera boots installed candidate **from cold NAND boot** to normal shooting UI — proves installed image survives power cycle | If boot fails → §6 row R-BOOT-STG9 (if `SPBoot>` appears → §9.2; if `stg`/`final` hang → R-NEITHER, no rescue). Do NOT run T-443 key-swap |
| B2 | Normal shooting UI on candidate, Card B inside, USB unplugged | Navigate `MENU → Firmware Update` → update screen (`eStage=1`) → **Press OK once** | ~20 s staging (stock RSA signature passes native stock key in RAM; V3 gate `cmp r3,#0` accepts `NewVer.rev=6`) → **reaches `2.00 -> 2.00` confirm (`eStage=2`)** | **If `OlderVer` version refusal / Fail drawer (does NOT reach confirm):** pre-declared **V3-not-confirmed** readout → **power off via power switch (or follow screen power-off instruction); press no other keys**; STOP nominal flow (see §9.4 — do NOT flash another mod tonight). **If `FIRMWARE FILE IS CORRUPTED` instead:** power cycle ONCE to clear RAM and re-verify Card B on host (`--expect stock` `8 PASS, 0 FAIL`) — one clean retry of B2 is allowed ONLY after power cycle + host hash re-verification; second failure → STOP (two-failed-attempts rule), power off, report |
| B3 | **Confirm `2.00 -> 2.00` (`eStage=2`) reached with Card B (stock-only)** | **LCD PROOF RECORDED.** Photograph `2.00 -> 2.00` screen with phone. Then **Press OK once (revert DESIGNED ACTION #1)** | Reaching this screen = V3 gate executing (proof complete). OK advances to `PowerMsgDrawer` (`eStage=3`) | Write-free abort if desired: CANCEL at `eStage=2` — then stock is not yet restored; re-enter update menu within same sitting to complete B3/B4 when ready |
| B4 | **Power-message drawer (`eStage=3`, `PowerMsgDrawer`)** | Confirm battery full / untouched → **Press OK once (revert ENGINE-FIRING DESIGNED ACTION #2)** | ~5-minute genuine-stock NAND update. **FULL BATTERY, NEVER TOUCH, NEVER POWER OFF** | Same mid-update rules as A7 / §6 row R-MID |
| B5 | Update completes → camera reboots from NAND | **No button press during update and reboot** | Camera boots **genuine stock `2.00`** APP code | §6 rows R-BOOT-STG9 / R-NEITHER if boot fails (unexpected on stock revert) |

### Phase C — Post-revert verification on genuine stock `2.00`

| # | State / screen | Action / exact press | Pass criterion |
|---|---|---|---|
| C0 | Post-revert boot on battery, USB unplugged | Power off once via power switch, wait ~10 s, power on cold. Check version display (`MENU` / firmware version display) and take ONE ordinary test photo | Normal Fujifilm shooting UI, version display **`2.00`**, autofocus and shutter normal, photo saves and previews cleanly |
| C1 *(optional read-only negative control — owner may skip)* | With Card B (stock-only `FPUPDATE.DAT`) still in camera, unplugged on battery | Enter `MENU → Firmware Update` to `eStage=1` → **Press OK once**; observe result; then **power off via power switch** (or follow on-screen power-off instruction) to exit — press no other keys | **Stock `OlderVer` refusal (Fail drawer — does NOT reach `2.00 -> 2.00` confirm)**. Confirms stock `cmp r3,#6` threshold restored. Non-destructive pre-worker refusal (T-480 §1.1). If it instead reaches `2.00 -> 2.00` on stock after revert → **press CANCEL once at `eStage=2` (write-free abort)** and report immediately — do not press OK |
| C2 | Host records closure (no camera commands) | Re-run `python3 -B scripts/patches/t482_session_preflight.py` (`SUMMARY: 25 PASS, 0 FAIL`), `git diff` confirming `SESSION_APPROVED=False` and `GO_REQUIRED="OWNER-GO-T443-DRYRUN"` unchanged | All pins match committed values; logs preserved (inspect for serials/MACs before committing any log excerpt); record outcomes on Linear T-484 |

---

## 5. Statutes carried (non-negotiable during every phase)

- **Standing `.brn` / `firmware*` ban:** never on any SD card in this sitting (neither root nor subfolder, any case). `D:\FPUPDATE.DAT` is the only update file name allowed.
- **Day-of attestation + owner at camera:** owner physically present for every press and every second of both ~5-minute updates.
- **No vendor ops `0x1021–0x1026` ever sent. No writes to `0x1027` window offsets `[0x000, 0x400)`.**
- **Quit Image Capture and Photos, stop `icdd`** before opening USB and keep them stopped throughout USB-attached phases.
- **3600 s host total kill** on wrapper; **NEW session log** with every pin, the go message, and attestation stated before first USB round.
- **Wedge protocol:** any wedge, hang, unresponsive camera/PTP, payload refusal, failed readback/verification → **STOP, record exact leg/round/phase in log, do not improvise and do not re-run the wrapper that night.** For RAM-only key-swap state, power cycle (battery pull only if power switch unresponsive) clears RAM back to stock. Two consecutive failed attempts at the same step → STOP direction for the sitting (AGENTS.md stop rule).
- **Go-pinned hashes:** any camera-side change to payload image, read/write table, address, length, or sequence/count of operations voids the go. Host-side-only driver fix rule (AGENTS.md: validator delta re-confirm + byte-identical camera-facing dry run before next round) is stated for completeness, **but plan default is ZERO driver edits during the sitting: any driver/host bug mid-sitting → STOP and ask owner**, never patch-and-continue.

---

## 6. Complete pre-declared readouts and failure-branch table (no post-hoc reinterpretation)

| ID | Observation | Pre-declared meaning | Required action / recovery (within this go's bounds) |
|---|---|---|---|
| R-PRIME | A1→A2 shows exact `"FIRMWARE FILE IS CORRUPTED / TURN OFF THE CAMERA"` | Stock key RSA verifier refused owner's signature as designed (Finding F122 class live-confirmed again) | Proceed to A3 (cable in with refusal/USB screen showing, press nothing on camera) |
| R-PRIME-BAD | A1→A2 reaches `2.00 -> 2.00` confirm **on stock before key-swap** | Candidate signature accepted by stock key — contradicts key-swap premise (or wrong file on Card A) | **STOP.** Press **CANCEL** once at `eStage=2` (write-free abort). Power off. Do NOT press OK at eStage=2/eStage=3. Report immediately; owner decision for a fresh plan |
| R-RC1 | Wrapper `rc=1` (`REFUSED: no JPG handle found`) | Card lacks PTP-visible JPG handle | No swap performed. Power off cleanly, fix card DCIM photo via host reader (`--expect candidate` must pass with 8 PASS), then fresh start from A0 is permitted **once** (pre-swap refusal, not a mid-swap wedge); second failure → stop sitting |
| R-RC2 | Wrapper `rc=2` (`PRE-FLIGHT FAILED — ABORT, nothing sent` or `owner_pub.pem` not 451 B) | Wrapper pin/length mismatch caught **before link opened** — nothing sent to camera | Do not bypass. Power cycle camera cleanly (back to pure stock) or keep at refusal screen while investigating offline. STOP for tonight unless pin mismatch is a purely host-side accidental file modification restored to exact pinned bytes with owner re-confirming go |
| R-RC5 / R-RC6 | Wrapper `rc=5` (swap refused / pre-arm fail / live-slot fail) or `rc=6` (stock/owner PEM/pre-arm refusal incl. `_spki_ok`, stock PEM hash mismatch, `SWAP_PREARM_FAIL`) | Fail-closed driver gate refused; zero or partial swap rounds before completion | **STOP key-swap attempts tonight.** RAM pubkey state may be mixed — power off (battery pull if needed) to restore stock RAM key. Report exact printed refusal status. Do NOT continue to menu update |
| R-RC7 / R-RC8 / R-RC9 / R-RC10 | `rc=7` (`SCAN` failed), `rc=8` (`GONOGO` NO-GO), `rc=9` (`REVERIFY_FAULT`/`REREAD`/`DOUBLEREAD` fail), `rc=10` (`R0` fail) | Key-swap leg gate failed | **STOP tonight.** Power cycle to restore clean stock RAM (never run update menu after failed re/double-read). Report log tail |
| R-WEDGE | PTP hang, outer launcher `rc=99` (`3600 s` kill fired), unresponsive camera during legs | Wedge (RAM-only key-swap class) | Record last printed leg/round/phase from both log files. Try power switch OFF; battery pull ONLY if power switch unresponsive. Power cycle restores stock RAM (model claim T-430 §3.4, consistent with prior recoveries — stated not guaranteed). **No second wrapper run that night.** Report to owner/lead |
| R-DETACH | A4 unplug lands on shooting/playback screen | Swap survived detach (Sitting-2 live precedent) | Proceed to A5 |
| R-DETACH-BAD | A4 unplug lands on USB screen stuck, error drawer, black screen, or frozen UI | Detach anomaly / swap lost / UI wedged | Do NOT enter update menu. Power off (battery pull if unresponsive). Next cold boot restores stock RAM. STOP and report; no same-night retry of install |
| R-A5-RSA | A5 (~20 s after unplugged OK) shows `"FIRMWARE FILE IS CORRUPTED"` instead of confirm | Owner key no longer in RAM verify slot at verify time (swap lost at detach/sleep or overwritten) — signature gate caught it pre-flash | **Non-destructive pre-flash refusal — nothing flashed.** Power off per screen instruction. Next cold boot is pure stock RAM. STOP install for tonight (no looping key-swap attempts after an install-attempt refusal without owner+lead review) |
| R-A5-VER | A5 shows version refusal (`OlderVer` class — Fail drawer, no `2.00 -> 2.00` confirm) | Version model contradicted on candidate (`NewVer.rev=7` should pass stock `cmp #6`) | **STOP** (contradicts T-480 CONFIRMED tree — stop condition). Power off per screen. Report exact screen photo; no further flash attempts tonight |
| R-CONFIRM-OK | A6→A7→A8 completes ~5 min update and reboots to normal shooting UI | Candidate installed and booted once (post-flash warm boot) | Proceed to Phase B (includes cold-boot proof in B1) |
| R-MID | Mid-update hang: **no progress / screen unchanged for 15 continuous minutes** (nominal ~5 min) or explicit updater error screen | Update did not complete cleanly | **Never power off merely because it is slow.** At 15 min no-progress or on explicit error screen: photograph screen + elapsed time; STOP and consult lead immediately with owner at camera for joint decision. First stage (UPD) bytes in candidate are stock and first-stage/header layout intact — but H13 `.brn` loading on this unit is constrained (`0x100040B4..B8 == 0` disables cold-boot button bypass per rescue notes). **Any H13 `.brn` card or further flash is a NEW explicit owner emergency go — never improvised** |
| R-BOOT-STG9 | Boot fails **stage-9 entry verifier**: UART TX shows `cksum: <computed> != <stored>`, `can't recovery`, `(1)ASSERT:load failed`, `Entering SP-Boot`, `SPBoot>` prompt (no Fujifilm UI) | Entry-verifier (stage-9) failure — the **ONLY** class that reaches `SPBoot>` (live-proven Dec 30). For V1+V3 requires stage-9 range NAND load/read anomaly (V1 `0x9A0` is NOT in stage-9 ranges; stage-9 sum `0x8E05` unchanged) | Owner chooses §9 UART `SPBoot>` RAM-only rescue (§9.2 strict command card) — **conditional fallback only**; or STOP hardware actions and re-plan offline. Never insert `.brn` card |
| R-NEITHER | After stage 9 passes: UART TX shows `stg%d chksum err` (then silence) OR `final chksum err` (then silence), or LCD stays black/dead in boot before UI, and one power cycle repeats it | **THE "NEITHER" HANG CLASS** (`0x4000F290` or `0x4000F35C` `b .` self-loop, or post-load pre-UI hang) — power cycle re-enters same hang, `SPBoot>` is NEVER entered, H13/card does NOT trigger | **NO validated recovery exists.** STOP hardware actions. Do NOT cycle power repeatedly, do NOT touch probes/flash blindly, do NOT put `.brn` on any card. Passive UART0 TX listen-only capture of exact strings is permitted for diagnosis ONLY (not a rescue). Report to owner + lead immediately; any further recovery route (e.g. new UART/ROM-level break-in research, external debug hardware, or owner-directed factory service options) is a NEW Tier-3 / strategy decision for owner, not improvised in this sitting. **Owner explicitly accepts this residual risk at this go (or declines to flash)** |
| R-PHOTO-OK | B0 candidate shoots one normal JPEG with working AF/LCD | Candidate basic camera function alive on installed mod | Proceed with power-off card swap to Card B |
| R-V3-PROVED | B2 with stock-only Card B reaches **`2.00 -> 2.00` confirm (`eStage=2`)** (photographed) | **V3 (`cmp r3,#0` at `0x40486228`) executing in installed APP from flash** — stock code would refuse `OlderVer` on identical bytes | Press OK → OK (B3/B4) to complete revert to stock in same sitting (or CANCEL at eStage=2 to keep candidate briefly — within no-other-reflash bounds; staying on candidate past sitting end is owner's choice, recorded in log) |
| R-V3-FALSIFIED | B2 with stock-only Card B gets **`OlderVer` refusal (no confirm)** after candidate booted cleanly (checksums therefore passed at boot) | V3 gate did NOT produce expected accept — card content wrong, staging stale file, or model wrong | Power off cleanly; verify Card B hash on host first (`--expect stock`). If host finds wrong file/card → fix on host and retry B2 once (counts as host card-prep error). **If card verified stock and gate still refuses: STOP for tonight** — bring back to owner + lead (see §9.4 — neither `SPBoot>` nor H13 is an on-demand escape on a healthy boot; no improvised flash) |
| R-STOCK-RESTORED | B4/B5 completes ~5 min and reboots to normal UI; C0 cold power-cycle boots stock with version `2.00`, normal AF/shutter; C1 (if run) refuses stock `FPUPDATE.DAT` with `OlderVer` (no confirm) | **Closed loop: proving image installed, V3 execution proven on LCD, camera returned to genuine stock `2.00` (`3c1c6629…` APP code)** | Record outcomes on Linear T-484, post milestone digest on `Research state` doc; drivers remain `SESSION_APPROVED=False`; no mod remains installed |

---

## 7. Key-swap driver exit-code map and X125 / harness dispositions (stated explicitly)

- Wrapper pre-link pin failure or `owner_pub.pem` length != 451 B → `sys.exit(2)` before `link` opens (`nothing sent`).
- `real_run` rc map (verified from `scripts/patches/t443_session_driver.py` lines 548–613): `0` all legs + hook restores PASS; `1` no JPG handle; `5` swap refused (`SWAP_REFUSED` / `SWAP_LIVE_SLOT_FAIL` class); `6` stock/owner/pre-arm refusal (incl. `_spki_ok`, unpinned stock PEM, `SWAP_PREARM_FAIL`); `7` `SCAN` failed; `8` `GONOGO` failed; `9` `REVERIFY_FAULT` / `REREAD` fail / `DOUBLEREAD` fail; `10` `R0` failed. `REREAD` is the immediate restore break and all swap rounds verify hook restores (`all hook restores PASS` printed before rc 0).
- **X125 checklist disposition (image route):** primary CodeSentry defect is N/A on the flashed image route because the bootloader copies APP into RAM before CodeSentry runs, caches are cold at install/boot, and the candidate carries **zero RAM hooks, zero payload code, zero caves** (APP code differs by 1 instruction LSB at `0x40486228`, with no hook trampolines or patch caves). Per F119/T-364, CodeSentry guards against CPU RAM stores into code regions AFTER it is programmed; the bootloader copies flashed APP bytes into RAM BEFORE CodeSentry is programmed and APP boots with cold caches, so V3's flashed instruction LSB triggers no CPU store to guarded RAM (T-461 §9 X125 disposition row 0).
- **`live_slot_invariant` non-resurrection (explicit):** T-443's `live_slot_invariant` (via the T-437 delegate) checks the **Linux-window** slot (`0x3F004000 + idx`) against the Linux-RO held word (`l1_word_for(pa)`) for scan-derived PAs only (eighth-sitting-proven 6/6 rounds). The X125 #3 APP-section RW descriptor mismatch (`0x15406` vs Linux-RO `0x1D406`) does **not** apply to T-443's scan-derived slots.

---

## 8. What the LCD verification proves and does not prove

- **Proved on camera LCD with zero extra files:** (1) candidate's signature accepted after T-443 RAM key-swap (reaches confirm on Card A where stock refused it in priming); (2) candidate installed and booted from NAND (normal UI after warm reboot and cold power cycle); (3) **patched V3 instruction executing in installed APP** (stock-only Card B reaches `2.00 -> 2.00` confirm instead of `OlderVer` refusal); (4) revert to genuine stock works through stock menu without RAM patches, and stock gate `cmp r3,#6` is restored (C1 refusal).
- **The rev digit `7` is not printed on confirm, but V1's effect is still behaviorally bounded:** confirm displays major.minor (`2.00 -> 2.00`) only. A5 reaching confirm on Card A under stock's unpatched gate (`cmp r3,#6`) requires candidate `NewVer.rev > 6` (given `NewVer.major=2`, `minor=0`), which pins the `'6'→'7'` edit taking effect in `NewVer` (`rev = 7`) — T-483 verifies exact `0x405AE6E4` parse statically. BT/EXIF/COLDDATA self-reports are untouched stock fields and are not used as proof.

---

## 9. UART0 `SPBoot>` fallback — **STRICTLY the stage-9 entry-verifier failure class only**

### 9.1 Entry reality (T-483 FR-8 + T-465 + Dec-30 live log — do not conflate hang classes)

Boot has **three distinct post-flash failure gates**, NOT interchangeable:
1. **Stage-9 entry verifier (`<0x20000` region):** on mismatch prints `cksum: %04x != %04x` (`0x40000A14`), `can't recovery`, `(1)ASSERT:load failed`, then calls BootROM `blx 0x31D8` → `Entering SP-Boot` → interactive **`SPBoot>`** UART0 prompt. **Live-proven Dec 30** (`cksum: da0e != 8e05`). **ONLY this class reaches `SPBoot>`** — and `thrMboot` itself skips stage 9 (`r6==0 → 0x4000F2C0`, T-483 §6 item 2).
2. **`thrMboot` stage 11/23/28/29/32 mismatch:** prints `stg%d chksum err` (`0x40ADC48C`) then executes **`0x4000F290: b .`** infinite loop. **Never reaches `SPBoot>`.**
3. **Final whole-APP check mismatch** (accumulated `[0x40000C40]` vs NAND header `+0x44` or `+0x48` when flags bit 1 set): logs/compares and on mismatch prints/logs `final chksum err` (`0x40ADC4BB` / `chksum: %04x != %04x` `0x40ADF984`) and reaches **`0x4000F35C: b .`** infinite loop (sentinel `0x12345678` reset-request path still hangs). **Never reaches `SPBoot>`.**

Consequences for V1+V3:
- V1 (`0x9A0`) and stage-29 word (`0xBA4`) and V3 (`0x486228`) are all outside stage-9's entry-verifier ranges (T-483 C3: stage-9 sum and expected word both stay `0x8E05`). So on a correctly written NAND image, **V1+V3 passes stage 9 and never enters `SPBoot>` naturally**.
- If stage-9 NAND bytes were nonetheless mis-written and `<computed>` differs from `0x8E05` (a real stage-9 body sum mismatch), `SPBoot>` appears — **and our rule below refuses to mask a real body mismatch** (it only fixes a stored-word mismatch when `<computed>` == `0x8E05`). That means our `SPBoot>` fallback rescues **only a narrow stored-word-at-`0xB94` corruption case**, which is itself unlikely — it is NOT a general rescue for V1+V3! We state this plainly so nobody believes `SPBoot>` covers `thrMboot`/`+0x44` failures.
- **For classes (2) and (3) (`stg%d chksum err` / `final chksum err` hangs), there is NO `SPBoot>` and NO validated recovery — see R-NEITHER.** UART0 TX (`C2/C3-P3`) may be attached **listen-only (high-Z RX on BP, BP TX disconnected, zero `w`/`j` possible because no prompt runs)** to record the exact `stg`/`final` string for the incident report.
- We **never** intentionally write wrong checksums or corrupt RAM boot tables to force `SPBoot>`. **Never** use `loadfw` (T-465 §3.4: reloads only header + first `0x40000` bytes then branches to `0x40000200`; rewrites `0x40000B94` and destroys patches). **Never** use `j 0x40000338`, `uartld`, `usbld`, or `cpuinv` (never `cpuinv` after `w`). Whitelist at prompt only: `r l`, `r h`, `w l` (for `0xB94` only, per rule below), `j 0x40000200`.

### 9.2 Strict `SPBoot>` command card (ONLY when `SPBoot>` prompt is actually on UART and banner is `cksum:`)

**Pre-declared precondition (ALL must hold before any `w`):**
- Console is sitting at echoed **`SPBoot>`** prompt after `Entering SP-Boot`, with banner line `cksum: <computed> != <stored>`; and
- `<stored>` read from `[0x40000B94]` is the mismatching stage-9 expected word (banner prints `<computed>` and `<stored>` — confirm `<stored>` in banner equals low16 of `r l 0x40000b94 4` readback); and
- `<computed>` (silicon's computed sum over loaded stage-9 RAM body) **equals `8e05`** (`0x8E05`, candidate's expected stage-9 sum — unchanged from stock).

If `<computed>` != `8e05` → **Case (ii) real stage-9 body mismatch — DO NOT write anything, DO NOT `j`.** Stay at prompt (or power off cleanly), save full UART transcript, report. This guard forbids forcing a corrupted APP body to boot.

**Step 1 — physical/electrical setup before power on (listen-only first):**
Follow §9.3 bench layout completely (rear LCD + top plate flexes connected, battery secured on `PCB SD CARD BD`, **Card B stock `FPUPDATE.DAT` `3c1c6629…` pre-verified `8 PASS, 0 FAIL` seated in SD slot**). Connect GND first and BP RX only for first power-on (`115200 8N1`, flow control None, non-inverted). Confirm banner + `SPBoot>` prompt stable ≥60 s.

**Step 2 — enable TX path and verify prompt echo:**
With camera **powered OFF** first (safest — then power back on into deterministic stage-9 failure), connect BP TX (`IO4` Pin 6) through **1 kΩ** to `C2/C3-P2` (`RX`). Power on, wait for `SPBoot>` (banner will repeat identically — confirm `<computed>` and `<stored>` match first capture). Send single `\r` and confirm fresh `SPBoot>` echo. Never send commands while text is streaming.

**Step 3 — pre-check readbacks (`r` `<size>` is BYTES: `4` = one word; `0x` prefix required on all hex numbers):**

```
r l 0x40000b94 4
r l 0x40000b98 4
r l 0x40000b9c 4
r l 0x40000ba0 4
r l 0x40000ba4 4
r l 0x40000ba8 4
r l 0x400006c4 4
r h 0x3f000042 2
r h 0x3f000044 2
```

Expected candidate stored words: `0x40000b94` low16 = `<stored>` (mismatch case — NOT `8e05`), all five other words MUST already read:
`0x40000b98 → 0000bde6`, `0x40000b9c → 0000cd8f`, `0x40000ba0 → 0000d350`, `0x40000ba4 → 00009671`, `0x40000ba8 → 0000b757`; and `0x400006c4 → ea000016` (stock accept-tail branch — `0x6C4 b 0x724`, no second checksum gate in accept tail per T-465 §3.3).
**If ANY of those five other words (`b98..ba8`) differs from those exact values, or `0x400006c4 != ea000016`: STOP — do NOT write, do NOT jump, report.** (Those words are candidate's expected sums; never overwrite them in this rescue.) Header `+0x42/+0x44` readbacks are recorded read-only — **never `w` to `0x3F00…`** (note `+0x44` check happens AFTER stage verifiers; if `+0x44` itself is wrong in NAND header, `j` boot will later hit `final chksum err` → `0x4000F35C` R-NEITHER hang — record expected `3f9d` vs readback and **include that warning in the go log: if `+0x44` header readback != `3f9d` (or `+0x48` per flags bit 1) do NOT run `j` — abort rescue and report rather than jumping into a known final-check mismatch!**).

**Step 4 — single RAM write of stage-9 expected word ONLY (Case (i) `<computed>` == `8e05`):**

```
w l 0x40000b94 0x00008e05
```

Then read back ALL six words + `0x400006c4` (`r l 0x... 4` on each of `b94, b98, b9c, ba0, ba4, ba8, 06c4` with full addresses `0x40000b94` etc.). All six MUST now equal `[00008e05, 0000bde6, 0000cd8f, 0000d350, 00009671, 0000b757]` and `0x400006c4` = `ea000016`. No `cachef` needed for data words (T-465 §3.4: shared core/VA cache coherency — `w` store and verifier `LDR` coherent); never `cpuinv`. **Zero code patches anywhere** (V1+V3 has no caves — unlike Dec 30's C1 `.bss` cave bounce, no `0x400006C4` writes and no `cachef` at all).

**Step 5 — jump once:**

```
j 0x40000200
```

(`0x` mandatory — without `0x` base-0 parser reads decimal → crash, T-465 §2.3.) `j 0x40000200` re-enters the APP trampoline (runs its three MMIO writes — do not skip via `0x40000338`), re-runs entry verifier (now `0x8E05` vs `0x8E05` passes), and accept tail re-seeds `[0x40000C40]` with the entry ROM partial itself (T-483 §6 item 2: seeds with `0x39310` low16, not full stage-9 sum). Then `thrMboot` checks stages 11/23/28/29/32 (their expected words we verified untouched) and final `+0x44` check runs. Watch UART for `bk OK(...)`, `stg:11`…`stg:29`, `stg:32`, `<VC> View Creat End` and Fujifilm UI on rear LCD. If `stg`/`final` error or `DEAD>` appears during this boot: **STOP — do NOT re-`j` repeatedly, do NOT write instruction words**; save log and follow R-NEITHER.

**Step 6 — if §9.2 boot reaches Fujifilm UI: lift probes, then stock menu revert straight to Card B (never power off between `j` and stock flash):**
- Because `w l` at `0x40000B94` was **RAM-only**, a power cycle before reflashing would re-load unmodified/corrupt NAND `0xB94` and return to `SPBoot>` — **so the camera must stay powered continuously from `j 0x40000200` until stock menu update finishes** (Dec 30 proven rule; battery secured per §9.3 item 4).
- As soon as Fujifilm UI appears on LCD (`bk OK(...)`), **carefully lift ALL probes (SP10 and GND clip) straight up and move them completely away from camera before touching any button or menu** (Dec 30 Step 5 — non-negotiable before flash).
- Run `MENU → Firmware Update` on Card B (stock `FPUPDATE.DAT` `3c1c6629…`, native stock key in RAM since fresh boot, no key-swap needed, V3 `cmp r3,#0` in loaded candidate accepts stock `NewVer.rev=6`) → `2.00 -> 2.00` confirm → **OK** → `PowerMsgDrawer` → **OK** → ~5 min update (never touch, full secured battery) → `"firmware update completed"` and clean self-reboot into genuine stock `2.00` (exact Dec 30 outcome — Dec 30's flashed image also had `+0x44` written by that same menu updater and rebooted clean).
- After stock reboots on its own, power **OFF** via power switch before touching bench/probes. Verify C0 stock function once reassembled. If menu revert refuses here (unexpected on `0x9671`-verified RAM): **STOP and report** — no further flash attempts.

### 9.3 UART hardware, wiring and bench rules (live-proven Dec 30 record)

1. **Access (only after a §9 trigger fires and owner chooses to run it):** rear LCD cover + flat silver EMI shield removed (Side B of main PCB; black **`PCB SD CARD BD` stays installed** — it carries both the 3 battery spring contacts and the SD slot). Four-pad vertical group **`C2/C3`** descending from top-right mounting screw hole:
   - `C2/C3-P1` (1st top rect, nearest screw hole) = **GND** (`0.0 V`);
   - `C2/C3-P2` (2nd rect, at `PCB SD CARD BD` edge) = **UART0 RX** (~3.04 V);
   - `C2/C3-P3` (3rd rect, under `PCB SD CARD BD` overhang) = **UART0 TX** (~3.05 V);
   - `C2/C3-P4` (4th bottom oval, 3.05 V rail) = **UNTOUCHED — never connect anything to P4**.
2. **Bus Pirate 6** (firmware `main @ 2deb6a4` — Dec 30 unit) UART via macOS `cu`:
   - `115200 8N1`, flow control `None`, non-inverted, `W 3.0 10` 3.0 V buffer supply — **`VOUT/VREF` Pin 1 physically taped off / disconnected from camera; never power camera from Bus Pirate**;
   - `IO4` (Pin 6, BP `TX`) → **1 kΩ series resistor** → `C2/C3-P2` (`RX`);
   - `IO5` (Pin 7, BP `RX`) ← **1 kΩ series resistor** ← `C2/C3-P3` (`TX`);
   - BP Pin 10 `GND` → `C2/C3-P1` (`GND`) direct (connect GND first).
   - Record full transcript via macOS `script` log file (avoid typing bare `~` at start of line in `cu` — tilde escapes such as `~.` terminate `cu`).
3. **Battery discipline:** full `NP-W126S` charged before opening (Dec 30 UVLO lesson: drained 4.8 V battery reads 0 V rails). Camera power OFF before attaching/moving probes; probes lifted away from a running system only in §9.2 Step 6's one-way lift-off after UI comes up.
4. **Flexes connected for UI flash:** top-plate control flex connected (power switch/controls); rear LCD orange flex connected so rear UI/buttons work — either power OFF + pull battery + re-seat rear LCD ribbon cleanly before the final `SPBoot>` session so UI comes up on fully connected rear LCD/buttons, OR swing rear shell gently open like a hinged door supported flat at chassis height with **zero strain** on flex. Battery held firmly against `PCB SD CARD BD` spring contacts (low-tack painter's tape strip if needed — never risk battery pop-out during ~5 min flash).
5. **IRQ / watchdog honesty (T-465):** no active software watchdog reset at `SPBoot>` (timer 3 cleared by UPD startup) and prompt sat stable live on Dec 30 — **but IRQ safety under `VBAR=0x40000000` with uninitialized APP vectors is INCONCLUSIVE statically**. Work promptly: pre-checks → at most one `w l` → readbacks → `j 0x40000200` in one focused ~2–3 min sequence; no scripts blasting console commands.

### 9.4 Explicit non-coverage boundary (no invented escape)

- Neither `SPBoot>` nor H13 is an on-demand rescue for `0x4000F290` / `0x4000F35C` hangs or a healthy-boot APP version refusal. This plan does not pretend otherwise.
- If B2 (nominal Phase B on healthy-booting candidate) gets `OlderVer` on host-verified stock-only Card B: stop tonight per `R-V3-FALSIFIED`. Candidate left installed is a deterministic image (all boot checksums passed) — owner can keep using it normally while lead researches recovery offline (Tier 0), and any further flash requires a fresh Tier-3 go.

---

## 10. Appendix A — exact `flash_gate.py` output on signed image (T-482 run, re-run in §3.1 pre-flight)

Command: `.venv/bin/python3 -B scripts/images/flash_gate.py build/images/t482-v1v3-proving-signed.dat` — exit code `0`, stderr empty:
```text
image  build/images/t482-v1v3-proving-signed.dat
sha256 579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4

PASS          container sum: 0x00000000, must be 0
PASS          protected regions: identical to stock
PASS          boot-check code: identical to stock
PASS          boot checksum, stage 9: sum 0x8e05, word at 0x40000b94 is 0x8e05
PASS          boot checksum, stage 11: sum 0xbde6, word at 0x40000b98 is 0xbde6
PASS          boot checksum, stage 23: sum 0xcd8f, word at 0x40000b9c is 0xcd8f
PASS          boot checksum, stage 28: sum 0xd350, word at 0x40000ba0 is 0xd350
PASS          boot checksum, stage 29: sum 0x9671, word at 0x40000ba4 is 0x9671
PASS          boot checksum, stage 32: sum 0xb757, word at 0x40000ba8 is 0xb757
PASS          memory overwritten at startup: no changes there

Not in the image: the updater must write these to the NAND header:
  +0x42 0x3823 (APP below 0x40000)
  +0x44 0x3f9d (the rest)
Not covered by this gate:
  - whether the patched code is correct
  - whether an unused-looking area is really unused while the camera runs
  - whether the updater accepts the signature and version
  - anything that depends on the hardware

VERDICT: PASS
```

## Appendix B — cross-task consistency check (lead record, checked before `plan-critic`)

- **T-480 (`d00a9b5`):** gate `SetupMenuVersionUpCheck` `0x40485F08` rewrites `CurrVer (2,0,6)` from immediates on every call and compares `NewVer` from `H:\FW_TEMP.DAT` against immediate `#6` at `0x40486228` (`bls` OlderVer). V1 (`'6'→'7'` in candidate `FFSD_BRN` rev char) makes candidate `NewVer.rev = 7`, so stock's unpatched `cmp r3,#6` accepts it (`7 > 6`) at install. V3 (`cmp r3,#6 → cmp r3,#0` LSB `0x06→0x00` at APP `0x486228`) makes the running candidate accept stock `NewVer.rev = 6` (`6 <= 0` false → OK fallthrough). V2 omitted per owner decision (`V2` at `0x486094` only changes displayed/logged `CurrVer` string, never the gate). No `ERROR!` or `Test123` or EXIF string edit present (all dropped).
- **Checksum1 `0x3823` vs `0x3829` reconciliation:** my earlier builder prompt estimated `checksum1 = 0x3829` counting only V1 (`+1`); that omitted the builder-updated stage-29 expected-word LSB at APP `0xBA4` (`0x77→0x71`, `−6`) which also lies in `< 0x40000`. Correct net delta = `+1 − 6 = −5` → `checksum1 = 0x3828 − 5 = 0x3823` (confirmed by T-469 builder, T-482 independent verifier 53/53, and `flash_gate.py`). T-483 checks `+0x42/+0x44` computation independently.
- **`flash_gate.py` and AGENTS.md 2026-12-30 rule:** container sum `0` over `[0, 0x09E1D16A)`; all six stage words match fresh recomputed sums incl. stage-11 hole (`[0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757]`); `+0x42 = 0x3823` and `+0x44 = 0x3F9D` written by updater at install; zero `.bss` changes/caves; UPD/headers stock except sanctioned `0x1FC` and V slot. Gate exits `0` (`VERDICT: PASS`, no INCONCLUSIVE items). T-469 `verify` exit `1` on signed file is its internal whole-trailer==stock check `P10_trailer` flagging the owner's signature replacing stock's `V` — expected and documented; T-469 `verify` on unsigned exits `0`.
- **CodeSentry (F119 / T-364 / T-371 / T-461 §9):** `0x40486228` lies inside CodeSentry Region 0 `[0x40001820, 0x40D5EFD0)`, but per F119/T-364 the bootloader copies the flashed APP image into RAM **before** CodeSentry is programmed and APP boots with cold caches — **no CPU0 RAM write to guarded code RAM** happens to install V3's byte. The T-469 builder accepted V3 with `class: "code-imm"` (inline immediate edit, not a cave; no `.bss` or cave bytes involved). T-469/T-472/T-479 C1 re-site code is NOT part of this candidate at all.
- **T-443 / Finding F123 / Sitting-2 precedent:** uses exact `lr`-clean T-443 slice and pinned driver/wrapper from Sitting-2 (2026-12-17 install succeeded on this unit with these exact file hashes; all 10 files re-hashed byte-identical today). Post-swap `real_run` exits `0` only after `REREAD` and `DOUBLEREAD` verify owner public key in both RAM slots and all hook restores PASS — leaving swapped key in RAM and hooks disarmed, which is exactly what the unplug-and-menu-install flow needs.
- **Sitting-2 critique E1–E7 pre-emption:** full-length pins (incl. supplementary transitive pins); separate named OK at `eStage=2` confirm AND `eStage=3` `PowerMsgDrawer` with `VerMsgDrawer`/`PowerMsgDrawer` addresses (`0x4058E69C` / `0x4058E990` per T-435 code census) named; priming cable-in with refusal showing, keys inert, never power off, never pull card; detach-landing check; unplugged-battery state named; CANCEL write-free abort and forbidden presses named; identical `2.00 -> 2.00` confirm disambiguated by card hash (never screen text); `GO_REQUIRED` vs `real_run` import path reconciled explicitly; boot-loop incident given a pre-declared readout row and honest recovery boundary; X125 `live_slot_invariant` non-resurrection stated verbatim. Sitting-2's film-sim rows (ghosting / band-only / PROVIA) do not apply because this candidate touches no preview/OSD draw code — replaced by version-gate LCD proof and normal shutter/AF photo check.
- **T-465 / Dec-30 live rescue reconciliation:** fallback uses only `r`/`w`/`j` minimal set with `0x` prefixes and byte sizes; no `loadfw` (never cleanly reloads full APP and returns, and rewrites `0x40000B94`), no `j 0x40000338`, no `cachef` needed on data words and never `cpuinv`; `j 0x40000200` (not `0x40000338`) keeps MMIO prelude; `SPBoot>` reachable only on boot verifier failure (no on-demand entry claimed; §9.4 boundary stated); probes lifted away before stock flash and `PCB SD CARD BD` (battery contacts + SD slot) left installed with battery secured; `cachef` omitted only on data words and no instruction words are written at all in this fallback.

---

## 11. T-483's five `READY WITH CONDITIONS` conditions — explicit mapping and dispositions

| T-483 condition | What T-483 requires | How this plan addresses it / owner disposition needed |
|---|---|---|
| **C1 — T-443 owner key-swap must be in place and verified** | Image V is signed by owner key; stock `/etc/.bpub.pem` refuses it; rootfs SquashFS is stock (no embedded key swap). Without swap → safe pre-flash RSA refusal, no flash. | Met by Phase A design: pinned T-443 wrapper/slice/swap runs in priming-refusal state, `REREAD`+`DOUBLEREAD` verify owner pubkey in both RAM copies before rc 0, then unplug+menu install. Priming on stock RSA-refuses candidate as positive control; post-swap refusal rows R-A5-RSA/R-RC* stop non-destructively. |
| **C2 — Stock 2.00 FW1 updater must write NAND header `+0x42 = 0x3823`, `+0x44 = 0x3F9D`** | Values computed by updater, not in container; op-3 handler (`[*(0x413E4684)+0x60]`) outside APP slice not decoded/emulated in T-483; `+0x44` consumed by boot reader `0x4002A174` (`+0x48` if flags bit 1); failure to write `+0x44` → `0x4000F35C` NEITHER hang. | APP-side computation and op-3 arg passing (`r2`=`checksum2` and `[sp]`=`checksum2`, `r3`=`checksum1`) pinned by T-483; Sitting-2 live NAND `+0x44 = 0x8B36` readback == Sitting-2 computed `checksum2` grounds mechanism on this unit; T-485 offline check: **PASS (48/48)** @ `89e392eaa4fa5b31a1a7fa603e0ea0ac62dca673` — op-3 handler is inside APP (`0x400C808C` via dispatcher `0x400BD434` → stub `0x400BD4F0`), and index-0 RMW stores `strh sl(checksum1),[r4,#0x42]` and `strh r8(checksum2),[r4,#0x44]` with commit `0x400C7394`; independent validator Unicorn re-verification: `research/validation/T-483-flags-addendum.md` @ `df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0` ([report](https://github.com/yiweig/xhalf-research/blob/df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0/research/validation/T-483-flags-addendum.md); `132 PASS, 0 FAIL`, script SHA-256 `d149b6e9438adb832e1b4b4c09bd0280220dec9a1b79889daf085ad353a4ed53`). Remaining unexecuted links (low-level NAND program and dynamic split — the latter grounded by stock `0x3828` and live Sitting-2 `+0x44=0x8B36`) remain covered by Condition C3's silicon-execution caveat. Also note T-483 found no APP-side consumer of `+0x42` — `+0x44` (or `+0x48`) is the load-bearing field. |
| **C3 — Owner must accept unmodeled boot links and the "NEITHER" risk** | Real beyond-limit NAND callback, D-band, `hook+4` cache/config, low-ROM `0x4E34` not executed; NAND write mismatch or later-stage/final-check failure has **neither** power-cycle, nor `SPBoot>`, nor H13 recovery. | **Requires explicit owner acceptance in the Tier-3 go** — highlighted in the top banner of this plan and placed at the top of the go request. D-band bytes are byte-identical to stock for this candidate (no changes `>= 0xE68880`); stage words and sums fresh-verified (`175/175`); but physical NAND write and full-hardware boot remain unmodeled and the "NEITHER" outcome has **no validated rescue today**. Owner either explicitly accepts this specific risk or declines/defer the flash. |
| **C4 — Standing `.brn` rule / H13 scope unchanged** | No `.brn`/`firmware*` on any card; H13/card route not applicable/prohibited; Dec-30 `SPBoot>` rescue applies to entry-verifier failure class only. | Enforced in §3.2 host full-filesystem sweep + owner attestation + runtime `brn_guard` + per-round guards; no `.brn` anywhere in plan (even failure rows forbid staging `.brn`); §9.2 strictly bounded to `SPBoot>` stage-9 class with Case (i) guard and `+0x44` sanity check; R-NEITHER forbids improvised `.brn` or power cycling. |
| **C5 — Residual static/flow limits accepted as scope** | Decision tree emulated from `0x404861F8` (flags-path early-Older `0x404861B4` not emulated); parser pinned not executed; other 2 gate callers and pre-install verify pinned not executed end-to-end; ThreadX↔Linux IPC bridge PROVISIONAL (T-405). | T-483 addendum (`research/validation/T-483-flags-addendum.md` @ `df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0` ([report](https://github.com/yiweig/xhalf-research/blob/df4e9a9d3110023fd9cbd02491bf2cf8d7a8e9e0/research/validation/T-483-flags-addendum.md); `132 PASS, 0 FAIL`, script SHA-256 `d149b6e9438adb832e1b4b4c09bd0280220dec9a1b79889daf085ad353a4ed53`)) closes the flags-path `0x404861B4` ModelErr and parser-emulation gaps via fresh Unicorn emulation on real `FFSD_BRN` strings for flags `0x2b`/`0x2f` and re-verifies T-485's op-3 arg shuffle (`handler entry (size, index, ck1, ck2) = (0xE38400, 0, 0x3823, 0x3F9D)` in Unicorn, stores `+0x42/+0x44` verified, commit phases `(1,0)` from live `[0x10004054]=0x0100`) and confirms boot reader `0x4002A174` selects `+0x44` under live `0x0100` (flags bit 1 clear). Remaining limits (menu caller `eStage`/`FW_TEMP.DAT` flow and unexecuted pre-install verify end-to-end, NAND erase/program bodies stubbed in handler emulation, live `*(0x413E4684)` descriptor selection, ThreadX↔Linux IPC bridge PROVISIONAL per T-405) stay stated in §1 and go package, reflected in pre-declared non-destructive refusal branches. Positive LCD proof is claimed **only when `2.00 -> 2.00` confirm is actually reached on host-verified stock-only Card B**, never inferred in advance. |

### T-483 §6 supersessions / discrepancies — cross-task consistency record (lead)
Checked against plan claims and existing Linear findings/hypotheses (no Linear finding promoted or re-graded by this task alone; corrections recorded on Linear T-483/T-484):
1. **T-468 fixed-start stage sums for stages 23/28/29/32 superseded** by T-483's chained-band model (stock `[0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757]`); T-468's deltas were right and its `0x1282` is a typo for `0x1682` (already noted on Finding F126/T-468 scope note). This plan only uses the correct stock/candidate expected words — unaffected and consistent. T-468 Linear issue should carry a pointer to T-483 §6 item 1.
2. **T-476 caveat 3 (stage-9 accumulator delivery to `thrMboot`) superseded:** `thrMboot` skips stage 9 (`r6==0` branch `0x4000F2C0`); stage 9 is verified by entry verifier; accept tail seeds `[0x40000C40]` with entry ROM partial `0x39310` (low16 `0x9310`), and RAM `[0x100,0x200)` belongs to `checksum1`. Record on T-476 Linear issue so future work does not cite caveat 3 as open in old form. Plan §9 reflects this (`j 0x40000200` re-seeds `[C40]`).
3. **T-476 D-band caveat remains open generally**, but this candidate leaves all D-band bytes (`>=0xE68880`) byte-identical to stock — D-band input difference is exactly zero.
4. **Sentinel `0x88888888` is stage-path only** (unreachable on final path where accumulator is 16-bit) — no plan reliance on sentinel pass.
5. **Entry ROM calls start at `0x200`** (`[0x100,0x200)` is RAM, in `checksum1`) — consistent with V1 `0x9A0` being in `checksum1` (`+1` part of `0x3823`) and outside entry-verifier/stage-9 ranges.
6. **`+0x40/+0x44` vs `+0x42/+0x44` labels:** builder manifest label note vs `flash_gate` print `+0x42/+0x44`; T-483 pins `+0x44` (and `+0x48` alt) consumer and did not locate APP `+0x42` consumer — plan uses `+0x42/+0x44` for gate/updater expected values and explicitly notes only `+0x44`/`+0x48` is boot-consumed.
7. **Earlier boot-check / signature references:** T-404 superseded by T-405 signature gate; T-293 `+0x44` "no reader" contradicted by fresh `0x4002A174` pins — noted for lead Linear reconciliation (no finding promotion proposed here).

**`plan-critic` dispositions:**
*TBD — filled with every critic point answered in writing (accepted+fixed with section reference, or rejected with reason) and linked to the critique file/commit before the owner receives the go package.*
