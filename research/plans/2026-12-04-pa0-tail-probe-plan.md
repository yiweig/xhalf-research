# The PA-0 tail probe — SESSION PLAN (PLAN ONLY; the owner's go required)

> **STATUS: PLAN ONLY. Nothing in this document has run. No execution is authorized by this
> plan; the owner reads item 1's validated result (T-321/T-322, the Linux device tree) and then
> gives — or withholds — the go.** Prepared 2026-12-04 per the owner's direction after
> T-319/T-320. Nothing in this plan requires opening the camera; nothing writes NAND, the RTC
> record or COLDDATA; no `.brn` file is ever placed on a card; the probe is volatile-only and
> every round restores and verifies what it touches.

## 1. Purpose

The C' rounds read PA `[0x0, 0xC60)` at runtime: a 44-byte boot-family vector table, then zeros —
including the `0x788`/`0xB24`/`0xB34` service entries (Finding F102; T-296). T-319 (Finding
F109) showed the first stage also calls low-address services at **`0x2700`, `0x2D18`, `0x31D8`
and `0x4E34`** — all beyond what was read. This probe reads **PA `[0xC60, 0x5000)`** through
the same proven mapping to see whether those addresses hold **code or zeros at runtime**.

## 2. The vehicle — the validated C' image, UNCHANGED

- **Image: the m4c continuation image, byte-identical to the validated live artifact** — 428 B,
  SHA-256 `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72`
  (`use_m4c_image` in `tools/h12/sidc-payload.py`; the image of the C' continuation rounds
  T-289c, captured live 2026-12-02).
- **No image change is needed.** The read window is **request arguments, not image words**: the
  C' vehicle takes a host-chosen start (`arg0`) and length (`arg1`) with an in-image bound
  `start + len <= 0x10000`, and enforces its own refusals in-image. The planned offsets
  (`0xC60..0x5000`) are entirely inside the bound. **Only the arguments change.**
- **Driver changes (host-side only; recorded as the standing condition C2 of the T-313
  sign-off):** the live session script (the `t289c_rounds.py` family) is one of the older live
  scripts that predate the guard plumbing. Before any live reuse it receives the C-2 treatment
  (the pre-flight `.brn` guard with the C-3 re-guard after any mid-session reconnect, fail
  closed; the generation plumbing), plus this plan's chunk list, then is **re-pinned and
  independently validated before the owner's go** (the modified driver is host-side only —
  nothing it changes is sent to the camera as payload; the image above stays untouched).

## 3. In-image refusal checks (already in the validated image; unchanged)

As in the C' rounds, every round aborts before any mapping write unless:

- `L1[0] == 0` before the write (the dormant PA-0 section must be absent);
- the 16 words at `0x3F006000 == 0x00005615` (the reset-path L2 to PA 0, per Finding F109);
- the measured `TTBR0`/`TTBCR`/`DACR` match the pinned machine facts;
- IRQ/FIQ are masked across the mapping;
- after the read: `L1[0]` is **restored to 0 and verified before return**;
- the hook is **restore-and-verified every round**; the `n==2` no-op guard holds.

## 4. The safety stack (current, post-T-313/T-314)

- The driver SHA pins as re-pinned after this plan's C-2 treatment; the battery: the t306
  mutation controls (145/145 at HEAD), the ABI write-set gate (the widened C-4 classifier,
  capstone-agreed over the pinned images), the S4-style plan emulation of **every request this
  session will send**, with the Failure-F107 read-mutant discipline applied to the plan's own
  argument-checking code.
- The pre-flight `.brn` guard (the PTP card-store enumeration + GetObjectInfo sweep, fail
  closed) **plus the C-3 re-guard after any mid-session reconnect** — fail closed.
- The fail-closed restore path (T-307): any restore-verify failure aborts the session.
- **The owner's card-state attestation at session time** (the camera's PTP listing is
  format-filtered and may not expose non-media files, so the owner attests the card holds no
  `.brn`).

## 5. Chunking

**49 full rounds + 1 short round.** Rounds 1–49: `arg0 = 0xC60 + k*0x160` (k = 0..48), `arg1 =
0x160` — covering `[0xC60, 0x4FC0)`. Round 50: `arg0 = 0x4FC0`, `arg1 = 0x40` — the final
64 bytes to `0x5000`. Every `arg0 + arg1 <= 0x5000 <= 0x10000` (within the in-image bound).
**Recorded per round:** the chunk's checksum, the C' status words (the `len`/`n`/magic/
CPSR/`L1post`/sum fields, as in the prior C' captures), and the restore-verify results.
**Contingency:** if the in-image bound check rejects a short final length (the prior rounds
always used the fixed `0x160`), round 50 is skipped and the sweep reports `[0xC60,0x4FC0)` read
with the 64-byte residue declared unread — no over-read past the declared scope.

**Stop the sweep at the first ANOMALY or refusal. No blind retries.**

## 6. Pre-declared outcomes (the owner's list, verbatim)

- **ZEROS throughout `[0xC60, 0x5000)`** ⇒ the runtime PA-0 window holds no boot-time code at
  any of the service addresses; consistent with T-296/T-319 (the boot-time content is gone or
  remapped); **closes the software route to reading the ROM through PA 0**.
- **CODE at or around `0x2700`/`0x2D18`/`0x31D8`/`0x4E34`** (valid A32 at the service entries)
  ⇒ a real surprise; **stop after the sweep and bring the owner the bytes; no extension without
  the owner's go**.
- **Non-zero non-code** (repeating or open-bus patterns) ⇒ INCONCLUSIVE; record and stop.
- **A refusal code** ⇒ REFUSED; stop.
- **A hang** ⇒ FAIL: battery out (volatile; nothing persistent is written by this probe).

## 7. Scope limit

**`[0xC60, 0x5000)` only.** Extending to `0x10000`, or using any new mapping, is a separate
owner decision. The `.brn` rule stays absolute; the camera's card never holds a `.brn` file.

## 8. Adjustment in light of item 1 (T-321/T-322, the Linux device tree — validated)

**Finding F110 (XHF-546): the Linux side contributes no hardware description that can arbitrate
the PA-0 question.** There is no device tree in any held image (0 FDT magic hits across ~196 MB;
the container gap after the zImage is all zero) and the kernel is an ATAGS-only build that could
not parse one. The one PA-0 statement — `default_tags`' `ATAG_MEM(start 0, size 0x01000000)` — is
the ARM no-ATAGS fallback: a link-time constant describing a generic 16-MiB RAM bank, selected
only when no valid ATAG list is passed, and bypassed on every normal boot (the APP passes one).
It is not a measurement of this SoC, so it neither supports nor refutes H-a (RAM populated at
boot and later cleared) or H-b (a visibility switch to a vectors-only view). `0x3F000000` is
described (the 64-KiB type-`0x0A` window at VA `0xF1000000`); nothing static at or above
`0x80000000` except the 21-pair `0xB0000000` diagnostic dump list (Finding F109's C5
corroborated as device-like, not a ROM).

**Expected result: UNCHANGED — zeros, exactly as `[0x2C,0xC60)` read. Keep the range
`[0xC60,0x5000)`; do not widen it in this step**, for three reasons (the live premises carried
from T-319/Finding F109, validated as carried by T-322): (i) the range lies inside the same
64-KiB large page (`0x5615`, Normal WB-WA) whose `[0,0xC60)` prefix is live-proven readable — the
fault/hang profile is the proven one, not a new risk class; (ii) it is exactly the span in which
the boot-time low-VA service bodies would live — the highest called entry is `0x4E34`, so
`0x4E34..0x4FFF` is the first place a surviving handler could appear, making this the
highest-information first tail read; (iii) `0x4E38..0x10000` adds no known call target, and
extending past `0x10000` would require a 1-MiB section descriptor (Finding F109 C1's different
risk class) for no discriminating gain. **A ZERO result is logged as 'vectors-only residue
confirmed to `0x5000`', NOT as a PA-0/ROM verdict** — the read cannot distinguish H-a from H-b;
it tests only whether any boot code survives at runtime.

## 9. The go gate

The owner's explicit go, with the pre-declared decode above, the day-of card attestation, and
the owner at the camera. Until then, this plan sends nothing.

---

> **DATED ADDENDUM (2026-12-04, evening — T-324/T-325; the plan's state supersedes the body where they conflict).**
>
> **THIS PLAN IS BLOCKED FOR THE GO.** The host-side driver delta is implemented, gated and
> independently validated (`scripts/disassembly/t323_pa0_tail_probe.py` sha `03eeeb38…`, gates
> `t324_pa0_tail_gates.py`; the T-325 sign-off @ `016b77e`): the dry-run prints all 12,753
> commands byte-identically, the S4 emulation of all 50 requests is green, and `--run` refuses
> fail-closed (rc 2, no USB) **even with the owner flag**. But the vehicle is broken:
>
> * **The pinned m4c image copies 0 words per request** (X113/XHF-550, confirmed by two
>   independent canaries: the copy-end stash at `OUT+0x3C` is reloaded after the checksum
>   zeroes `r12`, so the reload reads VA `0x3C` = 0 and the loop exits on the first iteration).
>   The image is UNCHANGED (sha `76a9fef7…`) — the defect is in the image as pinned, and the
>   T-289c rounds 2–9's all-zero captures are the **host pre-state, not PA-0 content**.
> * **The short round is unrealizable:** the image's bound is a FIXED `0x160`
>   (`arg0+0x160 <= 0x10000`); `arg1` is loaded once and never used as a length (only leaked as
>   the bound-refusal code, which surfaces as ANOMALY not REFUSED — D5). Section 5's
>   `[0x4FC0,0x40)` round cannot exist; a corrected image would end exactly at `0x5000` with a
>   **shifted final full round at `arg0=0x4EA0`** (0x120 overlap, no over-read) or stop at
>   `0x4FC0` with the 64-byte residue declared unread.
> * **The corrected final round list (contingent on a corrected image):** 50 pairs
>   `arg0 = 0xC60 + k*0x160` for k = 0..48 plus the shifted final round `0x4EA0`, all
>   `arg1 = 0x160`; union `[0xC60,0x5000)`, overlap `[0x4EA0,0x4FC0)`, no over-read.
> * **Section 8's expected-result premise narrows:** "as `[0x2C,0xC60)` read" is now
>   `[0x2C,0x160)` — no sound image has read beyond PA `0x160` (Finding F110's dated note).
>   The keep-the-range reasons (ii)/(iii) remain static-defensible.
>
> **THE OWNER'S DECISION (per this plan's own rule for image changes):** (a) a candidate
> corrected m4c — the end out of the checksum register; fixed `0x160` or `arg1` honoured; the
> refusal code fixed to `0xE0` — emulator-only through the full pipeline (the canary FAILING on
> the pinned image as the negative control) **before any re-pin**, then the gates + an
> independent validation; (b) a different vehicle; or (c) dropping the tail probe. **Nothing
> sends until that decision and the go.**

---

> **DATED ADDENDUM #2 (2026-12-05 — the corrected vehicle built, gated and validated; T-326/T-329
> @ `e2b5b0e`/`bbdfcf4`. This addendum supersedes Addendum #1's BLOCKED state and the body's
> session parameters wherever they conflict. STILL PLAN ONLY: nothing has run; the `--run` path
> is held by the driver's `SESSION_APPROVED = False` gate until the lead sets it after THIS plan
> update and the owner's explicit go.)**
>
> **The corrected vehicle:** the m4c2 image (`scripts/disassembly/t326_m4c2_image.py`, the image
> 105 words / 420 B, SHA-256 `80f4f0ac…`, dual-encoded — the repo encoder and clang agreeing
> byte-identically) — the copy end lives only in `r3` (no `[r12,#k]` load in the loop), the
> checksum only in `r12`, **`arg1` fixed `0x160`, unused and unread** (the tool's mode-4 sweep
> hard-requires `RES_COUNT==88`), **D5 fixed** (the mode and bound refusals store `0xE0`), every
> validated C' invariant kept. Gates 159/159 (the S4 sweep, the refusals, the canary with the
> X113-reintroduction mutants failing and the pinned broken m4c failing 0/88 as the standing
> negative control, the ABI gate, 26/26 read-mutants, the t306 suite 145/145 + 20/20 controls);
> independently validated (T-329, 81/81 on the validator's own interpreter).
>
> **The session parameters (corrected):** range **`[0x160, 0x5000)`** — 58 rounds, all
> `arg1 = 0x160`: rounds 1–57 at `arg0 = 0x160 + k*0x160` (k = 0..56, covering `[0x160,0x4FC0)`),
> round 58 at `(0x4EA0, 0x160)` (0x120 overlap; union exactly `[0x160,0x5000)`; no over-read).
> The earlier short round `(0x4FC0,0x40)` is **excluded** (the image's length is fixed).
> **The NOTHING-COPIED sentinel rule is standing:** the driver pre-fills the output with a
> non-zero sentinel before each pop; a sentinel-still-present round reports **NOTHING COPIED
> (ANOMALY)**, never zeros. Stop at the first ANOMALY, refusal or NOTHING COPIED.
>
> **Pre-declared outcomes (the owner's list):** valid A32 at the handler entries
> (`0x200..0x3B4`) and/or the service entries (`0x788`, `0xB24`, `0xB34`, `0x2700`, `0x2D18`,
> `0x31D8`, `0x4E34`) ⇒ boot code readable at runtime (record it; no extension without the
> owner's go); **zeros with the sentinel overwritten** ⇒ the runtime PA-0 window holds no boot
> code there; non-zero non-code ⇒ INCONCLUSIVE; a refusal ⇒ REFUSED; a hang ⇒ FAIL, battery out
> (volatile).
>
> **THE OWNER'S TWO DECISIONS BEFORE THE GO:**
> 1. **The storage proposal (not executed):** if the bytes are boot code, they are a firmware
>    component under AGENTS.md's extraction rule — proposed path
>    `firmware/extracted/t326-pa0-readback-<date>.bin` (git-ignored; the exact 20,128-byte
>    `[0x160,0x5000)` union, the overlap written once) plus a committed
>    `research/disassembly/T-326-readback-provenance.json` (PA range, the image SHA, the session
>    id, the driver/tool SHAs, the 58 pairs with per-round state/count/sum/sentinel results, the
>    file size and SHA-256). **Commit only reports and hashes, never the bytes.**
> 2. **The optional tool edit (not applied; the driver works without it via in-process
>    install):** a first-class `M4C2READ` mode in `tools/h12/sidc-payload.py` — applying it
>    changes the tool SHA and would require re-baselining the t306 pins, the t289 pin, the
>    T-313 references and the T-326 gate's A3 in one approved change. Recommended: defer until
>    after the session (the in-process install is validated and pinned by the T-329 suite).
>
> **The go sequence:** the owner's explicit go (with the pre-declared decode, the day-of card
>    attestation, and the owner at the camera) → the lead sets `SESSION_APPROVED` → the guarded
>    58-round read. Extending to `[0x5000,0x10000)` remains a separate decision.

---

> **DATED ADDENDUM #3 (2026-12-05 — THE EXTENSION SESSION `[0x5000,0x10000)`, prepared and
> validated; T-331/T-332 @ `6a64394`/`52e6435`, the decode T-330/T-333 @ `77e46a6`/`d62da9f`
> → Finding F112. STILL PLAN ONLY: nothing has run; the driver's `SESSION_APPROVED=False` and
> `SESSION_APPROVAL_SCOPE=None` hold `--run` until the owner's explicit go.)**
>
> **The corrected arithmetic (the owner's): 128 rounds at `0x160`** — `arg0 = 0x5000 + k*0x160`
> (k = 0..127), all `arg1 = 0x160`; the last round `(0xFEA0, 0x160)` ends **exactly at
> `0x10000`**, and the in-image bound is **inclusive** (the equality case proven three ways and
> executed, with boundary precision to the word: `0xFEA0` accepted, `0xFEA4` refused). No
> overlap, no shifted round. The gates: 239/239 (the sealed coverage retained + 80 new: the
> 128/128 S4 sweep, the four hi canary windows with the X113-reintroduction mutants failing and
> the broken image failing 0/88 as the negative control, the 6 new read-mutants, the
> 32,643-command dry-run byte-identical, the 45,056-B renderer). The driver delta (`13b91264…`):
> `--range hi` with NEW capture/readback targets, **the first union immutable** (the clobber
> refusal), the same sentinel rule (NOTHING COPIED = ANOMALY, never zeros), the same refusals
> and C-2/C-3 plumbing. Independently validated (T-332, 78/78 on the validator's own emulator;
> the dated re-pin).
>
> **THE PRE-DECLARED OUTCOMES (census-informed, per Finding F112's priority map):** the held
> code makes **39 outward BL sites / 22 targets** past `0x5000` (`0x5040`, `0x5208`, `0x53EC`,
> `0x6160`, `0x61E0`, `0x64B4`, `0x66CC`, `0x71A0` ×6, `0x722C`, `0x8224`, `0x86F0`, `0x88EC`,
> `0x8A4C`, `0x8B1C`, `0xA308`, `0xA808`, `0xA8D4`, `0xAC14`, `0xAEA4`, `0xAF00`, `0xAF1C`,
> `0xC500`) **plus the two mid-function B continuations** (`0x4F2C→0x5018`, `0x4F80→0x5028` —
> the `0x4E34` tail spills across the boundary). Expected: **valid A32 at the 22 targets and
> the two continuations** (the highest-value first page is `[0x5000,0x7000)`: the continuations,
> the staging path `0x5040/0x5208/0x53EC`, and the 0xC0-class loader prologues `0x6160..0x66CC`);
> the string/format pool `0xDC1C..0xE5xx` and the device DB `0xD640..0xD738` as data; the
> **name-bytes writer and the medium drivers expected past `0x5000`** (Finding F112's unheld
> list). Decode rules: code at the targets ⇒ **RECORDED; NO FURTHER EXTENSION WITHOUT THE
> OWNER'S GO** (`0x10000` is the page boundary; beyond needs a section descriptor — a different
> risk class); zeros-with-sentinel-overwritten ⇒ the code ends within/at the low window;
> non-zero non-code ⇒ INCONCLUSIVE; a refusal ⇒ REFUSED; a hang ⇒ FAIL, battery out
> (volatile). Stop at the first ANOMALY, refusal or NOTHING COPIED.
>
> **THE STORAGE PROPOSAL (the owner approved the path pattern; restated for this session):**
> `firmware/extracted/t326-pa0-readback-hi-<date>.bin` (git-ignored, the 45,056-byte
> `[0x5000,0x10000)` union) + the raw capture `t326-pa0-tail-hi-<date>.txt` + the committed
> `research/disassembly/T-326-readback-hi-provenance.json` (the PA range, the vehicle/driver/
> tool SHAs, the session + the go/card attestation, all 128 pairs with the per-round
> state/count/sum/sentinel, the size + SHA-256). **The first union stays immutable. Commit only
> reports and hashes, never the bytes.**
>
> **THE GO SEQUENCE:** the owner's explicit go + the day-of card-state attestation (no `.brn`
> of any name; `EnablePTPAP.txt` at the root) + the owner at the camera → the lead sets
> `SESSION_APPROVED = True` and `SESSION_APPROVAL_SCOPE = "hi"` → the guarded 128-round read →
> post-session both restored to fail-closed. **Nothing past `0x10000`.**
