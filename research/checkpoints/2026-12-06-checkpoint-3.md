# X half (X-HF1) research — checkpoint 3, 2026-12-06

> **This checkpoint is SELF-CONTAINED: a fresh session with no access to any prior
> conversation should be able to start from this document.** It supersedes
> `research/checkpoints/2026-12-04-feasibility-map-2.md` (retained as history). It is a
> records-and-synthesis document: no new research was performed for it, no live work, and
> **no next-steps section** — future work is deferred to a separate planning session.

---

## 1. Plain-language summary (for the owner)

**Where the project stands in one page.**

The camera can be made to run host-supplied code in its RAM, safely and reversibly, without
opening it and without writing anything to flash. That capability is proven live: a 2-byte
text file on the SD card (`EnablePTPAP.txt`) arms undocumented USB commands; one of them
reads and writes a window of the camera's RAM; a 16-byte write redirects two hooks the
camera's own card-mount machinery calls; and an ordinary file request fires them. Every live
round restored what it touched and verified the restore. The camera is stock today; a power
cycle returns it to stock.

Using that capability, the entire first-stage boot window — the 64 KiB of code the camera
executes straight out of reset — has been **read out of the camera and is now held for
offline decode** (the complete PA-0 page `[0, 0x10000)`, git-ignored, provenance committed).
It is a real boot ROM: it names itself "SPCA6500V13 ROM CODE", it loads one strap-selected
boot medium per boot with no fallback, it follows a simple contract (read a header, copy the
image to `0x40000000`, call the image's `+0x200` callback, jump), and its cache, timer, UART,
printf and interrupt services are decoded. The mysterious `0xB34` service the first stage
calls on every boot turned out to be a routine cache-publish operation — no lockout, no
trap, nothing that changes the recovery story.

**The recovery backup (H13) is validated as a static model:** if the main firmware ever
breaks, the first stage reaches a card-file path that loads a raw `firmware.brn` with **no
content check of any kind**, DMA-copies it to the application's address, and enters it
exactly the way a normal boot enters the installed application. The stock APP slice fits
the loader's heap with an ~18× margin. The APP's own startup, entered that way, **most
likely runs** — under the measured device state its backdoor gate accepts, and the
two-case reconciliation shows the verdict survives either reading of the one uncertain
register bit. Two scope limits are now stated precisely: card recovery assumes the on-flash
NAND header is intact (S1), and it only triggers when the first stage fails to *load* the
APP — an APP that crashes after a clean handoff reboots into the same APP, not into the
card path (S2).

**The official update path has no cryptographic authentication in the held images** — only
a 32-bit additive sum and magic/type/size checks. Its write order is backup, then Firmware1,
then Firmware2, with **no rollback** if a later stage fails. The integrity checks a modified
APP would face are enumerated below as facts (§3.5): nothing in them is cryptographic, but
the multiboot hook table remains unresolved.

**The goal is now stated explicitly** (the re-aim, §2): understanding exists to enable
**safe, reversible firmware modifications** to the owner's own camera — raw shooting,
aspect ratios, film simulations, minor bug fixes — with H13 as the backup plan, not as the
product. This checkpoint records what is established so the next session can plan
modification work from a clean, graded baseline.

---

## 2. The goal (the re-aim, 2026-12-06, the owner's verbatim intent)

**Safe, reversible firmware modifications to the owner's own X half.** The examples: raw
shooting, different aspect ratios, different film simulations, and minor bug fixes to the
stock firmware. **The recovery work exists so there is a backup plan against an accidental
brick. Understanding serves that goal, not the other way round.**

Recorded as dated notes in the README (the goal sentence) and `AGENTS.md` (the north star),
with the prior statements retained as history. The re-aim changes **what work is chosen**,
not how claims are graded or how anything touches the camera: every safety and evidence
rule (the approval gates, the card rules, the op/window prohibitions, validation, commit
hygiene) stays exactly as written. No task plans are added by the re-aim.

---

## 3. What is established

Every item carries its grade, its BASIS (**LIVE** = observed on the owner's camera in an
owner-gated round; **STATIC+VALIDATED** = independently re-derived from pinned bytes by a
second agent with its own decoders; **STATIC** = single analyst), and its links (commit /
report / Linear ID, team `XHF`).

### 3.1 H12 — the volatile code-execution capability

**What it is (CONFIRMED, BASIS: LIVE — runbook S1–S68):**

- A 2-byte `EnablePTPAP.txt` (`1\n`) at the card root arms undocumented USB-PTP vendor ops.
- Vendor op `0x1027` reads and writes the RAM window `[0x40E4DF02, 0x40E5DF11)`, which
  overlaps live filesystem function-pointer state.
- A 16-byte write redirects two VFS hooks that the camera's own card-mount machinery calls.
- A trigger — physically popping the card, or one ordinary `0x1008` file request over USB —
  fires them, and host-supplied ARM code placed at `0x40E4E900` executes.
- The same mechanism has read the CPU registers, both levels of the MMU tables, an
  arbitrary bounded range of Normal memory, and physical address 0 (the boot ROM's window).
- Every round restored what it touched and verified the restore.

**Exact preconditions:** the running main application (the hooks and arming path live
inside it); `EnablePTPAP.txt` on the card; the trigger event. **Limits:** volatile
(nothing persists across a power cycle); application-dependent (it is **not** a recovery
route and was never used as one); firmware 2.00 only; one core; per-round code/output
budgets (the layout-B span: the payload image fits the 27-block/432-byte span; the read
vehicle copies `0x160` bytes per round). **Payload rules (standing):** AAPCS callee-saved
registers preserved (the widened C-4 ABI write-set gate, T-313); the cache recipe (D-clean +
I-invalidate around execution); the COLDDATA no-write window (the T-159/T-167 class of
boot-reachable save triggers is mapped and avoided); ops `0x1021–0x1026` never used;
window offsets `[0x000, 0x400)` never written.

Evidence: `research/runbooks/h12-live-session-log.md` (S1–S68); the driver/payload tooling
under `tools/h12/` (tool sha `5cc2c9b5…`, fail-closed by construction).

### 3.2 The boot chain, end to end

**The ROM (CONFIRMED, STATIC+VALIDATED over the held page — Findings F111/F112/F113/F114):**

- **Single strap-selected medium per boot, no fallback chain** (Finding F114): the
  dispatch reads `[0x10000058]`; EJTAG if `(r5&3)==2`; **bit 8 of `[0x10000058]` (the media
  strap) forces USB/"Mask ISP"**; else `&0xE0`: `00/20/40` raw NAND, `60` UART, `80` eSD,
  `A0` eMMC, `C0` SPI, `E0` USB. All-fail drops to the "Entering SP-Boot" console — an
  interactive fallback, not an automatic retry. (The live `[0x10000058]` value is UNKNOWN.)
- **The load contract:** read the header to `0x3F000000`, copy the image to `0x40000000`,
  call the image's **`+0x200` callback**, then `blx 0x40000000`. The checksum verifier
  (`0x223C`) runs only when the boot reason is `0xB7`.
- **The ROM's identity:** `"SPCA6500V13 " NUL "ROM CODE"` at `[0x4B8,0x4D4)`, matching the
  Linux `machine_desc` (T-321).
- **The full PA-0 page `[0,0x10000)` is HELD** (65,536 B, sha `772a6128…`, git-ignored):
  round 1's vector table (Finding F102), the low union `[0x160,0x5000)` (Finding F111),
  the hi union `[0x5000,0x10000)` (Finding F113) — the page's traversed code census is 11,361
  words with capstone agreeing on every branch word; the low union holds 4,990 non-zero words
  and the hi union 11,086 of 11,264).
- **The services decoded (Finding F112):** `0x788` the pre-handoff teardown;
  `0xB04..0xB44` the cache-primitive family; **`0xB34` = the cache-publish routine** (D-clean
  to PoU + I-invalidate to PoU with BPIALL; **no TLB access, no store** — not a lockout; the
  ops CONFIRMED, the intent PROVISIONAL as a generic I-cache-range flush); `0x2700` printf;
  `0x2D18` microseconds from CNTPCT; `0x2D38` UART 115200; `0x4E34` the vtable block read;
  `0x1540` the GIC dispatch.

**The first stage (CONFIRMED, STATIC+VALIDATED — T-297/F104, T-308/T-309, T-315/T-317):**

- The cold-boot selection: `[0x10001300]` gates the boot attempt; six RawCBoot records then
  `:DEF_FW2`; **bit 7 of `[0x10004054]`** or a strap+button condition skips to the card path.
- The plain-file arm (`0x4000F270`, blank-strap default `D:\firmware.brn`): **no content
  check of any kind**; DMA to `0x40000000`; entry `+0x200`; every return 1; the heap bound
  derived and validated (memBig `0x4012CC80`, usable `F*0x2000000 − 0x12D0C0`; the APP slice
  fits for F ≥ 1 fresh / F ≥ 2 leaked; **F = 16 on this unit** per the live L1 map).

**The APP (CONFIRMED, STATIC+VALIDATED — Finding F115):** linked **at** VA `0x40000000`
(the "below its link address" phrase refuted); entered `+0x200` on both paths, no
relocation; its `+0x200` is a 12-word trampoline into the in-slice backdoor image verifier,
gated on `[0x10004054]` **bit 1** (bit 1 = 0 → accept per the measured state; 1 → bail).

### 3.3 H13 — the recovery path

**The grade (XHF-27, owner-approved 2026-12-04):** **CONFIRMED-static, scoped.** On this
unit (blank strap, T-300), a failed main boot reaches the card path, and a non-empty raw
`D:\firmware.brn` is loaded by the plain-file arm with NO content check, DMA'd to
`0x40000000`, and entered at `0x40000200` in the same CPU/MMU/IRQ state as a normal boot.
The stock APP slice fits the heap. The card ISP route is NOT automatic (Failure F107).
**Not live-demonstrated**; a live test needs the UART monitor's `boot <file>` (an owner
hardware decision) or a deliberately broken main boot (not to be done).

**The APP-entry verdict (Finding F115, reconciled 2026-12-06):** **PROVISIONAL, leaning
PASS.** Under the measured device state the backdoor gate accepts (`AD4=0x71C2`, the live
AD record reproduced by the validator) and the early startup reaches its main
initialization. **The two-case reconciliation (2026-12-06):** the working normal boot was
most likely a `:DEF_FW1`-named or non-token record writing `0x80` (bit 1 = 0) — with the
captured header's `[hdr+0x20]=0` a FW2-class arm reads size 0 and cannot boot (Finding
F116) — so either (a) the card path's bit-1 write is **identical** to the normal boot's,
or (b) T-338's never-reads-back argument applies; **either way the card path writes `0x80`
and the measured read is bit 1 = 0** — the verdict is unchanged, the reasoning replaced.

**The S1/S2 scope statements (2026-12-06, verified by
`scripts/disassembly/checkpoint3_reconciliation.py`, 32/0 — the quick check; the full
pre-commit validation is `tests/checkpoint3-validation.py`, 64/0, which also decodes the
gate, the RMW clear-then-set, and the ROM page):**

- **S1, the header dependency (CONFIRMED-static):** the card-loaded APP's gate reads the
  NAND reserved-block header (`[hdr+0x14]/[hdr+0x1C]`, filled by op 0xA); zero or corrupt
  fields make it bail. **Card recovery assumes that header is intact.** (The on-flash header
  is unheld; the captured one has `+0x14=0x31B`, `+0x1C=0xE38400`.)
- **S2, the coverage boundary (CONFIRMED-static, scoped to the held images):** the card path
  is reached **only on a first-stage LOAD failure**. The held post-handoff routes each lead
  elsewhere: the verifier's failure arms → the message print → the ROM's low `0x31D8`
  **hang** (no reset; bytes: `0x40000768/0x40000778/0x40000788` → the pool `0x400007F0` =
  `0x31D8`); the APP's reset-request sites (`0x400005C8/0x4000F28C/0x4000F358`,
  base+offset form) → **a reboot into the same APP** (a boot loop); the boot-armed watchdog
  (Finding F69, XHF-328) → the same loop (PROVISIONAL); **no first-stage retry exists** ("FW boot
  error" returns; the record chain moves forward only). **No held route returns a
  post-handoff APP failure to the card path.** (An unheld agent corrupting the flash image
  or header would flip the next boot to the load-failure arm — UNKNOWN, no held evidence
  of one.)

### 3.4 The official update path (T-119, validated T-122)

**No cryptographic authentication in the held images (CONFIRMED for these images; any
verifier outside UPD/APP is UNKNOWN).** The 32-bit additive container sum (the word at
`0x1FC`, item 15 of the frozen ledger), magic/type/size checks; every "verify" site on the
traced path resolves to an additive sum, a magic compare, or a source↔read-back compare.
The multiboot stage verifier calls runtime-installed hooks through a zero-initialised table
(`0x40000BC0`) — the implementation is not in the image (bounded negative; the naming is
`chksum`).

**The write order (CONFIRMED structure):** the backup-file stage, then **Firmware1**
(`0x40018B10`), then **Firmware2** (`0x40018B60`) — and **a later failure leaves earlier
writes in place (no rollback — the engine retries a failing stage up to 3 times,
**re-writing, never rolling back**).** The container-level rejections (magic/checksum/
storage-type/size) precede the first write-shaped call (the Failure F108 narrowing: the ISP's
DRAMPAR3 reject can follow write-shaped calls).

Evidence: `research/disassembly/T-119-official-update-authentication.md`;
`research/validation/T-122.md`.

### 3.5 The integrity checks a modified APP would face (facts and grades only)

| Check | Where it runs | What it computes | Grade |
|---|---|---|---|
| **The APP backdoor checksum** | the APP's in-slice verifier (`0x40000338`, the `+0x200` trampoline path) on every handoff | the in-image sum over the backdoor region (the "reboot"/"can't recovery" arms on mismatch → the `0x31D8` hang) | CONFIRMED (T-336/T-338) |
| **The first stage's 16-bit sum at load** | the `:DEF_FW2`-class arm's load path (`0x4000F270`, sum16 vs the op-4-supplied expected value) | a 16-bit byte sum over the loaded image | CONFIRMED (T-308/T-309); the normal-vs-card difference is which arm computes it |
| **The ROM's `0x223C` verify** | the ROM→first-stage leg only, conditional on the `0xB7` boot reason | sum `[0x40000100,0x40000500)` vs `[0x40000080]` | CONFIRMED (T-334/T-335); not on the UPD→APP leg |
| **The multiboot hook table** | the APP's stage verifier via the zero-initialised table `0x40000BC0` | the implementation is runtime-installed, not in the held images (`chksum` naming only) | UNKNOWN (T-119, bounded negative) |

### 3.6 The two bit-8 registers, named apart, and FW1/FW2 (Finding F116)

- **`[0x10000058]` bit 8 — the media strap** (CONFIRMED): forces the USB/"Mask ISP" arm of
  the ROM's medium dispatch.
- **`[0x10004054]` bit 8 — Finding F106's word (CONFIRMED-static as the ROM's
  second-copy permission; the electrical meaning PROVISIONAL/UNKNOWN):** read at four
  accessor sites, all **after** the primary (image-0) copy has failed; jointly with
  `[hdr+0x20]` it permits ONE second copy of image 1 — it selects nothing by itself; on
  this unit it is 1 but the captured `[hdr+0x20]=0`, so the permitted pass cannot succeed.
  Written by nothing held (the ROM RMW masks are bits 0–3).
- **FW1/FW2 (Finding F116):** the choice is a **record-name decision** (full-length
  re-tokenisation inside `0x4000F270`); the only automatic literal is `:DEF_FW2`, which
  reads size `[hdr+0x20]` (= 0 with the captured header) and cannot boot the APP; the op-4
  context is a verbatim 0x200-byte header copy, so `:DEF_FW1` size = `[hdr+0x1C]` and
  `:DEF_FW2` size = `[hdr+0x20]` (T-297's size tie resolved); **bit 8 plays no role here.**
  Which record stock uses remains UNKNOWN (content HOLDS-SCOPED, Finding F104).

---

## 4. Open unknowns

| Unknown | Grade | The object that would answer it |
|---|---|---|
| The live `[0x10000058]` media-strap value | UNKNOWN | a live read (not proposed) or the board schematic |
| `[0x10004054]` bit 1's write→read semantics (device property) | UNKNOWN | the `0x25E0` RMW + the APP twin decode from held bytes; or a live post-RMW read (owner-gated) |
| `[0x10004054]` bit 8's electrical meaning | PROVISIONAL/UNKNOWN | the on-flash header's `+0x20`, a non-ROM writer, or the schematic |
| The on-flash NAND header's current values | UNKNOWN | the header itself (unheld; no read proposed) |
| The stock RawCBoot record identity (which record boots stock) | UNKNOWN (HOLDS-SCOPED) | the record area dump (on hold as a new risk class) |
| The `0xB7` boot-reason producer | UNKNOWN | the SoC mailbox service `0x59` provider (unheld) |
| The multiboot hook table implementation | UNKNOWN | the runtime-installed hook code (not in the held images) |
| The `0x500` container trailer's meaning | PROVISIONAL | no held evidence; cryptographic interpretation unconfirmed |
| A verifier outside the held images gating updates | UNKNOWN | any stage outside UPD/APP (not held) |
| The exact NAND/SD/eMMC/SPI silicon | PROVISIONAL (family) | board docs / the driver DB semantics |
| The `0xF8A8` tail fill's meaning (117×16 B) | UNKNOWN | the raw hi capture bytes (held; uninterpreted) |
| The APP's behaviour when entered via the card path, beyond the gate accept | PROVISIONAL (leaning PASS) | the live bench (owner-gated) or further static decode |
| The `[0x400A3D28+0x228]`-class buffer owners past the page | UNKNOWN | code past `0x10000` (a different risk class) |
| The strap-name bytes' writer | UNKNOWN | nothing held writes them (Failure F108 + F114's negative) |

---

## 5. Corrections since checkpoint 2 (the ledger of what was wrong)

| The claim that was wrong | What replaced it | Record |
|---|---|---|
| **The m4c rounds 2–9 read PA-0 zeros** (the host pre-state mistaken for camera memory) | The image's copy loop copies 0 words (X113); the window was re-read live — it holds CODE, not zeros | X113 (XHF-550); Findings F111/F113 |
| **The "remapped ROM / cleared window" theory** (H-a/H-b: the runtime window was expected to be empty) | The boot code is live-readable at runtime through the proven mapping; the whole page is held | Findings F111/F113; the T-323 sessions |
| **"The APP is entered 0x40000000 below its link address"** | The APP is linked AT VA `0x40000000`, loaded at link base, entered `+0x200`, no relocation | Finding F115 (XHF-568); the README dated correction |
| **The PoU/PoC twin intent reading** ("`0xB44` = the DMA-written twin") | `0xB44` has no caller in the page; the ROM's only `0xB34` caller is the console `cachef`; the intent is a generic I-cache-range flush (PROVISIONAL) | The F112 dated correction; T-334/T-335 Q6 |
| **The T-334 proposed-finding overstatement** ("the strap block is written by the loaded image") | The corrected four-bullet form: the ROM writes `0x10004054` bits 0–3 and `0x10001304`; `0x10001300` is written via the loaded image's `+0x200` gate; the name bytes have no writer anywhere held | Finding F114's dated wording correction (the owner's records pass) |
| **The B1 2%-scan check** (the Q3.2 "exhaustive" offset scan covered ~2% of the region and masked negative displacements) | The sign-correct word-by-word sweep over all of `[0,0xD000)` with a planted negative-displacement control that bites | The dated script fix (commit `c017d5b`) |
| **The checkpoint-2 bit-1 read-back argument** (used to discriminate which boot arm ran) | UNSOUND: the boot's own RMW (mask `0x82`) must have set bit 7, yet T-300 reads bit 7 clear — an unheld agent cleared the low byte; the literal-FW2 exclusion rests on `[hdr+0x20]=0` | Finding F116; the checkpoint-2 dated correction; the T-312 dated note |
| **Today's F115 reconciliation** (T-338's "the working `:DEF_FW2` boot writes 0x82, so the gate never reads back") | The working boot was most likely a FW1-class/non-token record writing `0x80`; the verdict survives either way (the two-case argument) | The 2026-12-06 dated notes on F115/XHF-27/T-336; `scripts/disassembly/checkpoint3_reconciliation.py` |

*(The owner-side reviewer's errors are retained above per the direction: the overstatement,
the 2%-scan, and the read-back argument were all caught by validation passes or the
owner's own review, not silently dropped.)*

---

## 6. Operational state (for the next session)

### 6.1 The live drivers (all fail-closed; `SESSION_APPROVED=False`)

| File | SHA-256 | State |
|---|---|---|
| `scripts/disassembly/t323_pa0_tail_probe.py` | `e42e449906b1cc1ec2eeca6e12bfa2178906c823d5e6b22e78e1fab5bc4da13b` | both approval flags fail-closed; the `--run` path refuses rc 2 without the owner's go |
| `scripts/disassembly/t326_pa0_tail_gates2.py` | `db6012a7ff69d8ae150221b4a88569e63beaa8a7075d12df3b1798da44931d9f` | the vehicle gates (239 checks; green against the pinned driver) |
| `tools/h12/sidc-payload.py` | `5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3` | the payload/image tool (fail-closed pins) |

**The live driver's home is the repo venv**: `.venv/bin/python3 -u -I` (the system
`python3` lacks pyusb; the venv has capstone 5.0.9/5.0.7 installed).

### 6.2 The pinned vehicle images

| Image | SHA-256 | Role |
|---|---|---|
| The corrected m4c2 | `80f4f0ac341848637ee1f62502af71987f572c07fa19ec0e2cb038c34afd29db` (105 words / 420 B) | the validated read vehicle |
| The broken m4c | `76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72` (107 words / 428 B) | the X113 negative control — stays pinned |

### 6.3 The git-ignored artifacts (bytes stay out of git)

| Artifact | Path | Size | SHA-256 |
|---|---|---|---|
| The APP slice | `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin` | 14,910,464 B | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| The UPD slice | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin` | 666,112 B | `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976` |
| The round-1 PA-0 capture | `research/captures/cprime-round1-capture-2026-12-02.txt` | 1,383 B | `7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd` |
| The low readback `[0x160,0x5000)` | `firmware/extracted/t326-pa0-readback-2026-12-05.bin` | 20,128 B | `cc959fe0cc48e2f3786f34b4dd55907d99c9312e8457da747189a257a5992fdf` |
| The hi readback `[0x5000,0x10000)` | `firmware/extracted/t326-pa0-readback-hi-2026-12-05.bin` | 45,056 B | `94aafee6f81ee6ac45fb511c29b79da4b2b58ad3411d0937659bdcc3e3e2212e` |
| **The composed PA-0 page `[0,0x10000)`** | `firmware/extracted/pa0-page-composed-2026-12-05.bin` | 65,536 B | `772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211` |
| The COLDDATA backup | `research/captures/colddata-backup-2026-12-02.bin` | 1,024 B | `9657f8000efe79d4566f4060b142a4f8265cd6e0ee6959c3d37e7c997fbaf036` |
| The raw session captures | `firmware/extracted/t326-pa0-tail-2026-12-05.txt` / `t326-pa0-tail-hi-2026-12-05.txt` | — | `b7f95e66…` / `6a3be980…` |

The committed provenance for each: `research/disassembly/T-326-readback-provenance.json`,
`T-326-readback-hi-provenance.json`, `T-334-page-composition.json`.

### 6.4 The owner-side backups (outside the repo)

The owner holds: the four original `FPUPDATE.DAT` containers (the repo tracks only their
`SHA256SUMS`); the FCC PDF exhibits; any personal captures. **Keep the raw APP slice and
the composed PA-0 page backed up outside the repo** — the recovery-image decision (which
bytes would go on a card as `firmware.brn` in a genuine repair) rests on them.

### 6.5 The tooling, roster and conventions

- **Ghidra 12.1.4** (pinned; it misdecodes banked MSR/MRS — cross-check those with
  capstone). **Capstone 5.0.9 installed / 5.0.7 API** in the repo venv; clang for
  dual-encoder builds.
- **The agent roster:** `research-lead` (this role; the only Linear writer), the
  `disassembly-analyst`, the `independent-validator` (one at a time), plus the special
  quarantined roles (`evidence-auditor`, `calibration-mode-researcher` — no Linear/REA).
- **The ID conventions:** Findings use `F` (Finding FNN, labeled `finding` + `CONFIRMED`);
  **Failures use `X` from X112 on** (X112 the first; X113 the first consequential one); pre-X
  Failures are spelled out in
  full ("Failure F107", never a bare "F107"); tasks are `T-XXX`; hypotheses `HXX`.
- **Where records live:** the README (the owner-facing state); the runbook
  (`research/runbooks/h12-live-session-log.md`, S1–S68); Linear team `XHF` (the live
  registry); the `research/validation/` reports; this checkpoint.

---

## 7. Standing rules (restated in full; the next session inherits them)

1. **No `.brn` or `firmware*` file is ever placed on the camera's SD card.** The card path
   defaults to `D:\firmware.brn`, and any boot that lands there boots or flashes it. Every
   live driver carries a fail-closed pre-flight `.brn` guard.
2. **Live rounds run only on the owner's explicit go, plus the day-of card-state
   attestation** (no `.brn` of any name; `EnablePTPAP.txt` at the root), with the owner at
   the camera.
3. **No vendor ops `0x1021–0x1026` are ever sent.**
4. **No writes to window offsets `[0x000, 0x400)`** of the hook window.
5. **`firmware/original/` is immutable.** Never edit, overwrite, rename, delete, or
   execute its contents.
6. **Bytes stay out of git.** Commit only reports, hashes and provenance; the readbacks
   and slices are git-ignored.
7. **The legacy playground repo (`yiweig/fujifilm-firmware-playground`) is prohibited** for
   all ordinary work; the calibration researcher's read-only exception is the sole
   allowance.
8. **The blind evidence-auditor gets no REA or Linear access**; it receives neutral claim
   cards only, and its report is sealed before reconciliation.
9. **Quit Image Capture and Photos, and stop `icdd`, during any live session.**
10. **Nothing that requires opening the camera.** The UART route stays parked.

*The full rule set lives in `AGENTS.md`; this restatement is the operational summary the
next session must not lose.*

---

*Checkpoint 3 written 2026-12-06 by the research lead under the owner's
records-and-synthesis direction. No next-steps section by design: future work is deferred
to the next planning session.*
