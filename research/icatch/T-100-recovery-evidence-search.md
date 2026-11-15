# T-100 — Bounded documentary search for NEW boot/recovery evidence (X half / X-HF1)

**Task:** documentary search, read-only web + repo reads. No disassembly, no device interaction,
no downloads of binaries into the workspace, `yiweig/fujifilm-firmware-playground` not consulted.
**Sibling safety review:** not read (independent).
**Question:** does any genuinely NEW legitimate source materially change what we can say about the
X half's boot architecture or manufacturer-supported recovery?
**Date of retrieval:** 2026-11-14. All URLs read on that date.
**Inputs read first:** `research/icatch/T-064-early-boot-recovery.md` (covered ground),
`hardware/fcc-notes.md`, `research/recovery/cold-recovery-surface.md`,
`research/firmware-format/linux-rootfs.md` §3, `research/disassembly/T-034-card-dataflow.md`.

---

## 1. Headline

**Yes — one X-half-specific correction and two new sibling/tool leads.**

1. **NEW, X-half-specific (corrects T-064 C2).** The X-HF1 manual's own *Firmware Updates* page
   links, in its caution block, to a Fujifilm troubleshooting page that contains a section
   **"Error messages and responses during recovery"**. That table documents a **power-on recovery
   state**: after a failed update the camera shows a recovery error, and the instructed remedy for
   the recoverable cases is *"Install the update firmware on the memory card and turn on the power
   again"*; for one case it says the camera *"cannot be restored"* and must go to a service facility.
   T-064 concluded "no recovery path is documented for this camera". That is now too strong: a
   **failed-update recovery state is documented by incorporation** into the X-HF1 manual, while a
   *user-invokable* recovery entry still is not.
2. **NEW, repo-side strings (class 4).** The approved 2.00 `updater` slice
   (`updater_0x000200-0x0A2C00.bin`) contains a complete **"iCatch Card ISP"** engine — banners,
   `Card ISP Retry!`, `Card ISP complete!`, `Card ISP Error %d`, **backup/restore of FW1**
   (`recover backup file %s`, `restore FW1 checksum1`, `keep damaged FW1 checksum`), DRAM-parameter
   verify, and the USB vendor-request handlers `0x76–0x79` / `0xFD`. The main-app slice links the
   same engine. This upgrades T-064's M2 from "a path/parser exists" to "a card-ISP
   write/verify/backup/restore *implementation we hold in bytes* exists" — but still says nothing
   about **what triggers it at power-on**.
3. **NEW, sibling (device-maker documentation).** RunCam publishes an official
   **"if it is bricked during firmware updating"** reflash procedure for iCatch-based cameras,
   using an iCatch OEM tool pack (SPCA6350 USB driver, `E6_IDE`, **`USB_Boot_setup`
   uboot burner**, `firmware-reflash-manual.pdf`), with the host enumerating three devices before
   flashing. This is manufacturer-side documentation of an **iCatch USB boot/download mode** — on
   the SPCA6350/6530 generation only.

Nothing found shows a ROM-level download mode, boot order, or boot-ROM behaviour for **V50/V50A**.
**H13 stays UNKNOWN**, but the "nothing is documented" framing must be replaced by a narrower,
better-targeted statement (§5–§6).

---

## 2. Source ledger with per-source verdicts

Legend — **NE** = NEW EVIDENCE (bears on the X half), **SL** = SIBLING LEAD (other hardware),
**EX** = EXHAUSTED (class re-checked, scoped negative), **IA** = INACCESSIBLE.

| # | Source | Identity / what it is | Verdict | Note |
|---|---|---|---|---|
| S1 | `app.fujifilm-dsc.com/en/manual/x-hf1/technical_notes/firmware_version/` (HTML read) | X-HF1 owner's manual, *Firmware Updates* — **read as HTML this time, not as text** | **NE** | The caution block carries a link T-064's text-only read did not surface — see S2 |
| S2 | `fujifilm-dsc.com/en-int/manual/error_message_recovery/` (HTML+text read) | Fujifilm "Troubleshooting" page: 10 update-error rows **plus a separate "Error messages and responses during recovery" table (6 rows)** | **NE** | X-HF1 manual links this page by name ("Troubleshooting"); see C1 and the 404 note in §4 |
| S3 | `fujifilm-x.com/global/support/download/error-message/` | The *other* Fujifilm error page (reached from the firmware download page) — **no recovery section** | **EX** | Two different "Troubleshooting" pages exist; the download page links the weaker one |
| S4 | `fujifilm-x.com/global/support/download/firmware/cameras/x-hf1/` | X half firmware 2.00 page, re-read for fine print | **EX** | Same content as T-064 S5; no added guidance |
| S5 | `fujifilm-dsc.com/en/manual/x-t5/technical_notes/firmware_version/` | X-T5 manual: **pre-boot update by holding DISP/BACK at power-on** | **SL** | Documented *voluntary* pre-application update entry on a current X-series body |
| S6 | `fujifilm-x.com/global/support/download/procedure-x-interchangeable/` | X-series update procedure incl. DISP/BACK version/update entry | **SL** | Confirms S5 is a family-wide mechanism, not one model |
| S7 | `digitalcamera-support-en.fujifilm.com/...?aid=000004200` (FAQ, updated 2026-09-07) | `"NEW FIRMWARE IS BROKEN. TURN OFF THE CAMERA"` — body-side integrity rejection; remedy is re-download only | **SL** | Covers X/GFX bodies as a class; no X-HF1 model-specific statement |
| S8 | `digitalcamera-support-en.fujifilm.com/...?aid=000003911` (FAQ index, updated 2026-01-16) | Fujifilm's firmware-update FAQ hub; lists the X half update steps and the four failure Q&As | **NE (index)** | Shows the support tree the X half is routed through |
| S9 | `fccid.io/W2Z-02100008` + `fccid.ai/W2Z-02100008` + `fccinsights.com/.../W2Z-02100008` | Three independent mirrors of the X half filing | **EX** | All three agree: Block Diagram / Schematics / Operational Description / Software Security Info are metadata-only or "unavailable"; Long-Term Confidentiality `Yes`, Short-Term `Yes` until 2025-08-25 |
| S10 | `fccid.io/W2Z-03000019` | Subsequent Fujifilm *DIGITAL CAMERA* filing (2026-05-27, Sporton) | **EX** | Same pattern — **every** technical exhibit (BlkDia, Schem, OpDes, Parts List) metadata-only. No sibling shortcut through FCC |
| S11 | `support.runcam.com/hc/en-us/articles/360035371854` | **RunCam official**: "Flash firmware via computer for Split mini 2 **if it is bricked** during firmware updating" | **SL (strong)** | Requires soldering USB D+/D−/GND/VCC (or, on sibling articles, a button-hold variant); host sees **three** devices, then reflash |
| S12 | `support.runcam.com/hc/en-us/articles/360007498914` (+ `.../360008942534`) | RunCam ScopeCam / 3s reflash articles: SPCA6530/6350 driver, `E6_IDE_V1.0.0.exe`, **`USB_Boot_setup_04_24_1.exe` ("uboot burner")**, `iCatchtek.rar`, `firmware-reflash-manual.pdf` | **SL (strong)** | Names a concrete iCatch OEM tool family and a documented host-side boot burner |
| S13 | `github.com/ArduPilot/ardupilot/pull/12810` (comment, 2019-11-30) | Firsthand unbrick of a RunCam using S11's procedure; notes "**ISP Core Error!**", device-driver count, USB 2.0 only | **SL** | Third-party corroboration that the iCatch ISP flow is real and finicky |
| S14 | `dsdoc.icatchtek.com` (re-checked via search index) | iCatch datasheet portal | **IA** | Still "login information is application by our Sales" |
| S15 | `bbs.16rd.com/thread-564806-1-1.html` (2020) | Chinese integrator (华星视讯) solution page listing iCatch **V50**, V37, V39, V36M, V35, V33 camera solutions | **SL (weak)** | Confirms V50 is sold as a camera-solution SoC by third-party design houses; **no boot/ISP/recovery text** |
| S16 | `linux-hardware.org/?id=usb:2aad-6501` | USB ID database: `2aad:6501` = "iCatchTe iCatch SPCA6500", USB mass-storage class | **SL (weak)** | A second, publicly indexed `2aad:` product ID on SPCA6500-class silicon |

Re-checked and **not** re-explored (class already exhausted per T-064): icatchtek.com product
overview, V50M product brief, ARM DDI 0464F reset values, GoPrawn V50 thread (parked domain),
DiCam 850 / SPHACK-family repos, EKEN H9 write-ups, `SPHOST.BRN` on the X half.

---

## 3. Findings

### C1 — Fujifilm documents a **failed-update recovery state** and the X-HF1 manual points at it. **CONFIRMED (document linkage); PROVISIONAL (that the X half shows these exact screens).**

The X-HF1 *Firmware Updates* page (S1) ends its caution block with:

> "If an error message appears while the firmware is being updated, refer to the following website."
> → `Troubleshooting` → `https://fujifilm-dsc.com/en/manual/error_message_recovery/`

The target page (readable at `.../en-int/manual/error_message_recovery/`, S2) has two tables. The
second one, **"Error messages and responses during recovery"**, is the new material:

| Recovery message (cause column) | Fujifilm's instructed response |
|---|---|
| "Firmware update failed. No update firmware is found in the memory card **and the camera cannot be restored**." | Install the update firmware on the card **and turn on the power again** |
| "The firmware update did not complete successfully for some reason." | "The firmware will be updated at an authorized FUJIFILM service facility." |
| "The camera temperature is high and the process has been canceled." | Power off, power on again after cooling |
| "The process has been canceled due to insufficient battery power." | Power off, insert charged battery, power on again |
| "No update firmware is found in the memory card." | Install the update firmware and **turn on the power again** |
| "The update firmware in the memory card **is not for the camera concerned**." | Install the correct firmware and power on again |

What this establishes, conservatively:

- Fujifilm's X-series update design has a **recovery state reached at power-on**, not only a menu
  item. The remedy is *power-cycle with the card in place*, i.e. the camera re-enters an
  update-capable path **before** any user menu is available.
- That state performs at least: card presence/format check, firmware-file identification, **model
  match check** ("not for the camera concerned"), thermal check, battery check, and a write that
  can fail hard ("cannot be restored" → service).
- Therefore a **failed application-image write is a documented, user-recoverable condition** on
  Fujifilm bodies covered by this page, and the X-HF1 manual routes its owners to exactly this page.

What it does **not** establish: the page names no models, gives no key combination, no entry
condition, no statement of which stage implements recovery, and no statement that recovery survives
corruption of *that stage*. The "cannot be restored" row is explicit evidence of a hard-failure mode.

### C2 — The approved updater slice contains an "iCatch Card ISP" engine with FW1 backup/restore. **CONFIRMED (strings, offsets given).**

Artifact: `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`,
SHA-256 `4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976`
(provenance: `FPUPDATE.DAT` 2.00 `[0x200,0xA2C00)`, per `confirmed.md` item 12 / extraction manifest).

Decision-relevant literals (decimal file offsets in this slice):

| Offset | String |
|---|---|
| 607883 | `|  iCatch Card ISP Version [%s.%s]  |` |
| 608354 | `***** Card ISP Retry! *****` |
| 610126 | `***** Card ISP complete! *****` |
| 610214 | `***** Card ISP Error %d! *****` |
| 609998 | `recover backup file %s failed.` |
| 610030 | `recover backup file %s verify failed.` |
| 610069 | `%d backup files are missing` |
| 610098 | `restore FW1 checksum1 %04x` |
| 610187 | `keep damaged FW1 checksum` |
| 608153 | `damage FW1 checksum1 %04x -> %04x` |
| 607745 | `backup file store to %c:` |
| 609731 | `[CardUpdate]update Dram Parameter.` / 609919 `verify dram param success.` |
| 605418 | `|  iCatch ISP Version [%s.%s]  |` (USB ISP banner) |
| 605531–605587 | `|  Boot 1  |` … `|  Boot 4  |` |
| 606290 | `FW%d write %u/%u KB` ; 606766 `sizeFw2   = [%d]KB` ; 606710 `nrFwBlks1 = [%d]` |

Interpretation (kept separate from the observation): the update package ships a **card-driven ISP
writer** that can *back up* existing firmware to a card before writing, *verify* it, *restore* FW1
from backup, and report retry/success/error — i.e. it contains the software half of a self-healing
update. `T-034` already catalogued the `[CardUpdate]…` family from this slice; the incremental
evidence here is the **"Card ISP" banner/retry/complete/error set and the backup-restore semantics**.

Still UNKNOWN: what selects this code at reset, whether it is resident outside `FPUPDATE.DAT`, and
whether the Card-ISP path can run when the main app is dead (M1/M2 in T-064 remain PROVISIONAL).

### C3 — The main-application slice begins with its own burn header and a small self-loader. **DETECTED (strings only, unlocated); no interpretation offered.**

Artifact: `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`,
SHA-256 `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923`.

| Offset | String |
|---|---|
| 64 | `SPCA6500 V000` |
| 78 | `DRAM CODE` |
| 2436 | `FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0` |
| 2579 | `@cksum: %04x != %04x` |
| 2601 | `reboot` |
| 2609 | `can't recovery` |
| 2638 | `bk OK(%d)` |
| 2649 | `(%d)ASSERT:backdoor image exceeds` |
| 2709 | `(%d)ASSERT:load failed` |
| 2733 | `(%d)ASSERT:spca6500 unsupported` |
| 12240763 | `[ERR]%s(L%u)-BrokenFW!` |
| 12608961 / 12617175 | `Card ISP` (same engine linked into the application) |

`can't recovery`, `backdoor image`, `BrokenFW` are **strings in an approved artifact**, not a
mechanism. Their existence is worth recording because (a) "backdoor image" is precisely the
vocabulary of an alternate/forced image path, and (b) `BrokenFW` is consistent with the documented
`NEW FIRMWARE IS BROKEN` rejection. **No claim is made about function, caller, or effect.**

### C4 — RunCam documents an iCatch USB boot/download recovery, on the 6350/6530 generation. **CONFIRMED as a sibling source; NOT transferable to V50A.**

S11/S12/S13 together describe: device is bricked mid-update → open/solder USB D+/D−, GND, VCC (one
variant: hold a button at attach) → host enumerates **three** devices → install `SPCA6350_v1001.exe`
and `E6_IDE_V1.0.0.exe` → install **`USB_Boot_setup_04_24_1.exe`** (uboot burner) → follow
`firmware-reflash-manual.pdf`, steps 3–5. One variant specifically says hold the *Mode Switch*
instead of the WiFi button at attach.

Why it matters for us: this is **a device maker, not a hobbyist**, publishing a no-bootloader-needed
flash path built on iCatch OEM tools. It is direct manufacturer-side proof that iCatch silicon of
that generation exposes a **host-driven boot download mode** (and names the tool family). It is the
most credible instance of the class T-064 could only source from EKEN H9 forum write-ups.

Why it does not transfer: SPCA6350/6530 are **older, different silicon** (iCatch's own line-up lists
V35 as 32-bit MIPS24K). No public document says V50A keeps the same USB download mode; T-064's S15
records the V50-class debug-mode recipe *failing* on at least one V50 device.

### C5 — Fujifilm X-series bodies have a *voluntary* pre-boot update entry; the X half documents none. **CONFIRMED for X-T5; scoped negative for X-HF1.**

S5/S6: "Insert a memory card containing the new firmware… **While pressing the DISP/BACK button,
turn on the camera.** The firmware can be updated." This is a pre-application, card-driven update
entry on a shipping X-series body, and the same page documents DISP/BACK power-on for version
display.

The X-HF1 manual offers **no** such combination (its only routes are the SETUP menu and the app;
T-064 S2–S5). Two readings remain open and are **not** distinguished by any source found:
(a) the X half has no pre-boot key entry, or (b) the X half's control set (no DISP/BACK button)
simply has no documented key chord for an entry that still exists. Do not claim (a).

### C6 — Cross-check on the FCC class: exhausted, and no sibling filing helps. **EXHAUSTED (bounded negative).**

Three mirrors (S9) plus a later Fujifilm camera filing (S10) all show the same confidentiality
pattern. `fccinsights` counts 19 exhibits; `fccid.ai` 28 of 32 available — the discrepancy is
mirror coverage, not a hidden public document. No plan may depend on these exhibits becoming public.

---

## 4. Contradictions and proposed corrections (not applied)

| # | Target | Current wording | Proposed change | Evidence |
|---|---|---|---|---|
| X1 | `T-064` **C2** and **§0 Q4** ("Fujifilm documents no recovery path for the X half"; "no card-based rescue") | absolute negative | *"No **user-invokable** recovery entry is documented (no key chord, no service mode, no ISP mode). However, the X-HF1 manual links a Fujifilm troubleshooting page that documents a **power-on recovery state after a failed update**, whose remedy is 'install the update firmware on the card and turn on the power again'; one documented case is explicitly unrecoverable ('the camera cannot be restored')."* | S1, S2, C1 |
| X2 | `T-064` **§0 Q5** ("Public sources on corrupt main image: none from iCatch") | stands for iCatch | Add: *"Fujifilm, not iCatch, documents the corrupt-image path: recovery retry from card, with a hard-failure floor."* | S2 |
| X3 | `T-064` **M2** ("the updater builds a `D:\firmware.brn` path and calls a parser") | mechanism inferred | Strengthen the *software* half: the slice contains a named **iCatch Card ISP** engine with backup/restore of FW1, DRAM-param verify and USB VNDR requests `0x76–0x79`/`0xFD`. The **trigger and residency remain UNKNOWN** — do not change the PROVISIONAL grade. | C2 |
| X4 | `hardware/fcc-notes.md` §2 | "These are not presently available as public documents" | *"Metadata-only, Long-Term Confidentiality: Yes (three independent FCC mirrors, 2026-11-14). Expected to remain non-public permanently — including for the follow-on Fujifilm camera filing W2Z-03000019."* | S9, S10 |
| X5 | `hardware/fcc-notes.md` §3.1 "Related research" | implies iCatch V50-series reversing "may be relevant" | Add: *"Boot/recovery relevance is family-level only. The clearest manufacturer-side iCatch recovery documentation found (RunCam, 2020) covers SPCA6350/6530, not V50."* | S11–S13 |
| X6 | Link hygiene (for whoever maintains citations) | — | The X-HF1 manual links `https://fujifilm-dsc.com/en/manual/error_message_recovery/`, which **returns 404** (2026-11-14). The readable instance is `https://fujifilm-dsc.com/en-int/manual/error_message_recovery/`. Cite the en-int URL and note the broken published link. | direct fetch |

---

## 5. Does anything change the H13 picture?

**H13 (independent cold recovery) stays UNKNOWN.** What changes is the *shape of the unknown*:

| Before T-100 | After T-100 |
|---|---|
| "Fujifilm documents no recovery at all; the only iCatch recovery behaviours are on other silicon." | "Fujifilm documents a **post-failure power-on recovery state** for X-series bodies, and the X half's manual routes owners to it; the software that would implement it is present in the update package we hold." |
| Cold recovery gated on "does any recovery concept exist?" | Gated on two sharper questions: **(i) is the Card-ISP/recovery stage resident and independent of the installed main image?** and **(ii) can recovery be entered without first inducing a failure?** |
| "Failed update may brick; no route." | Failed *application-image* write is a documented recoverable condition on the covered bodies; **failure inside the recovery stage itself** ("cannot be restored") is the documented floor — and is exactly the case H13 must beat. |

Consistency with the repo's independent Linux finding: `cold-recovery-surface.md` already
established that the **only** cold-capable components are upstream of both OSes (mtd0–mtd3 on NAND:
`RSV_Header`, `UBoot_Env`, `UBoot`) and that all Linux-side "recovery" is warm. T-100 adds a second,
*independent* line of evidence pointing at the same architectural layer — a stage that runs before
the application and speaks card/ISP — which is what a resident recovery stage would be.

Explicitly **not** claimed: that the recovery state survives a corrupted bootloader; that it exists
on the V50A at all as opposed to the shared Fujifilm update framework; that `Card ISP`, `backdoor
image`, or `FFSD_BRN` are reachable at reset.

---

## 6. The smallest missing artifact that could materially change the recovery assessment

**Name:** the **iCatch "Programmer" application note / `firmware-reflash-manual.pdf`-equivalent for a
V50-class part** — i.e. the V50 counterpart of the `USB_Boot_setup` + `E6_IDE` + `SPCA6350` pack that
RunCam distributes for 6350/6530 (S11/S12). One document that states *how the host enters the SoC's
boot download mode and which storage the ROM falls back to* would settle the ROM-level question.

- **Where it would exist:** inside the iCatch SDK/tool distribution for V50 (`dsdoc.icatchtek.com`,
  NDA-gated; the V50M brief states the SDK includes "full source code of reference design"), or in
  an OEM reflash bundle published by any V50-based device vendor (as RunCam did for its 6350 devices).
- **How legitimately obtainable:** (a) request SDK/tool docs from iCatch Sales under NDA; (b) look
  for a V50-based device maker's own "bricked camera reflash" support article and its tool ZIP — a
  public, no-NDA route if one exists; (c) the already-known `FRM.exe` (T-066 Gate C) is the host half
  of the same idea and is statically analysable without a device.
- **Cheapest in-hand alternative:** map candidate A to its **resident region** — i.e. the NAND
  readback of mtd0–mtd3 (`nand-dump-plan.md`) — to learn whether the Card-ISP code is a boot stage
  or only a shipped utility. That is an artifact, not a document, and is owner-approval-gated.

---

## 7. Recommended next checks (cheapest first, none require a new download)

1. **Repo, minutes:** confirm/deny that the six recovery-state *messages* of C1 exist in the owned
   images as UI strings (they are almost certainly in a language table, likely compressed — a
   negative is uninformative). Do this with `strings` only; do not start disassembly from this task.
2. **Repo, ~1 h:** locate `[CardUpdate]`/`Card ISP` **callers** in the main-app slice (T-034 did this
   for the updater only). The question is whether the application invokes the Card-ISP engine for
   its own menu update, or whether the engine also exists as a standalone entry — this is a
   *disassembly* task and belongs to a different task ID.
3. **Document, if a V50-based device is identified:** search that vendor's support site for a
   "bricked / reflash via computer" article. This is the route that produced S11–S13 and is the
   single highest-yield documentary pattern found in this pass.
4. **Hardware (owner approval, passive):** with a *known-good* camera only — insert a card with no
   `FPUPDATE.DAT` (or a wrong-model file) and observe the power-on message. If the camera shows
   "update firmware is not for the camera concerned"-class behaviour without any menu action, the
   recovery state is confirmed **on this device** and C1's PROVISIONAL half becomes CONFIRMED. This
   is read-only in intent but touches the device and is **not authorised by this task**.
5. **Do not** re-run the FCC, V50M-brief, ARM-TRM or GoPrawn searches: exhausted (T-064 + C6).

---

## 8. Access log / reproducibility

- All web reads 2026-11-14, no caching layer, no browser automation that executes page scripts.
- **Direct-fetch status per source:** S1 and S2 were fetched directly and read in full (HTML for S1,
  HTML+text for S2); S4 was fetched directly and read in full. S3, S5, S6, S7, S8 and S13 were read
  through the search integration's page extraction, which returned the relevant body text but not
  the raw HTML — their quoted text should be re-fetched before being cited in a canonical record.
- `https://fujifilm-dsc.com/en/manual/error_message_recovery/` → **404**; the same content is served
  at `https://fujifilm-dsc.com/en-int/manual/error_message_recovery/` and that is what was read.
- `fujifilm-x.com` firmware/error pages render server-side; `/en-int/` manual pages are static HTML.
- The X-HF1 *Firmware Updates* page was fetched as **HTML** (not text) specifically to enumerate
  outbound links; this is why T-064 missed the recovery page.
- Strings work used `grep -aob` and `strings -t d` on the two already-approved extracted slices in
  `firmware/extracted/2.00/`; nothing was extracted, decompressed, disassembled or executed in this
  task; no file was downloaded into the workspace; no device was contacted.
- Source budget: 16 ledger entries; classes re-checked = Fujifilm manual/support KB, Fujifilm
  firmware-page fine print, FCC (three mirrors + one sibling filing), iCatch manufacturer/portal,
  iCatch distributor pages, device-maker reflash documentation, approved local artifacts.
