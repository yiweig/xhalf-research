# External evidence — iCatch V50 / Sunplus SPCA6500 family boot & host-ISP behavior

**Origin:** Owner-initiated web search (2026-11-13), run at the owner's request outside the
delegated OpenCode task flow. **Not a board-assigned task; no `T-XXX` number is allocated here**
(the task board is lead-owned — see single-writer rule).
**Scope:** public web sources only. No firmware byte was read, extracted, or modified;
`firmware/original/` was not opened; no device interaction. Purpose: locate V50A boot-behavior
documentation to inform H12 (replacement-byte RAM execution) and H13 (independent cold recovery).
**Integration status:** **PROPOSED / UNTRIAGED.** Everything below is **FAMILY-LEVEL** evidence about
*sibling* iCatch/Sunplus SoCs (V37M, V55, spca6330, generic SPCA6500 action cameras), **not** the
Fujifilm X half (V50A). Per `AGENTS.md` this is untrusted external evidence, graded **DETECTED /
PROVISIONAL** at best. **Nothing here may be promoted to `findings/confirmed.md`** without primary
X-half-byte (or X-half-behavior) corroboration and independent validation. This note edits no
lead-owned file (`findings/*`, `research/task-board.md`, `README.md`); the research-lead adjudicates
whether and how any of it informs H12/H13.
**Status update (2026-11-13):** This is a historical external-evidence survey, not the latest
research plan. The FRM host analysis has advanced through T-067–T-071, and PR #6 now proposes
Linux rootfs/IPC investigation results. Those later reports still require their own validation;
H12 and H13 remain **UNKNOWN**. See the updated §11 rather than treating the original action
items as outstanding approvals.
**Prohibited source:** `yiweig/fujifilm-firmware-playground` — not accessed, not cited.

---

## 1. Headline

The single most useful finding is an **identity**: the iCatch **V50 is the Sunplus SPCA6500**
(iCatch Technology spun out of Sunplus; the `SUNP`/`SUNP BURN FILE` container and the `SPCA6500 V000`
marker already in our 2.00 image, `confirmed.md` items 1 and 12, are Sunplus lineage). This ties the
project to a body of public reverse-engineering on the SPCA65xx family and, for the first time,
surfaces **named, sourced descriptions of the family boot flow, its recovery stage, and the host ISP
protocol** — the exact evidence categories `findings/hypotheses.md` H12/H13 and the T-066 decision
gate said were missing.

Two caveats carried through the whole note:

1. **Sibling chips, not the X half.** Each datum below is tagged with the specific device/SoC it came
   from. Boot architecture is shared across this family, which is why the evidence is worth recording —
   but a family boot log is not proof the X half behaves identically. Treat as leads to confirm against
   X-half primary evidence.
2. **Confirmation of the most important item (the recovery stage) is a *behavioral* check on the
   physical camera**, which sits behind the owner-approval + risk-assessment gate. See §11.

---

## 2. Grade legend

Per `AGENTS.md`: **CONFIRMED** (primary/independently reproduced — none here is X-half-CONFIRMED),
**PROVISIONAL** (plausible, needs a falsifiable check), **DETECTED** (observed signature/marking/string;
not proof of behavior), **UNKNOWN**. A string match or a sibling-device log is **not** proof of the
X half's behavior.

---

## 3. Evidence matrix

| # | Source (identity + URL, retrieved 2026-11-13) | Device / SoC | What it establishes | Grade (for the X half) |
|---|---|---|---|---|
| S1 | Linouth, *iCatch-V50-Playground* — https://github.com/Linouth/iCatch-V50-Playground | iCatch **V50** | States plainly that the V50 chipset **is** the SPCA6500; collects SPHOST.BRN/FRM/firmware links and a debug-mode entry sequence. | DETECTED (identity), PROVISIONAL |
| S2 | kitor.eu, *Lenovo ThinkSmart Cam — unbricking after a failed firmware update* — https://blog.kitor.eu/lenovo-thinksmart-cam-unbricking-after-a-failed-firmare-upda | iCatchtek **V37M** | UART boot log; the **SP-Boot** fallback bootloader + its command set; FRM.exe ISP flow; the FRM partition list; ISP-pin/testpad entry to USB ISP. | DETECTED / PROVISIONAL (sibling) |
| S3 | John Willis, *Czur, the SUNPLUS Burn file format* — https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html | Sunplus/iCatch **spca6330** | `.BRN` = "Card ISP" file for **RSV ("read save verify") mode**; three-partition model (two resource + one "default firmware" = bootloader+kernel); FRM = "firmware resource manager"; references the spca-fun scripts and a conference talk. | DETECTED / PROVISIONAL (sibling) |
| S4 | RunCam, *Flashing firmware of RunCam 6 via computer* — https://support.runcam.com/hc/en-us/articles/26015025388823 | iCatch (driver pkg covers **V37/V50/V35/V33**) | FRM.exe is the Windows flasher; needs an iCatch USB driver; device shows as two iCatch USB entries; click ISP to flash (2–3 min). | DETECTED / PROVISIONAL |
| S5 | Browning teardown — https://winterberrywildlife.ouroneacrefarm.com/2026/03/07/browning-elite-hp5-ultra-trail-camera-review-and-teardown/ | iCatchTek **V55** | A *later-gen* iCatch SoC adds cryptographic **Secure Boot**: factory firmware is signed during production to block unauthorized firmware. | DETECTED (later gen); context for H4 |
| S6 | linux-hardware.org USB id — https://linux-hardware.org/?id=usb:2aad-6501 | iCatch **SPCA6500** | USB VID:PID `2AAD:6501`, mass-storage class, enumerated as "iCatch SPCA6500". | DETECTED |
| S7 | runonpc driver listing — https://www.runonpc.com/icatch-spca6500-driver-downloads-update/ | iCatch **SPCA6500** | A second SPCA6500 USB identity `VID_2AAD&PID_6503` (UVC camera class). | DETECTED |
| S8 | Wasintek V50M spec / iCatch V50 product page — https://www.wasintek.com/h-pd-60.html , https://www.icatchtek.com/ProductContent/821b81be3f454b7d99c831dec5664ba9 | iCatch **V50M** / V50 | V50 family = **dual 32-bit RISC**, reseller-stated **ARM Cortex-A7 dual-core up to 800 MHz**, DDR3/LPDDR3 controller, H.264/265, security engine, external Wi-Fi/BT. | PROVISIONAL (reseller; V50M-labeled) |
| S9 | SPHOST.BRN SD-card update instructions (multiple action cams) — Kaiserbaas X400 (support.kaiserbaas.com/.../360000553696), Tactacam Reveal X (tactacam.zendesk.com/.../37338746057627), Akaso/H9R | various SPCA65xx cameras | The card-update artifact is `SPHOST.BRN` (± `SPHOST.CFG`) placed in the SD root; camera auto-updates on power-up and power-cycles when done. | DETECTED / PROVISIONAL |

---

## 4. Boot behavior — the "SP-Boot" stage (most relevant to H13)

Source S2 (iCatchtek **V37M**) captured a serial boot log at 3.3 V, 115200 8N1. Verbatim lines:

```
3VSPI
c212c2
FW1 incomplete
FW2 size fail
loadFw fail
Entering SP-Boot
```

Interpretation per the source (it marks these as inferences): `3VSPI` / `c212c2` are early and
unexplained; `FW1 incomplete` / `FW2 size fail` indicate the device validated **two** firmware images
and both failed; `loadFw fail` is the main firmware failing to load; **`Entering SP-Boot`** is an
automatic fallback to a bootloader exposing an `SPBoot>` prompt.

**Why this matters for H13.** This is a **vendor pre-main boot stage entered automatically when the
main firmware fails to load** — the shape of "entry independent of a working installed main" that H13
has not been able to find. It is consistent with our own T-041 result that the selector/predecessor is
an **external artifact not present in `FPUPDATE.DAT`** (`confirmed.md` item 31), and with candidate A's
`$unp_0.7.14_sysboot` / `iCatch sd loader II` strings (H12, T-065). SP-Boot would live in the boot ROM
/ first stage, which is exactly why it never appeared in our two slices.

**SP-Boot command set** (S2, `help` output on the V37M):
`cachef, chksum, clktree, cpuinv, cpuwb, dump, etfdump, fill, help, j, loadfw, loadhdr, memcpy,
mmapdrm, mmapini, mmapuni, nandblk, nandrd, r, ramcpu, ramdma, rampara, ramsize, readid, rtcreg,
search, uartld, usbld, w`. The author flags `uartld` and `usbld` as most relevant.

**Load-and-jump primitives (relevant to H12).** Per S2, `uartld <addr>` loads data over serial into
RAM; the author loaded a 4096-byte file to RAM at **`0x3f000000`**. `usbld` is the USB equivalent and
emitted vendor requests `bmRequest:0xc0, bRequest:0xb0, wIndex:0xaa55`; `j` is a jump and
`ramcpu`/`ramdma` move RAM. This is a documented **host-bytes → RAM → execute** path at family level.

> **Cross-confirmation worth noting:** the `uartld` target `0x3f000000` is the **same address** as the
> 64 KB boot-staging window our T-051 characterized (`confirmed.md` item 36, `0x3F000000`). An
> independent sibling-device source loading executable bytes to that exact address strengthens — but
> does not prove — our provisional mapping of that region as the boot/handoff window.

**Entry conditions independent of the main app** (S2): (a) failed firmware load → automatic SP-Boot;
(b) shorting an ISP pin, or a testpad the author found next to the UART, drives the bootloader straight
into **USB ISP mode**. S1 adds a V50 button-combo debug entry (hold shutter, plug USB, click power,
release shutter) after which the device enumerates as an "Icatch(X) KX Series" device for FRM.exe —
structurally the same family as our T-058 FLASH/MOVIE/PLAY calibration combo.

---

## 5. Host ingress — FRM.exe, ISP, partition model (relevant to H12 and the T-066 Gate-C decision)

T-065 named the publicly-redistributed iCatch USB-ISP host utility (`FRM.exe` + driver) as the single
missing artifact (decision gate C). It is well-attested:

- **What it is** (S3): FRM = "firmware resource manager", a Windows PC tool that performs ISP
  ("in-system programming") and can also *produce* Card-ISP (`.BRN`) files. `.BRN` files update devices
  placed in **RSV ("read save verify") mode**, and FRM can also read firmware **off** a device in RSV
  mode for backup/inspection.
- **How it connects** (S2/S4): distributed inside "Reflash"/"download" packages (needs .NET Framework
  2.0); the camera enters ISP via the debug/ISP-pin routes above and enumerates as two iCatch USB
  devices; the operator selects flash type (SPI) and clicks ISP. S2 observed vendor requests on the
  MicroUSB port only.
- **Partition model** (S2): FRM.exe exposes the partitions **A, B, ISP, Firmware, Firmware 2, RawC,
  Parameter**, individually selectable/disable-able.

**This maps almost one-to-one onto what we reverse-engineered from bytes alone**, which is strong
independent corroboration of our partition interpretation (see §8).

---

## 6. Container format — SUNPLUS BURN / Card ISP

Per S3 (spca6330): the Sunplus `.BRN` is a "Card ISP" file; firmware lives in NAND/eMMC/SPI EEPROM
divided into partitions the bootloader reads from the start of memory at power-up. The `.BRN` carries
three partitions — two "resource" partitions of general binaries (images/fonts/programs) and one
"default firmware" partition the author characterizes as a combined bootloader+kernel, with the kernel
reaching the resource partitions at a known persistent-memory offset. The source believes the contained
programs are 32-bit ARM ELF, possibly with reversed byte-ordering, and notes no recognizable
Linux/DOS filesystem inside the partitions (binary blobs only).

The card-update artifact in the wild is `SPHOST.BRN` (± `SPHOST.CFG`) dropped in the SD root (S9) —
the family form of our `D:\firmware.brn` card path (`confirmed.md` item 25).

---

## 7. Secure-boot caveat (H4 context)

S5 reports that the **V55** (a later iCatch generation than our V50A) implements cryptographic
**Secure Boot** — factory firmware signed during production specifically to block unauthorized
firmware. This does **not** establish whether the X half (V50A) enforces signing, but it is the family
context for our H4 "`0x500` trailer = signature envelope?" hypothesis and a reason **not** to assume
the SP-Boot load-and-jump path is unauthenticated on the X half.

---

## 8. Cross-reference to existing repo findings

| Family evidence (source) | Our prior independent finding | Relationship |
|---|---|---|
| V50 = SPCA6500, Sunplus lineage (S1) | `SUNP BURN FILE` container (item 1); `SPCA6500 V000` marker (item 12) | **Explains** our markers; identity now externally named |
| FRM partitions A, B, ISP, Firmware, Firmware 2, RawC, Parameter (S2) | FAT vols A=`RO_RES` / B=`USER_RES` (item 9); engine `Firmware1 (+0x1C!=0)` / `Firmware2 (+0x234==1)` (item 28); `:RAWCBOOT0..5` raw slots (item 26); `DRAMPAR3`/`Dram Param` (items 14/36) | **Strong corroboration** of our reverse-engineered partition model |
| `uartld` loads to `0x3f000000` (S2) | `0x3F000000` 64 KB boot window + handoff (items 36–37) | **Independent cross-confirmation** of the boot-window address |
| SP-Boot auto-entered on `loadFw fail` (S2) | No pre-main selector in the package; external predecessor required (item 31); `sysboot`/`sd loader II` strings (H12/T-065) | **Candidate answer** to H13's missing entry — to verify on the X half |
| FRM.exe ISP, vendor reqs (S2/S3) | vendor-0x76 disk-image class + `0x4F1–0x4F7` dispatcher + mirrored `blx` boot path (items 30/32/33) | Family host-ingress protocol for the receiver side we mapped |
| Cortex-A7 dual-core (S8) | A32-LE confirmed; baseline ARMv7-A **excluded** by banked-MSR, v7VE vs v8-A open (item 13, H9b) | **PROVISIONAL corroboration of ARMv7VE**: Cortex-A7 is ARMv7-A + Virtualization Extensions (= v7VE), which is where banked MSR/MRS live. Secondary/reseller source, V50M-labeled — does not close H9b. |

---

## 9. Proposed effect on H12 / H13 (for research-lead adjudication — **not** self-promoted)

- **H13 (cold recovery):** moves from "no mechanism identified" toward "a named vendor recovery stage
  (**SP-Boot**) very likely exists in this family, is entered automatically on main-FW-load failure and
  via ISP-pin/USB, and resides in the boot ROM outside `FPUPDATE.DAT`." Still **UNKNOWN for the X half**
  pending a behavioral/boot-ROM check. This does **not** satisfy the independent-cold-recovery bar by
  itself; it identifies *what to look for and how it is reached* in the family.
- **H12 (RAM execution):** family-level documented primitives now exist (`uartld`/`usbld` → RAM →
  `j`, into `0x3F000000`) plus a host-ingress protocol (FRM.exe ISP / vendor requests). Still
  **UNKNOWN for the X half** as an end-to-end host-bytes→execute chain; the Secure-Boot caveat (§7)
  is unresolved.

No item in this note clears a CONFIRMED bar for the X half. The recommendation is that the lead treat
§§4–6 as DETECTED/PROVISIONAL leads and decide which, if any, warrant a bounded confirmation step.

---

## 10. Hard caveats

- Every datum is from a **sibling device** (V37M, V55, spca6330, generic SPCA6500), not the X half.
  Variant-specific addresses, the exact FW1/FW2 selection logic, and whether Secure Boot is enforced
  are **UNKNOWN** for the X half.
- These pages are **untrusted external evidence**, not authority (`AGENTS.md`). They are leads to check
  against X-half primary bytes/behavior, never a substitute for that check, and never a promotion path
  to `confirmed.md`.
- The community RE resources (Linouth playground; `mheistermann/spca-fun`; the "Reversing, Exploiting
  und Patching an Action Camera" talk) are recorded as **leads only**; their code/firmware were not
  ingested, and any use must respect the clean-room discipline that keeps our conclusions grounded in
  our own primary evidence.

---

## 11. Proposed next steps (owner decision; physical steps remain gated)

1. **Historical proposal — partly completed in PR #6:** the decompression of the already-identified
   Linux zImage and SquashFS userspace (item 14) is reported in
   `research/firmware-format/linux-rootfs.md` (PR #6, still pending independent review). The broader
   SPCA-family "SUNP → ELF" idea remains an unvalidated lead, not permission for new extraction.
   Any additional extraction must satisfy the owner's scope/approval gate.
2. **Historical Gate C — progressed through T-067–T-071:** the sibling-family FRM host protocol was
   statically analyzed in T-067/T-068 and reconciled in T-069. T-070, independently checked by T-071,
   established the bounded USB-to-DRAM receive/queue mechanism. What remains unproven is the complete
   host-delivery/completion-to-execution chain, including queue ordering and safe handoff. The results
   are not an authorization to operate FRM.exe or send USB commands to the X half.
3. **The decisive H13 confirmation is behavioral and GATED:** capture the X half's *own* early-boot
   output (UART) to see whether it prints the same `FW1/FW2 → SP-Boot` flow. This requires opening the
   camera and a serial hookup — a physical action outside current authorization, requiring separate
   owner approval and a risk/rollback assessment. Read-only UART capture is far lower-risk than anything
   involving `usbld`/ISP **writes**, which remain prohibited here.

---

## 12. Sources

All retrieved 2026-11-13 via web search.

1. Linouth, *iCatch-V50-Playground* — https://github.com/Linouth/iCatch-V50-Playground
2. kitor.eu, *Lenovo ThinkSmart Cam — unbricking after a failed firmware update (Icatchtek V37M)* — https://blog.kitor.eu/lenovo-thinksmart-cam-unbricking-after-a-failed-firmare-upda
3. John Willis, *Czur, the SUNPLUS Burn file format* — https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html
4. RunCam, *Flashing firmware of RunCam 6 via computer* — https://support.runcam.com/hc/en-us/articles/26015025388823
5. *Browning Elite HP5 Ultra — Review and Teardown* (iCatchTek V55 Secure Boot) — https://winterberrywildlife.ouroneacrefarm.com/2026/03/07/browning-elite-hp5-ultra-trail-camera-review-and-teardown/
6. linux-hardware.org, USB `2aad:6501` iCatch SPCA6500 — https://linux-hardware.org/?id=usb:2aad-6501
7. runonpc, iCatch SPCA6500 driver (`VID_2AAD&PID_6503`) — https://www.runonpc.com/icatch-spca6500-driver-downloads-update/
8. Wasintek, iCatch V50M spec — https://www.wasintek.com/h-pd-60.html ; iCatch Technology V50 product page — https://www.icatchtek.com/ProductContent/821b81be3f454b7d99c831dec5664ba9
9. SPHOST.BRN SD-update instructions: Kaiserbaas X400 — https://support.kaiserbaas.com/hc/en-us/articles/360000553696 ; Tactacam Reveal X — https://tactacam.zendesk.com/hc/en-us/articles/37338746057627 ; Akaso EK7000 (iFixit) — https://www.ifixit.com/Answers/View/551503
10. iCatch official datasheet download center (gated) — https://dsdoc.icatchtek.com/
