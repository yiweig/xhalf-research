# T-065 — Host-side protocol and executable-byte provenance (X half / X-HF1)

**Task:** H12 — can publicly available host-side documentation, or the already-approved artifacts, establish how externally supplied bytes reach the X half's RAM loader?
**Scope:** documentary + approved-artifact review only. Read-only. No new extraction, no emulation, no USB probing, no payload construction, no device interaction, no whole-firmware call graphs, no re-derivation of established primitives.
**Date:** 2026-11-12. **Author:** T-065 subagent. **Output owner:** this file only.
**Inputs read:** `AGENTS.md`; `findings/confirmed.md` items 12–16, 23–39; `findings/hypotheses.md` H12/H13; `research/disassembly/T-040-usb-ram-execution.md`, `research/disassembly/T-045-boot-buffer-provenance.md`, `research/validation/T-042.md`, `research/validation/T-046.md` (as maps of what was **not** established only).
**Artifacts touched:** the two approved extracted 2.00 slices, hash-verified in this session before any read (§10.1). **No firmware byte was modified; `firmware/original/` was not opened.**
**Prohibited source:** `yiweig/fujifilm-firmware-playground` — not accessed, not cited.

---

## 1. Result

| Question | Result |
|---|---|
| Q1 — What does Fujifilm publish about the X half update process / host software? | **PASS (negative, well sourced).** Exactly two documented update routes: (a) memory card containing `FPUPDATE.DAT` + in-camera `USER SETTING > FIRMWARE UPDATE`; (b) the *X half App* over Bluetooth pairing + Wi-Fi transfer. **No Fujifilm-published PC-side USB update tool, ISP tool, or service software exists.** The camera's documented PC USB behaviour is **mass storage only** ("the camera will appear as an external drive"); no PC CONNECTION MODE / RAW-CONVERT / TETHER menu exists on this model. |
| Q2 — Is public documentation of the relevant USB receiver class available? | **INCONCLUSIVE → useful.** No first-party documentation of Fujifilm vendor requests `0x76–0x79`/`0xFD`. Third-party documentation exists for a **sibling iCatch family** stating those exact request numbers are the "USB ISP" interface driven by the vendor `FRM.exe` tool. That is a **lead for another family, not evidence for the X half**. |
| Q3 — Can any public source establish the origin/meaning of `pispBuf`/`pbaseBuf`/length? | **FAIL.** No public document defines them. Their only documented context is iCatch's own in-image debug strings, now located in **both** the main app and the boot-stage image (§3). |
| Q4 — Do the approved artifacts contain host-side evidence earlier investigators did not consider? | **PASS — yes, genuinely new (§3).** The boot-stage slice (candidate A) contains a USB device stack with vendor requests `0x76/0x77/0x78/0xFD` and the ISP handoff prints, in the same code region as the `blx` handoff. This was not recorded in items 24–39. |
| Q5 — Which single missing host-side artifact would resolve external-byte provenance? | The **iCatch USB-ISP host utility** (`FRM.exe` + driver, publicly redistributed). §8. |
| Overall H12 host-byte provenance | **UNKNOWN, unchanged as an end-to-end claim.** No public source and no approved artifact shows host-written *bytes* occupying `pispBuf` and being executed. What changed is the quality of the receiver-side map and the identification of the missing sender. |

**Nothing here promotes H12 or H13.** The chain below keeps every unresolved edge marked UNKNOWN.

---

## 2. Evidence matrix

Grades: CONFIRMED / PROVISIONAL / DETECTED / UNKNOWN, per `AGENTS.md`. "Edge" refers to §4.

| # | Source (identity + URL) | What it establishes | Edge affected | Grade |
|---|---|---|---|---|
| S1 | FUJIFILM X Series firmware page, X half (`x-hf1`) — https://www.fujifilm-x.com/global/support/download/firmware/cameras/x-hf1/ , retrieved 2026-11-12. "Firmware Update Steps": prepare card → copy download to card → insert → `SETUP > USER SETTING > FIRMWARE UPDATE`. | Official PC route is **card-only**; no USB/PC updater offered; the only other route is the app. Page carries a licence clause prohibiting reverse engineering (Art. 3) — documentary context, not a technical constraint. | E0 | CONFIRMED (documentary) |
| S2 | X-HF1 Owner's Manual, "Firmware Updates" — https://fujifilm-dsc.com/en/manual/x-hf1/technical_notes/firmware_version/ | Two and only two methods: setup-menu card update; "Updating the Firmware Using a Smartphone App (manual update)". Also: no rollback to a previous version. | E0 | CONFIRMED |
| S3 | X-HF1 Owner's Manual, "Software and Services for Use with Your Camera" — https://fujifilm-dsc.com/en/manual/x-hf1/technical_notes/software/ | The **only** host-side software listed for this model is the *X half Application* (smartphone). No PC application is listed at all. | E0 | CONFIRMED |
| S4 | X-HF1 Owner's Manual, "Connecting to Smartphones (USB)" + "Network/USB Setting Menus" — https://fujifilm-dsc.com/en/manual/x-hf1/connections/usage_usb/ , .../network_usb_menu/ (also PDF `x-hf1_manual_en_s_f.pdf`) | PC USB use = "will appear as an external drive" (mass storage). USB menu has only `AUTO` / `POWER SUPPLY ON/COMM OFF` / `POWER SUPPLY OFF/COMM ON`. **No `USB CARD READER` / `USB RAW CONV.` / `TETHER` connection-mode menu** of the kind other X bodies document (contrast S5). | E1 | CONFIRMED |
| S5 | Control/comparison: X-T30 II manual, "Connecting via USB" — https://fujifilm-dsc.com/en/manual/x-t30-2/connections/computer/ | Other X bodies expose selectable USB personalities and PC tools (X RAW STUDIO, X Acquire, X Webcam). The X half's omission (S4) is a product difference, not a documentation gap. | E1 | CONFIRMED (control) |
| S6 | Fujifilm FAQ 000003911, "Firmware upgrade steps" — https://digitalcamera-support-en.fujifilm.com/digitalcameraengpcdetail?aid=000003911 | Enumerates every supported route: card (per family) and app (XApp, Camera Remote, "FUJIFILM X half App"). No PC route. | E0 | CONFIRMED |
| S7 | Fujifilm JP FAQ 000008588, "FUJIFILM X half Appでのカメラのファームアップ手順" — https://digitalcamera-support-ja.fujifilm.com/digitalcamerapcdetail?aid=000008588 | The app **downloads firmware to the phone, then transfers it to the camera over Wi-Fi**; the camera shows a receiving state then starts the update. A second, officially documented **host byte-ingress** path into update machinery. Main-application dependent (camera must be powered in shooting mode); says nothing about RAM vs storage placement. | E0, E1 | CONFIRMED |
| S8 | libgphoto2 `camlibs/ptp2/ptp.h` (Fuji vendor extension `PTP_VENDOR_FUJI 0x0000000E`; lists `0x90fe firmware update` among Fuji vendor opcodes) — https://github.com/gphoto/libgphoto2/blob/master/camlibs/ptp2/ptp.h | Public host-side documentation that a Fujifilm PTP **vendor operation `0x90FE` for firmware update** exists. Applicability to X half: **unverified**; no X-half dump in that repo. | E1 (Wi-Fi path candidate) | DETECTED / PROVISIONAL |
| S9 | libgphoto2 camera dumps (`camlibs/ptp2/cameras/fuji-xt3.txt`, `fuji-xpro2.txt`; mail-archive gphoto-devel X-E4 dump) | Independent public confirmation of Fujifilm's vendor opcode set (`0x900c/0x900d/0x901d/0x9801…`) and vendor extension string `fujifilm.co.jp: 1.0`. Shows a public method to enumerate a Fujifilm vendor surface — for other bodies. | E1 | PROVISIONAL |
| S10 | TypeGuja/dicam850-mod README (Digma DiCam 850; iCatch SPCA6500/V35, SP5K framework) — https://github.com/TypeGuja/dicam850-mod | Third-party, different camera. Bootloader at `0x0–0xa7000` named `$unp_0.7.14_sysboot`, "iCatch sd/spi loader II"; **"USB ISP: vendor requests `0x76–0x79`, `0xFD` ("iCatch ISP Version")"**; card ISP via `D:\firmware.brn`; two slots ("update/keep original Firmware1/Firmware2", "Boot from priority %d", "RawCBoot"); BRN checksum (sum of LE u32 ≡ 0, word at `0x1fc`); `SUNP BURN FILE`/HDR1/2/3 layout. | E1, E0 | **LEAD only** |
| S11 | Linouth/iCatch-V50-Playground — https://github.com/Linouth/iCatch-V50-Playground (+ `reversing/README.md`, `reversing/A_contents.txt`; tree via GitHub API) | Third-party V50 (SPCA6500) notes: container part mapping (`offset0` bootloader → `0x40040000`, `offset3` firmware → `0x40000000`, `offset6` drampara → `0x47ff0000`), `RO_RES` FAT volumes, and a **documented debug entry**: hold shutter, plug USB, press power → device enumerates as "Icatch(X) KX Series Bulk Camera Device"/"Null Device", then `FRM.exe` flashes. Repo *contains* `drivers/Reflash_V2.6.zip` and `drivers/iCatch PC Driver.zip` (filenames verified via GitHub API; **not downloaded**). `icatchV50M.pdf` present but **unreadable here** (octet-stream; temp download denied) — content unknown. | E1, E0 | **LEAD only** |
| S12 | RunCam Help Center, "Hybrid firmware updating via computer" — https://support.runcam.com/hc/en-us/articles/360037561534-Hybrid-firmware-updating-via-computer | Vendor-hosted distribution of `icatch_v3000_For_V37_V50_V35_V33_K33.7z` (driver) and a "download" archive containing **FRM.exe**; instructions: solder USB, hold Mode, set the GUI as shown, click **ISP** to flash. Establishes that an iCatch **host ISP tool exists, is publicly obtainable, and targets V50 among others**. | E0, E1 | **LEAD only** |
| S13 | RunCam Help Center, "How to flash Thumb Pro via computer when it could not be turned on" — https://support.runcam.com/hc/en-us/articles/7801015524887-How-to-flash-Thumb-Pro-via-computer-when-it-could-not-be-turned-on | Same tool package; entry requires hardware (short two pads while plugging USB) and a Windows driver; two "icatch" device nodes must appear before FRM.exe's ISP button works. Documents the **entry-condition class** for iCatch ISP mode. | E1 | **LEAD only** |
| S14 | GoPrawn "Hack (mod) Eken H9 Firmware using FRM…" via Wayback (origin now parked/403) — http://web.archive.org/web/20211027152811/https://www.goprawn.com/forum/sunplus-cams/748-hack-mod-eken-h9-firmware-using-frm | Only surviving public description of FRM usage: driver install, camera detected in recovery mode without SD/battery, "advanced menu" with `get`-type operations. **No field-level protocol detail, no mention of `pispBuf`/`pbaseBuf`.** Access limit: original domain dead; single post. | E1 | DETECTED (low value) |
| S15 | mheistermann, "Spaß auf dem Embedded-Spielplatz" (GPN16) + `spca-fun` — https://raw.githubusercontent.com/mheistermann/spca-fun/master/doc/english_GPN16_spass_auf_dem_embedded_spielplatz.pdf | Third-party SPCA6350M (MIPS) reversing: parses the same `SUNP BURN FILE` container; documents a bootloader/console shell with `read`/`write`/`mapExe` commands taking **DRAM addresses** ("write TEST.BIN 0xa1000000 1024", "read - Read file to DRAM"). Shows the family idiom: host-supplied address + size + data. Different chip and ISA. | E1/E2 (convention idiom) | **LEAD only** |
| S16 | Wasintek, "Building Description of G1 Camera Module Control S" (iCatch V39M) — https://www.wasintek.com/en/h-nd-269.html | Same driver package name (`icatch_v3000_For_V37_V50_V35_V33_K33`) in a vendor doc; plus a documented UART control protocol (`aa 05 …` frames). Confirms the tool family spans V33/V35/V37/V39/V50. No ISP field detail. | E0/E1 | **LEAD only** |
| S17 | `rvalles/brntool` — https://github.com/rvalles/brntool | **Negative control.** "brnboot" here is a Broadcom/Arcadyan router bootloader over serial; unrelated to iCatch `SPHOST.BRN`/`.brn`. Recorded so no future reader over-matches the name. | — | CONFIRMED (irrelevance) |
| S18 | `hardware/fcc-notes.md` (baseline, not edited) | FCC lists "block diagrams, schematics, operational descriptions and **software security information**" for `W2Z-02100008`, **not publicly available**. Names a precise, unavailable primary artifact class. | E4/E5 context | CONFIRMED (as recorded) |

**Access limits recorded:** `fcc.gov` unreachable from this environment (carried from T-009); `goprawn.com` dead (Wayback only); `icatchV50M.pdf` not readable; no archive/ISO downloads were made. Nothing in this section was obtained by touching a camera.

---

## 3. What is genuinely new: in-artifact host-interface evidence

All offsets are **file offsets in the approved extracted slices** (hex). `VA = 0x40000000 + file_offset` is the project's **PROVISIONAL** virtual/link mapping (item 13). Original-container offsets: UPD `= file + 0x200`; APP `= file + 0x8FE3D20`. Strings are **DETECTED** (observed bytes). The added step is a **literal-pool cross-reference** (a 4-aligned word equal to the string VA) — a read-only pointer lookup, **not** function tracing and **not** a re-derivation of any established finding.

### 3.1 N1 — The boot-stage slice (candidate A) contains its own USB device stack and vendor-request handlers

| String | UPD file offset | VA |
|---|---|---|
| `usb_dev_app.c` | `0x093959` | `0x40093959` |
| `usb_target.c` | `0x0939BA` | `0x400939BA` |
| `vndr/usb_vndr.c` | `0x093BC6` | `0x40093BC6` |
| `vndr/usb_vndr_0x76.c` | `0x093DB6` | `0x40093DB6` |
| `vndr/usb_vndr_0x77.c` | `0x093E05` | `0x40093E05` |
| `vndr/usb_vndr_0x78.c` | `0x093E2D` | `0x40093E2D` |
| `halusbBulkDataRx` | `0x08E98F`, `0x093910` | `0x4008E98F`, `0x40093910` |
| `USB-CONTROL-QUE` | `0x093ADB` | `0x40093ADB` |

Item 26 recorded candidate A's `uartfw` handler and shell; items 24–39 nowhere record that candidate A also carries **`usb_vndr_0x76/0x77/0x78` handlers plus the bulk-RX primitive**. The receiver class therefore exists in the boot stage as well as in the main app, at string level. Semantics are **not** established by this table.

### 3.2 N2 — The `pispBuf`/`pimemBuf`/`pbaseBuf`/`size` prints belong to the loader handoff code, not to a USB handler

UPD (candidate A) — every one of these literal pointers is referenced inside one contiguous code region around the established raw-boot handoff (`0x4001219C` entry, `blx r6` at `0x40012358`, both from item 32):

| String (exact bytes) | String VA | Referenced by code at (VA) |
|---|---|---|
| `dramFWUpDnAddr: 0x%x, size:%d` | `0x40093BF7` | `0x400120A4` |
| `[usbVNDRReq0xFD] Para` | `0x40093C16` | `0x400120AC` |
| `\|  iCatch ISP Version [%s.%s]  \|` | `0x40093CEA` | `0x40012198`, `0x400173D8` |
| `pispBuf = %x` | `0x40093D16` | `0x40012370` |
| `pimemBuf = %x` | `0x40093D24` | `0x40012374` |
| `pbaseBuf = %x` | `0x40093D33` | `0x40012378` |
| `size = %x` | `0x40093D42` | `0x4001237C` |
| `\|  Boot 1  \|` | `0x40093D5B` | `0x400123A0` |
| `[usbVNDRReq0x76:0x%x] %x %x %x %x` | string block `0x093D90`–`0x093DB6` | `0x400128F8` |

- The banner's `%s.%s` arguments are the adjacent literals `6500` (`0x40093D0C`) and `0057` (`0x40093D11`), so the banner renders as **`iCatch ISP Version [6500.0057]`**. `6500` = SPCA6500 = the iCatch V50 platform name (platform identity only; does **not** establish the fitted SoC — `findings/confirmed.md` item 8 scope limits, and the hardware task).
- APP (main app) — the same four values are printed at the **established stub-copier** (`FUN_401EB1EC`, item 33):

| String | String VA | Referenced at |
|---|---|---|
| `pispBuf = %x` | `0x40B18174` | `0x401EB3B0` |
| `pimemBuf = %x` | `0x40B18182` | `0x401EB3B4` |
| `pbaseBuf = %x` | `0x40B18191` | `0x401EB3B8` |
| `size = %x` | `0x40B181A0` | `0x401EB3BC` |
| `\|  Boot 1  \|` | `0x40B181B9` | `0x401EB3D8` |
| `[usbVNDRReq0x76:0x%x] …` | `0x40B1813C` | `0x401EB1A0` (immediately before `FUN_401EB1EC`'s established entry; ownership UNKNOWN) |
| `[usbVNDRReq0xFD] Para` | `0x40B1767D` | `0x401E20A4` (inside the `0xFD` dispatcher's literal pool, window `[0x401E1280,0x401E2000)`) |

**Interpretation (PROVISIONAL):** the loader logs its own `{pispBuf, pimemBuf, pbaseBuf, size}` immediately around the copy-and-`blx` handoff. That is stronger than "the names exist somewhere in the image": the values printed are the *handoff parameters consumed at that site*. It still does **not** say who chose them, nor whether they are host-supplied.

**Caution / self-correction recorded:** in the APP string table the `usb_vndr_0x76` format string sits physically next to `pispBuf`/`pbaseBuf`, which invites attributing the prints to the `0x76` handler. The literal xrefs show the print site is the stub-copier region (`0x401EB3B0…`), while the `0x76` format string is referenced at `0x401EB1A0`. **String adjacency is not ownership.** A draft-level reading in this session that treated the APP `0x76` cluster as the print site was wrong and is withdrawn here.

### 3.3 N3 — Candidate A is the family's second-stage bootloader, not merely an "updater"

Exact strings present in candidate A:

| String | File offset | VA |
|---|---|---|
| `$unp_0.7.14_sysboot` | `0x09CE00` | `0x4009CE00` |
| `Sunplus nand loader II` | `0x090332` | `0x40090332` |
| `iCatch sd loader II` | `0x090D65` | `0x40090D65` |
| `Sunplus spi loader II` | `0x092332` | `0x40092332` |
| `Run eMMC ISP Flow` | `0x0915D3` | `0x400915D3` |
| `\|  iCatch Card ISP Version [%s.%s]  \|` | `0x09468E` | `0x4009468E` |
| `@cardISP progress %u/%u` | `0x08EFFF` | `0x4008EFFF` |
| `skip load FW` / `D:\firmware.brn` | `0x08F06C` / `0x08F105` | — |
| `sp5k_isp_api.c` / `isp size = %d` / `ISP buffer create error` | `0x093838` / `0x093847` / `0x093856` | — |
| `Boot from priority %d, rsvA:%xh+%xh, rsvB:%xh+%xh` | `0x0952B2` | `0x400952B2` |
| `[CardUpdate]update Firmware1.` … `verify fw%d success.` … `auto power off.` | `0x094963`–`0x09516E` | — |
| `libsd/sd_isp.c`, `libnand/nand_isp.c`, `libemmc/emmc_isp.c`, `libspi/spi_isp.c` | §10.4 | — |

`$unp_0.7.14_sysboot` and the `… loader II` names are the **same identity markers** S10 reports for the Digma DiCam 850 bootloader, and the `iCatch ISP Version` / `Card ISP Version` banners are the markers S10 attributes to the USB/card ISP interfaces. Strong **string-level corroboration** that candidate A is the iCatch second-stage bootloader of the same lineage. It is **not** a compatibility claim: S10's device is a V35/SP5K camera, and no byte-level comparison was attempted.

---

## 4. Edge-classified chain (total evidence)

Per `AGENTS.md` taxonomy. "Established" = `findings/confirmed.md` items cited; "new" = §3.

| Edge | What must be true | Evidence | Class |
|---|---|---|---|
| **E0** Host → camera byte path exists at all | A documented route carries firmware bytes toward the camera | Card (S1/S2, item 27); smartphone app over Wi-Fi (S2/S7); **no PC-USB firmware route** (S1–S6) | **DIRECT** (card, Wi-Fi); **UNKNOWN** for any PC-USB firmware/ISP route on this model |
| **E1** External bytes → receiver | A specific handler consumes host bytes | APP `0xFD/0x4F3` → bulk RX to `0x3F000200` (item 32); APP `0x76/0x84` → RX then storage (item 30); card reader (item 27). Bootloader USB vendor handlers exist at string level (N1) but no handler body was inspected here | **DIRECT** (APP paths, card); **UNKNOWN** (bootloader USB ISP) |
| **E2** Receiver → RAM destination | Host bytes land in a known buffer | `0x4F3` → `0x3F000200` DIRECT; `0x76/0x84` → caller buffer DIRECT, then storage; `pispBuf` as a *byte* destination is **not demonstrated** — only pointer *values* flow there (item 33) | **DIRECT** for staging buffers; **UNKNOWN** for `pispBuf` contents |
| **E3** Destination → preparation | Cache/MMU/ABI state adequate for executing those bytes | Stub range: I-cache invalidate `[base,base+0x800)` + DSB/ISB + `cpsid i` (item 37) = DIRECT. **Payload** range: no cache maintenance established; `pbaseBuf` mapping/attributes UNKNOWN; CPU0 PRRR/NMRR are reset values (item 36) | **DIRECT** (stub only); **UNKNOWN** (payload/destination) |
| **E4** Preparation → branch into those bytes | Control transfers into the host-influenced buffer | `blx` at `0x401EB398` / UPD `0x40012358` = DIRECT mechanism; target register `pbaseBuf` not statically resolved; on APP `0x4F7` its *value* is host-influenced (item 33) | **UNKNOWN** (register target; no INDIRECT TARGET RESOLVED) |
| **E5** Provenance discriminator | Host bytes distinguishable from internally sourced bytes | The stub copies whatever `pispBuf` points at; no in-image tag. The device-read payload lands at `[base+0x800]`→`0x3F000000`; a host convention *could* set `pispBuf=0x3F000000` (item 33/T-045) but **no document or capture shows the host doing so** | **UNKNOWN** |

**Verdict:** primitives unchanged; the end-to-end claim stays **UNKNOWN**. The host-side question — "who supplies `pispBuf`/`pbaseBuf`/length, and do they index host bytes?" — is answered only as *"the firmware's own loader vocabulary, printed at the handoff; supplier undocumented."*

---

## 5. Persistent-storage hazards (any candidate route)

| # | Hazard | Evidence | Status |
|---|---|---|---|
| H-1 | APP vendor-`0x76`/`0x84` writes host chunks to storage (raw device op `0x40035DDC` or VFS write) | item 30; shared controller/op block with the boot read, item 35 | write **attempt** DIRECT; persistence and block overlap **UNKNOWN** |
| H-2 | APP vendor-`0x78` family carries an erase/format/program vocabulary: `NAND_DETECT`, `NAND_RSV_ALLOCATE`, `NAND_RSV_A_FORMAT`, `NAND_RSV_B_FORMAT`, `NAND_LOGICAL_FORMAT`, `NAND_PHYSICAL_FORMAT`, `NAND_TOTAL_ERASE`, `NAND_FW_PROGRAM`, `FW%d write %u/%u KB`, `RawC write %u/%u KB` (`0x40B17DC8…0x40B17F6C`) | new (§10.4) — strings only | **DETECTED**; host reachability **UNKNOWN**. If reachable, this is the highest-consequence branch on the device. |
| H-3 | Boot-stage card ISP writes `Firmware1`/`Firmware2` slots, resource files, `rawC`, DRAM parameters, with read-back verify (`[CardUpdate]verify …`), and can auto power off | new (§3.3) — strings only | **DETECTED**; trigger/entry **UNKNOWN**; no card was prepared |
| H-4 | Calibration entry unconditionally attempts `A:\RO_RES\COLDDATA.BIN` write | item 39 (T-061/T-062) | write **attempt** CONFIRMED; persistence UNRESOLVED |
| H-5 | Host-driven `boot Addr` / `dramFWUpDnAddr` vocabulary implies "execute at an address the host chose" with unprepared state | new (§3.2), strings only | **DETECTED**; semantics UNKNOWN |
| H-6 | No vendor rollback: "It is not possible to return to a previous version after the firmware has been updated" | S2 | CONFIRMED (documentary) |

**No route above is demonstrated to be volatile-only.** Every traced continuation of an APP vendor request ends in storage (item 30), and the boot-stage image is itself full of storage-programming machinery.

---

## 6. Contradictions, wording corrections, and one negative control

For coordinator review; **`hardware/fcc-notes.md` and `findings/*` were not edited.**

| # | Item | Issue | Proposed wording |
|---|---|---|---|
| C-1 | `confirmed.md` items 32/33 and H12 call container region `[0x200,0xA2C00)` the "updater" | §3.3 shows it is the family's **second-stage bootloader** (`$unp_0.7.14_sysboot`, `… loader II`, cardISP, ISP engines). The label invites treating it as an app-level updater and mis-states what a "pre-main selector" search should target. | Use a neutral label, e.g. **"boot-stage image (candidate A)"**, with "iCatch second-stage bootloader — PROVISIONAL (string identity)" in the note. Byte range and hash unchanged. |
| C-2 | T-045 §4 / item 33 phrase "`pispBuf`/`pbaseBuf` are host-supplied bRequest `0xFD` payload fields" | The *names* are iCatch ISP/loader vocabulary that also occurs in the boot stage; "host-supplied" rests on the T-046 store census, not on the names. | "…values are host-influenced on the APP `0x4F7` path (store census, T-046); the field names are iCatch loader vocabulary (T-065 §3.2)." |
| C-3 | Item 26 note on candidate A's interfaces | Bounded list omitted the USB device stack/vendor handlers now visible at `0x40093959`–`0x40093E2D`. Not an error, but a scope gap that made a USB ISP receiver in the boot stage look absent. | Add a bounded note with the offsets in §3.1. |
| D-1 | (negative control) | `rvalles/brntool`'s "brnboot" is Broadcom/Arcadyan router firmware, unrelated to `SPHOST.BRN`/`.brn`. | Do not cite as iCatch boot-loader documentation. |
| D-2 | (applicability bound) | S10/S12/S13/S16 are **other products** (V33/V35/V37/V39/V50 action cams). A shared request number is not a shared protocol. | Keep them in `hypotheses.md` as leads with the §7 checks. |

---

## 7. PROVISIONAL leads with falsifiable checks

| Lead | Claim | Falsifiable check | If it fails |
|---|---|---|---|
| L1 | The `0x76/0x77/0x78/0xFD` request set is an **iCatch ISP interface** implemented by both the boot stage and the app, driven by FRM.exe | Compare a static decode of the X half boot-stage `0xFD` handler's argument use (which of `wValue`/`wIndex`/`wLength` carries `Para`/`Code`; whether a bulk pipe carries the payload) against the field layout recovered from the host tool. A consistent address/size/`pbase` mapping = PASS. | If the boot-stage `0xFD` handler takes no address/size fields, or the host tool's layout does not match, the request numbers are coincidental reuse and H12 stays UNKNOWN. |
| L2 | `pispBuf`/`pimemBuf`/`pbaseBuf`/`size` are **device-side** addresses chosen by the host from a known DRAM map (not host addresses) | In the host tool, look for a DRAM map table / fields named like "ISP address", "IMEM", "base"; a hardcoded `0x3F000000`- or `0x40000000`-family constant would support it. | If the tool never sends addresses, these are device-computed and the `0x4F7` host-u32 flow is a Fujifilm-specific adaptation. |
| L3 | `pbaseBuf` executability depends on boot-window memory attributes that are **not** host-controllable on this path | Documentation check: ARM TEX-remap/PRRR-NMRR reset semantics + SoC memory map (H12 roadmap item 1). If attributes are fixed at reset for the `0x3F000000`/target window, the host can choose *where* to jump but not *whether it executes*. | If the target window is Device/XN by default, even a correct `pispBuf` flow would fault, and the route needs a preparation step not yet seen. |
| L4 | The app-based Wi-Fi update is a **separate** receiver (PTP/PTP-IP, `0x90FE` candidate) from the USB `0xFD` boot path | Static check of the X half App: does it use a `0x90FE`-style object transfer, and does the camera-side handler for that opcode touch `0x3F000000`/`pbaseBuf` at all? | If the app update lands in the same `sp5k_isp_api.c` engine, then an **officially documented host tool for this exact camera** exercises the same ISP machinery — a material upgrade to L1. |
| L5 | The card ISP path (`D:\firmware.brn`) and the USB ISP path share the same writer/verifier | Compare the `[CardUpdate]` writer/verify call targets with the `0x78` `NAND_FW_PROGRAM` writer. | Sharing means one hazard model covers both; divergence means two independent write surfaces. |

---

## 8. The single best next evidence-acquisition step

**Acquire and statically analyse the iCatch USB-ISP host utility — `FRM.exe` plus its Windows driver, as publicly redistributed (S12/S13 package names; `drivers/Reflash_V2.6.zip` and `drivers/iCatch PC Driver.zip` in S11). Read-only host-binary analysis: no camera, no cable, no driver installation, no execution against hardware.**

Why this one:
1. It is the **sender** for exactly the request numbers the X half boot-stage image already implements (N1) and for the ISP banner / `pisp`/`pimem`/`pbase`/`size` vocabulary the X half prints at its handoff (§3.2). Receiver-side mapping is as far as static analysis of the approved slices can go; the field *roles* live in the sender.
2. The concrete unknowns it can settle are the ones H12 is blocked on: whether an address and length travel in `wValue`/`wIndex`/`wLength` or in a preceding setup packet; whether the payload rides bulk-OUT; and which of `pispBuf`/`pimemBuf`/`pbaseBuf` the host sets versus reads back.
3. Obtainable without any device interaction and without new extraction approval.

**Cheapest decisive sub-check (do this first):** `strings` + import/`DeviceIoControl` review of the tool for (a) the bRequest constants `0x76–0x79`, `0xFD`, `0x70`, `0x4F1–0x4F7`; (b) the literals `iCatch ISP Version` / `pispBuf` / `pimemBuf` / `pbaseBuf` / `size`; (c) any DRAM address table (`0x3F000000`, `0x40000000`, `0x47FF0000`). **PASS** = the tool contains the request numbers *and* an address/size field set matching the X half boot-stage handler's decoded use. **FAIL** = no match; the X half's ISP surface is Fujifilm-specific and H12's host-byte edge stays UNKNOWN.

**Explicitly not the next step (and why):** a `usbmon` capture of FRM/ISP against the X half would be decisive but is **device interaction**, requiring separate owner approval and a risk/rollback assessment. It is **not** authorized by this task and must not be attempted without it.

---

## 9. Missing-evidence inventory (for a human or another agent)

| # | Artifact | Would establish | Obtainable how | Risk |
|---|---|---|---|---|
| M1 | iCatch ISP host utility (`FRM.exe`, `download_V1.2.x`, `Reflash_V2.6.zip`, `iCatch PC Driver.zip`) | Host field layout for `0x76–0x79`/`0xFD`; address/size conventions | Public redistribution (S11/S12); static analysis only | none (no device) |
| M2 | X half App package (IPA/APK) | The only *Fujifilm* host tool that supplies firmware to this model; whether it uses PTP `0x90FE`, and which camera handler receives it | Public app stores; static analysis only | none (no device) |
| M3 | Any captured USB trace of an X half vendor request (`0xFD`, `0x76`) | Field roles as *actually* sent to this camera | Requires device + host tool/capture | **device interaction — gated** |
| M4 | FCC exhibit "software security information" for `W2Z-02100008` | Security/attestation constraints on update and boot | Not public (S18); confidentiality request to applicant | none |
| M5 | SoC boot ROM / first-stage loader, or full flash dump incl. partition table | Pre-main selection, surviving stages (H13); `pbaseBuf` physical mapping | Owner-supplied artifacts only | gated by owner |
| M6 | Fujifilm service/burn documentation | Whether a factory ISP path exists for this model | Not published; no public service portal located in this review | none |
| M7 | `icatchV50M.pdf` (S11) | Unknown — possibly a V50M datasheet/brief | Public repo; unreadable in this session | none |

---

## 10. Reproduction appendix

### 10.1 Provenance check (run first)

`shasum -a 256 firmware/extracted/2.00/*.bin` →

```
80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923  main-app_0x8FE3D20-0x9E1C120.bin
4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976  updater_0x000200-0x0A2C00.bin
```

Both equal `findings/confirmed.md` items 12 and 16. Source container `firmware/original/2.00/FPUPDATE.DAT` = `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (items 6/12; not re-opened).

### 10.2 String capture

```
grep -a -o -b -E "[ -~]{5,}" firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin \
  | grep -iE "vndr|usbVNDRReq|pisp|pbase|imem|apitest|ISP Version|dramFWUpDnAddr|boot Addr|NAND_"
```

(`grep -b` prints **decimal** offsets; hex in this report is derived. Example: `11633012` decimal = `0x00B18174`, VA `0x40B18174`.)

### 10.3 Literal-pool cross-reference (pointer lookup only, no disassembly)

Python 3 stdlib; for each string VA, find 4-byte little-endian occurrences of the VA in the slice and report `0x40000000+hit`:

```python
import re, struct
d = open(path,'rb').read()
[0x40000000+m.start() for m in re.finditer(re.escape(struct.pack('<I', va)), d)]
```

Complete result set used in §3.2 (UPD): `0x40093BF7→0x400120A4`; `0x40093C16→0x400120AC`; `0x40093CEA→[0x40012198, 0x400173D8]`; `0x40093D16→0x40012370`; `0x40093D24→0x40012374`; `0x40093D33→0x40012378`; `0x40093D42→0x4001237C`; `0x40093D5B→0x400123A0`; `[usbVNDRReq0x76…]`→`0x400128F8`.
(APP): `0x40B18174→0x401EB3B0`; `0x40B18182→0x401EB3B4`; `0x40B18191→0x401EB3B8`; `0x40B181A0→0x401EB3BC`; `0x40B181B9→0x401EB3D8`; `0x40B1813C→0x401EB1A0`; `0x40B1767D→0x401E20A4`; `0x40C086B4→0x405F9C30`.

### 10.4 Additional exact strings cited (file offset / VA)

UPD: `libsd/sd_isp.c`, `libnand/nand_isp.c`, `libemmc/emmc_isp.c`, `libspi/spi_isp.c`, `Sunplus sd loader II`, `[CardUpdate]verify fw%d success.` (`0x0947BC`), `[CardUpdate]auto power off.` (`0x094F6E`), `To do isp from card ...` (`0x091CD3`).
APP: `NAND_FW_PROGRAM` `0x40B17F6C`; `usbVNDRReqNandDetect` `0x40B17DC8`; `SP5K_USB_MODE_APITEST!!` `0x40BC91DB`; `vndr/usb_vndr_apitest.c` `0x40B145DA`; `vndr/usb_vndr_0xb0.c` `0x40B0E0FB`; `iCatch ISP Version` `0x40C086B4`.
(All are literal occurrences of the quoted bytes; no semantic weight beyond §3.)

### 10.5 Sources fetched, with status

S1–S7 HTML retrieved successfully (2026-11-12). S8/S9 raw GitHub / `mail-archive` retrieved. S10/S11 GitHub API + raw retrieved. S12/S13 HTML retrieved. S14 Wayback snapshot retrieved (original domain 403/parked). S15 PDF text via raw GitHub. S16 HTML. S17 raw GitHub. `icatchV50M.pdf` (S11) **not read** — `application/octet-stream`; temp download denied by permission policy. `fcc.gov` not attempted (known 403 per item 7).

---

## 11. Handoff (mirrors §1)

- **Result / grade:** **INCONCLUSIVE** for H12's host-byte edge; **PASS (negative)** for "Fujifilm publishes a PC-side USB update or ISP tool for the X half" — it does not. **PASS (new evidence)** that the boot-stage image contains a USB vendor-request receiver for the same request numbers, and that the loader logs `pispBuf`/`pimemBuf`/`pbaseBuf`/`size` at its own handoff site.
- **Genuinely new?** **Yes, four things** (§3): (1) boot-stage USB stack + `0x76/0x77/0x78/0xFD` handlers; (2) literal-level attribution of the four handoff prints to the loader code in *both* images; (3) candidate A identified as the family's second-stage bootloader by `$unp_0.7.14_sysboot` / `… loader II` / ISP-banner markers shared with third-party-documented sibling devices; (4) a documented negative — no Fujifilm host USB tool exists for this model, and the camera's PC USB is mass storage only.
- **Remaining uncertainty:** who supplies `pispBuf`/`pbaseBuf`/`size` over USB, in what field, and whether payload bytes reach `pispBuf`; whether the boot-stage USB ISP is reachable on this product; whether any route is volatile-only (none is).
- **Failures recorded:** `goprawn.com` dead (Wayback only, thin content); `icatchV50M.pdf` unreadable; `brntool` name-collision discarded; a draft-level mis-attribution of the APP `pispBuf` print to the `0x76` handler, corrected by literal xref and withdrawn (§3.2).
- **Single best next step:** static analysis of the publicly redistributed **iCatch ISP host tool (`FRM.exe`)** to recover the `0x7x`/`0xFD` field layout, then compare with the X half boot-stage handler's argument use (§8). No device interaction; gated capture remains out of scope.
