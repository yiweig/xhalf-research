# T-126 — Read-only NAND mtd0–mtd3 acquisition decision specification

**Date:** 2026-11-15. **Task:** T-126 (planning only). **Question:** given the rootfs-documented
`RSV_Header` / `UBoot_Env` / `Reserve` / `U-Boot` partitions, absent from `FPUPDATE.DAT`, define
exactly what an owner-gated read-only dump of mtd0–mtd3 must establish for **H13**, and what each
partition can and cannot prove.

**Scope and boundaries.** Documentation and planning only. No device, NAND, USB, UART or console
access occurred or is authorized by this memo; no command was executed on a target; nothing was
extracted from original firmware; `firmware/original/` was not modified. This memo is **not** a
chip-off, JTAG, U-Boot-console or live-capture procedure and must not be used as one. No restore
procedure is defined here. **A dump is evidence and a baseline; it is not a restore procedure and
not an un-brick safety net.**

**Grades used below.** `DETECTED` = an observation (string, size, pattern) with no functional claim.
`PROVISIONAL` = plausible, alternative stated. `UNKNOWN` = not established. The partition table is
**CONFIRMED as documented rootfs text by T-124/Finding #54** (commit
`e93c3350d8fb9621be47dc422d8a9a63082e0859`) and **PROVISIONAL as the live layout**, pending the
actual boot cmdline and acquired bytes. This memo does not promote H13 or any canonical record.

---

## 0. Result in one paragraph

The four target partitions are **18.375 MiB total** — 2.9% of the 512 MiB die — and are exactly the
part of the documented layout that `FPUPDATE.DAT` does **not** carry. Earmarked decision value is
concentrated in two of them: **mtd1** can settle the documented-vs-"RAWC" partition-role question and
expose the live `bootargs`/`mtdparts`/`bootcmd`, and **mtd3** can identify the bootloader and its
built-in ingress/restore primitives. **mtd0** is a single erase block that may or may not hold
boot-selection state (possibly blank), and **mtd2** is a 17.125 MiB unknown whose main value is a
decisive *negative* if it is empty. Arithmetic alone shows the acquisition **cannot** contain the
ThreadX firmware store: mtd0–mtd3 is smaller than the 130 MiB of FAT volumes the update package
ships. That excludes a full uncompressed FAT-volume replica here; the actual ThreadX store's location
and representation remain UNKNOWN, with the ~384.6 MiB outside the Linux map a candidate. Therefore a
mtd0–mtd3 dump is a bounded **Phase-1 evidence capture**, not a path to H13, and it is only
independently meaningful if the chosen access method is *logical* (U-Boot console / Linux `mtd`).
If any physical access is authorized at all, full raw + OOB strictly dominates it at ~zero marginal
cost. **Recommendation (§10): decide the acquisition *class* first; do not authorize a
mtd0–mtd3-only capture as an end in itself.**

---

## 1. The documented target

Source: `research/firmware-format/linux-rootfs.md` §3 (from `/etc/partitions/partitions.sh` and
`partitions_common.sh` in the 2.00 SquashFS), erasesize `0x20000` (131,072 B = 128 KiB) throughout.
Grade: **CONFIRMED as documented rootfs text (T-124/F54) / PROVISIONAL as live layout.**

| mtd | name | absolute `[start,end)` *on the documented map* | size (hex) | size (bytes) | MiB | erase blocks |
|---|---|---|---|---|---|---|
| mtd0 | `RSV_Header` | `[0x00000000, 0x00020000)` | `0x00020000` | 131,072 | 0.125 | 1 |
| mtd1 | `UBoot_Env` | `[0x00020000, 0x000A0000)` | `0x00080000` | 524,288 | 0.500 | 4 |
| mtd2 | `Reserve` | `[0x000A0000, 0x011C0000)` | `0x01120000` | 17,956,864 | 17.125 | 137 |
| mtd3 | `UBoot` | `[0x011C0000, 0x01260000)` | `0x000A0000` | 655,360 | 0.625 | 5 |
| | **mtd0–mtd3 sum** | `[0x00000000, 0x01260000)` | `0x01260000` | **19,267,584** | **18.375** | **147** |

Full documented map, for the exclusion arithmetic in §2 (mtd4–mtd6 are **not** proposed here):
mtd4 `Resource` `0x00240000` / 2.25 MiB, mtd5 `Kernel` `0x01140000` / 17.25 MiB, mtd6 `Root`
`0x05980000` / 89.5 MiB; the seven partitions sum to `0x07F60000` = 133,562,368 B = 127.375 MiB.

**Arithmetic notes.** `0x5980000` is 93,847,552 B = **89.5 MiB**, and `0x1120000` is
17.125 MiB. T-124/F36 corrected the source's earlier mtd6 decimal mislabel and rounded mtd2 display
is given exactly here. Neither changes any sum or any decision; the byte figures (and the 127.375 MiB
total already used in `nand-dump-plan.md` §2) are what matter.

**Two layouts are present in the rootfs and must not be conflated.** `partitions.sh` /
`partitions_common.sh` give mtd0–mtd6 as above; `icatchtek_mount_root.sh` documents a different
"RAWC" scheme (mtd0 kernel / mtd1 rootfs / mtd2 fastboot suspend image / mtd3 rootfs_data). The map
is `cmdlinepart`-driven (`cmdlinepart.mtdparts`, `mtdparts=`, `bootargs` are kernel strings), so the
**live index roles are UNKNOWN** until the boot cmdline is read. Sizes may also differ (≤2 erase
blocks each in the RAWC variant), which is why §8 treats "sizes do not match" as INCONCLUSIVE rather
than as evidence.

---

## 2. Why this target is bounded — exclusion arithmetic (do this before reading a matrix)

Three quantities constrain what mtd0–mtd3 *can* be, independent of any dump:

1. **Size.** mtd0–mtd3 = 18.375 MiB. The update package ships FAT16 volumes of 120 MiB (`RO_RES`,
   `[0xA3D20,0x78A3D20)`) and 10 MiB (`USER_RES`, `[0x78A3D20,0x82A3D20)`) — 130 MiB of disk
   content (T-041 §3, CONFIRMED ranges). **130 MiB cannot fit in 18.375 MiB**, so an uncompressed
   replica of both packaged FAT volumes cannot reside in mtd0–mtd3 under either partition scheme.
   The actual ThreadX disk/FW store's location and encoding remain UNKNOWN; the 384.625 MiB outside
   the documented Linux map is a candidate, not a proved location (`nand-dump-plan.md` §2).
2. **FW-slot arithmetic.** The 2.00 main application slice is 14,910,464 B (14.22 MiB). Two
   uncompressed FW copies need >=28.4 MiB before headers — more than `Reserve` (17.125 MiB). So even
   if `Reserve` is an FW store, it cannot be both slots at full size; either it holds something
   smaller/compressed, or the slots live elsewhere.
3. **Package complement.** `FPUPDATE.DAT` carries the zImage, the SquashFS and the two ThreadX reset
   images (updater + main app). mtd0–mtd3 names boot-associated components absent from the package;
   it is not an exhaustive complement of every packaged or on-device component. The package's *disk*
   content is also not an on-device layout map.

Consequence for H13 framing: this acquisition can resolve **boot-selection records, bootloader
identity and configured ingress primitives**. It cannot contain an uncompressed replica of both FAT
volumes, and it cannot on its own establish the ThreadX store, reserve-block writer target or any
restore capability. Compressed or other ThreadX-related content is not excluded by size alone.
Expectation must be set at that level before approval.

---

## 3. Artifact requirements (planning level — no procedure)

| # | Requirement | Why | Minimum acceptable record |
|---|---|---|---|
| A | **Completeness** | Partial reads silently drop the interesting block | Per-partition byte length must equal §1 exactly: 131,072 / 524,288 / 17,956,864 / 655,360. Any shortfall must be explained page-by-page, not by total size. |
| B | **Coverage map / logical→physical binding** | `mtd` partitions skip *bad blocks*; a bad block inside mtd2 shifts every later logical offset relative to `[0xA0000,0x11C0000)` | Per-block table: logical block index, physical block index, skip status (bad-block marker), or an explicit "not recorded". Absolute-offset claims from §1 are valid only up to the first skipped block. |
| C | **Immutable provenance** | Reproducibility, and a baseline that later reads can be compared to | SHA-256 per partition; capture method, tool + version, adapter, date, operator; chip status/ID reads if available; whether read was ECC-corrected; whether OOB included; storage path outside `firmware/original/`; raw images handled locally (`nand-dump-plan.md` §6: dumps may hold device-unique IDs/keys/calibration, do not upload). |
| D | **Repeat-read equality** | A single read can carry undetected bit errors; this is the only cheap integrity test | Two independent reads (ideally separate power cycles/sessions) with identical SHA-256; if not identical, enumerate the differing page ranges and re-read them — a mismatch is itself a finding, not something to average away. |
| E | **OOB / spare** | ECC parity and bad-block markers live in spare; a data-only image cannot be reconstructed faithfully and cannot distinguish "blank" from "unreadable" | Record whether OOB was captured. If not (typical for a logical `mtd` read), say so explicitly; a later raw capture is then not comparable at page level. |
| F | **ECC regime disclosure** | The platform has BCH ECC capability — the APP slice carries `Test_NandBCHPIO`, `Test_NandBCHIDRW`, `Test_NandBCHBlank`, `Test_NandAFWMask` debug-CLI strings (DETECTED here, §11), and `Sunplus nand loader II` is already recorded at APP `f=0x090332` (T-065) | State whether bytes are controller-corrected or raw. Raw page data with an unknown BCH layout is *not* byte-exact evidence without repeat reads and, ideally, a cross-check against a logical read. ECC strength/layout is UNKNOWN. |
| G | **Read-only attestation** | Any write/erase invalidates the baseline and the safety framing | Statement that no erase/program/env-set/format command was issued, plus the verbatim command set used. If the method cannot guarantee read-only (write-capable vendor tools), that is a separate approval, not this one. |

---

## 4. Offline analyses required once artifacts exist (zero device risk)

Each row names what it decides, not just what it produces. All are read-only, deterministic, and
must be scriptable under `scripts/firmware-format/` with explicit bounds.

| # | Analysis | Method / expected form | Decides | Falsifier |
|---|---|---|---|---|
| A1 | **Identity scan of mtd3** | `U-Boot 20xx.xx` banner text, build date, `arm`/`ARMv7` strings, vector table at offset 0, image extent vs 640 KiB (tail padding?) | Whether mtd3 really is U-Boot, which generation/build, how much of the partition is image | No banner/vectors in 655,360 B => not U-Boot (or not at this offset) — decisive negative for the whole U-Boot thesis |
| A2 | **U-Boot environment parse (mtd1)** | Standard env layout: `u32 crc` at `+4`, NUL-separated `key=value`, double-NUL end, `0xFF` padding. Test **both** CRC32 byte orders and both copies/offsets; do not infer endianness from one match | Whether a *valid* env exists; the literal `bootcmd`, `bootargs`, `mtdparts`, `bootdelay`, `altbootcmd`, `bootcount`, console and autoboot variables | Env CRC fails in every tested convention => mtd1 is not (this) U-Boot env, or the layout differs; then U-Boot compiles in its defaults and env text proves nothing |
| A3 | **Partition-role discrimination** | Compare the literal `mtdparts=`/`bootargs` string from A2 against (a) `partitions.sh` mtd0–mtd6 names, (b) `icatchtek_mount_root.sh` RAWC scheme | Resolves the §1 PROVISIONAL role assignment **for this unit** — the single cheapest promotion available | Names match neither scheme => live layout is a third configuration; roles stay UNKNOWN and sizes must be re-derived |
| A4 | **Boot-selection record scan (mtd0, and mtd2's first blocks)** | Magic/version/CRC structure search; look for the shapes the monitors already name: `Boot cfg%d get` fields `ofs/sz/str/opt/rsvA/rsvB`, `BootInfo Set%d`, `Boot from priority %d`, image tags `:DEF_FW1/:DEF_FW2/:MB_FW1/:MB_FW2/:RAWCBOOT0..5`, `firstburn`-style text | Whether a pre-main boot-config record physically exists, and which image it names | Entire mtd0 is `0xFF` => decisive negative: the selector state is not in mtd0 (and likely not in NAND's first block) — a real, publishable result |
| A5 | **Reserved-region content inventory (mtd2)** | Per-block entropy and signature census: `0xFF` runs, FAT BPB/`FAT16`/volume labels, `UBI#`, known string families, high-entropy runs; hashes per populated region | Whether `Reserve` is empty, a filesystem, a suspend image, or an image store; gives H13 a definite yes/no on "is there a redundant stage here" | All-blank => `Reserve` is not a recovery store in this build |
| A6 | **U-Boot capability inventory (mtd3)** | Command-table strings and their presence/absence: `nand`, `fatload`/`fatls`, `tftp`, `usb`, `mmc`, `bootm`, `loadb`/`loadx`, `go`, `env`, `run`, `bootd`, `sf`; plus `bootdelay`, `console=`, `silent`, watchdog strings | The **set** of plausible ingress/restore primitives that exist in this bootloader build | No console/transfer command strings => even a successful read does not yield an ingress route |
| A7 | **Chain-position test (mtd3 vs ThreadX slices)** | Does the mtd3 image reference ThreadX-domain addresses (`0x40000000` link VA, `0x3F000000` staging, `0x3F000200`) or a secondary-core start/mailbox? Cross-check against the APP/UPD strings already held | Discriminates "U-Boot is upstream and loads/selects ThreadX" from "U-Boot is a secondary-core Linux loader brought up by ThreadX" — the **central AMP caveat** | U-Boot references only ARM-Linux boot protocol and no ThreadX address => consistent with the secondary-loader reading; the caveat survives |
| A8 | **Sector binding of the monitors' readers** | In UPD/APP, resolve the constants passed to `rsvfwr`/`rsvrd`/`spiLoadFW`/`bootinfo` readers to *absolute* NAND sectors, then map them into mtd0/mtd2 offsets | Turns "a record exists" into "this record at this offset is the one this code reads" — the difference between DETECTED bytes and a bound data flow | Constants resolve outside mtd0–mtd3 => the reserved-block store is elsewhere (supports §2's exclusion) |
| A9 | **Blank-vs-unreadable** | Compare `0xFF` density against the coverage map and ECC status | Prevents reporting "empty partition" when the truth is "uncorrectable page" | Corrected pages with high error counts => content may be degraded; report as degraded, not blank |
| A10 | **Cross-medium check** | Note any `spi*` verbs (`spipr`, `spier`, `spiLoadFW`) and ask whether a second non-volatile medium could hold boot config | Keeps "mtd0 blank" from being over-read as "no boot config exists anywhere" | A populated SPI device/EEPROM (needs board evidence) would move the selector store off NAND |

A1–A4, A6 and A8 are the decisive ones. A5/A9 are inventory. A10 is a caveat, not a work item.

---

## 5. Per-partition matrix — CAN PROVE / CANNOT PROVE

Grades are for *what a successful read of that partition would establish*, assuming §3 A–G hold.
"Can prove" never includes execution, reachability or restoration.

### mtd0 — `RSV_Header`, `[0x0,0x20000)`, 131,072 B, 1 erase block

| CAN PROVE | CANNOT PROVE |
|---|---|
| The exact contents of the first erase block (or that it is blank/`0xFF`). | That any stage reads it. Byte existence != consumption. |
| Presence/absence and layout of a header: magic, version, CRC/checksum fields, record count. | That it is written by a *predecessor* rather than by the running application. |
| Whether boot-config-shaped records (A4 vocabulary: `ofs/sz/str/opt/rsvA/rsvB`, priorities, image tags) are stored there, and which image name/prefix they reference. | That the named image still exists, is valid, or is loaded next boot. |
| A decisive negative if blank — removing "mtd0 holds the selector" from the hypothesis set. | Whether it is the *first* selector: BootROM/first-stage selection still precedes anything readable here. |
| | That selecting a fallback image restores a broken ThreadX main. |

### mtd1 — `UBoot_Env`, `[0x20000,0xA0000)`, 524,288 B, 4 erase blocks

Highest value per byte of the four.

| CAN PROVE | CANNOT PROVE |
|---|---|
| Whether a CRC-valid U-Boot environment exists, how many redundant copies, and their literal text. | That U-Boot executes, or when — i.e. that this env is *used* upstream of ThreadX. |
| The live `bootargs`/`mtdparts` => **the documented-vs-RAWC partition-role question answered for this unit**, plus console device and baud (a prerequisite for any later console access). | That a console is physically accessible (pads, pinmux, connector) or unlocked. |
| `bootcmd`/`altbootcmd`/`bootdelay`/`bootcount` semantics as *configured*: autoboot target, fallback chain, retry counters. | That any fallback actually runs, or that a retry counter has ever fired. |
| Whether env is factory-default-shaped or operator/upgrade-modified (upgrade markers, `bootcount`, custom variables). | The compiled-in defaults that apply if the CRC is bad — those need mtd3 (A6), and they still are not execution evidence. |
| Whether env is write-protected / redundant / has spare copies (planning input for any later write path). | Anything about ThreadX-side boot selection or recovery. |

### mtd2 — `Reserve`, `[0xA0000,0x11C0000)`, 17,956,864 B, 137 erase blocks

Largest and least predictable; treat as discovery with a strong chance of a null result.

| CAN PROVE | CANNOT PROVE |
|---|---|
| A partition-level content inventory: which blocks are blank, which hold a filesystem (`FAT`/`UBI`), a suspend/fastboot image, a compressed blob, or firmware-shaped code; hashes per populated region. | That any blob is complete, loadable, validated, or *selected* — content is not a restore source. |
| Whether a *redundant* stage exists here at all (a real H13-shaped yes/no). | That it is the region the updater's `spiLoadFW`/`rsvfwr` FW slots address (A8 unresolved), or that its sector numbering maps here. |
| A decisive negative if entirely blank. | Capacity: 17.125 MiB cannot hold both packaged FAT volumes (130 MiB, §2) nor two full-size FW copies — so it is not "the ThreadX store" as a whole. |
| Whether the "fastboot suspend image" reading (RAWC scheme) is the live one. | That a suspend image has any recovery role; on both cores fastboot/hibernation is a resume optimization (T-075 §7 item 4; `cold-recovery-surface.md` §2). |

### mtd3 — `UBoot`, `[0x11C0000,0x1260000)`, 655,360 B, 5 erase blocks

| CAN PROVE | CANNOT PROVE |
|---|---|
| Identity: U-Boot version banner, build date, image extent, ISA/mode, vector table, completeness. | That it runs on this unit, on which core, or in what order relative to ThreadX. |
| Built-in command inventory => the **set** of ingress primitives that exist (console, `nand`, `fatload`, `usb`, `mmc`, `tftp`, `bootm`, `loadb`, `go`, `env`). | That any of them is reachable: reachability needs a physical console or an autoboot condition, plus runtime evidence. |
| Compiled-in `bootcmd`/`bootargs` defaults and bootdelay, which apply when mtd1's env is invalid. | That the bootloader is not itself validated/overwritten by an earlier stage, or that it survives damage to that earlier stage. |
| Chain position (A7): whether it knows ThreadX addresses or only ARM-Linux boot protocol — the discriminator for the AMP caveat. | That it can restore a broken ThreadX main: it does not contain the ThreadX image, and it does not define a write/verify path. |
| A decisive negative if the partition is blank or non-U-Boot — collapsing the entire U-Boot branch of H13. | That BootROM would ever fall back to it. |

**Cross-partition, the acquisition as a whole can prove:** the live Linux partition roles; the
identity and configured behaviour of the documented bootloader; whether any pre-main boot-config
state is stored in the first erase block or the reserve. **It cannot prove:** that any of this
executes before ThreadX, that any recovery entry is reachable, that any persistent stage survives a
broken main, or that any restore is possible.

---

## 6. What independent cold recovery still needs (beyond mtd0–mtd3)

H13 requires a stage that (i) runs before/without the installed main, (ii) survives its corruption,
and (iii) can restore it. mtd0–mtd3 can at best inform (i). The minimum remaining set, all
**owner-gated** and none authorized here:

1. **The predecessor of `0x40000000`.** Which stage loads the updater or main application at cold
   boot, and under what condition. Candidates: BootROM, a NAND-loader stage, a persistent record.
   Bindable partly to mtd0/mtd2 via A4/A8 — which is this acquisition's real contribution.
2. **`0x10001300` value and polarity**, and the identity of its writer (T-093 §6 item 2). A register
   read at runtime; a NAND dump cannot supply it.
3. **Strap bytes `0x100040B9..C3`** (T-093 §6 item 3) — board-level, not in NAND.
4. **Invoker of the `0x40000888` boot-record callback** (`[0x400A3A6C+0xC]`, T-093 §5 item 4) — code
   already held; an offline question, not an acquisition question.
5. **The complete ThreadX firmware store and medium map** — not established to reside in mtd0–mtd3;
   full raw capture is a candidate acquisition, while a grounded ThreadX-side medium map is still needed
   to interpret it. Size excludes only the stated uncompressed FAT-volume replica.
6. **Persistence and a validated restore path** (write, verify, power-cycle, confirm). Separate,
   higher-risk plan; a read-only dump is the *baseline* such a plan would be tested against, never a
   substitute for it.

Until (1) and (6) exist, H13 stays **UNKNOWN**, no matter how clean the mtd0–mtd3 dump is.

---

## 7. Decision value vs the full-raw NAND plan (no duplication, no overstatement)

`research/recovery/nand-dump-plan.md` already covers full raw capture: method comparison (A–D),
verification, governance, risk register, restore caveat. **This memo does not revise it and does not
propose a second acquisition plan.** It only scopes a *subset* and states its worth.

| Dimension | mtd0–mtd3 (this spec) | Full raw + OOB (`nand-dump-plan.md`) |
|---|---|---|
| Volume | 18.375 MiB (2.9% of die) | 512 MiB + OOB |
| Coverage | documented complement of the package: header, env, reserve, bootloader | entire die, incl. the ~384.625 MiB outside the Linux map and all OOB |
| Works on a bricked unit | No (logical methods need a booting device) | Yes, if chip-off |
| Permission gate | Same class (device access) | Same class (device access) |
| Marginal cost if chip-off is already chosen | **~0** — a subset of the same read | — |
| Marginal cost if a logical route is chosen | Low, minutes | Not obtainable logically |
| Answers the role question (A3) | Yes | Yes |
| Can contain a full uncompressed replica of both 130 MiB FAT volumes | No (§2); other encodings/content UNKNOWN | Yes, as raw capacity; actual store mapping UNKNOWN |
| Can serve as a restore baseline | No — too small, no OOB, excludes the ThreadX side | Candidate baseline, still not a restore procedure |

**Reading of the table.** mtd0–mtd3 is not a *lower-risk* acquisition; it is a *lower-volume* one.
It is separately worth doing only when the access path is inherently logical — U-Boot console or a
Linux `mtd` read — because then it is the only thing obtainable. Under chip-off it is swallowed by
the full raw read, and pursuing it as a separate goal would be duplicated effort. Conversely, the
full-raw plan's strongest argument is not completeness for its own sake: it is that the ThreadX
store and OOB are *outside* mtd0–mtd3 (this memo's §2 quantifies that).

---

## 8. PASS and INCONCLUSIVE conditions for a useful acquisition

**PASS (artifact usable and decision-bearing) — all must hold:**

- **P1 completeness:** four artifacts of 131,072 / 524,288 / 17,956,864 / 655,360 B, or an explicit
  per-block coverage map explaining every missing block (§3 A, B).
- **P2 identity:** SHA-256 per artifact; two independent reads identical, or every differing range
  enumerated and re-read (§3 D).
- **P3 provenance:** method, tool+version, date, ECC/OOB status, bad-block map, read-only
  attestation recorded (§3 C, E, F, G).
- **P4 structure:** mtd1 parses as a CRC-valid U-Boot env under at least one documented convention,
  **or** the failure is recorded with the exact conventions tried; and mtd3 yields a bootloader
  identity string **or** the absence is recorded with the exact searches. "Parsed" and "absent" are
  both PASS; "not checked" is not.
- **P5 role resolution:** A3 executed — the literal live `mtdparts`/`bootargs` quoted, and the
  documented vs RAWC question answered yes/no for this unit.
- **P6 analysis closure:** A1–A4, A6, A8 executed and recorded (A5/A9 as inventory, A10 as caveat).

**INCONCLUSIVE (artifact exists but cannot support the claims in §5):**

- Sizes differ from §1 => the live layout is a variant; re-derive before any offset claim.
- Only one read, or reads disagree and the differing pages were not re-read.
- ECC regime undisclosed, or raw uncorrected data presented as byte-exact.
- Bad blocks skipped with no coverage map, so absolute offsets cannot be trusted.
- mtd1 CRC fails in every convention **and** mtd3 shows no U-Boot identity => the region may not be
  what the rootfs scripts name; do not substitute "encrypted" or "compressed" without a falsifiable
  test.
- mtd0 or mtd2 blank => record as a decisive negative for those partitions only; do **not** report it
  as "no recovery exists" (A9, A10: unreadable != blank; another medium may hold config).

**Not PASS under any reading:** any capture that required a write/erase/env-set; any capture taken
after a modification experiment rather than before; any capture whose bytes are only available
through a write-capable vendor tool used in an unverified mode.

---

## 9. Non-implications (state these wherever the dump is cited)

1. A dump is **evidence and a baseline**, not a restore procedure, not an un-brick method, and not a
   safety net. Whether the captured bytes can be written back is a separate, higher-risk question
   (`nand-dump-plan.md` §8).
2. Containing U-Boot does not prove U-Boot runs, runs first, or runs on CPU0. On an AMP SoC where
   CPU1 runs Linux under a ThreadX main, the documented U-Boot is at least as likely to be the
   **secondary-core** Linux loader. Nothing in this acquisition changes that; A7 is the test.
3. A valid U-Boot environment proves *configuration*, not *behaviour*; a reachable console is a
   physical/runtime question the dump cannot answer.
4. A CRC-valid record in mtd0 proves *bytes*, not *consumption*: the reader must be bound (A8) and,
   ultimately, observed.
5. No amount of mtd0–mtd3 evidence promotes H13 while (a) the predecessor of `0x40000000` and
   (b) any restore path remain unestablished.

---

## 10. One best next owner decision

**Decide the acquisition *class* — not the dump scope.** Specifically: whether the first (and for
now only) device-access action is **complete raw NAND + OOB** (chip-off or professional service, the
only class that works on a bricked unit, sees the ~384.625 MiB outside the Linux map, and preserves
bad-block/ECC metadata), or **none at all** for now.

Rationale: if raw capture is chosen, mtd0–mtd3 is simply the first analysis slice of an artifact
already in hand — this memo's §1–§6 become the analysis checklist at zero extra device cost. If no
device access is chosen, an mtd0–mtd3-only capture buys at most A3 (partition roles) plus a U-Boot
identity, and must be labeled Phase-1 provisional evidence — never an H13 step. Authorizing
"mtd0–mtd3 only" as a standalone goal is the one option that spends device risk without changing the
H13 verdict either way.

**Optional future zero-device question, NOT authorized or delegated:** A8 would bind the
updater/application's `rsvfwr`/`BootInfo`/`spiLoadFW` sector constants to absolute NAND offsets from
slices already held. Because this is new APP/UPD function-level static analysis, the standing T-056
STOP prohibits making it an active prerequisite without a fresh, specific owner exception. If such an
exception were later granted and constants resolved outside `[0x0,0x1260000)`, the case for a small
targeted dump would weaken and the raw-capture case would strengthen. The present recommendation does
not depend on performing A8.

---

## 11. Provenance of the observations in this memo

- No device, NAND, UART, USB, network or execution activity. No firmware was extracted, modified or
  run; `firmware/original/` was not written to.
- Documented partition table: quoted from `research/firmware-format/linux-rootfs.md` §3 and
  independently validated by T-124/Finding #54 at commit `e93c3350d8fb9621be47dc422d8a9a63082e0859`,
  erasesize `0x20000`.
- Sizes/sums/blocks and the §2 exclusion arithmetic: recomputed here from the `0x…` values in that
  §3 table (Python 3 integer arithmetic only; no file reads).
- U-Boot/backup-slot vocabulary already in the record, used as A4/A6 search terms: T-032 F10
  (`Boot from bootinfo%d`, `Boot cfg%d get/set`), `research/recovery/sd-loader-path.md` §§1–3
  (`rsvfwr`, `spiLoadFW`, `:DEF_FW1/:DEF_FW2/:RAWCBOOT0..5`), T-041 §3 (packaged FAT volumes and
  sizes), T-093 §5–§6 (`0x10001300`, strap bytes, `0x40000888` callback).
- **New DETECTED string observation in this memo** (read-only `strings` over the already-approved
  slice `firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256
  `80350bd2…d923` per T-075 §0): the ThreadX APP slice contains NAND debug-CLI / reserved-block
  vocabulary — `Read F/W from NAND's reserved blocks. rsvfwr <addr> <size>`,
  `Write F/W into NAND's reserved blocks. rsvfww <addr> <size>`,
  `nandpr <sect> <nrSect> <address of DRAM> <noECC>`, `Test_NandBCHPIO`, `Test_NandBCHIDRW`,
  `Sunplus nand loader II`, `NAND RSV`, and
  `RSV0:0, RSV1:1, NAND:2, SD:3, CF Ide:4, CF Mem:5, MS:6, RAM:7`.
  Reproduce with: `strings -n 4 <slice> | grep -E "rsvfw|reserved blocks|BCH|nand loader"`.
  Grade **DETECTED only** — it is CLI vocabulary in a debug monitor, consistent with T-032/T-041's
  finding that `rsvfwr`/`sdboot` strings are debug-CLI surface, *not* evidence of a reserved-block
  reader reachable before main, and it does not localize the reserved blocks to any mtd index
  (that is A8). Its only use here: it makes "reserved-block F/W store" a concrete competing reading
  of `RSV_Header`/`Reserve` alongside "U-Boot header/scratch", which is why §5 refuses to assign
  mtd0/mtd2 a role before A4/A8.

**Not edited:** `research/recovery/nand-dump-plan.md`, `research/firmware-format/linux-rootfs.md`,
`findings/*`, `research/task-board.md`, T-124/T-125 outputs, Notion. No commit made.
