# T-158 — Media-strap evidence: which storage medium does the X-HF1 use?

**Task:** T-158 (disassembly-analyst), investigative slot 1 of 2.
**Question:** What storage medium does the X-HF1 use — i.e. **which branch of the media strap
`[0x10000058] & 0xE0` is effective** (`libnand {0x00,0x20,0x40}` vs eSD `0x80` / eMMC `0xA0` /
SPI `0xC0`, T-156 C7), assembled from the already-held primary artifacts?

**Charter.** Owner blanket offline-analysis permission (2026-11-22, Linear XHF-13). Static,
read-only, offline. Nothing was executed, emulated, extracted into the repository, or written
under `firmware/`; no Linear/Notion record was touched; the legacy
`fujifilm-firmware-playground` repository was not read; T-157's files were not touched.

**Status:** investigative, **pending independent validation**. Nothing here is promoted; the lead
owns canonical grades.

---

## 0. Result in one paragraph

The evidence is **conclusive for NAND** — the X-HF1's internal (non-removable) storage medium is
raw NAND, so the effective strap branch must be **libnand** (`[0x10000058] & 0xE0 ∈ {0x00,0x20,0x40}`)
and **T-156 question (d) upgrades to PASS-same**. Five independent artifact classes converge:
(1) the shipped Linux kernel — a **board-specific `mach-spca6500` build** — carries a NAND-only
storage stack (iCatch board NAND controller driver `icatchtek_nand`, `nand_base`/`nand_bbt`/`nand_ids`,
`mtd`, `cmdlinepart`, `mtdblock`, UBI, UBIFS, squashfs) and **no block-MMC (`mmcblk`), no
SDHCI/DW-MMC controller, and no SPI-NOR/SPI-master driver at all**; its only MMC host is the iCatch
**SDIO** controller used for the Broadcom wifi module; (2) the shipped rootfs mounts NAND
(`ubiattach -m 5` → `mount -t ubifs
/dev/ubi5_0 /boot`; `/dev/mtdblock4` JFFS2 intent; UBI userland tools) and documents a seven-entry
MTD map with 128 KiB erase blocks (F54, 127.4 MiB), with **no `/etc/fstab` and no local block
storage**; (3) the Linux side reaches the SD card only through **AMPFS `disk=D`** (its preinit line
is commented `#mount SD card`), i.e. the card is served by ThreadX, not a local block driver;
(4) the FCC photographs show **exactly one non-volatile storage IC, a raw NAND
(`TC58NVG2S0H`), and no eMMC-class package** on either board face, with the SD interface a **socket**
(F8/F2, T-049 baseline); (5) the firmware-update container itself carries the **FAT16 images of the
internal `A:` (120 MiB, root dir `RO_RES`) and `B:` (10 MiB, `USER_RES`) volumes**, matching HDR3's
`A:\RO_RES\…`/`B:\USER_RES\…` namespace, while the updater's built-in *card* path is `D:\firmware.brn`.
The only non-observed link is the register read itself: the strap **value** is not in any supplied
image (T-041 N5: read-only in both), so this remains a board-population + board-OS-build inference,
stated with its falsifier in §9.

---

## 1. Provenance, tools, reproduction

| Item | Value |
|---|---|
| Container (read only, unmodified) | `firmware/original/2.00/FPUPDATE.DAT`, 165,795,434 B, SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68` (**recomputed**) |
| zImage slice | `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin`, original `[0x82C3D20,0x84C0D90)`, 2,084,976 B, SHA-256 `877dc1b0…cd5118` (**recomputed**) |
| Kernel Image (in memory only) | gzip piggy at zImage offset `0x3193` → 3,486,368 B, SHA-256 `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` (**recomputed**; matches T-130/T-131) |
| squashfs slice | `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin`, original `[0x86C3D20,0x8FD2820)`, 9,497,344 B, SHA-256 `8c8602a0…84b113` (**recomputed**) |
| UPD slice (re-check only) | `firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin`, 666,112 B, SHA-256 `4bdcdb06…f4048976` (**recomputed**) |
| Tools | Python 3.14.6 (stdlib `zlib`/`re`/`struct`/`hashlib`); `unsquashfs` 4.7.5 (Homebrew squashfs) via `-cat`, i.e. files are read **out of** the hash-verified squashfs slice without extracting a tree; Capstone 5.0.7 **exploration only** — no assertion depends on it |
| Addressed model | kernel Image: `VA = 0x90008000 + file_offset` (PROVISIONAL link base, derived mechanically: a literal word equal to `off+0x90008000` exists for **6828/9494** strings ≥12 chars). The string census is offset-free and does not use it. UPD: `VA = 0x40000000 + file_offset` per T-156. All ranges end-exclusive `[start, end)`. |
| Cited prior work | T-041 §4.2 + N5 (media strap, read in both images, no writer), T-156 @ `697807e` (four backends; A:→0; libnand builder), T-154 @ `da7dc63` (APP `A:`→0 = libnand instance 1), F53–F55 / T-124 (`linux-rootfs.md`), F8/F2 + T-049 (photographed markings) |

**Reproduction (writes nothing; fail-closed on every pinned hash):**

```sh
python3 scripts/disassembly/t158_media_strap_evidence.py     # 81 PASS, 0 FAIL; exit 0
```

Exit codes: `2` = an input hash/size mismatch (verified by running a copy with a one-character
hash change → exit 2), `1` = any FAIL, `0` = all pass. The script reads the original container with
`seek`/`read` only and decompresses the kernel **in memory** (no temp file, nothing to commit).

---

## 2. How to read the grades

Two axes are reported per claim, because the fork turns on *evidence class*, not on prose:

| Class | Meaning |
|---|---|
| **[image]** | asserted directly from the hash-pinned zImage / squashfs (or the container's own bytes); script-checked |
| **[photographic]** | transcribed package marking in the named FCC photograph, per the validated baseline (F8/F2, T-049) |
| **[cross-image inference]** | a conclusion that combines ≥2 image artifacts (or an image with the photo baseline); no single artifact states it |
| **[cited code]** | a prior task's asserted words/edges, re-checked here only where noted |
| **[runtime]** | requires a device; **not** available offline and not claimed |

---

## 3. Claim table

| ID | Claim | Verdict | Class |
|---|---|---|---|
| **T158-C1** | Inputs and architecture: all four artifacts hash-verify; the zImage's gzip piggy at `0x3193` yields the 3,486,368-byte A32/LE kernel Image `d3e1cfb1…` whose first words are `e28f9001 e12fff19` (`add r9,pc,#1; bx r9`, ARM `stext`) | **PASS** | [image] |
| **T158-C2** | The kernel is the **board's** build, not a generic ARM kernel: `Linux version 3.18.11 … #638 PREEMPT Fri Aug 14 10:47:30 CST 2026`, `arch/arm/mach-spca6500/…` source paths, compatible `icatchtek,spca6500` | **PASS** | [image] |
| **T158-C3** | The kernel's built-in storage stack is **NAND-only**: board NAND controller driver `arch/arm/mach-spca6500/drivers/mtd/nand/icatchtek_nand.ko`, `nand.ko`/`nand_ecc.ko`/`nand_ids.ko`, `mtd.ko`/`cmdlinepart.ko`/`mtdblock.ko`, `ubi.ko`, `ubifs.ko`, `squashfs.ko`; **absent**: `mmc_blk`/`mmcblk`, `sdhci`, `dw_mmc`, `m25p80`/`spi_nor`/`spi-nor`, any SPI-master driver. `mmc_core.ko` (card/SDIO core) + the iCatch SDIO host are present for the wifi module, but with no `mmc_block` no MMC device can become a block device | **PASS** | [image] |
| **T158-C4** | The rootfs configures and mounts NAND: `prepare_ubifs.sh` `ubiattach -m 5` + `mount -t ubifs /dev/ubi5_0 /boot`; `prepare_jffs2.sh` mounts `/dev/mtdblock4` at `/usr/res/A` ("Disk A is mounted in ReadOnly Mode"); UBI userland (`ubiformat/ubiattach/ubiblock/…`); `/boot` empty (a mount point); `/etc/upgrade.conf` writes `BOOT_IMAGE=/boot/uImage`; **no `/etc/fstab`**, no shipped device nodes; the letter disks `B/C/H` are AMPFS FUSE mounts. Nuance: JFFS2 is **not** in this kernel build, so the JFFS2 script is design intent, not a live mount | **PASS** | [image] |
| **T158-C5** | Documented NAND geometry (F54): 7 MTD partitions `RSV_Header(0x20000) UBoot_Env(0x80000) Reserve(0x1120000) UBoot(0xa0000) Resource(0x240000) Kernel(0x1140000) Root(0x5980000)`, erase block `0x20000` (128 KiB) on every row, total `0x7F60000` = 127.4 MiB. Geometry **documented**; live index→role assignment stays **PROVISIONAL** (competing RAWC scheme; `cmdlinepart`) | **PASS (documented)** | [image] / F54 |
| **T158-C6** | Photographic: the fitted non-volatile storage is a raw NAND marked `TC58NVG2S0H` / `BA16` (Toshiba mark, photo 59, Part 2 p. 8); **no eMMC-class package** on either board face (no BGA-153 footprint, no `THGB`/`KLMBG` marking), no second NAND, no other memory-class IC beside the SoC cluster; the SD interface is a **socket** (removable) | **PASS** | [photographic] (scoped absence) |
| **T158-C7** | The removable medium is **not** the internal volume: the Linux build has no block-MMC driver and reaches the card only as AMPFS `disk=D` (preinit `#mount SD card` line); the updater's built-in card path is `D:\firmware.brn` (T-041/T-072). So `D:` = card, consistent with `A:` = internal volume | **PASS (strong inference)** | [cross-image inference] |
| **T158-C8** | (d) re-check on the UPD slice: words `[0xC80,0xC94)` = `E3A03201 E1D315B8 E20130E0 E3530040 0A00000E` (`mov r3,#0x10000000`; `ldrh r1,[r3,#0x58]`; `and r3,r1,#0xE0`; `cmp r3,#0x40`; `beq`) — the T-041/T-156 dispatch is byte-correct; **no literal `0x10000058`** anywhere in the UPD slice, and T-041 N5 records no writer in either image | **PASS** | [cited code] + bounded re-check |
| **T158-C9** | The firmware update itself carries the **images of the internal volume letters**: container HDR3 (2.00 `0x9E1C120`, count 21) lists only `A:\RO_RES\…` and `B:\USER_RES\…`; FAT16 volume A (`[0xA3D20,0x78A3D20)`, 120 MiB) root directory = `RO_RES`, volume B (`[0x78A3D20,0x82A3D20)`, 10 MiB) root = `USER_RES` | **PASS** | [image] |
| **T158-C10** | **Verdict:** the medium is NAND ⇒ the effective strap value is a libnand value `{0x00,0x20,0x40}` ⇒ **T-156 (d) = PASS-same** | **PASS-nand** | [image] + [photographic] + [cross-image inference] |

**Explicit non-claims.** This report does **not** establish the numeric strap value; that a FAT is
mounted on `A:` at any given boot; which mtd index holds which container volume; the NAND layout
(ThreadX volumes vs Linux mtd partitions); the fitted NAND's capacity (F8: capacity NOT established);
or that any byte becomes executable. It does not re-derive the APP-side strap dispatch (T-157).

---

## 4. (a) The zImage — a NAND-only, board-specific Linux build

### 4.1 What is present

The decompressed Image is 3,486,368 B of A32 code (entry `add r9,pc,#1; bx r9`). Its driver set is
recoverable two ways that agree: **the kernel's own strings** and **the rootfs's
`lib/modules/3.18.11/modules.builtin`** (the build's own list of built-in "modules").

| Present (built-in) | Evidence |
|---|---|
| `arch/arm/mach-spca6500/drivers/mtd/nand/icatchtek_nand.ko` | `modules.builtin`; kernel strings `icatchtek-nand`, `---iCatchTek NAND Init ---`, `icatchtek_nand_cmdfunc`, `icatchtek_nand2k_write_ecc`, `icatchtek nand driver can not support %d size page.` |
| `nand.ko`, `nand_ecc.ko`, `nand_ids.ko` | `modules.builtin`; `drivers/mtd/nand/nand_base.c`, `nand_bbt`, `nand_flash_ids`, `nand: device found, Manufacturer ID: …` |
| `mtd.ko`, `cmdlinepart.ko`, `mtd_blkdevs.ko`, `mtdblock.ko` | `modules.builtin`; `mtdblock`, `cmdlinepart`, `mtd partition "%s" doesn't have enough space` |
| `ubi.ko`, `ubifs.ko`, `squashfs.ko`, `overlay.ko` | `modules.builtin`; `UBI error:`, `ubi_attach_mtd_dev`, `ubifs`, `squashfs` |
| `mmc_core.ko` + `arch/arm/mach-spca6500/drivers/sdio/icat_sdio.ko` | `modules.builtin`; `icatchtek-sdio`, `drivers/mmc/core/{core,host,sd,mmc,sdio_irq}.c`, `[SDIO]…` — the **SDIO** host for the AP6256 wifi. `mmc_core` carries the card/SDIO core layers; **`mmc_block` is absent**, so no MMC device can become a block device |

### 4.2 What is absent

| Absent | Evidence (string census, 48,252 strings ≥4 chars) |
|---|---|
| block MMC (`mmcblk`) | `mmcblk` 0, `mmc_blk` 0; `modules.builtin` has **no** `mmc_block.ko` |
| eMMC/SD host controllers | `sdhci` 0, `dw_mmc` 0, `mmci` 0 |
| SPI-NOR | `m25p80` 0, `spi_nor` 0, `spi-nor` 0; no `drivers/spi/*` in `modules.builtin`; `spi_master` 0 |
| any eMMC reference | `emmc` 0 |

**Method controls (so the negatives mean something).**
1. *Positive control on the same pattern*: `mmcblk` **does** match where it exists — the rootfs's
   stock `etc/mdev.conf` contains `mmcblk[0-9]` rules. The matcher and pattern work; the kernel
   simply has none.
2. *Family positive control*: `mmc` occurs 81 times, `sdio` 114 times — the census is not blind to
   the `mmc` subsystem; what is missing is specifically the **block** edge.
3. *False-positive control*: the only `msblk` hit in the kernel is `&msblk->meta_index_mutex`, an
   `mtd_blkdevs` struct field, **not** a device name — recorded so the negative list is not built
   from substrings.

### 4.3 What it means

This is a **board build**: the only storage controller driver in the tree at all
(`arch/arm/mach-spca6500/drivers/mtd/nand/icatchtek_nand`) is a NAND controller, and the block
storage stack above it is MTD/UBI/UBIFS/squashfs. A build that boots from a filesystem and has no
block-MMC and no SPI-NOR path cannot be using eMMC/SD/SPI-NOR as its internal medium. Two build
facts hold the conclusion down: `modules.builtin` is generated from the vendor's `.config` for
**this** kernel (`#638`, 3.18.11) and every storage driver it lists is corroborated by strings
physically present in the shipped Image.

**Caveat.** This proves the *Linux (AMP secondary) build's* storage stack. It does not by itself
prove the ThreadX-side strap value; that is the inference in §9.

### 4.4 An unresolved exploratory lead (not used)

The kernel contains a debug routine that prints `== FMGPIO Media Type Check Start ==`,
`FMGPIO %d MediaType` and `========== Check Finish ==========`, plus a HAL print
`clkFreq:0x%x busWidth:0x%x mediaType:0x%x`, near `halFmMediaPinChk` / `spca6500_fm_*` (I2C, GSI).
I disassembled the Thumb-2 print loop (VA `0x9001701a`, literal pool at `0x9001706c`) far enough to
see it dump a GPIO-port bitmap and **could not tie it to storage** (it sits with FM/I²C/GSI HAL code,
plausibly a sensor/front-module pin check). It is recorded as an untested alternative, **not** as
evidence, and nothing in this report relies on it.

---

## 5. (b) The squashfs rootfs — the running system mounts NAND

### 5.1 Documented geometry (F54, re-asserted)

`etc/partitions/partitions_common.sh` and `partitions.sh` carry the same seven-entry map, every
erase block `0x20000`:

```
mtd0 00020000 "RSV_Header"   mtd1 00080000 "UBoot_Env"   mtd2 01120000 "Reserve"
mtd3 000a0000 "UBoot"        mtd4 00240000 "Resource"    mtd5 01140000 "Kernel"
mtd6 05980000 "Root"         total 0x7F60000 = 127.4 MiB
```

This is the F54 "documented geometry"; the report's caveat is preserved verbatim: a **second**
scheme (`icatchtek_mount_root.sh`, the RAWC layout: mtd0 kernel / mtd1 rootfs / mtd2 fastboot /
mtd3 rootfs_data) is also present, and the live assignment is `cmdlinepart`-driven, so
index→role stays **PROVISIONAL**.

### 5.2 What the scripts actually do

| Script | Action | Reading |
|---|---|---|
| `prepare_ubifs.sh` | `ubiattach -m <mtd> -d <mtd>`, `mount -t ubifs /dev/ubi<mtd>_0 <pos>`; main path does `ubifs_mount 5 /boot` (the Reserve mount is commented out) | NAND **UBI/UBIFS** is the writable-flash mechanism; `/boot` is an mtd5 UBIFS volume |
| `icatchtek_mount_root.sh` | `ubidetach -m 3`, `ubiformat /dev/mtd3`, `ubiattach -m 3`, `ubimkvol … -N rootfs_data -m`, `mount -t ubifs /dev/ubi3_0 /overlay` (as shipped the UBIFS branch is commented out and a 5 MB tmpfs is used, tag `#AB_modified`) | the rootfs-data overlay is designed for **mtd3 UBI/UBIFS** on NAND |
| `prepare_jffs2.sh` | `mount -t jffs2 /dev/mtdblock4 /usr/res/A -o ro`; comment *"Disk A is mounted in ReadOnly Mode"* | NAND **MTD block** access; note the "Disk A" naming |
| `etc/upgrade.conf` | `dd bs=512 if=$UPGRADE_RET of=/boot/uImage conv=sync` | the Linux kernel image is a **file on mtd5**, not in the squashfs (`/boot` is empty in the squashfs) |
| `etc/preinit` | `ampmount -o direct_rw -o disk=C` / `disk=B` / `disk=H`; `#mount SD card` + `#ampmount … disk=D` | letter disks come from **AMPFS/ThreadX**; the card is `D:` over AMPFS |
| `lib/upgrade/nand.sh`, UBI tools | stock OpenWrt NAND sysupgrade; `ubiformat/ubiattach/ubidetach/ubimkvol/ubinfo/ubiblock/…` | NAND tooling is shipped |

Two honest qualifications:
* **JFFS2 is not in this kernel** (`jffs` 0 strings; no `jffs2.ko`). `prepare_jffs2.sh` is therefore
  design intent (it names `/dev/mtdblock4`), not a demonstrated live mount. The live flash
  filesystems are squashfs (root) + UBIFS (`/boot`).
* `etc/preinit` takes the `icatchtek_optimize_boot=1` fast path and `exit 0`s before
  `icatchtek_mount_root`; that is why `/etc/fstab` does not exist and why the mount state is not
  fully pinned statically (F54/T-124 already record this). The point for this task does not depend
  on which of these scripts runs: **every** storage path in the rootfs is MTD/UBI/JFFS2, and none
  is a local `mmcblk`.

### 5.3 Device nodes and block devices

`unsquashfs` reports **0 devices** created: the squashfs's `dev/` holds two zero-length **regular
files** (`console`, `null`) as placeholders, i.e. there is no shipped `mtdblock*`/`ubi*`/`mmcblk*`
node set to read (the kernel has `devtmpfs`). That is a neutral observation, not evidence either
way — recorded so the "device nodes" line of the task is answered explicitly rather than silently.

---

## 6. (c) The FCC photographs — one NAND, no eMMC

Baseline: `hardware/fcc-notes.md` §3.3 (PROVISIONAL "Toshiba TC58NVG2S0H family") + the validated
transcription in `research/icatch/photo-inspection.md` / Finding **#8 (F2)**, independently validated
by T-010/T-049:

* **NAND** — photo 59, Part 2 p. 8, `crops/c-p2p08f0-nand-nanya.png`: `F` [Toshiba mark]
  `1927KLE` / `ZN3516 CHINA` / **`TC58NVG2S0H`** / `BA16`, rectangular area-array, pin-1 dot.
  Marking **CONFIRMED**; `BA16` semantics and **capacity NOT established** (F8).
* **No eMMC-class package** on either board face — no BGA-153 footprint, no `THGB`/`KLMBG`-class
  marking in any board-level or macro view; "between the two DRAM packages and the SoC there is no
  other memory-class IC visible; no LPDDR package, no eMMC, no second NAND" (§4.2/§4.3).
* **The SD interface is a socket** (photo 53, board side A: "SD-card socket"), i.e. removable media,
  not soldered eSD/eMMC.

**Scope of the negative (stated, not glossed).** "No eMMC" is an *absence of observation over two
board sides*: the report itself notes board-level shots are coarse and lists pages triaged only as
assemblies. It cannot exclude a package hidden under the RF shield or not rendered. It is,
however, consistent with every software line above and with the update container's 120 MiB `A:`
image (a 120 MiB internal volume is not plausible on SPI-NOR and requires a NAND/eMMC-class part;
no eMMC-class part was observed).

---

## 7. Cross-image: the update container carries the internal volume images

This line was not in the original brief but materially strengthens the composition gate.

* HDR3 (2.00 at `0x9E1C120`, count 21) contains **only** paths under `A:\RO_RES\…` and
  `B:\USER_RES\…` — the same `A:`/`B:` letters the ThreadX VFS serves (T-156: `A:`→0, `B:`→7).
* FAT16 volume A `[0xA3D20,0x78A3D20)` (120 MiB) root directory = **`RO_RES`**; volume B
  `[0x78A3D20,0x82A3D20)` (10 MiB) root = **`USER_RES`** (F2/T-001, re-read here).
* The updater's built-in **card** path is `D:\firmware.brn` (T-041 §4.2, T-072/Finding #42) and the
  Linux preinit maps `disk=D` to the SD card.

So the shipping update carries the *contents image* of the internal `A:`/`B:` volumes, while `D:` is
the card. An internal `A:` that were an SD card would make a 120 MiB `A:` image inside the firmware
update meaningless, and there is no second flash part to host it. This is **[cross-image
inference]**, not a single-artifact fact: it does not say *where* on the NAND `A:` lives, only that
`A:` is internal flash.

---

## 8. (d) The strap readers — cited, and re-checked at word level

* **T-041 §4.2 / N5**: `mov r3,#0x10000000` / `E1D315B8 ldrh r1,[r3,#0x58]` /
  `and r3,r1,#0xE0` at `f=0xC80..0xC88`; five media-init targets across six values; other →
  `"IOtrap %x unknown media"`. `0x10000058` is **touched by both images** (shared SDK board support)
  and **written by neither** (base+offset tracker + literal enumeration; computed addressing is a
  blind spot).
* **T-156 C7–C9 @ `697807e`**: the four backends and their volume builders (libnand `0x4002fbfc`,
  eSD `0x40025fa4`, eMMC `0x400339b0`, SPI `0x40037de0`); all four fill slot 0 with `FLOOPY-A`, so
  on any branch `A:` is that backend's Disk A; the libnand builder is code-identical to the APP's
  `0x400C8D80`.
* **T-154 C11 @ `da7dc63`**: the APP's `A:` (= id 0) is populated from the single **libnand
  instance(1)**.
* **This task, bounded re-check**: the five dispatch words at UPD `[0xC80,0xC94)` are byte-exact as
  above, and the UPD slice contains **no** literal `0x10000058` (0 occurrences). This is a *locator*,
  not an absence proof; blind spots are computed addressing, table-indirect reads, and other boot
  stages. The APP-side dispatch itself is **T-157's** scope and is not re-derived here.

---

## 9. (e) Verdict and the composition gate

### 9.1 The verdict

**PASS-nand.** The X-HF1's internal non-volatile storage is raw NAND; the effective media strap is
therefore a **libnand** value (`0x00`/`0x20`/`0x40`), and **T-156 (d) = PASS-same**: the updater's
`A:` is the same libnand `FLOOPY-A` volume 0 that T-154 established for the APP.

The composition, stated as a chain with the class of each link:

| Link | Evidence | Class |
|---|---|---|
| internal medium = raw NAND | photo 59 `TC58NVG2S0H`; no eMMC-class part (§6) | [photographic] |
| the board's OS build uses NAND as its storage | board-specific NAND controller + MTD/UBI/UBIFS/squashfs, no block-MMC/SPI-NOR (§4) | [image] |
| the running system mounts NAND | UBIFS `/boot` from mtd5; MTD map; UBI tools (§5) | [image] |
| `A:`/`B:` are internal volumes | container FAT images of `A:`(120 MiB)/`B:`(10 MiB); card is `D:` (§7) | [cross-image inference] |
| the strap selects the driver for the fitted medium | T-041/T-156 dispatch; the strap is a board input, not a software choice | [cited code] + board-population inference |
| ⇒ strap ∈ `{0x00,0x20,0x40}`, `A:` = libnand volume 0 in both images | T-156 C8/C9 + T-154 C11 | **inference** |

### 9.2 The one inference step, and its falsifier

The only unobserved link is the register read: **no supplied image contains the strap value**
(T-041 N5). The step "the strap reports NAND because NAND is what is fitted and used" is a
board-population + board-OS-build inference. It fails if and only if, on the X-HF1,
`[0x10000058] & 0xE0 ∈ {0x80,0xA0,0xC0}` — i.e. the strap selects a backend with **no fitted
device**, which would also mean the shipped updater's mount path cannot work on this board. I
consider that implausible but not literally excluded by observation, which is why the claim is
labelled an inference rather than [runtime] evidence.

What is *not* inferred: the numeric binding (`A:`→0), the libnand builder identity, the absence of
any block-MMC/SPI-NOR path, and the presence of exactly one raw-NAND part.

### 9.3 Robustness note (independent of §9.2)

T-156's (d) fork assumes the APP's `A:` is libnand *unconditionally* (T-154). T-041 N5 says the APP
also **reads** `0x10000058`. If T-157 shows the APP dispatches on the same `&0xE0` value with the
same four targets, then APP `A:` and UPD `A:` agree for **every** strap value, and (d) = PASS-same
becomes strap-independent. Under that result, §9.2 is no longer load-bearing for (d) at all. This is
a conditional statement about T-157's pending result, not a claim.

### 9.4 Consequences for the lead

* **T-156 (d): INCONCLUSIVE → PASS-same**, conditional on independent validation of this report.
  The composed chain `host → AMPFS A:/<file> write (APP) → boot <file> read (UPD)` then closes
  **NAND-conditioned at code level**, with the remaining gates being runtime ones (a FAT mounted on
  `A:`; console reachability of `boot`, Finding #45).
* The strap *value* family (`0x00` vs `0x20` vs `0x40`, which also drives `r0=1`/`2` into
  `0x4002bde8`) is **not** resolved and does not matter for (d).
* No canonical grade is proposed here beyond that; promotion is the lead's, after validation.

---

## 10. Scoped negatives and blind spots

| # | Negative | Scope | Blind spots |
|---|---|---|---|
| N1 | No block-MMC, SDHCI, DW-MMC, SPI-NOR or SPI-master driver in the kernel | 48,252 strings ≥4 chars from the whole 3,486,368-byte Image + `modules.builtin`; positive and false-positive controls in §4.2 | a driver whose strings are all generic; loadable modules outside `/lib/modules` (none shipped) |
| N2 | No local `mmcblk` mount anywhere in the rootfs scripts | `etc/`, `lib/`, `usr/scripts/`, `usr/sbin/` scans; the only `mmcblk` text is the stock `mdev.conf`/hotplug rules | binaries not string-scanned for mount arguments; runtime-only mounts |
| N3 | No `/etc/fstab`, no shipped block-device nodes | `unsquashfs -cat etc/fstab` fails; 0 devices created | devtmpfs nodes created at runtime |
| N4 | No writer of `0x10000058` in the UPD slice | literal scan (0 hits) + T-041's tracker/literal enumeration | computed addressing, indirect tables, other boot stages, external writers (the SoC) |
| N5 | JFFS2 is not in this kernel | `jffs` 0 strings; no `jffs2.ko` | strings stripped in an unusual build |
| N6 | No eMMC-class package on either board face | photo report §4.2/§4.3 over 60 photographs | under-shield packages, un-rendered pages, coarse board-level shots (the report's own caveat) |

**Overall blind spots:** the numeric strap value; the boot cmdline (`root=`, `mtdparts=`) — it lives
in U-Boot/NAND, not in any supplied image, and the container has **no DTB** (T-001 §8: zero `DTB`/`uImage`
matches); the U-Boot/env region (mtd1/mtd3) is absent from `FPUPDATE.DAT`; and the on-media
A:/B: ↔ mtd mapping.

---

## 11. Alternatives considered

1. **"The four backends are generic SDK code, so the image says nothing about the medium."**
   True of the **UPD** (it carries all four). It is **not** true of the kernel: the Linux build is
   board-specific (`mach-spca6500`) and contains exactly one storage-controller driver — the NAND
   one. A generic claim would have to explain why a shipped board build has no block-MMC and no
   SPI-NOR path at all.
2. **"`eSD` is an embedded SD part, so the medium could be eSD."** No eSD-class package was
   observed, the kernel has no block-MMC driver to use one, and the update's `A:` image is 120 MiB —
   a soldered eSD *could* hold that, but then the Linux side would have no way to mount it, and the
   photos show no such part. Held as the main residual alternative; falsifier in §9.2.
3. **"The kernel's NAND is a different chip from the ThreadX volumes' NAND."** One NAND package,
   one NAND controller, one SoC: same-chip identity is an inference, but a second flash part would
   have to be hidden under a shield — in tension with the 1 GiB DRAM + NAND cluster photographed.
4. **"A: is the SD card."** Excluded by T-154 (libnand instance 1) and by the container carrying a
   120 MiB `A:` image while the card path is `D:`.
5. **"The `FMGPIO Media Type Check` in the kernel is the media strap."** Not adopted: it is a
   GPIO/I²C/GSI-HAL debug dump (§4.4) and nothing connects it to `0x10000058` or to storage.

---

## 12. Remaining uncertainty, ranked

1. **The numeric strap value** (`0x00`/`0x20`/`0x40`) — irrelevant to (d), still unknown.
2. **Live mount state** at the updater's boot (FAT on `A:`; which script ran) — runtime.
3. **The boot cmdline** (`root=`, `mtdparts=`) and the U-Boot/env bytes — not in any supplied image.
4. **Capacity / layout**: the fitted NAND's capacity is not established (F8); the 127.4 MiB Linux map
   and the 130 MiB `A:`+`B:` images together require a device of at least ~256 MiB class **if** both
   layouts are live on one chip — a consistency note, not a claim, since the layout is unknown.
5. **The `0x00/0x20/0x40` sub-branch** (`r0=1` vs `2` into `0x4002bde8`) — unexamined.

---

## 13. Single best next experiment

**T-157 (already in flight): does the APP dispatch on `[0x10000058] & 0xE0` with the same four
targets?** Zero new cost, and it converts (d) from "PASS-same because the medium is NAND" into
"PASS-same for *any* strap value" (§9.3) — i.e. it removes §9.2 as a dependency of the composition
gate.

*Fallback if a hardware gate is ever approved*: the definitive confirmation is a read of
`[0x10000058] & 0xE0` on a running X-HF1 (or of the on-media A: volume header) — a hardware step,
explicitly **not** authorized or attempted here.

---

## 14. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-158-media-strap-evidence.md` |
| Assertions (81 checks, fail-closed) | `scripts/disassembly/t158_media_strap_evidence.py` |

```sh
python3 scripts/disassembly/t158_media_strap_evidence.py    # 81 PASS, 0 FAIL; exit 0
```

Nothing was written under `firmware/`; no file was executed; no decompressed kernel or extracted
rootfs is committed (the kernel is decompressed in memory; rootfs files are read with
`unsquashfs -cat` straight out of the hash-verified slice). The legacy repository was not read and
T-157's files were not touched.
