# Linux subsystem: kernel + OpenWrt rootfs decompression (2.00)

**Task:** read-only decompression and inspection of the two Linux components identified
in `findings/confirmed.md` item 14 (zImage + SquashFS), which had never been
decompressed ("nothing was decompressed", item 14).

**Status (reconciled 2026-11-15): independently reproduced by T-124**, commit
`e93c3350d8fb9621be47dc422d8a9a63082e0859` (`research/validation/T-124.md`;
`tests/t124-linux-rootfs.py`, 186/186 validator and lead-rerun PASS). The §8 promotion
candidates are now Notion Findings **#53–#55**, with the documented/live-role and
script-scope limits preserved; wording corrections are recorded as **F36**. H8's
Linux/OpenWrt decompression sub-clause is closed; **H12/H13 remain UNKNOWN**.
`CONFIRMED` headings below describe the original investigator's static observations;
canonical grades are governed by T-124 and, for detailed IPC framing/dispatch,
T-075/Finding #43. The frozen Markdown ledgers were not edited.

**Date:** 2026-11-13. **Scope:** 2.00 only. No new network access; no device
interaction; nothing executed from the firmware. Binaries were inspected with
`file`/`strings`/`readelf` only (never run).

---

## 1. Provenance

Source (immutable, unchanged): `firmware/original/2.00/FPUPDATE.DAT`,
SHA-256 `3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68`.

Two slices extracted (owner-approved 2026-11-13) into the git-ignored
`firmware/extracted/2.00/`, byte-copied from the original, ranges and hashes from
`confirmed.md` item 14 and re-verified on extraction:

| Output | Source range `[start,end)` | Bytes | SHA-256 (verified) |
|---|---|---|---|
| `zimage_0x82C3D20-0x84C0D90.bin` | `[0x82C3D20, 0x84C0D90)` | 2,084,976 | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` |
| `squashfs_0x86C3D20-0x8FD2820.bin` | `[0x86C3D20, 0x8FD2820)` | 9,497,344 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` |

Both match item 14 exactly. Decompressed outputs live in the session scratchpad
(not committed): `vmlinux_raw.bin` and the `rootfs/` tree.

**Tools:** Python 3 stdlib `zlib`/`gzip` (kernel); `unsquashfs` from Homebrew
`squashfs` 4.7.5 (rootfs). ARM ELF binaries inspected with `file`/`strings` only.

**Decompression method (reproducible):**
- Kernel: the zImage's gzip-wrapped payload begins at file offset `0x3193`
  (magic `1f 8b 08`); `zlib.decompressobj(31).decompress(blob[0x3193:])` yields
  3,486,368 bytes of ARM kernel image. (zImage header: magic `0x016F2818` at `+0x24`;
  `start=0x0`, `end=0x1FD070`.)
- Rootfs: `unsquashfs -d rootfs squashfs_….bin` → 72 directories, 192 symlinks,
  standard OpenWrt tree (`bin sbin usr lib etc www rom overlay …`).

---

## 2. Component identity — CONFIRMED

- **Kernel:** `Linux version 3.18.11 (oscar_lin@RDFW-SRV13232) (gcc 4.8.3
  OpenWrt/Linaro GCC 4.8-2014.04) #638 PREEMPT Fri Aug 14 10:47:30 CST 2026`.
- **Distribution:** `/etc/openwrt_release` → OpenWrt Chaos Calmer 15.05,
  `DISTRIB_TARGET='spca6500/SBC'`, taints `no-all no-ipv6 busybox`.

This is the first **non-photo, non-SDK-string** corroboration of the iCatch
**SPCA6500** platform: the OS target name is baked into the running system, independent
of the `V50A` package marking debate (H2) and the `SPCA6500 V000` container marker.
It does **not** by itself resolve `V50A` vs `V50AS` or the application-processor
identity inference — it names the platform family, not the exact die.

**Role of this subsystem — PROVISIONAL (strong):** this is the **Wi-Fi/BT
connectivity OS**, run on the AMP secondary core (CPU1 per MPIDR role selection,
`confirmed.md` item 18 / H9c). Evidence: Broadcom stack (`/etc/bcm/wifi*.sh`,
`bcmdhd-probe.sh`, matching the AP6256/SYN43456 of item 8), `AbilityWiFi`, a
`bsa_app` Bluetooth stack, and the dual-OS IPC in §6. The camera's photographic
pipeline (JPEG/file write, items 20–22) lives on the ThreadX side, not here.

---

## 3. NAND partition map — CONFIRMED (from in-rootfs scripts)

`/etc/partitions/partitions.sh` and `partitions_common.sh` both carry this map
(size, erasesize, name); erasesize is `0x20000` (128 KiB) throughout:

| mtd | size | size (dec) | name |
|---|---|---|---|
| mtd0 | `0x00020000` | 128 KiB | `RSV_Header` |
| mtd1 | `0x00080000` | 512 KiB | `UBoot_Env` |
| mtd2 | `0x01120000` | 17.13 MiB | `Reserve` |
| mtd3 | `0x000a0000` | 640 KiB | `UBoot` |
| mtd4 | `0x00240000` | 2.25 MiB | `Resource` |
| mtd5 | `0x01140000` | 17.25 MiB | `Kernel` |
| mtd6 | `0x05980000` | 89.5 MiB | `Root` |

**Significance for cold recovery (H13):** a real **U-Boot bootloader (mtd3) and its
environment (mtd1)**, plus a reserved header (mtd0), exist on NAND and are
**absent from `FPUPDATE.DAT`** (the update carries only the zImage, SquashFS, and the
two ThreadX reset images — item 31). This is exactly the "earlier-stage firmware"
evidence category the H12 roadmap (cat. 2) and cold-recovery analysis (H13) name as
missing. It gives a concrete acquisition target: a NAND readback of **mtd0–mtd3**.

**Scope caveat — does NOT establish independent cold recovery:** this U-Boot belongs
to the connectivity/AMP-Linux boot chain, which starts on the secondary core *after*
the ThreadX main (AMP model). Whether it participates in, or is independent of, the
ThreadX/`0x3F000000` boot path (items 36–37) is **UNKNOWN** from the rootfs alone.
It proves the platform uses U-Boot and names where it lives; it does not prove a
recovery path that survives a broken ThreadX main.

**Second, different scheme present — note, do not conflate.**
`/etc/partitions/icatchtek_mount_root.sh` documents a *different* "RAWC" layout
(mtd0 kernel / mtd1 rootfs / mtd2 fastboot suspend image / mtd3 rootfs_data overlay).
The two scripts describe two build configurations; which indices are live on this
unit depends on the actual kernel `mtdparts`/cmdline, which is **not** statically
pinned here (the map is `cmdlinepart`-driven — kernel string `cmdlinepart.mtdparts`,
`mtdparts=`). Treat the mtd0–mtd6 table as the documented NAND geometry and the index
roles as **PROVISIONAL** pending the actual boot cmdline.

---

## 4. Boot and overlay model — PROVISIONAL

- Kernel boots with `rdinit=/etc/preinit`; `/etc/preinit` takes the
  `icatchtek_optimize_boot=1` fast path, which starts `systemipcd`, `AbilityWiFi`,
  the BT init, and `ampmount` for disks B/C/H, then `exit 0` — i.e. it bypasses the
  normal OpenWrt `preinit_mount_root` hooks.
- Writable overlay: `icatchtek_mount_root.sh`'s `icatchtek_mount_root_prepare`
  mounts a **5 MB tmpfs** at `/overlay` (the persistent UBIFS branch is commented out,
  tagged `#AB_modified`), then an `overlayfs` (lowerdir=`/` RO squashfs,
  upperdir=`/overlay/upper`). The net effect in the as-shipped scripts is that
  **runtime changes to this Linux rootfs are volatile** (tmpfs upper, lost on reboot).

**Why PROVISIONAL:** the fast path in `preinit` `exit 0`s before the overlay setup is
reached on the code path shown, so whether `icatchtek_mount_root` runs at all in the
shipping boot — and therefore whether `/` is a RO squashfs with a tmpfs overlay or a
plain RO squashfs — is not fully pinned statically. Either way the upper layer is
**not persistent** in these scripts. Confirming the exact live mount requires the
boot cmdline or an on-device `/proc/mounts` (runtime evidence, not in scope).

---

## 5. Update / upgrade mechanisms — CONFIRMED (no signature on the Linux paths)

Three distinct update surfaces appear in the rootfs:

1. **iCatch custom kernel swap** — `/etc/upgrade.conf`: reads `/proc/icatch_upgrade`
   (a kernel-driver node); if it names a new image ≠ `/boot/uImage`, it does
   `dd bs=512 if=$UPGRADE_RET of=$BOOT_IMAGE conv=sync` (`BOOT_IMAGE=/boot/uImage`)
   and writes `NULL` back. No signature/hash check in the script.
2. **OpenWrt sysupgrade** — `/lib/upgrade/platform.sh` `platform_check_image`
   validates only a **4-byte board magic** (`spca6350`→ASCII `"6350"` = `36333530`,
   `spca6550`→`"6550"`); **no cryptographic signature**. It has **no case for
   `spca6500`**, and `icatchtek_board_name()` falls back to `generic` on this board,
   so it returns *"Sysupgrade is not yet supported on generic"* — i.e. the OpenWrt
   sysupgrade path is effectively **inactive** here.
   `platform_do_upgrade` ultimately calls `/sbin/upgrade -u <img>` (the `upgrade`
   binary itself is not present in this rootfs; `/sbin/upgraded` and `/lib/upgrade/`
   scripts are).
3. **Reference BSP updater** — `/usr/scripts/upgrade.sh` wgets
   `ftp.icatchtek.com/upgrade/upgrade-1.0.0.tar` (hardcoded creds `bsp`/`bsp@ic`) and
   runs `upgrade -u`. Almost certainly an **iCatch reference-BSP leftover**, not a
   Fujifilm production path (DETECTED; do not treat as a live Fujifilm endpoint).

**Bearing on H4 (container trailer):** these are the *Linux-subsystem* update paths
and carry no signature. They say nothing about the `0x500` trailer on the whole
`FPUPDATE.DAT`, which remains the separate, still-open H4 question.

`/lib/upgrade/nand.sh` is stock OpenWrt NAND sysupgrade (UBI `rootfs`/`rootfs_data`,
CI_UBIPART=`ubi`); `/etc/partitions/prepare_ubifs.sh` creates
`/mnt/extend/.RECOVERY/{KERNEL,OTHERS}` directories — an in-filesystem "recovery" copy
area for the *upgrade* flow, not a pre-main boot selector.

---

## 6. Dual-OS IPC bridge (Linux ↔ ThreadX) — CONFIRMED (mechanism), semantics PROVISIONAL

- `libdualosipc.so.1` exports `DualosIpc_ChannelInit/Connect/DeInit`; `systemipcd`
  builds Cmd/Ctrl channels (`LinuxSystemipcd_CmdChannelInit`,
  `…CtrlChannelServerCB`) and reacts to IRQ signals — the inter-core control plane.
- `ampmount` is a **FUSE client** (`ampFscOpen/GetAttr/Mknod/Flush/FuncReq/…`) that
  proxies POSIX file ops over the IPC to an **AMPFS server on the ThreadX side**
  (string: *"the AMPFS server version(%d.%d.%d) is too old, please update FW"*), and
  mounts the shared disks by letter (`-o disk=[A/B/C/D/…]`; preinit mounts B, C, H to
  `/media/disk{b,c,h}`). `iAMW_Os_MountDiskEx`/`UnmountDiskEx` appear in `systemipcd`.

This is the concrete channel between the connectivity OS and the camera core, and it
maps the Linux-visible disk letters onto the same `A:`/`B:`/… volume namespace the
ThreadX storage controller serves (items 29–30, 35). It is a strong lead for the
host-ingress question (H12), but the **wire protocol, command set, and whether it can
convey executable bytes are UNKNOWN** from strings alone.

---

## 7. What this does and does not change

**Does not change the two headline verdicts.** Replacement-byte RAM execution (H12)
and independent cold recovery (H13) remain **UNKNOWN**. Everything here is the AMP
*secondary* (Linux) subsystem; the execution/recovery questions hinge on the ThreadX
core and on artifacts (U-Boot, boot ROM, full flash) not contained in `FPUPDATE.DAT`.

**What it adds:**
- A concrete, named earlier-stage artifact and acquisition target (U-Boot/env/header,
  NAND mtd0–mtd3) for H13 — converts "need earlier-stage bytes" into a specific dump.
- The full connectivity-OS **modification surface** (squashfs rootfs, volatile overlay,
  unsigned Linux update paths) for H12.
- The **dual-OS IPC / AMPFS** bridge as the real Linux↔ThreadX channel.
- Platform confirmation (SPCA6500) from the OS target name.

---

## 8. Canonical disposition after T-124 (2026-11-15)

The original proposed deltas were independently validated with the corrections recorded
in T-124 §9/F36 and processed by the research lead in Notion; the frozen Markdown
ledgers were intentionally not edited.

- **Notion Finding #53:** SPCA6500 platform family confirmed from the Linux kernel and
  OpenWrt target `spca6500/SBC`, independent of package marking. Exact die/variant
  (`V50A`/`V50AS`) remains unresolved.
- **Notion Finding #54:** NAND partition map (§3), CONFIRMED as documented geometry;
  live index-role assignment PROVISIONAL (competing RAWC scheme and `cmdlinepart`).
- **Notion Finding #55:** the three enumerated Linux-subsystem update scripts contain
  no cryptographic-signature verification in their stated static scope; sysupgrade is
  inactive on this board (`generic` fallback). This is not a universal driver/bootloader
  absence claim and does not resolve the `FPUPDATE.DAT` trailer (H4).
- **Notion H8:** the INCONCLUSIVE decompression sub-clause is closed for these two
  regions; H8 otherwise remains resolved-for-two-regions/open-elsewhere.
- **Notion H13:** mtd0–mtd3 is recorded as a concrete earlier-stage acquisition target
  (T-126 planning), not as independent recovery evidence. H13 remains UNKNOWN.
- **Notion H12:** AMPFS/DualosIPC is recorded as a separate Linux↔ThreadX channel and
  host-ingress lead; detailed framing remains T-075/F43 and T-125 owns file-operation
  semantics. No end-to-end replacement-byte execution is established; H12 remains UNKNOWN.

---

## 9. Reproduction

Canonical independently validated entry point (re-materializes only the two approved
slices into its external task directory, verifies hashes and fail-closed provenance):

```sh
python3 tests/t124-linux-rootfs.py   # 186 PASS, exit 0
```

Original investigator commands retained below for comparison:

```sh
# (owner approval required to materialize the two slices)
python3 - <<'PY'
import hashlib
d=open("firmware/original/2.00/FPUPDATE.DAT","rb").read()
for a,b in [(0x82C3D20,0x84C0D90),(0x86C3D20,0x8FD2820)]:
    print(hex(a),hashlib.sha256(d[a:b]).hexdigest())
PY
# kernel
python3 - <<'PY'
import zlib
zi=open("firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin","rb").read()
open("/tmp/vmlinux_raw.bin","wb").write(zlib.decompressobj(31).decompress(zi[0x3193:]))
PY
strings /tmp/vmlinux_raw.bin | grep -m1 "Linux version"
# rootfs (Homebrew squashfs / unsquashfs 4.7.5)
unsquashfs -d /tmp/rootfs firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
cat /tmp/rootfs/etc/partitions/partitions.sh
cat /tmp/rootfs/etc/openwrt_release
```
