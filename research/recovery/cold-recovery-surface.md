# Cold-recovery surface (H13) — Linux-subsystem evidence

**Task:** assess independent cold recovery (H13) using the evidence category that
the prior H13 investigation (T-031…T-066, two ThreadX slices + public docs) never
had: the decompressed 2.00 Linux subsystem (kernel `vmlinux_raw.bin` + OpenWrt
SquashFS rootfs). Builds on `research/firmware-format/linux-rootfs.md` §3/§5/§7.

**Status:** investigative report; findings graded. Does not edit single-writer
files; proposed H13 deltas in §7.

**Date:** 2026-11-13. **Scope:** 2.00 only. Read-only, static: `strings`/`grep`
over the already-decompressed kernel and `unsquashfs`'d rootfs in the session
scratchpad. Nothing executed; no device interaction; no new extraction.

## 1. What "cold recovery" means on this SoC

The X half is a dual-core AMP iCatch SPCA6500: **CPU0 runs the ThreadX camera
main**, **CPU1 runs the OpenWrt/Linux connectivity OS** (`confirmed.md` item 18 /
H9c; `linux-rootfs.md` §2). Boot order is BootROM → ThreadX (CPU0) → ThreadX
brings up the Linux secondary core (AMP). **Independent cold recovery (H13)** means
un-bricking without a working installed main — i.e. a path that runs when the
ThreadX main and/or the normal boot chain is broken. A warm path that presumes the
device still boots does **not** satisfy H13.

## 2. Boot cmdline is U-Boot-supplied — CONFIRMED (from the kernel)

`vmlinux_raw.bin` (Linux 3.18.11, `linux-rootfs.md` §2) contains
`cmdlinepart.mtdparts`, `mtdparts=`, `bootargs`, `console=`, `root=`,
`rootfstype=`, `rdinit=/etc/preinit`, `ubi.mtd`, and
*"Please append a correct root= boot option"*. The partition table is therefore
**potentially `cmdlinepart`-driven; the live mtd layout and its source
remain UNKNOWN without runtime bootargs and earlier-stage evidence**. This supports
(rather than verifies) the `linux-rootfs.md` §3 caveat: the mtd0–mtd6 vs "RAWC" index roles are
set by U-Boot's environment (mtd1), which is **not in `FPUPDATE.DAT`**.

Also present: `spca6500_fastboot_memory_base`, `fastbootmem=` — a Linux fastboot
(hibernation-image / suspend-resume) mechanism, the secondary-core peer of the CPU1
fastboot context-restore found on the ThreadX side (`confirmed.md` item 38). It is a
resume optimization, not a recovery path.

## 3. Linux-side recovery levers — all WARM (presume a bootable device) — CONFIRMED

| Lever | What it is | Cold-recovery? |
|---|---|---|
| OpenWrt `sysupgrade` (`/lib/upgrade/platform.sh`) | 4-byte board-magic check only, **no `spca6500` case** → returns "not yet supported" | **Inactive** here (`linux-rootfs.md` §5) |
| iCatch kernel swap (`/etc/upgrade.conf`) | reads `/proc/icatch_upgrade`; `dd` new image → `/boot/uImage`; unsigned | Warm: runs under a booted Linux |
| `.RECOVERY` staging (`prepare_ubifs.sh`) | creates `${RESERVE}/.RECOVERY/{KERNEL,OTHERS}`, mounts the **Kernel UBI partition** for the upgrade flow; Reserve mount is commented out | Warm: upgrade restore area, presumes boot |
| Reference BSP updater (`/usr/scripts/upgrade.sh`) | wgets `ftp.icatchtek.com` (BSP leftover) | Warm; not a Fujifilm path |

**No U-Boot environment lever from Linux — CONFIRMED (absence):** the rootfs has
**no `/etc/fw_env.config` and no `fw_printenv`/`fw_setenv` binaries**. Stock Linux
userspace cannot read or rewrite the U-Boot environment, so boot behavior cannot be
reconfigured from within the connectivity OS. `/boot` is empty in the SquashFS — the
kernel lives in its own UBI partition mounted at runtime, not in the rootfs image.

**Conclusion (§3):** every Linux-visible "recovery" structure assumes the device
already boots. None survives a corrupted bootloader or ThreadX main. The Linux
subsystem offers a modification surface (unsigned update paths) but **no cold-recovery
path**.

## 4. Where cold recovery actually lives — and why it's still gated

The only cold-recovery-capable components are **upstream of both OSes**:
- **RSV_Header (mtd0), U-Boot_Env (mtd1), U-Boot (mtd3)** on NAND — present on the
  device, **absent from `FPUPDATE.DAT`** (`linux-rootfs.md` §3; package carries only
  zImage + SquashFS + the two ThreadX reset images, item 31).
- **The iCatch SPCA6500 BootROM** — not in any owned artifact; public V50A boot/
  recovery documentation is exhausted (T-064) and FCC boot/security exhibits are
  permanently confidential (H12 roadmap).

Whether U-Boot (mtd3) exposes a reachable recovery mode (UART console, TFTP/USB/SD
autoboot) is **UNKNOWN** — it requires the mtd3 image, which we do not have. Whether
the BootROM has a USB download/ISP mode is **UNKNOWN** — the candidate host-side
artifact is iCatch `FRM.exe` (T-066 Gate C, owner to obtain for static analysis only).

## 5. Full NAND readback — candidate evidence, not a safety guarantee

A **verified full raw NAND readback including OOB/spare and bad-block/ECC metadata**
could provide missing earlier-stage bytes and a potential restore baseline. It is
**not an un-brick safety net by itself**: recovery also requires a separately
established, executable restoration procedure that works without intact main
firmware. The Linux rootfs includes competing partition maps; mtd0–mtd3 role
assignments are provisional pending live boot/layout evidence.

Acquisition is a separate, owner-approved physical procedure with risk. Passive
boot logging may be a lower-impact first evidence source, depending on validated
hardware access; neither is authorized here. See `nand-dump-plan.md` for options.

## 6. Net effect on H13

Prior state: cold recovery UNKNOWN, gated on an unavailable earlier-stage artifact.
This pass does not promote H13 to PROVISIONAL, but it **sharpens the UNKNOWN into a
precise, acquirable target and rules out the Linux-userspace alternatives**:
- Ruled out (CONFIRMED): any cold-recovery lever inside the shipping Linux subsystem
  (sysupgrade inactive; other paths warm; no U-Boot-env tooling).
- Candidate missing evidence: true early-stage boot selection, NAND layout, and BootROM
  behavior. A verified dump might inform analysis but is **not** recovery by itself.
- Still UNKNOWN (needs the acquired artifact): a reachable U-Boot recovery mode; a
  BootROM USB download mode.

## 7. Proposed deltas for the research-lead (not applied)

- **hypotheses.md H13:** record (CONFIRMED) that the shipping Linux subsystem contains
  **no** cold-recovery path — sysupgrade inactive for `spca6500`, the iCatch kernel-swap
  and `.RECOVERY` flows are warm (presume a booted device), and there is no
  `fw_printenv`/`fw_setenv`/`fw_env.config` to reconfigure U-Boot from Linux; kernel
  cmdline is U-Boot-supplied (`cmdlinepart`). Keep H13 **UNKNOWN**, now gated
  specifically on a NAND readback of **mtd0–mtd3** (U-Boot/env/header) + BootROM docs.
- **README / roadmap proposal:** evaluate approved passive boot evidence and/or a full
  raw NAND readback as candidate acquisition steps, not mandatory hardware work;
  require a separately validated restore procedure before claiming un-brick safety.
- **confirmed.md:** the kernel cmdline is `cmdlinepart`-driven (U-Boot-supplied
  `mtdparts`/`bootargs`), so the mtd index-role assignment stays PROVISIONAL pending
  the live boot cmdline (reinforces `linux-rootfs.md` §3).

## 8. Reproduction

```sh
SP=<session scratchpad>   # holds vmlinux_raw.bin and rootfs/ from linux-rootfs.md §9
strings -n 6 "$SP/vmlinux_raw.bin" | grep -iE 'mtdparts|bootargs|console=|root=|rdinit|fastboot|cmdlinepart'
ls "$SP/rootfs/etc/fw_env.config" "$SP/rootfs"/{s,usr/s,usr/}bin/fw_* 2>/dev/null   # absent
ls "$SP/rootfs/boot"                                                                 # empty
sed -n '1,60p' "$SP/rootfs/etc/partitions/prepare_ubifs.sh"
```
