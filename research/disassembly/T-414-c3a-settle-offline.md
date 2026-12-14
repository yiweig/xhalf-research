# T-414 — the four offline C3a settle items

**Task:** T-414 (Linear `XHF-655`). **Role:** `disassembly-analyst` (continuing session).
**Date:** 2026-12-13. **Mode:** offline, read-only; descriptive mapping only — no design,
no build, no live work. No firmware bytes are persisted. The three live items from T-413
remain owner-gated (Tier 3).

**The four items (from T-413's settle-list).**
1. `libdualosipc` SHM decode: `DualosIpc_GetRequestShmBuffer` / `DualosTunnel_Phy2VirtMmap`
   + the kernel `/dev/sharemem`, `/dev/kmem`, `/dev/icatmem` layout.
2. The `+0x80` Result-byte writer in the WiFi reply parser before the `0xF902` send.
3. The data-abort handler `0x40001E40`: log / panic / reset.
4. The rootfs mount type: `/etc`'s mount (SquashFS read-only vs overlay/UBIFS).

**Verdict in one line.** (1) The DualosIpc **request buffer is in the iCatos 896 MiB
memory (PA `0x40000000 + offset`), not the 4 MiB sharemem** — the receive path proves the
base via `Phy2VirtMmap`; the 4 MiB sharemem is the separate `/dev/sharemem` window
(`0x7FC00000`, RW). The offset **field** is pinned; its numeric value is the runtime
`ipcAlloc` ioctl `0x8208` result. (2) The `+0x80` Result byte is written **ThreadX-side**
by the WiFi relay, not by Linux directly; the exact relay store is the named UNKNOWN.
(3) A CPU0 permission fault reaches `[FATAL]dead`; a repeated fault logs
`[FATAL]multiple faults` and **spins forever** — no automatic reset, recovery is a power
cycle. (4) The visible rootfs overlay uses a **5 MiB tmpfs upper**; the persistent UBIFS
overlay is disabled, so a Linux page-cache write to `/etc/.bpub.pem` cannot persist under
that script. All four are scoped with grades in §6.

---

## 1. Provenance and tooling

| Item | Value |
|---|---|
| `libdualosipc.so.1.0.0` | `…/usr/lib/libdualosipc.so.1.0.0`, 34,620 B, SHA-256 `27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa` |
| `libipc_core.so` | `…/lib/libipc_core.so`, 9,204 B, SHA-256 `f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5` |
| APP slice | `…/main-app_0x8FE3D20-0x9E1C120.bin`, 14,910,464 B, SHA-256 `80350bd2…d923`; `VA = 0x40000000 + slice_offset` |
| zImage | `…/zimage_0x82C3D20-0x84C0D90.bin`, 2,084,976 B, SHA-256 `877dc1b0…5118`; Image 3,486,368 B / `d3e1cfb1…` (in memory; T-413 manifest `377b45d0…`) |
| Mount script | `etc/partitions/icatchtek_mount_root.sh`, SHA-256 `2eb222d8d177abc9969570d759f12d68d4cdf76f4597883a5645b593fc932487` |
| `etc/preinit` | SHA-256 `84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924` |
| `etc/init.d/done` | SHA-256 `7e5e066829bf1167a752c9e36eb9089cb2348bdfba23ab57f88e4a478fa30efa` |
| `prepare_ubifs.sh` | SHA-256 `cbaae249d6a0424804a5a29c1ce731fdf10a677dec13e9bae289454357de02d9` |
| Script | `scripts/disassembly/t414_c3a_settle.py`, SHA-256 `4af460059f201c8919fef973bc7d7c3847c789b0d94a4c956fea784499f7487e`; **26/26 checks PASS**, **20/20 byte/text mutants caught**; two runs byte-identical |

```sh
.venv/bin/python3 scripts/disassembly/t414_c3a_settle.py            # 26 checks, exit 0
.venv/bin/python3 scripts/disassembly/t414_c3a_settle.py --self-test # 20 mutants, exit 0
```

All ranges are end-exclusive. Library VAs are file offsets (first PT_LOAD vaddr 0); the
APP uses `VA − 0x40000000 + 0x8FE3D20`; the kernel Image uses `VA − 0x90008000`.

---

## 2. Item 1 — the SHM / request-buffer layout

**Answer: the DualosIpc request buffer lives in the iCatos 896 MiB memory at PA
`0x40000000 + offset`, not in the 4 MiB sharemem; the offset field is pinned, the numeric
value is runtime.**

### 2.1 The library layout

| Fact | VA | Evidence |
|---|---|---|
| `DualosIpc_GetRequestShmBuffer(channel)` | `0x54AC` | returns `[channel+0x58]` (`0x54F4 ldr r3,[r3,#0x58]`, `0x5500 mov r0,r3`); `channel==0` → `puts` + 0 (`0x54C8`) |
| Client handle | `channel+0x50` | `DualosIpc_ClientInit` `0x5268`/`0x5270`/`0x5278 bl ipcAlloc` |
| Server handle | `channel+0x40` | `DualosIpc_ServerInit` `0x4784 add r3,#0x40`/`0x4790 bl ipcAlloc` |
| `ipcAlloc` handle | `+0` offset, `+8` mapped VA, `+0xC` size | `0x15E4 movw r1,#0x8208`; `0x15F8 bl ioctl`; `0x1640`/`0x1648`/`0x1658`/`0x165C` |
| Send | memcpy to `[channel+0x58]`; descriptor carries `[channel+0x50]` | `0x56A4 ldr r2,[r3,#0x58]`; `0x56B8`; `0x56CC bl memcpy`; `0x576C`/`0x5770 ldr r3,[r3,#0x50]` |
| Sequence counter | `[channel+0x60]` | `0x56E4`/`0x56F0` |

`ipcAlloc` opens `/dev/kmem` and calls ioctl `0x8208`; the ioctl returns the offset and the
library maps it with `mmap`. The handle is a 0x10-byte struct at `channel+0x50`/`+0x40`;
`DualosIpc_GetRequestShmBuffer` returns the handle's `+8` (mapped VA).

### 2.2 The base is iCatos, not the 4 MiB sharemem

`DualosTunnel_Phy2VirtMmap(offset)` (`0x160C`) calls `ipcIcatmemMap()` (`0x1638`, PLT
`0x1394`) and computes:

```
virt = (icatmem_base - 0x40000000) + offset     # 0x167C add #0xc0000000; 0x1684 add
```

`ipcIcatmemMap` (`libipc_core 0x14A0`) opens `/dev/icatmem`, ioctic 0x8207 (icatos size),
and `mmap(0x40000000, size, RW, MAP_SHARED, fd, 0)` (`0x152C mov r0,#0x40000000`). So the
base is the **iCatos window at PA 0x40000000**.

The receive path proves the offset base:

| VA | Word | Meaning |
|---|---|---|
| `0x2028` | `E51B3020` | `ldr r3,[fp,#-0x20]` (message) |
| `0x202C` | `E593300C` | `ldr r3,[r3,#0xC]` (request offset) |
| `0x2030` | `E1A00003` | `mov r0,r3` |
| `0x2034` | `EBFFFCA0` | `bl 0x12BC` = `DualosTunnel_Phy2VirtMmap` |
| `0x2038` | `E50B0028` | store the VA |
| `0x2044`/`0x2048` | `E30E3F11`/`E34A3BCD` | `movw/movt 0xABCDEF11` — the magic checked at the mapped VA |

So the request offset is relative to **PA 0x40000000** (iCatos), not `0x7FC00000`.

### 2.3 The 4 MiB sharemem is a separate window

`ipcSharememMap` (`libipc_core 0x183C`) opens `/dev/sharemem` (`0x1848` mode 2) and
`mmap(0x7FC00000, size, PROT_READ|WRITE, MAP_SHARED, fd, 0)` (`0x18C0 ldr r0,=0x1918`;
`0x1918 = 0x7FC00000`; `0x18C4 mov r2,#3`; `0x18CC mov r3,#1`). `ipcSharememSize`
(`0x1794`) uses ioctl `0x820A`; `icatmem` uses `0x8207`. `DualosIpc_GetShareMemoryInfo`
(`0x5F90`) returns a base/size derived from the sharemem map (`+/-0x400000`); that is a
**control/aux** view, not the DualosIpc request buffer. The 0x70-byte mailbox message path
(`ipcMsgSend`/`ipcResRecv`) uses the mailbox at `0xF1002000` (T-130), not the DualosIpc
request buffer.

**Premise correction.** T-413's material said the Linux→ThreadX request/reply buffer
offsets were "inside the 4 MiB sharemem". The held bytes **do not support** that for the
DualosIpc request buffer: the offset base is the iCatos window (`Phy2VirtMmap`), while the
4 MiB sharemem is the `/dev/sharemem` window. Both the iCatos window
(`0x40000000..0x78000000`) and the sharemem (`0x7FC00000..0x80000000`) are AP=001 (PL1 RW)
in the APP L1; both are writable from CPU0. The key/process memory (`0x78000000..0x7FC00000`)
remains AP=101 (PL1 RO), as T-413 found.

### 2.4 The numeric offset

`DualosIpc_ChannelSend` puts `[channel+0x50]` (the `ipcAlloc` offset) into the message
descriptor; the peer maps it with `Phy2VirtMmap`. The **offset field is pinned**; its
**numeric value is the ioctl 0x8208 allocator's runtime return**, not a compile-time
constant. The `kmem` ioctl `0x8208` allocator/first-fit order is not resolved from the held
kernel image (no `0x8208` constant in the image; the `kmem` fops ioctl pointer is not
pinned). The named missing fact: the `kmem` ioctl `0x8208` handler or a live dump of
`[channel+0x50]`/`[channel+0x58]` and `[channel+0x5C]`.

Grade: **CONFIRMED** for the layout, the iCatos base and the sharemem distinction;
**UNKNOWN** for the numeric offset (runtime allocator). The request/reply buffer is **not**
in the 4 MiB sharemem; the premise is corrected.

---

## 3. Item 2 — the `+0x80` Result-byte writer

**Answer: ThreadX-side, in the WiFi relay before the `0xF902` send; the Linux side writes
the IPC SHM, not `0x413CA0D0` directly. The exact relay store is the named UNKNOWN.**

| Fact | VA | Evidence |
|---|---|---|
| `0xF902` receiver | `0x405B80E0` | `ldr r4,[r7,#8]`; `0x405B8110 ldrb r3,[r4,#0x80]`; `0x405B8120 bl 0x404CA330` |
| Notify | `0x404CA330` | reads `[r0+0x80]`, normalizes (`adds`/`movne`), posts `0xFC000200` via `0x4006F330` |
| 0xF902 ID stub | `0x405FE248` | `movw r0,#0xF902`; mapper branch `0x405FD574 -> 0x405FE248` |
| Struct | `0x413CA050` | ThreadX/iCatos RAM; `+0x80` = `0x413CA0D0`; `+0x56` OTA path; `+0xD8/+0xDC` start result |

The writer is **not** the Linux side: the AbilityWiFi verifier writes the IPC SHM (the
iCatos/sharemem window), and the ThreadX WiFi relay derives the `Result` byte and stores
it at `struct+0x80` before sending `0xF902`. The struct is inside the ThreadX/iCatos
partition (`0x40000000..0x78000000`, AP=001 RW), not the Linux RO window.

The exact store is not individually named: the mapper function (`0x405FB7F4`, containing
`0x405FD574`) has **no direct `BL`/`BLX(imm)` caller** (it is invoked through a
function-pointer/queue path), and the `+0x80` store is not a direct `strb [base,#0x80]` at
any of the literal-pool base loads. The named missing fact: the mapper's caller / the WiFi
receive callback that fills the struct before `0xF902`.

**Semantics.** `Result != 0` → the notify posts `1` → the APP treats `1` as failure
(`0x40584034 moveq` only clears `r4` on `payload==0`). `Result == 0` → `0` → verified. The
start result is `[+0xD8]/[+0xDC]` (return 1 iff both zero).

Grade: **CONFIRMED** for the receiver/notify/semantics; **UNDETERMINED** for the exact
relay store (ThreadX-side, not Linux-side; the mapper caller is the named gap).

---

## 4. Item 3 — the data-abort handler `0x40001E40`

**Answer: it logs `[FATAL]dead`, runs dead callbacks/dumps, and on a repeated fault logs
`[FATAL]multiple faults` and spins forever; no automatic reset. Recovery is a power
cycle.**

| Stage | VA | Evidence |
|---|---|---|
| Vector | `0x40000010` | `EA0000A6` → `0x400002B0` (saves state, CP15 DFSR/DFAR, switches to SVC) |
| Fatal handler | `0x40001E40` | `E92D47FF`; calls `[+0x24]` callback; logs `[FATAL]dead` (`0x40001EA0` → `0x40ADA3E6`); runs `deadCb[%u]` callbacks |
| Fault flag | `0x40E37C00+0x30` | `0x40001E44`/`0x40001E68`/`0x40001E8C`; first fault (byte 0) → set 1, log, callbacks |
| Second fault | `0x40002084`/`0x4000208C` | `[FATAL]multiple faults` (`0x40ADA472`); `EAFFFFFE` = `b .` — **infinite loop** |
| CodeSentry dump | `0x4000205C` | `bl 0x400052D8` (T-364's status/dump) |

A permission fault on a CPU0 write to the Linux window (AP=101 RO, T-413) enters this
handler. The first fault logs and attempts the callback/cleanup path; the retry of the
faulting instruction faults again, hits the `r7 != 0` branch, logs `[FATAL]multiple
faults`, and **spins** at `0x4000208C`. There is no evidence of an automatic reset or
watchdog recovery in this path. A power cycle clears the volatile state; the fault itself
does not persist anything (the write did not occur).

Grade: **CONFIRMED** for the `[FATAL]dead`/`[FATAL]multiple faults`/`b .` path;
**PROVISIONAL** for the first-fault return/cleanup semantics (the handler is a large
registered-callback chain); **UNKNOWN** for the exact watchdog behavior on a real hang.

---

## 5. Item 4 — the rootfs mount type

**Answer: the visible rootfs overlay (`icatchtek_mount_root.sh`) uses a 5 MiB tmpfs upper;
the persistent UBIFS overlay is disabled. `/etc/.bpub.pem` is chmod 0444. A Linux
page-cache write cannot persist through this overlay; the actual runtime mount is
boot-path dependent.**

| Fact | Evidence |
|---|---|
| `/overlay` is tmpfs | `icatchtek_mount_root.sh` `icatchtek_mount_root_prepare`: `#AB_modified`; `mount -t tmpfs -o size=5M tmpfs ${MTD_ROOTFS_DATA_MOUNT_POINT}` |
| Overlay | `mount -t overlay overlayfs:/overlay -n -o lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work /mnt` |
| Root mode | `grep "rootfstype=squashfs" /proc/cmdline` → `rootfs_type=squashfs` else ramfs; `pivot_root /mnt /mnt/rom` for squashfs |
| UBIFS overlay disabled | the `ubiattach`/`icatchtek_mount_ubifs` calls in `icatchtek_mount_root_prepare` are **commented**; `#AB_modified` mounts tmpfs instead; the only uncommented `icatchtek_mount_ubifs` is in the **recovery** path |
| UBIFS elsewhere | `prepare_ubifs.sh` mounts UBIFS at `${KERNEL_PARTITION_INDEX}`/`${KERNEL_MOUNT_POS}` and (commented) `${RESERVE_PARTITION_INDEX}`, not `/overlay` |
| File mode | `etc/preinit` fast path `chmod 0444 /etc/bpub.pem` |
| Fast path | `icatchtek_optimize_boot=1` … `exit 0`; the standard `mount_root` is bypassed; `icatchtek_mount_root.sh` invocation is commented in `etc/preinit` and `etc/init.d/done` |

The visible script therefore supports **SquashFS/ramfs lower + tmpfs upper** (volatile), not
a persistent UBIFS overlay. A raw page-cache write to `/etc/.bpub.pem` would be to a
read-only lower file or a tmpfs page; neither is written back to NAND. Persistence would
require the disabled UBIFS overlay or a direct write to a UBIFS-mounted partition (the
reserve/kernel partitions), neither of which is the `/etc` path under this script.

The **actual runtime mount** is boot-path dependent: the fast path exits before the
standard `mount_root`, and the `icatchtek_mount_root.sh` invocation is commented. The held
bytes do not prove which path the retail boot takes (the kernel `rootfstype=squashfs` may
be added by the bootloader). Grade: **CONFIRMED** for the script's modes and the disabled
UBIFS overlay; **PROVISIONAL** for the actual `/etc` mount; **UNKNOWN** if another init
path mounts UBIFS at `/overlay`.

---

## 6. Claims and grades

| ID | Claim | Verdict |
|---|---|---|
| T414-C1 | Provenance: libs, rootfs scripts, APP, zImage, T-413 manifest | **PASS** |
| T414-C2 | `GetRequestShmBuffer` returns `[channel+0x58]`; client handle `+0x50`, server `+0x40` | **PASS** |
| T414-C3 | `ipcAlloc` ioctl `0x8208`: handle+0 offset, +8 VA, +0xC size; `ChannelSend` descriptor carries the offset | **PASS** |
| T414-C4 | The request offset base is the **iCatos** PA `0x40000000` (`Phy2VirtMmap`), not the 4 MiB sharemem | **PASS** (premise correction) |
| T414-C5 | The 4 MiB sharemem is the `/dev/sharemem` window at VA `0x7FC00000`, RW, MAP_SHARED; ioctl `0x820A` | **PASS** |
| T414-C6 | The numeric request offset is the runtime ioctl `0x8208` result; the field is pinned, the value is not | **PASS** (field) / **UNKNOWN** (value) |
| T414-C7 | The `+0x80` Result byte is ThreadX-side; the `0xF902` receiver/notify/post semantics are as mapped | **PASS**; the exact relay store **UNDETERMINED** |
| T414-C8 | A CPU0 permission fault reaches `[FATAL]dead`; a repeated fault logs `[FATAL]multiple faults` and spins; no automatic reset | **PASS**; first-fault cleanup PROVISIONAL |
| T414-C9 | The visible rootfs overlay upper is a 5 MiB tmpfs; the persistent UBIFS overlay is disabled; `/etc/.bpub.pem` is chmod 0444 | **PASS** |
| T414-C10 | A Linux page-cache write to `/etc/.bpub.pem` cannot persist through the visible overlay; persistence needs the disabled UBIFS path or a direct NAND write | **PASS** (visible script) / the actual mount **PROVISIONAL** |

---

## 7. Mutants (byte/text; Failure X116)

20 mutants, each makes its named check fail; no arithmetic tautology.

| # | Target | Mutation | Check |
|---|---|---|---|
| M1 | `0x54F4` | request VA `+0x58` → `+0x5C` | S1 |
| M2 | `0x5268` | client handle `+0x50` → `+0x54` | S2 |
| M3 | `0x15E4` | ioctl `0x8208` → `0x8209` | S3 |
| M4 | `0x56B8` | request `+0x58` → `+0x5C` | S4 |
| M5 | `0x1918` | sharemem base `0x7FC00000` → `0x7FC00010` | S5 |
| M6 | `0x1638` | retarget `ipcIcatmemMap` | S6 |
| M7 | `0x17DC` | sharemem size ioctl `0x820A` → `0x820B` | S7 |
| M8 | `0x5770` | offset `+0x50` → `+0x54` | S8 |
| M9 | `0x2034` | retarget `Phy2VirtMmap` | S9 |
| M10 | `0x405B8110` | Result `+0x80` → `+0x7C` | R1 |
| M11 | `0x404CA374` | `0xFC000200` → `0xFC000201` | R2 |
| M12 | `0x405FE248` | `0xF902` → `0xF903` | R3 |
| M13 | `0x40584034` | `moveq` register | R5 |
| M14 | `0x40000010` | data-abort vector target | F1 |
| M15 | `0x4000208C` | `b .` → nearby | F3 |
| M16 | `0x40002154` | fault flag base `0x40E37C00` → `0x40E37C01` | F4 |
| M17 | `etc/preinit` | `chmod 0444 /etc/bpub.pem` → `XX` | M3 |
| M18 | `etc/preinit` | `icatchtek_optimize_boot=1` → `XX` | M3 |
| M19 | mount script | `mount -t tmpfs -o size=5M tmpfs` → `XX` | M1 |
| M20 | mount script | `#AB_modified` → `XX` | M2 |

Result: **20/20 caught**; default **26/26 checks PASS**.

---

## 8. Scoped negatives and blind spots

1. **The numeric `ipcAlloc` offset is runtime.** The field is `[channel+0x50]`; the value
   comes from the `/dev/kmem` ioctl `0x8208` allocator, which is not resolved from the
   held kernel image. A live dump of the channel handle would pin it.
2. **The exact `+0x80` relay store is ThreadX-side but not individually named.** The
   mapper function has no direct caller; a function-pointer/queue path fills the struct.
3. **The first-fault cleanup path** (`0x40001E90`–`0x400020B0`) is a large registered-
   callback chain; the `[FATAL]multiple faults` hang is certain, the cleanup/return
   semantics are PROVISIONAL.
4. **The actual `/etc` mount is boot-path dependent.** The fast path exits before the
   standard `mount_root`; the `icatchtek_mount_root.sh` invocation is commented. The held
   bytes show the available modes and the disabled UBIFS overlay, not the runtime choice.
5. **The 4 MiB sharemem's own buffer layout** (`ipcMsgSend`/`ipcResRecv`, the `+/-0x400000`
   `GetShareMemoryInfo` view) is not the DualosIpc request buffer; its exact offsets are
   outside this item.
6. **The library's `ipcMsgSend`/`ipcResRecv`** (libipc_core) were not disassembled here;
   T-130 maps the mailbox `0xF1002000` 0x70-byte path. The `DualosIpc` request buffer is
   the iCatos-offset buffer, not the mailbox payload.

---

## 9. Single best next experiment

**Offline and smallest: decode the `kmem` fops ioctl `0x8208` handler** in the kernel
Image (the `kmem` fops table / its ioctl pointer) to pin the `ipcAlloc` allocator's first
offset and the request/reply buffer sizes. That closes the numeric-offset UNKNOWN without
a live step. If the handler cannot be resolved (the `kmem` fops ioctl pointer is not
pinned), the fallback is a **live read-only dump** of the channel handle
`[channel+0x50]/+0x58/+0x5C` after a verify start (Tier 3; owner's call).

The other live items from T-413 remain owner-gated: the Linux-window PEM scan, the
payload read primitive/timing, and the CodeSentry runtime masks.

---

## 10. Artifacts

| Artifact | Path |
|---|---|
| This report | `research/disassembly/T-414-c3a-settle-offline.md` |
| Assertions (26 checks, 20 mutants) | `scripts/disassembly/t414_c3a_settle.py` (SHA-256 `4af46005…`) |

No firmware bytes were committed; the zImage was decompressed in memory only (T-413
manifest reused); nothing was executed; no Linear/Notion writes. The lead owns canonical
grades and the Linear record.
