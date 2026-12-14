# T-416 — the Linux-side facts for the key-swap route: read path, caches, copies, persistence, attributes, remap target

**Task:** T-416 (Linear `XHF-657`). **Role:** `disassembly-analyst` (continuing session).
**Date:** 2026-12-14. **Mode:** offline, read-only, Tier 0. **Facts only — the design is
T-417's.** No build, no live work, no Linear writes, no firmware bytes persisted.

**Verdict in one line.** `/etc/.bpub.pem` is a **451-byte fragment-only SquashFS file**
(`fragment=0`, `frag_off=86846`, `nblk=0`), so the read path is
`AbilityWiFi → uClibc fread → generic_file_read_iter → page cache → squashfs_readpage →
squashfs_get_fragment → the 3-entry, 128 KiB SquashFS fragment cache → block-device
buffer/page cache + NAND`. The page cache serves a re-read **while the page is resident**;
a page-cache-only swap is reverted if the page is evicted, because the fragment cache (and
below it the compressed block/NAND) still holds the original fragment. The key page is a
clean, reclaimable SquashFS page-cache page unless the actual `/etc` mount is the ramfs
case, where `ramfs_get_inode` marks its mapping unevictable. The CPU0 APP L1 maps the
entire Linux window with 124 identity **1 MiB sections** (`0x<idx>1D406`), no L2 tables;
the key page's section is only known at runtime. The CPU1 kernel's final lowmem map is
Normal WB-WA, shareable (`0x1140E`/`0x1141E`), TRE=1 with PRRR/NMRR programmed; CPU0's
window is Normal WB-WA shareable under TRE=0. Hardware coherency additionally needs both
cores' `ACTLR.SMP`/SCU state, which is a runtime fact for CPU1.

**Artifacts.**
`scripts/disassembly/t416_key_swap_facts.py` (SHA-256
`656c51a87829a82063ceb63dda182b384ade2ccd4db3eca51c3e08fd89ac0a6a`) — **13/13 checks
PASS**, **27/27 byte/address/base/derived-base mutants caught**; two runs byte-identical;
no Capstone or REA; every asserted claim is raw little-endian words/bytes or a parsed
on-media structure.
Run:

```sh
.venv/bin/python3 scripts/disassembly/t416_key_swap_facts.py
.venv/bin/python3 scripts/disassembly/t416_key_swap_facts.py --self-test
```

All ranges are end-exclusive. Kernel `Image` VA = `0x90008000 + file_offset`;
AbilityWiFi source offset = `VA − 0x10000`; libc VAs are file offsets (ET_DYN with
base 0). `u16`/`u32`/`u64` are little-endian.

---

## 1. Provenance and pinned inputs

| Input | Size | SHA-256 |
|---|---:|---|
| `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` |
| Decompressed `Image` (in memory, gzip at `+0x3193`) | 3,486,368 | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` |
| `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` | 9,497,344 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` |
| `…/linux-rootfs.unpacked/usr/sbin/AbilityWiFi` | 1,718,936 | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` |
| `…/linux-rootfs.unpacked/lib/libc.so.0` (uClibc 0.9.33.2) | 507,624 | `42525d148dc4dd2b6141829b527accf17a20784aedb08144fc92307d09c818da` |
| `…/linux-rootfs.unpacked/etc/.bpub.pem` | 451 | `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` |
| `research/captures/l1-map-complete.json` (F99 live L1) | 1,030 entries | `a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae` |
| `research/extracted/T-413-zimage-manifest.json` | — | `377b45d0aa1a04c4b045182a2364ae5b87b57c1e213544b8c80ef2fedf9013b1` |

The zImage decompresses with `zlib.decompressobj(31)` to exactly 3,486,368 B; the script
exits 2 on any size/hash/gzip-gate mismatch before a check runs.

---

## 2. F1 — the key's read path end to end

### 2.1 `AbilityWiFi` itself (source offsets; A32, loaded at `0x10000`)

The key loader is a standalone function at `0x7538C`; its only caller in the slice is the
verify core at `0x75CF0`.

| Step | Evidence |
|---|---|
| 1 MiB buffer allocated by the core before the read | `0x75BC0 mov r0,#0x100000` (`E3A00601`), `0x75BC4 bl 0x16398` (malloc); stored `[fp-8]` |
| buffer zeroed before the read | `0x753BC ldr r0,[fp,#-0x28]` (buffer); `0x753C0 mov r1,#0`; `0x753C4 mov r2,#0x100000`; `0x753C8 bl 0x15D44` (memset) |
| `fopen("/etc/.bpub.pem","r")` | caller computes `keypath = OTA_path + 0x80` (`0x75CD0 add r2,r3,#0x80`); `0x753E0 bl 0x15990` (fopen) |
| `fseek(fp,0,SEEK_END)` | `0x7541C`–`0x75428` (`r0=fp`, `r1=0`, `r2=2`; `bl 0x160E0`) |
| `ftell(fp)` | `0x75430 bl 0x163BC`; result is the file size in `[fp-0x10]` |
| `fseek(fp,0,SEEK_SET)` | `0x7543C`–`0x75448` (`r1=0`, `r2=0`; `bl 0x160E0`) |
| `fread(buffer,1,size,fp)` | `0x7544C ldr r0,[fp,-0x28]` (buffer); `0x75450 mov r1,#1`; `0x75454 ldr r2,[fp,-0x10]` (size); `0x75458 ldr r3,[fp,-8]` (FILE*); `0x7545C bl 0x15A74` (fread) |
| `fclose(fp)` | `0x75464 ldr r0,[fp,-8]`; `0x75468 bl 0x1611C` |
| parse | `0x75470 ldr r0,[fp,-0x28]`; `0x75474 mov r1,r3` (size); `0x75478 bl 0xC9BDC` |

The call at `0x75470` is to `0xC9BDC` (the PEM/DER parser; its identity remains
**PROVISIONAL**). The read is **per verify**: the 1 MiB buffer is freed on every exit path
of the core (`0x75C30`, `0x75C64`, `0x75CC4`, `0x75D08`, `0x75D68`, `0x75D78` all call
`0x15B88` = free).

### 2.2 uClibc `fread` and the stdio buffer

`libc.so.0` is uClibc 0.9.33.2, A32 (dynsym: `fread` `0x2F12C`, `fread_unlocked`
`0x302EC`, `fopen` `0x26B94`, `fclose` `0x264C8`).

* `fread` (`0x2F12C`) takes the FILE lock and calls `fread_unlocked` (`0x302EC`).
* `fopen` allocates a **0x1000 = 4096-byte** stdio buffer (`0x28E48 mov r0,#0x1000`;
  malloc at `0x28E4C`), stores its base at `[FILE+8]`, end at `[FILE+0xC]`, and leaves the
  read pointers `[FILE+0x10] = [FILE+0x14] = base`.
* In `fread_unlocked`, the default `fopen("r")` flags are `0x2020`; `tst r3,#0x300`
  (buffering-mode bits) is zero, so the code at `0x303E0` takes `0x30408` and calls
  `__stdio_read(FILE, dest, remaining)` (`0x30414` → `0x28A5C`) with the **caller's**
  destination pointer.
* `__stdio_read` (`0x28A5C`) invokes the FILE read callback `[FILE+0x28]` with the fd
  cookie `[FILE+0x24]`, user destination, and count. That callback is `0x29560`
  (`fopen` computes it from the literal `0x6C8` added to PC at `0x28E98`); it loads the fd
  and branches to `0x44980`, which is `svc 0` with `r7=3` (the raw `read` syscall).

**Consequence for F1/F2:** on this `fread` path the 4096-byte stdio buffer is allocated at
`fopen` but **does not hold the key bytes**: the 451 bytes are read directly into the 1 MiB
caller buffer by the `read` syscall. The kernel's user copy is therefore
`page-cache page → 1 MiB heap buffer`, not `page-cache page → stdio buffer → heap`.
(If a caller used `fgetc` or `setvbuf` differently, the FILE buffer could matter; the
stock key-loader path above does not.)

### 2.3 VFS and page cache

The SquashFS regular-file inode is installed with `i_fop = generic_ro_fops`
(`0x9021F334`; `squashfs_read_inode` loads that literal at `0x900C444A/0x900C44FA`) and
`i_mapping->a_ops = squashfs_aops` (`0x90223914`; literal at `0x900C4498/0x900C454A`).

* `generic_ro_fops.read_iter` = `generic_file_read_iter+0x1` (`generic_ro_fops+0x18 =
  0x90062679`; symbol `generic_file_read_iter` = `0x90062678`).
* `squashfs_aops+0x04 = 0x900C3CC5` → function entry `squashfs_readpage` (`0x900C3CC4`,
  Thumb bit in the function pointer). The inspected structure words (`+0x00..+0x68`)
  show `writepage` and `readpages` zero and `readpage` as the only non-zero operation.

Therefore a read first looks in the file inode's **page cache**. If the one page covering
file offset 0 is present and uptodate, `generic_file_read_iter` copies from that page to
the user buffer and `squashfs_readpage` is not called. If the page is absent, the page
fault calls `squashfs_readpage`.

### 2.4 `squashfs_readpage` for this exact file: it is a fragment file

I parsed the actual SquashFS image (in memory only):

* superblock: magic `hsqs`, SquashFS 4.0, gzip, `block_size = 0x20000` (128 KiB),
  `block_log = 17`, 594 inodes, 28 fragments.
* `/etc/.bpub.pem`: **size 451**, **`fragment = 0`**, **`frag_off = 86846`
  (`0x1533E`)**, **`nblk = 0`** (no data-block sizes). It is entirely a fragment tail.
* fragment entry 0: `start_block = 0x1782D7`, `size = 0x11A0A` (compressed block), unused 0.
* inflating `sq[0x1782D7 : 0x1782D7+0x11A0A]` gives **130,658 bytes (`0x1FE62`)**; the
  451 bytes at offset 86846..87297 in that block are byte-identical to the unpacked
  `/etc/.bpub.pem` (SHA-256 `51527686…`).
* **65 files** share fragment 0 (e.g. `usr/sbin/mountdisk`, `lib/firmware/bcmnvram.txt`,
  many `etc/init.d/*`); the key is one 451-byte span inside that 130,658-byte block.

The relevant branch in `squashfs_readpage` is the fragment path (not
`squashfs_readpage_block`): at `0x900C3D82` it compares the inode's fragment field with
`-1`; the key has fragment 0, so it branches to `0x900C40F2`, then:

```
0x900C4108 bl 0x900C36B6   ; squashfs_get_fragment
0x900C416A bl 0x900C3B9C   ; squashfs_copy_cache(page, entry, len, offset)
```

`get_fragment` is exactly:

```
0x900C36B6 ldr.w r1,[r0,#0x180]   ; sb->s_fs_info = msblk
0x900C36BA ldr r1,[r1,#0x10]      ; msblk->fragment_cache
0x900C36BC b.w 0x900C3180         ; squashfs_cache_get
```

(`squashfs_get_datablock` at `0x900C36C0` uses `[msblk+0x14]`, the **data** cache; the key
file has `nblk=0`, so that path is not used for it.)

### 2.5 The SquashFS caches (held `squashfs_fill_super`)

`build_mem_type_table` is not involved here; `squashfs_fill_super` creates three caches:

| Cache | msblk slot | Entry count | Entry size | Name literal | Source |
|---|---:|---:|---:|---|---|
| metadata | `+0xC` | 8 | `0x2000` | `"metadata"` at `0x902C218C` | `0x900C4DF4`; args at `0x900C4DDA`/`0x900C4DE0`; store `0x900C4DF8` |
| data (file blocks) | `+0x14` | `max_decompressors()` | `block_size = 0x20000` | `"data"` at `0x902B3710` | `0x900C4E0A`; store `0x900C4E0E` |
| fragment | `+0x10` | **3** | `block_size = 0x20000` | `"fragment"` at `0x902C22D9` | `0x900C4F3A`; args `r1=3` at `0x900C4F36`; store `0x900C4F3E` |

Both data and fragment cache entries hold **decompressed** block contents; the fragment
cache is the layer for this file. A cache entry is filled by `squashfs_cache_get` →
`squashfs_read_data` (`0x900C32D2` → `0x900C2DC4`). `squashfs_read_data` reads the
compressed blocks from the block device and decompresses:

```
0x900C2EA4 bl __getblk_gfp      (0x900A52D0)
0x900C2EFA bl __bread_gfp       (0x900A55B2)
0x900C2F3C bl __bread_gfp       (0x900A55B2)
0x900C3044 bl ll_rw_block       (0x900A586C)
0x900C3086 bl squashfs_decompress (0x900C533A)
```

`__bread_gfp`/`__getblk_gfp` + `ll_rw_block` are block-device buffer/page-cache
operations; below them is the MTD/NAND rootfs. The compressed 0x11A0A bytes are not a
second plaintext key, but they are the original source that can be re-decompressed.

### 2.6 Which layer serves a re-read — and the swap-point consequence

| Layer | Serves a re-read? | What it holds |
|---|---|---|
| file inode page cache | **yes, first** while the page is present/uptodate | one decompressed 4 KiB page; 451 key bytes at offset 0 |
| SquashFS fragment cache (`msblk+0x10`, 3 entries) | next, on page-cache miss | **decompressed** fragment 0 (130,658 bytes used of a 128 KiB block), including the original key at 0x1533E |
| SquashFS data cache (`msblk+0x14`) | not for this inode (`nblk=0`) | decompressed file data blocks |
| block-device buffer/page cache | on fragment-cache miss | compressed fragment block 0 (`0x11A0A` bytes at image `0x1782D7`) and metadata blocks |
| NAND/rootfs media | persistent source | original compressed SquashFS; unchanged by RAM writes |

A page-cache-only swap therefore survives a re-read **only until that page is dropped**.
On a page-cache miss, `squashfs_readpage` refills from the fragment cache if fragment 0 is
still resident (very likely: a 3-entry cache, no memory-pressure shrinker), and otherwise
from the block-device/NAND copy. In both cases the refill is the **original** key. That is
the central F1 fact for T-417.

The fragment cache is replaced only by `squashfs_cache_get`'s free-entry search when new
fragments are loaded: `squashfs_cache_put` decrements the entry refcount (`[entry+0xC]`)
but does not free the entry or its contents (`0x900C33C8`–`0x900C33D2`). It is not part of
the page-reclaim LRU.

Grade: **F1 CONFIRMED** for the held read path, the page-cache-first behavior, the
fragment-only inode, the fragment-cache layer and the block-device/NAND layer below it.
The actual `/etc` mount is **PROVISIONAL** (T-414): the visible script offers SquashFS/
ramfs lower + a 5 MiB tmpfs upper, but the runtime fast path exits before `mount_root`.
If `/etc` is ramfs/initramfs, the key bytes are plain ramfs page-cache pages with no
SquashFS layer; see F3 for the different eviction behavior.

---

## 3. F2 — copies census

| # | Copy | Location class | Lifetime | Re-read/re-derived? |
|---|---|---|---|---|
| 1 | **file page-cache page** (one 4 KiB page; 451 bytes at offset 0) | Linux lowmem page cache, `address_space` of the `etc/.bpub.pem` inode (SquashFS lower or ramfs as per mount) | from first read until eviction/inode eviction/unmount; clean (read path does not dirty it) | A later `fread` re-reads **this** copy while resident; after eviction it is re-derived from the layers below |
| 2 | **SquashFS fragment-cache entry 0** | Linux kernel pages allocated for the "fragment" cache (`msblk+0x10`; 3 entries, 128 KiB each) | until the 3-entry cache is overwritten by other fragment requests, or superblock teardown | Serves the original key on a page-cache refill; not re-read by the process directly |
| 3 | **block-device buffer/page-cache pages** containing compressed fragment 0 (and SquashFS metadata) | block-device mapping (`__bread_gfp`/`__getblk_gfp`/`ll_rw_block`) | block-device buffer/page-cache lifetime | Re-decompressed into fragment cache on a miss; compressed form, not the plaintext key |
| 4 | **on-media original** in the SquashFS fragment block / NAND | rootfs image / NAND | persistent | Ultimate re-derivation source; unchanged by RAM |
| 5 | **uClibc FILE + 4096-byte stdio buffer** | AbilityWiFi process heap | per `fopen`; `fclose` at `0x75468` | Allocated: `0x28E48 mov r0,#0x1000` + malloc. On the taken `fread` path it is **not** filled with the key (direct read into the caller buffer); no key bytes in it after the read |
| 6 | **1 MiB `malloc` buffer** | AbilityWiFi process heap | allocated at `0x75BC0`; `memset(0x100000)`; filled by `fread`; freed on every exit path (`0x15B88`) | Re-created each verify; not re-read from a previous verify. Freed chunk may retain stale bytes in allocator free space (allocator-dependent), but no live pointer/copy is used by the next verify |
| 7 | **parsed-key object** from `0xC9BDC` | AbilityWiFi process heap | freed inside the key loader at `0x75504`/`0x75514` via `0xC8DD8` before `0x7538C` returns | Re-derived from the bytes each verify; not a verbatim PEM copy, no global cache |
| 8 | derived key handle from `0xD66FC` | AbilityWiFi process heap, pointer stored in the caller's stack slot `[fp-0x410]` (not a global) | passed to `0x75540`; at least one verifier path releases it via `0xCC2A8` (`0x75990`) | Derived key representation, not a PEM copy; per-verify, not re-read from a previous verify |

**Census answer.** The only persistent in-memory plaintext key copy that can survive
between verifies is #1 (page cache) while resident; #2 is the persistent decompressed
copy **below** it that re-serves the original on a page-cache miss. #5–#8 are per-verify
process-side allocations; #5 does not contain key bytes on the taken `fread` path, #6 is
freed per verify, #7 is freed inside the key loader, and #8 is a derived key object, not
the 451-byte PEM.

Grade: **CONFIRMED** for #1–#7 as described; #8's object content/lifetime is **PROVISIONAL**
(the call at `0xD66FC` is followed by a release path at `0xCC2A8`, but every verifier path
was not decompiled here). The fragment cache sharing by 65 files is **CONFIRMED** from the
on-media inode walk; that is the blast radius if a design alters the fragment-cache entry.

---

## 4. F3 — persistence and eviction

### 4.1 What is statically decidable from the held kernel

The kernel is Linux 3.18.11, ARMv7 (Cortex-A7), Thumb-2, without an embedded config
(`IKCFG_ST` absent). The following are held-code facts:

* **`min_free_kbytes` is computed at boot, not fixed by the image.** The static value is
  `0x400` KiB but `init_per_zone_wmark_min` (`0x90329FB4`) computes
  `int_sqrt(nr_free_buffer_pages() * 64)` (`bl nr_free_buffer_pages`; `lsls r0,r0,#6`;
  `bl int_sqrt` at `0x90329FBC`), with the bounds in the same function: below 128 KiB →
  128 KiB, above 65536 KiB → 65536 KiB. `user_min_free_kbytes` is the `0xFFFFFFFF`
  sentinel at `0x9034B658`. For a 124 MiB `mem=` window the absolute maximum is 31,744
  pages → `int_sqrt(31744*64) = 1425` KiB (≈1.39 MiB; less after kernel/memblock
  reservation). This is a bound, not the runtime value.
* **Watermarks.** `setup_per_zone_wmarks` (`0x90066534`) converts `min_free_kbytes` to
  pages (`asrs r3,r3,#2` at `0x90066548`), proportions that by
  `zone->managed_pages / total_managed_pages`, and writes `MIN`, then
  `LOW = MIN + MIN/4` (`0x900665A0 adds r4,r0,r2`) and
  `HIGH = MIN + MIN/2` (`0x900665A8 add r0,r2`).
* **Reclaim path present.** `get_page_from_freelist`, `zone_watermark_ok`,
  `zone_reclaimable`, `kswapd`, `try_to_free_pages`, `shrink_zone`, `shrink_page_list`,
  `shrink_inactive_list`, `shrink_active_list`, `page_evictable`,
  `add_to_page_cache_lru`, `drop_caches_sysctl_handler`/`drop_pagecache_sb` are all in
  the Image. Allocation checks the zone watermark; kswapd/direct reclaim scan the LRU;
  a clean, unmapped file page can be reclaimed without writeback. The key page is clean
  through the read path; `squashfs_aops` has no `writepage`.
* **`ramfs` pages are unevictable.** `ramfs_aops` (`0x90223CC0`) is
  `simple_readpage` + `__set_page_dirty_no_writeback` + `simple_write_begin/end` and has no
  writepage. `ramfs_get_inode` (`0x900C551A`) sets bit 28 (`0x10000000`) of the mapping
  flags (`0x900C5564 ldr r1,[r3,#0x3c]`; `0x900C5566 orr r1,r1,#0x10000000`;
  `0x900C556A str`). `page_evictable` (`0x9006A9B0`) tests exactly that bit
  (`ldr r3,[mapping,#0x3c]; lsls r3,r3,#3; bmi return 0`) and returns 0 for an
  unevictable mapping. So in a ramfs-root case, the key page is not LRU-reclaimable and
  there is no lower SquashFS layer to re-derive it.
* **swap is present in the kernel but not configured by the visible rootfs.** Swap
  symbols (`swap_writepage`, `total_swap_pages`, `SyS_swapon`, …) exist, but the visible
  init scripts contain no `swapon`, and no swap device is named. The static
  `total_swap_pages` is 0. If the key page were copied up to the visible 5 MiB tmpfs
  upper (T-414), it would be a shmem page; without configured swap it is not written out.
  This is a runtime fact to measure, not a static guarantee for all boot paths.
* **explicit drop.** Writing `/proc/sys/vm/drop_caches` (handler at `0x900B5174`, sysctl
  variable at `0x903848CC` in BSS) can drop clean page-cache pages via
  `drop_pagecache_sb`; no visible boot script does this. It is an available runtime
  trigger, not part of the stock path.
* **fragment cache is not a page-reclaim cache.** It is a private 3-entry cache; memory
  pressure neither shrinks it nor pages it out. It is replaced only by new fragment
  requests or unmount.

### 4.2 The conditions that drop the key page(s)

For the **SquashFS-lower** case (the read path actually reaches SquashFS unless the
runtime mount is ramfs):

1. the page is a clean file page cache page;
2. it is unmapped (the key loader uses `read`, no `mmap`), not mlocked, and the SquashFS
   inode mapping is not `AS_UNEVICTABLE`;
3. page reclaim (kswapd below the low watermark, or direct reclaim below the min
   watermark) can move it through the active/inactive LRU and free it;
4. explicit `drop_caches`/fadvise/inode eviction/unmount can also remove it.

If the page is evicted, the next verify's `squashfs_readpage` gets the fragment from the
resident fragment cache (original) or, after three other fragment loads, from the
block-device/NAND compressed copy (original). A page-cache-only swap therefore does **not**
persist across eviction.

For the **ramfs/initramfs** case, the mapping is unevictable (held `ramfs_get_inode` /
`page_evictable`); the key page persists unless the inode/filesystem is destroyed.

### 4.3 Named runtime facts for the T-417 one-session scan

These are not statically fixed and should be read/measured in the session:

* the actual `/etc` mount path (SquashFS lower vs ramfs/initramfs vs tmpfs upper) and
  whether `etc/.bpub.pem` is copied up;
* the key page's **physical address / L1 index**, page-cache residency, uptodate/clean
  state, mapping/`PageMlocked`, and LRU active/inactive state;
* the **fragment-cache entry 0 residency** at verify time (3-entry cache; other fragment
  traffic can replace it);
* the current zone free pages, watermark values and whether kswapd/direct reclaim ran
  between the swap and the verify;
* `total_swap_pages` / any `swapon` on the actual boot path, and any `drop_caches` write;
* block-device/dist cache state is not needed to know the original can be re-derived: the
  NAND/rootfs bytes are persistent.

Grade: **F3 CONFIRMED** for the held watermark formula, reclamation path, the ramfs
unevictable bit, and the page-cache/re-fragment behavior; **UNKNOWN/RUNTIME** for the
actual mount, pressure, watermarks, swap, LRU state and fragment-cache residency. The
single most consequential static finding is that the fragment cache sits **below** the
page cache and re-serves the original on an eviction.

---

## 5. F4 — memory attributes on both sides

### 5.1 CPU0 / APP side: the live F99 L1 capture

The capture has 1,030 entries, exactly:

| L1 indices | Count | Word | Meaning |
|---|---:|---|---|
| `0x100..0x104` | 5 | `0x10010417`…`0x10410417` | external MMIO sections (not Linux memory) |
| `0x3F0` | 1 | `0x3F006401` | L1 coarse page table at `0x3F006400` (slot base `0x3F006400`) |
| `0x400..0x77F` | 896 | `0x<idx>15406` | iCatos identity sections, PL1 RW |
| `0x780..0x7FB` | **124** | `0x<idx>1D406` | **Linux `mem=` window, identity sections, PL1 RO** |
| `0x7FC..0x7FF` | 4 | `0x<idx>15406` | sharemem identity sections, PL1 RW |

All 1,024 entries `0x400..0x7FF` are **sections** (`bits[1:0]=10`); there are **no L2
page-table pointers** for the Linux window. The only page-table entry is L1[0x3F0].
The measured CPU0 state (validated T-285/T-289) is `TTBR0=0x3F00404A`
(L1 base `0x3F004000`), `TTBCR=0x21` (`N=1`, `PD1=1`) and
`SCTLR=0x20C5187D` (`TRE=0`, `AFE=1`, `HA=0`, `XP=1`). With `N=1`, the active TTBR0 table
is 2^13 = **8 KiB** (`0x3F004000..0x3F005FFF`, slots `0..0x7FF`; the capture's highest
key `0x7FF` matches). The next page, `0x3F006000`, holds the L2 table at `0x3F006400`.

**Complete decode of `0x1D406`** (section descriptor):

| Field | Bits | Value | Semantics |
|---|---:|---:|---|
| type | 1:0 | `10` | 1 MiB section |
| B | 2 | 1 | see TEX/C/B below |
| C | 3 | 0 | see TEX/C/B below |
| XN | 4 | 0 | executable by descriptor |
| domain | 8:5 | 0 | domain 0; DACR=1 ⇒ Client (permission checked) |
| P | 9 | 0 | implementation defined |
| AP[1:0] | 11:10 | `01` | AP[1]=0, AP[0]=1 |
| TEX[2:0] | 14:12 | `101` | see below |
| AP[2] | 15 | 1 | read-only for PL1 under AFE=1 |
| S | 16 | 1 | shareable Normal memory |
| nG | 17 | 0 | global |
| NS | 19 | 0 | Secure |
| base | 31:20 | index | identity `PA = idx<<20 + offset` |

Because the measured CPU0 `SCTLR.TRE=0`, the descriptor bits are interpreted directly
(T-226, DDI0406C B3.8.1/B3.8.2; the A7 has no documented TEX-remap opt-in, T-227):

* `TEX=101, C=0, B=1` → row `1BB`: **Normal memory, Outer WB-WA, Inner WB-WA**;
  `S=1` is the shareable attribute (on Cortex-A7 the S bit selects Outer Shareable,
  T-227 §5). It is **not** Device and the old `C=0 ⇒ non-cacheable` reading is wrong.
* `AFE=1` with `HA=0` uses the AP[2:1] model: `AP[2:1]=10` → **PL1 RO / PL0 no access**;
  `AP[0]=1` is the access flag (set, so no AF fault; hardware does not update it).
* `XN=0`: instruction fetch is permitted by descriptor; the key page is data, not code.

**`0x15406`** is identical except `AP[2]=0`, i.e. `AP[2:1]=00` → **PL1 RW / PL0 no
access**, access flag set, same Normal WB-WA shareable, XN=0. This is the value of the
iCatos/sharemem sections and the value the Linux window would become after clearing
bit 15. The T-413/T-285 label "PL0 RW" for `0x15406` is wrong under the measured
`AFE=1`; T-289's correction (001 = PL1 RW/PL0 no access) matches the bits here.

**The L2 self-map:** `0x3F006401` is an L1 coarse table (`bits[1:0]=01`, base
`0x3F006400`, domain 0). Its 16 × 64 KiB leaves are `0x3F005415`: large page
`bits[1:0]=01`, base `0x3F000000`, **XN=bit15=0**, **S=bit10=1**, **AP[2]=bit9=0**,
**AP[1:0]=bits[5:4]=01**, `C=bit3=0`, `B=bit2=1`, `TEX=101`: under the same CPU0 state
that is **PL1 RW / PL0 no access, access flag set, Normal WB-WA shareable, executable**.
The 64 KiB leaf `[0x3F000000,0x3F010000)` contains the L1 table (`0x3F004000`), the L2
table (`0x3F006400`) and every Linux-window L1 slot (`0x3F005E00..0x3F005FEC`). The
self-map is thus also the CPU0-writable page for the descriptor edit.

### 5.2 CPU1 / kernel side: initial and final maps

* `__v7_ca7mp_proc_info` (`0x9032AA04`): `cpu_val=0x410FC070`,
  `cpu_mask=0xFF0FFFF0`, `__cpu_mm_mmu_flags=0x00000C0E`,
  `__cpu_io_mmu_flags=0x00000C02`; the inline flush stub at `+0x10` is
  `B.W 0x90012E2C` (`__v7_ca7mp_setup`).
* `__v7_setup` (`0x90012E32`) merges SCTLR with the held constants
  `v7_crval = {clear 0x2120C302, set 0x10C03C7D}` at `0x90012CE8/0x90012CEC`, then ORs
  `0x40000000` (TE) at the end. The resulting controlled bits include:
  **TRE=1 (bit28)**, **AFE=0 (bit29 cleared)**, **XP=1 (bit23)**, **V=1 (bit13)**,
  C=1/I=1/M=1. The kernel is therefore in **TEX-remap (TRE=1)** mode.
* The same routine programs **PRRR = `0xFF0A81A8`** and **NMRR = `0x40E040E0`**
  (`0x90012F00 mcr c10,c2,0`; `0x90012F04 mcr c10,c2,1`; literals at
  `0x90012F74/0x90012F78`). The CPU0 measured PRRR/NMRR values (T-289: `0x00098AA4` /
  `0x44E048E0`) are irrelevant to CPU0 because its `TRE=0`; CPU1 uses the kernel values.
* The initial head.S map uses `__cpu_mm_mmu_flags=0xC0E`: section, B=1,C=1 (TEX=0),
  XN=0, `AP[1:0]=11` (`AP[2:0]=011`), **S=0** (non-shareable). That is the
  pre-`paging_init` transient.
* `paging_init`/`build_mem_type_table` (`0x9031E86C`) contains the SMP forcing paths
  (held strings `"Forcing write-allocate cache policy for SMP"` at `0x902B48AA` and
  `"Forcing shared mappings for SMP"` at `0x902B48D9`). It selects
  `cache_policies[4]`, whose name is **`"writealloc"`** (`0x9032C23C`), `pmd=0x100C`,
  `pte=0x1C`, and sets bit 16 (`0x10000`, the S bit) in `initial_pmd_value`. The
  final lowmem map uses `mem_types[9]` (kernel executable) and `[10]` (kernel data):
  static `prot_sect=0x402`; the build applies XN to type 10, S to both, and the
  writealloc pmd bits:

  ```
  mem_types[9].prot_sect  = 0x402 | 0x10000 | 0x100C = 0x1140E   (XN=0)
  mem_types[10].prot_sect = 0x402 | 0x00010 | 0x10000 | 0x100C = 0x1141E (XN=1)
  ```

  Decoded: section, `TEX=001, C=1, B=1, S=1`, domain 0, `AP[2:0]=001` (with kernel
  AFE=0: PL1 RW / PL0 no access), XN=0/1. The kernel's own selected policy name is
  `writealloc`; under its TRE=1 PRRR/NMRR programming this is the held kernel's
  Normal write-back/write-allocate policy, and the forced S bit makes the mappings
  shareable. The raw PRRR/NMRR values are recorded above for re-decoding; this report
  does not claim a field-by-field PRRR/NMRR architectural decode beyond the kernel's
  own policy entry and descriptor bits.

### 5.3 Coherence facts

* CPU0's Linux-window descriptor `0x1D406` is Normal WB-WA, **S=1 shareable**, PL1 RO.
* CPU1's final lowmem descriptors `0x1140E`/`0x1141E` are Normal WB-WA, **S=1 shareable**,
  PL1 RW. Both sides use outer-shareable Normal memory on this A7 (S bit; T-227).
* CPU0's measured `ACTLR=0x6040` has `SMP=1` (bit 6) set before caches/MMU, as the A7
  requires (T-289). The reviewed CPU1 setup/proc-v7 region does not establish an
  unconditional `ACTLR.SMP` write: the `ACTLR` accesses there are part-conditioned
  errata/suspend paths, and the fastboot register-restore path restores CPU1's `ACTLR`
  from a runtime blob (T-054). **CPU1's ACTLR.SMP and SCU/L2 configuration at runtime are
  UNKNOWN from the held bytes.**
* Therefore the mapping attributes **permit** hardware coherency for shareable Normal
  data, but a PoC-clean design cannot assume snooped visibility of a CPU0 store from CPU1
  without one of: (a) confirming CPU1 `ACTLR.SMP=1` and the shared SCU/L2 state in the
  one-session scan, or (b) explicit data-cache maintenance on the writer/reader. The key
  read is a **data** access (userspace load/read), so I-cache coherency is not involved
  for reading the key; any future code-byte modification still needs D-clean to PoU +
  I-invalidate + DSB/ISB (T-226 §3b).
* The RAM window itself is mapped by CPU0 as PL1 RO on the stock L1 (`0x1D406`); CPU0
  writes to it fault (`T-413`/T-414), so any design-side write needs either the F5
  descriptor edit or another writable alias.

Grade: **F4 CONFIRMED** for all descriptor bits, the CPU0 TRE=0/AFE=1 decode, the kernel
SCTLR/PRRR/NMRR constants, `writealloc`/S-bit build path and final lowmem descriptors;
**PROVISIONAL/UNKNOWN** for the runtime CPU1 `ACTLR.SMP`, SCU/L2 enabling and therefore
the actual hardware-coherence guarantee. The `PRRR/NMRR` field-level decode is not
claimed here beyond the kernel's selected cachepolicy; the raw register values are pinned
for the validator.

---

## 6. F5 — the remap target and its blast radius

* **Coverage.** Every 4 KiB page in the Linux `mem=` window
  `[0x78000000,0x7FC00000)` is covered by exactly one identity 1 MiB section. For a
  physical address `PA`, `idx = PA >> 20`; the L1 slot is
  `L1_BASE + 4*idx = 0x3F004000 + 4*idx`; the descriptor is `(idx<<20) | 0x1D406`.
  The Linux window's 124 slots are `0x780..0x7FB`, at PA
  `0x3F005E00..0x3F005FEC`. The key page's page-cache (or fragment/process) page has a
  runtime PA; its section index and slot are a runtime fact.
* **No L2 granularity.** The live capture's Linux-window entries are all sections; they
  are not page-table pointers, and no L2 table for the Linux window exists. An L1
  descriptor change is necessarily **1 MiB**, i.e. all 256 × 4 KiB pages in
  `[idx<<20,(idx+1)<<20)`.
* **Exact one-entry edit.** For the current read-only descriptor
  `0x<idx>1D406`, clearing **bit 15 (AP[2])** gives `0x<idx>15406`; no other bit changes.
  Under the measured CPU0 `AFE=1` semantics, `1D406` is PL1 RO/PL0 no access and
  `15406` is PL1 RW/PL0 no access; the access flag (AP[0]=bit10=1), XN=0, domain 0,
  Normal WB-WA and S=1 are unchanged. All 124 Linux entries are the same descriptor
  form; it is a section, not an L2 PTE.
* **Where the edit word lives.** The L1 table is `0x3F004000..0x3F005FFF` (8 KiB with
  `TTBCR.N=1`). `L1[0x3F0]=0x3F006401` → L2 at `0x3F006400`; its leaf 0x3F005415 is a
  64 KiB identity page at `0x3F000000..0x3F00FFFF`, **PL1 RW, Normal WB-WA, XN=0** under
  the CPU0 state. That page contains the L1 table, the L2 table and all Linux-window
  slots. So the edit target is writable from CPU0 through the existing self-map; the
  Linux-window RO attribute does not protect the descriptor table.
* **What else shares the section.** Statically, the section is an arbitrary 1 MiB slice
  of Linux lowmem; making it RW exposes every page in it to CPU0 PL1 writes, not just the
  key page. The first 4 MiB of the window are special: if the Linux image is loaded at
  `PHYS_OFFSET+0x8000` with `PHYS_OFFSET=0x78000000` (the APP partition arithmetic), the
  3,486,368-byte kernel Image spans sections `0x780..0x783` (plus the early page tables
  at `0x78004000..0x78008000`). A key page whose PA falls in `0x78000000..0x78400000`
  would therefore share its 1 MiB section with kernel code/data/page tables; outside that
  range it shares with dynamic lowmem (page cache, slab, page tables, process heap).
  The exact key-page PA and section contents are **runtime facts**; the one-session scan
  must record them before treating the one-word edit as narrow.

Grade: **F5 CONFIRMED** for the section coverage, no-L2 fact, slot arithmetic, bit-15
edit and the self-mapped table page; **PROVISIONAL/UNKNOWN** for which physical section
holds the key page and what else occupies that 1 MiB at runtime. The section-level edit
is not a 4 KiB-granular remap.

---

## 7. Grades and boundaries

| Item | Grade | Basis |
|---|---|---|
| **F1** read path and cache layers | **CONFIRMED** (`/etc` mount PROVISIONAL) | AbilityWiFi call sequence; uClibc direct-read path; `generic_ro_fops`/`squashfs_aops`; actual fragment-only inode; fragment cache and block-device read/decompress code |
| **F2** copies census | **CONFIRMED** for page/fragment/blockdev/process allocations; #8 PROVISIONAL | inode/walk; fragment-cache setup; AbilityWiFi malloc/free and parse/free calls; libc stdio |
| **F3** eviction/persistence | **CONFIRMED** for watermark/reclaim/ramfs logic; runtime conditions **UNKNOWN** | `init_per_zone_wmark_min`, `setup_per_zone_wmarks`, reclaim symbols, `ramfs_get_inode`/`page_evictable`, `drop_caches`; actual mount/swap/LRU are runtime |
| **F4** CPU0/CPU1 attributes | **CONFIRMED** for descriptor bits and kernel setup; runtime coherency state **UNKNOWN** | live L1 capture; `0x1D406`/`0x15406` decode; `__v7_setup`, PRRR/NMRR, `writealloc`, `0x1140E`/`0x1141E`; CPU1 ACTLR/SCU runtime |
| **F5** remap target | **CONFIRMED** for coverage/edit format; runtime section contents **UNKNOWN** | 124 sections in the live capture; TTBR0/N=1 slot arithmetic; only L1[0x3F0] table; self-map leaf |

**What is not claimed.** No runtime physical address for the key page; no guarantee that
the current `/etc` mount is SquashFS rather than ramfs; no claim that CPU1's `ACTLR.SMP`
is set; no claim that a page-cache write is coherently visible to CPU1 without a scan or
cache maintenance; no claim that a fragment-cache write can be made without touching the
65 files sharing fragment 0; no instruction-level PRRR/NMRR field decode beyond the
kernel's own `writealloc` policy entry.

**Alternative interpretation tested.** One could read the key path as a data-block read
and look only at `msblk+0x14`. The on-media inode walk proves `nblk=0`, `fragment=0`, so
that is wrong for this file: the relevant lower cache is the fragment cache at `msblk+0x10`.
Likewise, one could treat the head.S `0xC0E` descriptor as the final kernel map; the held
`paging_init`/`build_mem_type_table` path rewrites the lowmem sections to
`0x1140E`/`0x1141E` with S=1 and `writealloc`, so the initial non-shareable transient is
not the steady-state map.

---

## 8. Single best input for T-417

**The key is not just a page-cache page.** `/etc/.bpub.pem` is a fragment-only SquashFS
file: its first read decompresses the 130,658-byte fragment 0 into a 3-entry, 128 KiB
SquashFS **fragment cache** entry shared by 65 files, and the 451-byte key sits at offset
86846 of that block. The file page-cache page is clean and reclaimable; if it is dropped,
`squashfs_readpage` re-serves the **original** key from that fragment cache (or from the
compressed block/NAND after three other fragment loads). T-417's design must therefore
account for the fragment cache/block-device layer, or pin the page-cache page, or make the
swap survive a page-cache eviction; a page-cache-only swap is not durable. The one-session
scan must record the key page's physical address/L1 section and the fragment-cache entry 0
residency, because those are the two runtime facts that decide whether a page-cache swap
is seen by the next verify.

---

## 9. Reproduction, mutants, and limits

```sh
.venv/bin/python3 scripts/disassembly/t416_key_swap_facts.py
.venv/bin/python3 scripts/disassembly/t416_key_swap_facts.py --self-test
```

* **13/13 checks PASS**; **27/27 mutants caught** (byte flips on the zImage/Image,
  AbleWiFi call and free targets, the libc stdio/read path, SquashFS magic/fragment
  table/fragment data, the L1 descriptors and slot base, the kernel PRRR/NMRR/v7_crval,
  `mem_types`, `squashfs_aops`, cache-init and fragment-offset instructions, the
  shared-mapping string, the ramfs unevictable bit, the watermark shift, and a derived
  L1-base mutant).
* Two runs are byte-identical; the script reads only the pinned files, writes nothing,
  and exits 2 on a provenance gate before analysis.
* **Limits:** static/offline only. The runtime `/etc` mount, CPU1 ACTLR/SCU/L2 state,
  actual key-page PA/LRU state, actual fragment-cache residency, and actual memory
  pressure/swap are runtime facts listed in §4.3; the kernel has no embedded config, so
  the config statements are inferred from compiled code/strings and symbols, not from an
  `IKCONFIG` blob. The `0xC9BDC` parser identity and the derived-key object's every free
  path remain PROVISIONAL, but neither is a verbatim PEM copy or a global cache.
