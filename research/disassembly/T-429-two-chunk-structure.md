# T-429 — the two-chunk structure: the two PEM copies, the verify's read source, eviction/re-read, the swap target set, and the missed-copy failure tail

**Task:** T-429 (Linear `XHF-676`). **Role:** `disassembly-analyst`.
**Date:** 2026-12-15. **Mode:** offline, read-only, Tier 0. No camera, USB, flash,
execution, new extraction, or Linear write. No firmware bytes persisted or committed.
**Script:** `scripts/disassembly/t429_two_chunk_structure.py`
(SHA-256 `2bb0b9ed5eb957fd667298f198ddd5be17803c521041c9ee627a2fa57cb3329c`).

**Verdict in one line.** **PASS.** The live datum is **two PEM-text copies in two
different 2 MiB chunks**, and the low-byte arithmetic identifies **which is which**:
**R40 `[0x7CE00000, 0x7D000000)` = the file page-cache page** (PEM at page offset 0 →
hit low byte `0x00`, base64 at +27 → `0x1B`), and **R60 `[0x7F600000, 0x7F800000)` =
SquashFS fragment-cache entry 0, buffer/page 21, offset `0x33E`** (hit low byte `0x3E`,
base64 at +27 → `0x59`). Only the page cache is read by the verify while resident; the
fragment copy is the refill source after a page-cache eviction. The swap must therefore
replace **both copies**, with the **corrected fragment layout** (a 4 KiB buffer span, not
one contiguous 128 KiB block). The missed-copy failure mode is **confirmed benign from
the code**: "Check FW file FAILED" / "Please turn OFF camera", no flash write, no
post-confirm call, RAM-only and cleared by the prompt's power-off.

---

## 0. Provenance and reproduction

All checks re-derive from pinned bytes; no claim is taken on T-416's word.

| Input | Size | SHA-256 |
|---|---:|---|
| `firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin` | 2,084,976 | `877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118` |
| Decompressed Linux `Image` (in memory; gzip at `+0x3193`) | 3,486,368 | `d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87` |
| `firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin` | 9,497,344 | `8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113` |
| `…/linux-rootfs.unpacked/usr/sbin/AbilityWiFi` | 1,718,936 | `d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf` |
| `…/linux-rootfs.unpacked/lib/libc.so.0` | 507,624 | `42525d148dc4dd2b6141829b527accf17a20784aedb08144fc92307d09c818da` |
| `…/linux-rootfs.unpacked/etc/.bpub.pem` | 451 | `515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22` |
| APP slice `main-app_0x8FE3D20-0x9E1C120.bin` (via `xhalf.load_slice("app")`) | 14,910,464 | `80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923` |
| `research/sessions/logs/t427-sweep-2026-12-15.log` | — | `98af6e5a8aa1e346deb865db9c1eb2e8daa67e55a2c029b28102b14e4beb8f97` |
| Sweep source `scripts/patches/t424_session_driver.py` | — | `b73fb4173354b0c6bb6bfc2d5ca3720a3cf1ab0f7e6a797b1b351f24e64f7dfb` |
| Sweep source `scripts/patches/t424_sweep.s` | — | `d22eed58bf1da97873653714cb8725cb8af7499d622dec3ba35225561c835fea` |
| Sweep source `scripts/patches/t424_build.py` | — | `1fef4eea659c825038fbca930ec12102697f316d4902025cf8a0be84cfa25d09` |

```sh
.venv/bin/python3 scripts/disassembly/t429_two_chunk_structure.py            # 52/52 PASS
.venv/bin/python3 scripts/disassembly/t429_two_chunk_structure.py --self-test # 52/52 + 13/13 mutants
```

Two default runs are byte-identical. The script is read-only, re-hashes every pinned input
(exit 2 on drift), imports `xhalf` only for the hash-verified APP slice and A32-target
cross-check, and never writes firmware bytes.

**Linux-side material caveat.** The `linux-rootfs.unpacked` tree already exists in the
git-ignored extraction tree; no new extraction was performed. I re-hashed its files and
re-derived the SquashFS content from the pinned slice itself (own parser), so the file
facts below do not rest on the unpacked copy.

---

## 1. Q1 — the structure: CONFIRMED (two PEM-text copies), with exact copy assignment

### 1.1 The log's "sentinel" is the low byte of each hit PA

From the sweep source, not from strings:

- `t424_sweep.s` stores each hit address `r1` as a 32-bit word at
  `OUT + 0x40 + 4*counter` (`add r3,r3,#0x40; str r1,[r3]`), incrementing the count.
- `t424_session_driver.py` reads up to 72 hit words (`hw = rd(link, BUF_OFF + 0x40 + 4*i)`)
  and forms the round record's `sentinel` as
  `data = bytes([h & 0xFF for h in hits])`.
- The payload's three exact patterns (from `t424_build.py` / `t424_sweep.s`):
  PEM header 26 B (`-----BEGIN PUBLIC KEY-----`), DER prefix 24 B (`30 82 01 22…`), and
  base64 prefix 32 B (`MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A`). A hit is emitted only on an exact
  byte match of the chosen pattern; the payload stores **the PA**, not the pattern class.

So the logged `"001b"` / `"3e59"` are **low bytes of hit PAs**, not offsets or pattern
classes. The log cannot prove the full addresses; it does prove the low-byte order
(the payload scans increasing `r1`, so hit 0 is the lower address).

### 1.2 The PEM file geometry (SquashFS re-derived, own parser)

- Superblock: `hsqs`, SquashFS 4.0, gzip, `block_size 0x20000` (128 KiB), 28 fragments,
  858 inodes (594 regular files walked).
- `/etc/.bpub.pem`: **size 451, `fragment=0`, `frag_off=86846 (0x1533E)`, `nblk=0`**.
  **65 files share fragment 0.**
- Fragment entry 0: `start 0x1782D7`, compressed `0x11A0A`; inflating gives **130,658 B**;
  `[86846, 87297)` hashes to `51527686…` and equals the unpacked file.
- PEM structure: `[0:26)` = `-----BEGIN PUBLIC KEY-----`, byte `26` = `0x0A`, `[27:59)` =
  `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A`. Base64 body decodes to **294 B** DER with prefix
  `30 82 01 22 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00 03 82 01 0F 00`.
  **The raw DER prefix does not occur anywhere in the PEM text.**

### 1.3 The low-byte arithmetic — exact copy assignment

| Chunk | Sentinel (hit 0, hit 1 low bytes) | Match |
|---|---|---|
| **R40** `[0x7CE00000, 0x7D000000)` | `00 1b` | Page-cache page: file offset 0 → page offset 0 (4 KiB page base, low byte `0x00`); base64 at +27 (`0x1B`) → `0x00 + 0x1B = 0x1B`. |
| **R60** `[0x7F600000, 0x7F800000)` | `3e 59` | Fragment-cache entry 0, page 21: `0x1533E & 0xFF = 0x3E`; `0x1533E + 27 = 0x15359`, low byte `0x59`; within the same 4 KiB page (`0x33E + 451 = 0x501 ≤ 0x1000`, no crossing). |

All other 60 rounds: `count 0`, `sentinel null`; all 62 rounds `status 1`, `hook_restore PASS`.
No DER-prefix hit anywhere in the 124 MiB window.

**The owner's two-PEM-copies hypothesis is CONFIRMED**, with one refinement and one
correction:
- It is **one copy per chunk**, two copies total (not two copies per chunk): R40 = page
  cache; R60 = fragment cache.
- R60 is **not one contiguous 130,658 B decompressed block** in kernel memory: the
  SquashFS cache stores the decompressed block as **32 separate 4 KiB page buffers**
  (see §4.1). The 451-byte key sits entirely inside buffer/page 21 at offset `0x33E`
  (`86846 >> 12 = 21`, `86846 & 0xFFF = 0x33E`; end `0x501`). The low-byte fingerprint is
  independent of contiguity because the buffer is page-aligned and the span stays in one page.
- The `0x1B` difference is only proven **mod 256** by the log; the exact `+27` comes from
  the file layout (header 26 B + newline) and the two hits' in-chunk order. Full PAs remain
  unlogged (§7).

### 1.4 Why exactly two copies, and why no DER copy

Re-derived below in §3–§4; the census is:
- **Copy 1 — file page-cache page** (R40), clean/reclaimable.
- **Copy 2 — fragment-cache entry 0, page buffer 21** (R60), private kernel cache.
- Per-verify process allocations: the 1 MiB heap buffer is `malloc`'d, `memset`, filled by
  `read`, then freed on every exit path; the uClibc 4 KiB stdio buffer is allocated but
  bypassed on this `fread` path; `BIO_new_mem_buf` references the heap buffer without
  copying; the PEM wrapper base64-decodes the DER into a heap buffer and frees it in the
  same parse call (`0xD68C0` → `0xDC1AC`); the parsed key is a decoded key object, not a
  PEM/DER copy, and is released after verify. After the ~20 s priming→verify→menu time and
  62 sweep rounds, only the two cache copies remained in the 124 MiB window. The absence of
  a DER hit is consistent with the parser's transient/freed DER buffer and the fact that the
  PEM text itself has no raw DER bytes.

Grade: **CONFIRMED** for the two-copy structure and the R40/R60 assignment by offset/low-byte
fingerprint; **UNKNOWN** for the full hit PAs (not logged) and for whether any freed heap
pages were reused between priming and sweep (not needed for the cache-copy conclusion).

---

## 2. Q2 — the verify's actual read source: the page cache first, then the fragment cache

### 2.1 AbilityWiFi key load (re-derived; T-416 label corrected)

The per-verify loader `0x7538C` (`iab_get_public_key`, log tag at `0x16617C`), sole direct
A32 `BL` caller `0x75CF0` in the whole 1,718,936 B image (aligned scan):

| VA | Instruction | Target / role |
|---|---|---|
| `0x753BC`–`0x753C8` | `ldr r0,[fp,-0x28]`; `mov r1,#0`; `mov r2,#0x100000`; `bl` | `memset(buffer,0,0x100000)` |
| `0x753E0` | `bl 0x15990` | **`printf`** (the log line `"[Info]-[%s](%d) Star!"`; **T-416/T-413 called this "fopen" — wrong address label**) |
| `0x753F0` | `bl 0x15F24` | **`fopen(path, "r")`** (PLT map from `.rel.plt`; mode string `"r"` at `0x165D18`) |
| `0x75428`/`0x75430`/`0x75448` | `bl 0x160E0` / `0x163BC` / `0x160E0` | `fseek(END)` / `ftell` / `fseek(0)` |
| `0x7545C` | `bl 0x15A74` | `fread(buffer,1,size,fp)` |
| `0x75468` | `bl 0x1611C` | `fclose(fp)` |
| `0x75478` | `bl 0xC9BDC` | **`BIO_new_mem_buf(buffer, size)`** (ELF dynsym export value `0xC9BDC`; not a PEM parser) |
| `0x754C4` | `bl 0xD66FC` | PEM-read wrapper (label `"PUBLIC KEY"` at `0x189DA1`, d2i callback); calls `0x106460` (PEM decode), `blx r5`, then `0xDC1AC` (frees the decoded DER buffer at `0xD68C0`) |
| `0x754A8`/`0x75504`/`0x75514` | `bl 0xC8DD8` | `BIO_free` on failure/success (this is the BIO, not the parsed key) |

Key path is `path+0x80` (`0x75CD4 add r2,r3,#0x80`); the path string `/etc/.bpub.pem`
is at `0x1662C8`. `malloc(0x100000)` at `0x75BC0`/`0x75BC4` → `0x16398`.

uClibc path re-checked: `fopen` allocates a 4 KiB stdio buffer (`0x28E48 mov r0,#0x1000`),
but `fread_unlocked` tests mode bits `0x300` (`0x303E4 tst r3,#0x300`, `beq 0x30408`) and
calls `__stdio_read` (`0x28A5C`) with the caller's destination; `__stdio_read` invokes the
FILE callback `[r0+0x28]` → `0x29560` (`ldr r0,[r0]; b 0x44980`) → syscall `read`
(`r7=3`, `svc 0` at `0x44994/0x44998`). So the 451 B go from the kernel page cache straight
into the 1 MiB heap buffer; the stdio buffer holds no key bytes.

### 2.2 Kernel read path (re-derived; symbols decoded from the pinned Image)

- `generic_ro_fops` (`0x9021F334`) `+0x18` = `0x90062679` = `generic_file_read_iter|1`.
- `squashfs_aops` (`0x90223914`): `+0x00` = 0 (writepage), `+0x04` = `0x900C3CC5` =
  `squashfs_readpage|1`, `+0x08` = 0 (readpages); no writeback op.
- `generic_file_read_iter` (`0x90062678`) calls `pagecache_get_page` (`0x900627D6` →
  `0x90061DE6`), `page_cache_sync_readahead` (`0x900627EA` → `0x90068490`),
  `copy_page_to_iter` (`0x900628F4` → `0x9007429A`), and only allocates/reads pages on a
  cache miss. **Page cache is first.**
- On a miss, `squashfs_readpage` (`0x900C3CC4`): `ldrd r2,r3,[r5,#-0x18]` / `adds r3,#1` /
  `it eq` / `cmpeq.w r2,#-1` / `bne.w 0x900C40F2` (`0x900C3D82..0x900C3D90`, bytes
  `55e90623013308bfb2f1ff3f40f0b081`). Fragment 0 ≠ invalid, so it takes `0x900C40F2`:
  `bl squashfs_get_fragment` (`0x900C4108` → `0x900C36B6`), then
  `bl squashfs_copy_cache` (`0x900C416A` → `0x900C3B9C`).
- `squashfs_get_fragment` (`0x900C36B6`): `ldr.w r1,[r0,#0x180]` (`sb->s_fs_info` = msblk);
  `ldr r1,[r1,#0x10]` (fragment cache); `b.w 0x900C3180` (`squashfs_cache_get`). The
  datablock sibling at `0x900C36C0` uses `+0x14` (data cache) and is not used for this
  `nblk=0` file.
- `squashfs_fill_super` (`0x900C4C2C`) creates the three caches: metadata 8 × `0x2000`
  stored `msblk+0xC` (`0x900C4DDA..0x900C4DF8`); data `max_decompressors()` × `block_size`
  stored `+0x14` (`0x900C4E00..0x900C4E0E`); **fragment 3 × `block_size` stored `+0x10`**
  (`0x900C4F36 movs r1,#3`, `0x900C4F38 ldr r2,[r6,#0x58]`, `0x900C4F3A bl
  squashfs_cache_init`, `0x900C4F3E str r0,[r6,#0x10]`).

### Answer to Q2

**While the page-cache page is resident (today's live state), the verify reads the
page-cache copy (R40).** On a page-cache miss the fault path refills the page from the
fragment-cache entry 0 (`R60`, original unless swapped) and serves the refilled page;
only if entry 0 is also gone does `squashfs_read_data` (`0x900C2DC4`) read/decompress the
compressed block from the block-device cache/NAND. The verify itself reads the file fresh
each time (`fopen`/`fread`/`fclose`), with no process-side cache.

---

## 3. Q3 — eviction and re-read semantics

| Copy | What it is | When it dies | What re-populates it |
|---|---|---|---|
| **Page cache (R40)** | One clean, unmapped, non-mlocked SquashFS file page at the inode's `address_space`; `squashfs_aops` has no `writepage` | LRU reclaim under memory pressure (kswapd/direct reclaim; `shrink_page_list`/`drop_pagecache_sb` present in the Image), explicit `drop_caches`/fadvise, inode eviction or unmount, or power-off | Next verify's read → `squashfs_readpage` → `squashfs_get_fragment` → entry 0, else `squashfs_read_data` (compressed block/NAND) |
| **Fragment cache (R60)** | Private `msblk+0x10` cache: **3 entries**, each allocating `pages = block_size >> 12 = 32` separate 4 KiB buffers (see §4.1); not on the page LRU | A different fragment miss when no entry is free (`squashfs_cache_get` scans/waits and reuses an entry); 3 distinct other fragment loads can replace entry 0. Also superblock teardown/unmount or power-off | Next fragment-0 read: entry refilled by `squashfs_read_data` from the compressed block (block-device buffer/page cache) or NAND, then decompressed |
| **Block-device buffer/page cache / NAND** | Compressed fragment block `start 0x1782D7`, `0x11A0A` B in image / on media | Normal block/page cache eviction; power-off for RAM | NAND always holds the original compressed block |

**When does the verify re-read from flash (or any source below the swapped copy)?**

1. **Page-cache copy evicted**, and the verify's next read faults: `squashfs_readpage`
   refills from the fragment-cache entry 0. If entry 0 still holds the stock fragment, the
   refill yields the **stock** key (a page-cache-only swap is defeated).
2. **Page cache evicted AND fragment entry 0 replaced/torn down** (3 distinct other
   fragment requests, or unmount; rootfs activity during staging/update can load other
   fragments), then `squashfs_read_data` re-reads the **compressed** block from the
   block-device cache (or NAND if that cache missed) and decompresses the stock original.
3. **Power-off / reboot**: both caches are gone; the next verify reads the original from
   NAND/SquashFS. No persistence of a RAM swap.
4. An unmount/remount of `/etc` destroys the caches (superblock teardown); the next read
   rebuilds them from NAND.

The fragment cache is not shrunk by memory pressure (private pages/buffers, not the
page-cache LRU; `squashfs_cache_put` at `0x900C33B4` only decrements the entry refcount —
bytes `c26821f4ff53013a` at `0x900C33C8` — and does not free contents). The exact
replacement order inside the 3-entry cache remains **PROVISIONAL** (as T-416 validation
left it); the bound of 3 entries and "not page-reclaimable" are held-code facts.

---

## 4. Q4 — the swap's target set: BOTH copies, with the corrected fragment layout

### 4.1 Correction to T-416/T-417: the fragment cache entry is a 32 × 4 KiB page array

Re-derived from `squashfs_cache_init` (`0x900C3484`) and the copy helper (`0x900C35C4`):

- `cache->pages = block_size >> 12` = 32 (`0x900C3526..`), entry size `0x38`.
- For each entry: `entry->page` array of `pages` pointers = `__kmalloc(pages*4, 0x80d0)`
  (`0x900C352E..0x900C3538`; BL `0x900C3534` → `0x900863E4`); then **each page is a
  separate `kmem_cache_alloc(kmalloc_caches[12], 0xd0)` object** (`0x900C3578..0x900C3586`;
  BL `0x900C3580` → `0x90086496`; `kmalloc_caches` at `0x90381220`, literal at `0x900C35A4`).
  A 64-byte descriptor `{page array, pages, block_size, 0}` is allocated at `0x900C3550`
  and stored at `entry+0x34`.
- `squashfs_copy_cache`'s source helper (`0x900C35C4`): `entry+0x08` is the actual length;
  `entry+0x30` is the page-pointer array; `lsrs r1,r4,#0xC` (page index), `ubfx r5,r4,#0,#0xC`
  (offset), `ldr.w r1,[r2,r1,lsl#2]` then `add r1,r5` (`0x900C35F2..0x900C360C`). It copies
  each 4 KiB page separately (`rsb.w r5,r5,#0x1000`).
- `__kmalloc` (`0x900863E4`) takes the large/order path for sizes above `0x2000`
  (`cmp.w r0,#0x2000` / `bls`); the per-page buffers are the 4096-byte kmalloc cache
  (`kmalloc_caches` index 12). The 451-byte span is in page 21 at offset `0x33E..0x501`,
  entirely inside one page; the 9 cache lines for that span are lines 12..20 within the
  page (address `page_base + 0x300 .. page_base + 0x540`).

**Consequence for T-417:** the target is **not** `[P_frag, P_frag+130658)` as one
contiguous block and not "P_frag+86846" from a block base. The live R60 hit PA **is**
`buffer21_base + 0x33E`; the swap target is `[R60_hit, R60_hit+451)` and the 9-line PoC
clean covers `[page_base + 0x300, page_base + 0x540)`, all inside the single 4 KiB buffer.
The low-byte fingerprint of the hit (`0x3E`) is the invariant to check live.

### 4.2 What must be replaced for the next verify to see the owner's key

**Both copies.** Reasons:
- **Page-cache copy R40 must be replaced:** it is the verify's direct read source while
  resident (the normal case in the primed state; the live sweep saw it resident). Swapping
  only the fragment cache leaves R40 stock, so the next verify reads the stock key from the
  page cache and fails.
- **Fragment-cache copy R60 must also be replaced:** the page-cache page is clean and
  reclaimable; if it is evicted before the verify, `squashfs_readpage` refills from entry 0.
  If R60 still holds stock, the refill restores the **stock** key and the verify fails
  (page-only swap is defeated by one eviction). With both swapped, the page refill yields
  the owner key; the original only returns after **both** the page is evicted/reclaimed and
  entry 0 is replaced (3 distinct other fragment loads) — or a power cycle.
- **No single copy suffices** in general: page-only is vulnerable to page-cache reclaim;
  fragment-only is invisible while the page is resident. This is the same both-layer
  conclusion as T-417, now with the corrected R40/R60 identities and 4 KiB-page layout.
- The two copies are in different 2 MiB chunks (R40 vs R60); they may be in different
  1 MiB L1 sections (full PAs still unknown). The sequential per-section remap of T-417
  remains appropriate; the swap session must read the live full PAs and verify the hit
  low-bit invariants (`R40 hit & 0xFFF == 0x000`; `R60 hit & 0xFFF == 0x33E`) before writing.
- If the live re-scan finds only a single resident copy (e.g., ramfs case, or page already
  evicted and entry 0 replaced), the both-layer rule degenerates to the copy that exists /
  is the actual read source; the live two-copy fingerprint already shows the SquashFS
  fragment path was active on the 2026-12-15 boot (ruling out pure-ramfs for that boot).

---

## 5. Q5 — the missed-copy failure mode: CONFIRMED benign from the code

Path re-derived on the hash-verified APP slice:

1. `0x4048A434` calls `0x405AE02C` (`FUN_405AE02C` gate: wait → copy
   `D:\FPUPDATE.DAT → H:\FW_TEMP.DAT` via `0x401316B8` at `0x405AE058` → cross-core verify
   `0x40583FC0` at `0x405AE068`). If verify returns nonzero, `0x405AE06C cmp r0,#0` /
   `0x405AE070 beq 0x405AE0D4` falls through to log + `mov r4,#1` (`0x405AE09C`) and returns
   **1** (not 2).
2. The verify wrapper `0x40583FC0`: `0x40583FF8 bl 0x404CA1DC` (start + IPC `0xF901`),
   requires return 1; waits on queue `0xFC000200` for `0x7530` = 30,000 ms
   (`0x4058401C`/`0x40584020`); on receive reads payload arg1 (`0x4058402C ldr r2,[sp,#4]`),
   `0x40584030 cmp r2,#0`, `0x40584034 moveq r4,r2` → **only arg1 == 0 yields 0 (verified)**;
   any nonzero leaves `r4` = 1 and returns 1 (timeout also returns 1).
3. Notify `0x404CA330`: reads the Result byte `ldrb r1,[r0,#0x80]`, `adds r1,r1,#0`,
   `movne r1,#1` (any nonzero normalizes to 1), and posts it to queue `0xFC000200`
   (`ldr r0,=0xFC000200`; `bl 0x4006F330`). Thus a failed Linux verify (wrong key → signature
   failure; torn/corrupt key → parse failure, key loader returns 5 at `0x754AC`; either is
   nonzero) reaches the queue as **arg1 = 1**.
4. UI handler `0x4048A2F0`: entry event `0xF6000031`; `0x4048A44C cmp r0,#2` /
   `0x4048A450 bne 0x4048A538`. Fail branch `0x4048A538`: logs
   `*** Check FW file FAILED ***` (`0x40BAC1D1`), formats **`Check FW file FAILED`**
   (`0x40BAC1F7`, literal via `0x4048A550`→pool `0x4048A6D0`) and **`Please turn OFF camera`**
   (`0x40BAC20C`, literal via `0x4048A55C`→pool `0x4048A6D4`), draws via `0x401FECDC`
   (`0x4048A5A0` and `0x4048A684`), and returns (`0x4048A68C`/`0x4048A690`).
5. **Nothing is written to camera firmware flash on this path.** The fail-branch call set is
   only log/sprintf/UI helpers (`0x40004064`, `0x401598BC`, `0x4000CEB0`, `0x402A5790`,
   `0x401FEA00`, `0x401FECDC`, `0x401FD800`); it does **not** call `0x405AEDAC` (the
   post-confirm entry), `0x405ADE18`, `0x405F9B04`, `0x405EFDDC` (CardUpdate engine) or the
   staging copy. `0x405AEDAC` is called **only** at `0x4048A64C` in the `0xF000000F`
   (confirm OK) branch (`0x4048A320 cmp r4,#0xF000000F`; `0x4048A324 beq 0x4048A5AC`).
6. The only write before the verify is the staging **file copy** `D:\FPUPDATE.DAT →
   H:\FW_TEMP.DAT` (`vfsFileCopy 0x401316B8`; string at `0x40BAC252`), on the card/disk, not
   firmware flash. After the fail dialog the installed firmware is untouched; the swap is
   RAM-only and the prompt's power-off clears it. The staged `H:\FW_TEMP.DAT` may remain on
   the card (benign residue). Camera usability: the fail dialog instructs "Please turn OFF
   camera"; after power-off/on the camera boots the unchanged stock firmware.

**Verdict:** missed-copy failure mode **CONFIRMED benign** (fail-closed, no flash write,
camera usable after the prompted power-off). The code-visible wording is `Check FW file
FAILED` / `Please turn OFF camera` (the earlier live phrase "firmware file is corrupted…"
is not in the held plaintext, T-404). The `+0x80` Result-byte writer remains the one
named UNKNOWN from T-413/F122 (not re-decoded here); the APP-side zero/nonzero test,
the fail branch, and the live X115 refusal of the stock-signed-vs-mod container are the
basis for the benign conclusion. A torn key swap that still parses but yields a wrong key
also fails cleanly at signature verification; a torn swap that breaks the PEM parse
returns 5 and fails cleanly at the same branch.

---

## 6. Corrections to the prior record (re-derived, not trusted)

1. **T-416/T-413 fopen label.** `0x753E0 bl 0x15990` is `printf` (the log line), not
   fopen. The real `fopen(path,"r")` is `0x753F0 bl 0x15F24` (PLT `.rel.plt` →
   `fopen`). The load path still uses `fopen("r")`; only the prior address label was wrong.
2. **T-416/T-413 "parse at 0xC9BDC".** `0xC9BDC` is `BIO_new_mem_buf` (ELF dynsym
   export). The PEM-read wrapper is `0xD66FC` (label `"PUBLIC KEY"`, callback;
   `0xD6834` calls `0x106460`, invokes the d2i callback via `blx r5`, and frees the decoded
   DER buffer via `0xDC1AC` at `0xD68C0`). `0xC8DD8` is `BIO_free`, not the parsed-key free.
3. **T-416/T-417 fragment-cache layout.** The cache entry is not one contiguous
   `block_size` buffer; it is a page-pointer array of 32 separate 4 KiB allocations
   (`entry+0x30`), with actual length at `entry+0x08`. The key is in page 21, offset
   `0x33E..0x501`. The swap target is the live hit PA (R60), not a block base + 86846.
4. T-416's load-bearing read-path / fragment-only / cache-layer / refill conclusions
   otherwise re-derive unchanged.

---

## 7. Honest bounds (UNKNOWNs and how the swap design must handle each)

| # | UNKNOWN / bound | Consequence for the swap design |
|---|---|---|
| U1 | **Full hit PAs are not in the sweep log** — only chunk bases and low bytes; pattern class per hit is not logged. | Re-scan with full PA + pattern-class reporting in the swap session (already the owner's binding requirement); do not hardcode PAs from this record. |
| U2 | **Residency at the future verify time is runtime** (page cache clean/reclaimable; fragment entry 0 can be replaced by 3 other fragment loads; RAM clears on power-off). | Swap both copies in-session on the same boot; re-scan/report immediately; minimize the gap; treat eviction/replacement as the bounded two-layer window; accept benign failure if the window is missed. |
| U3 | **Exact full-PA alignment/identity**: inferred from low-byte offsets, not full addresses. | In-session verify `R40_hit & 0xFFF == 0x000` (page-cache page base) and `R60_hit & 0xFFF == 0x33E` (page-21 span), plus the 4 KiB page base relation; abort if the scanner returns addresses that do not match. |
| U4 | **Exact fragment-cache replacement order** (which entry a 4th fragment evicts). | Not load-bearing: bound = 3 entries; do not rely on entry 0 surviving more than 3 distinct other fragment loads; verify promptly after swap. |
| U5 | **CPU1 `ACTLR.SMP`/SCU/coherence runtime state** (not re-derived here; T-419/T-420 go/no-go). | Unchanged from T-417/T-420: abort default absent positive coherence evidence; the swap's coherence decision remains the separate gate. |
| U6 | **`/etc` mount type** (SquashFS vs ramfs) on a future boot. | The live 2026-12-15 two-copy fingerprint (page-cache offset 0 + fragment offset `0x33E`) proves the SquashFS fragment path was active on that boot; a future boot must re-check the live two-copy pattern before using the two-layer branch. |
| U7 | **`FWVerifySetting+0x80` Result-byte writer** (T-413 named UNKNOWN). | The APP-side nonzero→fail branch and the live X115 refusal cover the benign-failure conclusion; if the swap session needs the exact Linux result code, capture the reply/Result byte separately. |
| U8 | **One-stage `0x405AEDAC`/engine behavior after a pass** is not changed by this task (T-406). | A missed copy causes failure at the pre-confirm verify; it cannot reach the flash engine. |

**What could not be re-derived:** the Linux rootfs was taken from the existing git-ignored
extraction (no new extraction authorized); the runtime `/etc` mount, key-page physical
addresses, LRU/watermark state and exact pressure between swap and verify are live facts;
the fragment-cache replacement order and the `+0x80` writer stay PROVISIONAL/UNKNOWN as
stated; the full hit PAs/pattern classes are not in the committed sweep log.

**Single best next experiment:** in the owner-gated swap session, re-run the in-payload
scan with full hit PAs + pattern class on its own boot, confirm the two low-12-bit
invariants (`0x000` and `0x33E`) and the `+27` separation, then use the corrected
both-copy target spans on the same boot; if the live scan does not reproduce the two-copy
fingerprint, do not swap (report instead).

---

## 8. Claims and outcome

| Claim | Verdict |
|---|---|
| T429-C1 Provenance of all pinned inputs, Image hash, app slice via `xhalf` | **PASS** |
| T429-C2 `/etc/.bpub.pem` 451 B, fragment 0, frag_off 86846 (0x1533E), nblk 0; fragment 0 130,658 B shared by 65 files; PEM header/newline/b64 at 0/26/27; DER 294 B not in PEM | **PASS** |
| T429-C3 Sweep log 62 rounds; R40 `[0x7CE00000,0x7D000000)` 2 hits `001b`; R60 `[0x7F600000,0x7F800000)` 2 hits `3e59`; sentinel = low byte of hit PA; R40 = page-cache page (offset 0), R60 = fragment page 21 (offset 0x33E); no DER hit | **PASS** |
| T429-C4 AbilityWiFi key load path (`fopen` 0x15F24, fread direct, BIO_new_mem_buf, PEM wrapper, transient DER free, sole caller 0x75CF0) | **PASS** |
| T429-C5 Kernel read path (page cache first; `squashfs_aops.readpage`; fragment branch; fragment cache 3 × block_size via msblk+0x10; 32 × 4 KiB page-array layout; key inside page 21 at 0x33E..0x501) | **PASS** |
| T429-C6 Verify source: page cache while resident; fragment entry 0 on page miss; original from block/NAND if both gone | **PASS** |
| T429-C7 Swap target set: both copies (page-cache span + fragment page-21 span), corrected non-contiguous fragment layout | **PASS** |
| T429-C8 Missed-copy failure mode benign: `Check FW file FAILED` / `Please turn OFF camera`, no flash write, no post-confirm call, RAM-only | **PASS** |
| T429-C9 Corrections to T-416/T-417 labels/layout applied | **PASS** |
| T429-C10 Full hit PAs, exact replacement order, runtime mount/eviction/coherence, `+0x80` writer | **UNKNOWN / PROVISIONAL** (stated in §7) |

**Bottom line for the swap design:** R40 is the page-cache copy that the verify reads
today; R60 is the fragment-cache page-21 copy that restores the original on a page-cache
eviction. Replace **both** in the same boot (each in its own section remap, sequential),
using the live full hit PAs; treat the fragment copy as a single 4 KiB buffer span
(`hit low 12 = 0x33E`), not a contiguous 128 KiB block. A missed copy is a benign
"Check FW file FAILED" / "Please turn OFF camera" with no flash write.
